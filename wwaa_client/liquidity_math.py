"""Read-only VOUCH-LIQUIDITY/0.1 arithmetic on already authenticated inputs.

These helpers check consistency. They cannot attest to an owner, identify
related parties, allocate a lot, or post anything to the fixed-supply book.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

from wwaa_core.vouch import GAMMA_Q64, Q64, advance_index

MAX_U128 = (1 << 128) - 1


def _uint(value: int, maximum: int = MAX_U128) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("unsigned integer outside the arithmetic bound")
    return value


class IndexPolicy(Enum):
    """Pinned examples from folio 495a. Each minute tick has its own checkpoint."""

    GENESIS = ("KNC-GENESIS", 1, GAMMA_Q64, "power-per-write")
    CHAPTER_39 = ("chapter-39-example", 60, 18446742669847803383, "floor-per-tick")
    RESEARCH = ("research-3pct", 60, 18446743020813230425, "floor-per-tick")

    def advance(self, index: int, seconds: int) -> int:
        _uint(seconds)
        if not _uint(index, Q64):
            raise ValueError("zero index")
        if self is IndexPolicy.GENESIS:
            return advance_index(index, seconds)
        _, tick, coefficient, _ = self.value
        if seconds != tick:
            raise ValueError("missing or misaligned tick")
        result = _uint(index * coefficient) // Q64
        if not result:
            raise ValueError("zero index")
        return result


@dataclass(frozen=True)
class IndexCheckpoint:
    policy: IndexPolicy
    sequence: int
    accepted_at: int
    index: int
    checkpoint_id: str
    prior_id: str | None


def replay_index(
    policy: IndexPolicy, origin: int, records: Iterable[IndexCheckpoint], *, head: str
) -> int:
    """Check a complete ordered history against its independently pinned head.

    The caller authenticates the checkpoint IDs and their contents before replay.
    Sequence zero is the initial index at the series origin.
    """
    if not isinstance(policy, IndexPolicy) or type(head) is not str or not head:
        raise ValueError("missing policy or head")
    previous, stamp, index = None, _uint(origin), Q64
    seen = set()
    for position, row in enumerate(records):
        now = _uint(row.accepted_at)
        if (
            row.policy is not policy
            or _uint(row.sequence) != position
            or row.prior_id != previous
            or type(row.checkpoint_id) is not str
            or not row.checkpoint_id
            or row.checkpoint_id in seen
            or (position == 0 and now != origin)
        ):
            raise ValueError("broken checkpoint chain")
        if position:
            index = policy.advance(index, now - stamp)
        if _uint(row.index, Q64) != index:
            raise ValueError("checkpoint index mismatch")
        seen.add(row.checkpoint_id)
        previous, stamp = row.checkpoint_id, now
    if previous != head:
        raise ValueError("incomplete history")
    return index


def close_accrual(
    policy: IndexPolicy,
    intervals: Iterable[tuple[int, int, int]],
    *,
    eligible: int = 0,
    rate_bps: int = 0,
) -> tuple[int, int]:
    """Return (HCE, program) in numerator units for one hypothetical close.

    Supply each interval as (shares before mutation, opening index, closing
    index) from the verified cut. Split only once. Genesis protects all loss.
    """
    _uint(rate_bps, 10_000)
    if not isinstance(policy, IndexPolicy) or (
        policy is IndexPolicy.GENESIS and eligible
    ):
        raise ValueError("unsupported allocation")
    loss, previous = 0, None
    for shares, start, end in intervals:
        if not _uint(end, _uint(start, Q64)) or previous not in (None, start):
            raise ValueError("invalid accrual interval")
        opening = _uint(_uint(shares) * start)
        loss = _uint(loss + (opening - shares * end))
        previous = end
    program = _uint(_uint(eligible, loss) * rate_bps) // 10_000
    return loss - program, program


@dataclass(frozen=True)
class CostLot:
    """A classified cost from a settled owner history, in micro-KNC."""

    lot_id: str
    kind: str
    amount: int
    fee_credit: int = 0


def coalition_gain(
    lots: Iterable[CostLot],
    *,
    previously_used: frozenset[str],
    grant: int,
    recapture_bps: int | None,
    other_benefits: int | None,
) -> int | None:
    """Upper bound on net gain in micro-KNC for one related group (folio 279b).

    Count only proven independent, irreversible external fees, net of offsets.
    Include linked awards, rebates and delayed returns in other_benefits once.
    None means unbounded exposure. No cost-backed expansion is supported then.
    The caller supplies the complete prior consumption set for the cut.
    """
    seen = set(previously_used)
    cost = 0
    for lot in lots:
        if type(lot.lot_id) is not str or not lot.lot_id or lot.lot_id in seen:
            raise ValueError("missing or reused cost lot")
        seen.add(lot.lot_id)
        net = _uint(lot.amount) - _uint(lot.fee_credit, lot.amount)
        if lot.kind == "independent-final-external-fee":
            cost = _uint(cost + net)
    _uint(grant)
    if recapture_bps is None or other_benefits is None:
        return None
    product = _uint(grant * _uint(recapture_bps, 10_000))
    recaptured = -(-product // 10_000)
    return _uint(recaptured + _uint(other_benefits)) - cost
