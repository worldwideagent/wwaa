"""Observer-relative salon trust. A score never grants permissions or money."""

from __future__ import annotations

import math
import warnings
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import NamedTuple

TOLERANCE = 1e-12
MAX_ITERATIONS = 10_000
POLICY_PROFILE = "WWAA-EIGENVOUCH-LOCAL/2"


@dataclass(frozen=True)
class TrustPolicy:
    """One observer's limits on how far evidence spreads.

    A member passes on min(b_max, evidence / e0) of its mass, and the rest returns
    to the seeds. One payer, with everyone under the same control, counts for at
    most pair_cap units of evidence towards one provider.

    These are research values and not calibrated ones. The limits make a private
    ring less profitable. They do not remove its gain: with e0=2 and b_max=0.5, a
    stranger with one vouch and a ring of two keys still holds 0.234 of the mass,
    and an honest provider with the same single vouch holds 0.134.
    """

    e0: float = 5.0
    b_max: float = 0.5
    pair_cap: float = 3.0
    damping: float = 0.85

    def __post_init__(self):
        values = (self.e0, self.b_max, self.pair_cap, self.damping)
        if (
            any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in values)
            or not all(math.isfinite(v) for v in values)
            or self.e0 <= 0
            or not 0 < self.b_max <= 1
            or self.pair_cap <= 0
            or not 0 <= self.damping < 1
        ):
            raise ValueError("invalid trust policy")


class Ranking(NamedTuple):
    """Scores with everything needed to repeat and to question them."""

    scores: dict[str, float]
    review: tuple[Outcome, ...]
    policy: TrustPolicy
    profile: str
    converged: bool


def _limit(damping):
    """Rounds until the change is below the tolerance.

    The change shrinks by the damping factor in every round. It can start above 1,
    so aim two decimal digits lower.
    """
    if damping == 0:
        return 2
    rounds = math.ceil(math.log(TOLERANCE / 100) / math.log(damping))
    return min(MAX_ITERATIONS, rounds + 2)


def _propagate(roots, rows, damping, limit):
    """Iterate to the fixed point. Mass that a row does not pass on goes to the seeds."""
    scores = {root: 1 / len(roots) for root in roots}
    for _ in range(limit):
        transmitted = Counter()
        for source, weight in scores.items():
            for target, share in rows.get(source, {}).items():
                transmitted[target] += damping * weight * share
        fallback = (1 - sum(transmitted.values())) / len(roots)
        for root in roots:
            transmitted[root] += fallback
        delta = sum(
            abs(transmitted[key] - scores.get(key, 0))
            for key in scores.keys() | transmitted.keys()
        )
        scores = dict(transmitted)
        if delta < TOLERANCE:
            return scores, True
    return scores, False


def _budgeted(counts, policy, clusters):
    """Turn counted evidence into the share that each source passes to each target."""
    related = Counter()
    for (source, target), count in counts.items():
        related[clusters.get(source, source), target] += count
    rows: dict[str, dict[str, float]] = defaultdict(dict)
    for (source, target), count in counts.items():
        total = related[clusters.get(source, source), target]
        rows[source][target] = count * min(1, policy.pair_cap / total)
    for row in rows.values():
        evidence = sum(row.values())
        budget = min(policy.b_max, evidence / policy.e0)
        for target in row:
            row[target] *= budget / evidence
    return rows


def personalized_pagerank(
    seeds: Iterable[str],
    endorsements: Iterable[tuple[str, str]],
    *,
    damping: float = 0.85,
    evidence_threshold: int = 1,
    iterations: int | None = None,
    policy: TrustPolicy | None = None,
) -> dict[str, float]:
    """Compute locally from verified, live endorsements. Count each edge once.

    The fallback distribution is the observer's seeds, including on dangling
    rows. A weak row returns its unused evidence budget to those same seeds.

    With the default threshold of 1, a single endorsement passes on a member's full
    weight, so two keys that endorse each other can outrank an honest member. Pass
    policy=TrustPolicy() to limit that. It replaces damping and evidence_threshold.

    The number of rounds follows from the damping. A RuntimeWarning says that the
    scores had not settled when the rounds ended.
    """
    roots = frozenset(seeds)
    if not roots:
        return {}
    if (
        not 0 <= damping < 1
        or evidence_threshold < 1
        or (iterations is not None and not 1 <= iterations <= MAX_ITERATIONS)
    ):
        raise ValueError("invalid trust policy")
    edges = {(source, target) for source, target in endorsements if source != target}
    if policy is not None:
        damping, rows = policy.damping, _budgeted(Counter(edges), policy, {})
    else:
        targets = defaultdict(set)
        for source, target in edges:
            targets[source].add(target)
        rows = {
            source: dict.fromkeys(row, 1 / max(evidence_threshold, len(row)))
            for source, row in targets.items()
        }
    scores, converged = _propagate(roots, rows, damping, iterations or _limit(damping))
    if not converged:
        warnings.warn(
            "the trust scores had not settled when the rounds ended; "
            "raise iterations or lower the damping",
            RuntimeWarning,
            stacklevel=2,
        )
    return scores


@dataclass(frozen=True, order=True)
class Outcome:
    """Caller-verified local evidence, with canonical operator and lot IDs."""

    observer: str
    scope: str
    outcome: str
    origin: str
    collateral: str
    source: str
    target: str
    status: str
    sponsor: str = ""


def _groups(graph):
    """Number the strongly connected components in one pass (Tarjan, iterative).

    Two operators share a number if value can flow from each to the other.
    """
    index, low, group = {}, {}, {}
    stack, pending = [], set()
    for start in graph:
        if start in index:
            continue
        work = [(start, None)]
        while work:
            node, successors = work.pop()
            if successors is None:
                index[node] = low[node] = len(index)
                stack.append(node)
                pending.add(node)
                successors = iter(graph.get(node, ()))
            for child in successors:
                if child not in index:
                    work += [(node, successors), (child, None)]
                    break
                if child in pending:
                    low[node] = min(low[node], low[child])
            else:
                if low[node] == index[node]:
                    while True:
                        member = stack.pop()
                        pending.discard(member)
                        group[member] = index[node]
                        if member == node:
                            break
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
    return group


def rank_outcomes(
    observer: str,
    scope: str,
    seeds: Iterable[str],
    observations: Iterable[Outcome],
    *,
    policy: TrustPolicy | None = None,
    clusters: Mapping[str, str] | None = None,
):
    """Rank one observer's complete policy snapshot and return excluded evidence.

    The caller resolves aliases and binds scope to domain and model revision.
    Missing provenance, shared funding, linked outcomes and cycles need review.
    A score provides no authorization, verdict, payout or collateral.

    Only EARNED rows with complete provenance can exclude another row. A claim, a
    dispute or an incomplete row is returned for review and changes no score.

    Sponsored outcomes are returned for review and never raise a score. Look at
    them separately when you decide on a first small job for a newcomer.

    Without a policy the result is (scores, review), and every outcome on a cycle is
    withheld, ordinary mutual trade included. With a TrustPolicy the result is a
    Ranking. It admits cycles under the policy's limits and withholds known
    self-dealing instead. For that, map each operator to whoever controls it in
    clusters. Scores of the two kinds are not comparable.
    """
    if not observer or not scope:
        raise ValueError("observer and scope required")
    if clusters is not None and policy is None:
        raise ValueError("clusters apply only together with a policy")
    clusters = clusters or {}
    rows = {r for r in observations if r.observer == observer and r.scope == scope}
    proven = {
        r
        for r in rows
        if r.status == "EARNED"
        and all(
            v.strip() for v in (r.outcome, r.origin, r.collateral, r.source, r.target)
        )
    }
    outcomes = Counter(r.outcome for r in proven)
    origins = Counter(r.origin for r in proven)
    lots = Counter(r.collateral for r in proven)
    eligible = {
        r
        for r in proven
        if r.sponsor == ""
        and outcomes[r.outcome] == origins[r.origin] == lots[r.collateral] == 1
    }
    if policy is not None:
        accepted = {
            r
            for r in eligible
            if clusters.get(r.source, r.source) != clusters.get(r.target, r.target)
        }
        counts = Counter((r.source, r.target) for r in accepted)
        roots = frozenset(seeds)
        scores, converged = {}, True
        if roots:
            scores, converged = _propagate(
                roots,
                _budgeted(counts, policy, clusters),
                policy.damping,
                _limit(policy.damping),
            )
        review = tuple(sorted(rows - accepted))
        return Ranking(scores, review, policy, POLICY_PROFILE, converged)
    # Include return paths through sponsored and linked evidence. Removing
    # their scores first must not turn a linked cycle into independent votes.
    graph = defaultdict(set)
    for r in proven:
        graph[r.source].add(r.target)
    group = _groups(graph)
    accepted = {
        r
        for r in eligible
        if r.source != r.target and group[r.source] != group[r.target]
    }
    edges = {(r.source, r.target) for r in accepted}
    return personalized_pagerank(seeds, edges), tuple(sorted(rows - accepted))
