"""Local service evidence projection for the CORE-104 review.

Only pass complete, caller-verified histories for a pinned observer and policy
scope (including tenant, purpose, predicate, cohort and observation window).
The caller authenticates owners, admits actual uses and their active contributors,
checks evidence independence, maps aliases to effective control groups, and
reconciles external effects, subsidy ancestry, rebates and common funding.
Identifiers are scoped. Normalize mirrors and split invoices to the same original
unit. Each unit has at most one subject per role and one qualifying paid fee.
Use different scoped units for independently contracted, disjoint services.

These are private appraisal inputs, never claims to trust from a provider.
No networking, signature verification, posting, permission or public score.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace
from typing import Literal

from .canonical import digest
from .liquidity_sales import _components
from .vouch import ENDOWMENT, GENESIS_ACCOUNTS

# Accounts of the start: no customer earned this money (WWAP-SERVICE/0.1, section 4).
_EXCLUDED = {*GENESIS_ACCOUNTS, ENDOWMENT}
_ROLES = {"service", "adapter", "settlement"}
_FUNDING = {"independent_knc", "sponsored", "related", "free", "other"}


def _name(value: str) -> None:
    if (type(value) is not str or not 0 < len(value) <= 256
            or not value.isascii() or not value.isprintable()
            or any(c.isspace() for c in value)):
        raise ValueError("invalid scoped name")


def _uint(value: int) -> None:
    if type(value) is not int or not 0 <= value < 2**53:
        raise ValueError("expected a nonnegative safe integer")


@dataclass(frozen=True, order=True)
class Subject:
    issuer: str
    role: str
    capability: str
    release: str
    binding: str = 'offline-only'

    def __post_init__(self):
        for value in (self.issuer, self.role, self.capability, self.release, self.binding):
            _name(value)
        if self.role not in _ROLES:
            raise ValueError("invalid evidence role")


@dataclass(frozen=True)
class Use:
    """One cumulative observation, with integer seconds and exclusive expiry.

    A useful outcome includes a refusal for a verified correct reason. A censored
    one could not be observed in full. It stays recorded and counts as unknown.
    Independent refers to the outcome check. Only independent_knc asserts qualified funding
    after the separate rights, delivery, funding and fee-policy checks. group
    identifies the effective funder in the same namespace as issuer. net_micro
    is the retained slice after refunds, credits and any ineligible amounts.
    disputed concerns the use or its result. payment_disputed concerns only
    the economic leg. A failed payment cannot erase independent delivery.
    This conservative reader accepts a known fee through pending-to-final
    and reductions only. A different fee basis needs independent review.
    """

    subject: Subject
    observer: str
    scope: str
    authority: str
    root: str
    unit: str
    series: str
    observed: int
    mature: int
    expires: int
    outcome: Literal["useful", "adverse", "unknown", "censored"] = "unknown"
    independent: bool = False
    revision: int = 1
    funding: str = "free"
    group: str | None = None
    net_micro: int = 0
    final: bool = False
    disputed: bool = False
    payment_disputed: bool = False
    kind: str = "service_fee"
    prior: str | None = None

    def __post_init__(self):
        if type(self.subject) is not Subject:
            raise ValueError("invalid subject")
        for field in (self.observer, self.scope, self.authority, self.root, self.unit,
                      self.series, self.funding, self.kind, self.outcome):
            _name(field)
        for field in (self.group, self.prior):
            if field is not None:
                _name(field)
        for n in (self.observed, self.mature, self.expires, self.revision, self.net_micro):
            _uint(n)
        if not self.revision or self.outcome not in ("useful", "adverse", "unknown", "censored"):
            raise ValueError("invalid revision or outcome")
        if self.funding not in _FUNDING:
            raise ValueError("invalid evidence funding")
        flags = self.independent, self.final, self.disputed, self.payment_disputed
        if any(type(v) is not bool for v in flags):
            raise ValueError("invalid evidence flag")

    def fingerprint(self) -> str:
        return digest("WWAA/SERVICE-USE/0.1", asdict(self))

    def correct(self, **changes) -> Use:
        """Link a complete successor to this private observation."""
        successor = replace(self, revision=self.revision + 1, prior=self.fingerprint(), **changes)
        if _identity(successor) != _identity(self):
            raise ValueError("reverse original use before reassignment")
        return successor


def _identity(row: Use) -> tuple:
    return (row.observer, row.scope, row.series, row.authority, row.root, row.unit, row.subject)


@dataclass(frozen=True)
class Track:
    useful: int = 0
    adverse: int = 0
    unknown: int = 0
    knc_backers: int = 0
    knc_micro: int = 0
    expired: int = 0

    def __post_init__(self):
        if any(type(n) is not int or n < 0 for n in (
            self.useful, self.adverse, self.unknown, self.knc_backers, self.knc_micro, self.expired
        )):
            raise ValueError("invalid service evidence count")


def _latest(history: set[Use]) -> Use | None:
    """Conflicts, forks, gaps and retargeted corrections stop this history."""
    previous = None
    for i, row in enumerate(sorted(history, key=lambda r: r.revision), 1):
        if row.revision != i or row.prior != (previous.fingerprint() if previous else None):
            return None
        if previous and (
            row.subject != previous.subject
            or row.observed < previous.observed
            or row.mature < previous.mature
            or row.expires > previous.expires
            or row.kind != previous.kind
            or row.group != previous.group
            or row.funding != previous.funding
            or row.net_micro > previous.net_micro
        ):
            return None
        previous = row
    return previous


def assess(rows: Iterable[Use], *, observer: str, scope: str, now: int) -> dict[Subject, Track]:
    """Recompute a private vintage. Supplying only a chosen prefix is unsafe.

    Paid support is a separate dimension of observed useful work. Local cycles
    block paid support conservatively. Off-book control, missing histories and
    undisclosed recapture require independent checks outside this projection.
    """
    _name(observer)
    _name(scope)
    _uint(now)
    units = defaultdict(lambda: defaultdict(set))
    admitted = []
    by_fp = {}
    for row in rows:
        if type(row) is not Use:
            raise ValueError("expected a verified Use")
        if (row.observer, row.scope) != (observer, scope) or row.observed > now:
            continue
        key = (row.series, row.authority, row.root, row.unit)
        units[key][row.subject.role].add(row)
        admitted.append(row)
        by_fp[row.fingerprint()] = (key, row.subject.role, row)
    held = set()
    for row in admitted:
        if row.prior is not None and row.prior in by_fp:
            t_key, t_role, target = by_fp[row.prior]
            if _identity(row) != _identity(target):
                h1 = ((row.series, row.authority, row.root, row.unit), row.subject.role)
                h2 = (t_key, t_role)
                held.add(h1)
                held.add(h2)
    resolved = {}
    graph = defaultdict(set)
    for key, roles in units.items():
        for role, history in roles.items():
            hk = (key, role)
            head = None if hk in held else _latest(history)
            # Every history answers for itself, also when a wrong link broke it.
            is_expired = head.expires <= now if head is not None else all(r.expires <= now for r in history)
            resolved[hk] = (head, is_expired)
            if head is not None:
                if not is_expired and head.group and head.net_micro and head.series == "KNC-GENESIS":
                    graph[head.group].add(head.subject.issuer)
            elif not is_expired:
                for r in history:
                    if r.group and r.net_micro and r.series == "KNC-GENESIS":
                        graph[r.group].add(r.subject.issuer)
    components = _components(graph)
    counts = defaultdict(lambda: defaultdict(int))
    backers = defaultdict(set)
    for key, roles in units.items():
        reconciled = {role: resolved[(key, role)] for role in roles}
        parties = {r.subject for history in roles.values() for r in history}
        # One fee across this sale, even when several components deserve credit.
        # A fee that a valid correction reduced to zero is no second fee.
        claims = sum(
            any(r.net_micro for r in ((reconciled[role][0],) if reconciled[role][0] else history))
            for role, history in roles.items()
        )
        unresolved = any(head is None and not is_exp for head, is_exp in reconciled.values())
        related = {p.issuer for p in parties} | _EXCLUDED
        accounted = set()
        for role, history in roles.items():
            row, is_expired = reconciled[role]
            if is_expired:
                targets = (row.subject,) if row is not None else {r.subject for r in history}
                for subject in targets:
                    counts[subject]["expired"] += 1
                    accounted.add(subject)
                continue
            if row is None or row.disputed or not row.independent or row.outcome not in ("useful", "adverse"):
                continue
            accounted.add(row.subject)
            counts[row.subject][row.outcome] += 1
            if (row.outcome == "useful" and claims == 1 and not unresolved
                    and row.mature <= now
                    and row.series == "KNC-GENESIS" and row.funding == "independent_knc"
                    and row.kind == "service_fee" and row.final and not row.payment_disputed
                    and row.net_micro
                    and row.group and row.group not in related
                    and row.subject.issuer not in _EXCLUDED
                    and components[row.group] != components[row.subject.issuer]):
                backers[row.subject].add(row.group)
                counts[row.subject]["knc_micro"] += row.net_micro
        for subject in parties - accounted:
            counts[subject]["unknown"] += 1
    return {s: Track(**counts[s], knc_backers=len(backers[s])) for s in sorted(counts)}
