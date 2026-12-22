"""Observer-relative salon trust. A score never grants permissions or money."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass


def personalized_pagerank(
    seeds: Iterable[str],
    endorsements: Iterable[tuple[str, str]],
    *,
    damping: float = 0.85,
    evidence_threshold: int = 1,
    iterations: int = 100,
) -> dict[str, float]:
    """Compute locally from verified, live endorsements. Count each edge once.

    The fallback distribution is the observer's seeds, including on dangling
    rows. A weak row returns its unused evidence budget to those same seeds.
    """
    roots = frozenset(seeds)
    if not roots:
        return {}
    if not 0 <= damping < 1 or evidence_threshold < 1 or not 1 <= iterations <= 1000:
        raise ValueError("invalid trust policy")
    edges: dict[str, set[str]] = defaultdict(set)
    for source, target in endorsements:
        if source != target:
            edges[source].add(target)
    scores = {root: 1 / len(roots) for root in roots}
    for _ in range(iterations):
        transmitted = Counter()
        for source, weight in scores.items():
            row = edges.get(source, ())
            share = damping * weight / max(evidence_threshold, len(row))
            for target in row:
                transmitted[target] += share
        fallback = (1 - sum(transmitted.values())) / len(roots)
        for root in roots:
            transmitted[root] += fallback
        delta = sum(
            abs(transmitted[key] - scores.get(key, 0))
            for key in scores.keys() | transmitted.keys()
        )
        scores = dict(transmitted)
        if delta < 1e-12:
            break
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


def rank_outcomes(
    observer: str, scope: str, seeds: Iterable[str], observations: Iterable[Outcome]
):
    """Rank one observer's complete policy snapshot and return excluded evidence.

    The caller resolves aliases and binds scope to domain and model revision.
    Missing provenance, shared funding, linked outcomes and cycles need review.
    A score provides no authorization, verdict, payout or collateral.
    """
    if not observer or not scope:
        raise ValueError("observer and scope required")
    rows = {r for r in observations if r.observer == observer and r.scope == scope}
    outcomes = Counter(r.outcome for r in rows)
    origins = Counter(r.origin for r in rows)
    lots = Counter(r.collateral for r in rows)
    eligible = {
        r
        for r in rows
        if r.status == "EARNED"
        and r.sponsor == ""
        and all(
            v.strip() for v in (r.outcome, r.origin, r.collateral, r.source, r.target)
        )
        and outcomes[r.outcome] == origins[r.origin] == lots[r.collateral] == 1
    }
    # Include return paths through disputed or sponsored evidence. Removing
    # their scores first must not turn a linked cycle into independent votes.
    graph = defaultdict(set)
    for r in rows:
        if r.source.strip() and r.target.strip():
            graph[r.source].add(r.target)

    def cyclic(r):
        pending = [r.target]
        seen = set()
        while pending:
            node = pending.pop()
            if node == r.source:
                return True
            if node not in seen:
                seen.add(node)
                pending.extend(graph.get(node, ()))
        return False

    accepted = {r for r in eligible if not cyclic(r)}
    edges = {(r.source, r.target) for r in accepted}
    return personalized_pagerank(seeds, edges), tuple(sorted(rows - accepted))
