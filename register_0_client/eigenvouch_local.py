"""Observer-relative salon trust. A score never grants permissions or money."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable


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
