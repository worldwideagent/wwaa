"""An allegation is not a verdict, and a private ring gains little under a policy."""

import random
import time
import warnings
from dataclasses import replace

import pytest

from register_0_client.eigenvouch_local import (
    POLICY_PROFILE,
    Outcome,
    TrustPolicy,
    _groups,
    personalized_pagerank,
    rank_outcomes,
)

FULL = TrustPolicy(e0=1, b_max=1, pair_cap=100)


def trade(*pairs, start=0, **changes):
    """One independent earned outcome for each pair, or for each unit of (a, b, n)."""
    rows = []
    for source, target, *count in pairs:
        for _ in range(count[0] if count else 1):
            n = str(start + len(rows))
            row = Outcome("me", "s", "e" + n, "o" + n, "c" + n, source, target, "EARNED")
            rows.append(replace(row, **changes))
    return rows


def test_unproven_rows_cannot_remove_earned_outcomes():
    earned = trade(("H", "baker", 20))
    before, _ = rank_outcomes("me", "s", ["H"], earned)
    assert before["baker"] == pytest.approx(0.45946, abs=1e-5)
    for bad in (
        trade(("baker", "H"), start=50, status="DISPUTED"),
        [replace(earned[0], outcome="x", collateral="x", status="CLAIMED")],
        [replace(earned[0], collateral="x", origin="")],
        [replace(earned[0], source="other", status="PENDING")],
        [replace(earned[0], source=" ")],
    ):
        scores, review = rank_outcomes("me", "s", ["H"], earned + bad)
        assert scores == before
        assert review == tuple(bad)


def test_earned_rows_that_share_an_origin_are_still_withheld_together():
    first, second = trade(("H", "a"), ("H", "b"))
    linked = replace(second, origin=first.origin)
    scores, review = rank_outcomes("me", "s", ["H"], [first, linked])
    assert scores == {"H": 1} and set(review) == {first, linked}


def test_sponsored_outcomes_are_returned_and_never_counted():
    rows = trade(("H", "new", 10), sponsor="guild")
    assert rank_outcomes("me", "s", ["H"], rows) == ({"H": 1}, tuple(sorted(rows)))
    ranking = rank_outcomes("me", "s", ["H"], rows, policy=FULL)
    assert ranking.scores == {"H": 1} and set(ranking.review) == set(rows)


@pytest.mark.parametrize(
    "pairs,expected",
    [
        (
            [("H", "P", 3), ("H", "Q"), ("P", "H"), ("Q", "H")],
            {"H": 0.54054, "P": 0.34459, "Q": 0.11486},
        ),
        (
            [("H", "P", 14), ("H", "Q", 5), ("H", "X1"), ("P", "H"), ("Q", "H")]
            + [("X1", "X2"), ("X2", "X1")],
            {"H": 0.47828, "P": 0.28458, "Q": 0.10163, "X": 0.13551},
        ),
    ],
)
def test_worked_example_of_the_specification(pairs, expected):
    ranking = rank_outcomes("me", "s", ["H"], trade(*pairs), policy=FULL)
    scores = dict(ranking.scores)
    group = scores.pop("X1", 0) + scores.pop("X2", 0)
    if "X" in expected:
        scores["X"] = group
    assert scores == pytest.approx(expected, abs=1e-5)
    assert sum(ranking.scores.values()) == pytest.approx(1)
    assert (ranking.review, ranking.converged) == ((), True)
    assert (ranking.policy, ranking.profile) == (FULL, POLICY_PROFILE)


def test_ordinary_mutual_trade_counts_under_a_policy_only():
    rows = trade(("grocer", "trucker"), ("trucker", "mechanic"), ("mechanic", "grocer"))
    assert rank_outcomes("me", "s", ["grocer"], rows)[0] == {"grocer": 1}
    ranking = rank_outcomes("me", "s", ["grocer"], rows, policy=TrustPolicy())
    assert ranking.scores["trucker"] > ranking.scores["mechanic"] > 0


def test_limits_reduce_the_gain_of_a_private_ring_without_removing_it():
    ring = [("H", "P"), ("H", "X"), ("X", "X2"), ("X2", "X")]
    open_scores = personalized_pagerank(["H"], ring)
    capped = TrustPolicy(e0=2, b_max=0.5)
    scores = personalized_pagerank(["H"], ring, policy=capped)
    assert (open_scores["X"] + open_scores["X2"]) / open_scores["P"] > 6
    assert scores["X"] + scores["X2"] == pytest.approx(0.234, abs=5e-4)
    assert scores["P"] == pytest.approx(0.134, abs=5e-4)
    assert rank_outcomes("me", "s", ["H"], trade(*ring), policy=capped).scores == (
        pytest.approx(scores)
    )


def test_more_receipts_between_one_pair_add_nothing_above_the_cap():
    policy = TrustPolicy(e0=10, b_max=1, pair_cap=3)

    def score(count, clusters=None, pairs=None):
        rows = trade(*(pairs or [("H", "P", count)]))
        return rank_outcomes(
            "me", "s", ["H", "I"], rows, policy=policy, clusters=clusters
        ).scores["P"]

    assert score(1) < score(3) == score(30)
    both = [("H", "P", 3), ("I", "P", 3)]
    independent = score(0, pairs=both)
    related = score(0, clusters={"H": "owner", "I": "owner"}, pairs=both)
    assert related == pytest.approx(score(3)) and related < independent


def test_known_self_dealing_is_withheld_under_a_policy():
    rows = trade(("H", "P"), ("P", "P2"), ("P2", "P"), ("Q", "Q"))
    clusters = {"P": "one owner", "P2": "one owner"}
    ranking = rank_outcomes("me", "s", ["H"], rows, policy=FULL, clusters=clusters)
    assert set(ranking.review) == set(rows[1:]) and "P2" not in ranking.scores
    with pytest.raises(ValueError, match="policy"):
        rank_outcomes("me", "s", ["H"], rows, clusters=clusters)


def test_scores_settle_or_say_that_they_did_not():
    loop = [("A", "B"), ("B", "A")]
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for damping in (0, 1e-13, 0.5, 0.85, 0.99):
            scores = personalized_pagerank(["A"], loop, damping=damping)
            assert scores["A"] == pytest.approx(1 / (1 + damping), abs=1e-9)
    with pytest.warns(RuntimeWarning, match="had not settled"):
        personalized_pagerank(["A"], loop, damping=0.99, iterations=100)
    with pytest.warns(RuntimeWarning):
        personalized_pagerank(["A"], loop, damping=0.9999)
    hard = replace(FULL, damping=0.9999)
    assert not rank_outcomes("me", "s", ["A"], trade(*loop), policy=hard).converged


@pytest.mark.parametrize(
    "bad",
    [
        {"e0": 0},
        {"b_max": 0},
        {"b_max": 1.1},
        {"pair_cap": -1},
        {"damping": 1},
        {"e0": float("nan")},
        {"e0": True},
        {"e0": "5"},
    ],
)
def test_invalid_policy_is_refused(bad):
    with pytest.raises(ValueError):
        TrustPolicy(**bad)


def test_empty_seeds_give_no_scores():
    assert personalized_pagerank([], [("a", "b")]) == {}
    assert rank_outcomes("me", "s", [], trade(("a", "b")), policy=FULL).scores == {}


def reaches(graph, start, goal):
    pending, seen = list(graph.get(start, ())), set()
    while pending:
        node = pending.pop()
        if node == goal:
            return True
        if node not in seen:
            seen.add(node)
            pending.extend(graph.get(node, ()))
    return False


def test_cycle_groups_agree_with_a_plain_search():
    rng = random.Random(7)
    for _ in range(300):
        size = rng.randint(1, 8)
        graph = {}
        for _ in range(rng.randint(0, 14)):
            graph.setdefault(rng.randrange(size), set()).add(rng.randrange(size))
        group = _groups(graph)
        nodes = set(graph) | {t for row in graph.values() for t in row}
        assert set(group) == nodes
        for a in nodes:
            for b in nodes - {a}:
                mutual = reaches(graph, a, b) and reaches(graph, b, a)
                assert (group[a] == group[b]) == mutual


def test_long_histories_stay_cheap():
    chain = trade(*[(f"n{i}", f"n{i + 1}") for i in range(20_000)])
    started = time.process_time()
    scores, review = rank_outcomes("me", "s", ["n0"], chain)
    assert not review and scores["n1"] > 0
    assert time.process_time() - started < 60
