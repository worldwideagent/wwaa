"""CORE-103 appraisal. The hidden room never enters appraise as a truth label."""

from dataclasses import replace
from itertools import permutations, product
from pathlib import Path

import pytest

from wwaa_core.reliance import (
    Assumption, Observation, Policy, Question, Scope, appraise, may_rely,
    observation_from_receipt,
)

QUESTION = Question(
    proposition="allocated while open",
    scope=Scope(
        operation="stay-17", unit="room-4", terms="terms-1",
        audience="guest-a", purpose="status", time=100,
    ),
)
TRUST = Assumption(premise="issuer_said", bearer="guest-a", limit=8)
ROOM = (
    ("monitor", "allocated"),
    ("calendar", "open"),
    ("inn", "issuer_said"),
)


def policy(needed=("allocated", "open"), alternatives=(), answers=ROOM, sources_each=1,
           assumption=TRUST, limit=8):
    return Policy(
        needed=needed, answers=answers, party="guest-a", use="status", limit=limit,
        alternatives=alternatives, sources_each=sources_each, assumption=assumption,
    )


def obs(source, predicate, value, control, **over):
    return Observation(
        source=source, control=control, scope=over.get("scope", QUESTION.scope),
        predicate=predicate, value=value, complete=over.get("complete", True),
        usable_until=over.get("until", 110), copy_of=over.get("copy_of"),
    )


def view(opened, names):
    rows = []
    for name in names:
        if name == "inn":
            rows.append(obs("inn", "issuer_said", True, frozenset({"inn"})))
        elif name == "monitor":
            rows.append(obs("monitor", "allocated", True, frozenset({"inspector"})))
        else:
            rows.append(obs("calendar", "open", opened, frozenset({"registrar"})))
    return tuple(rows)


def test_readme_example():
    text = (Path(__file__).parents[1] / "RELIANCE.md").read_text()
    start = text.index("```python\n") + len("```python\n")
    snippet = text[start:text.index("```", start)]
    namespace = {}
    exec(snippet, namespace)
    assert namespace["yes"].conclusion == "YES"
    assert namespace["gap"].conclusion == "GAP"
    assert namespace["no"].conclusion == "NO"
    assert namespace["conflict"].conclusion == "CONFLICT"
    assert namespace["yes"].assumptions == ()
    assert namespace["decision"].rely is True
    assert namespace["decision"].assumption is namespace["trust"]


def test_f1_unites_usable_control_and_unknown_makes_it_unknown():
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("audit", "allocated")),
        sources_each=2, assumption=None,
    )
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"}), until=120),
        obs("monitor", "allocated", True, frozenset({"auditor"}), until=180),
        obs("audit", "allocated", True, frozenset({"inspector"}), until=180),
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "GAP"
    assert "shared control: allocated" in found.reasons
    unknown = appraise(QUESTION, seen[:1] + (
        obs("monitor", "allocated", True, None, until=180), seen[2],
    ), rule, 100)
    assert unknown.conclusion == "GAP"
    assert "unknown independence: allocated" in unknown.reasons


def test_f2_refuting_copy_counts_but_affirming_copy_fills_no_seat():
    rule = policy(
        needed=("open",), answers=(("calendar", "open"), ("relay", "open")),
        sources_each=2, assumption=None,
    )
    opened = obs("calendar", "open", True, frozenset({"registrar"}))
    affirming = obs("relay", "open", True, frozenset({"other"}), copy_of="calendar")
    assert appraise(QUESTION, (opened, affirming), rule, 100).conclusion == "GAP"
    refuting = obs("relay", "open", False, frozenset({"other"}), copy_of="calendar")
    found = appraise(QUESTION, (opened, refuting), rule, 100)
    assert found.conclusion == "CONFLICT"
    assert refuting in found.used
    assert may_rely(found, QUESTION, rule, "guest-a", "status", 8, 100).rely is False
    for weak in (replace(refuting, complete=False), replace(refuting, usable_until=100)):
        weak_found = appraise(QUESTION, (opened, weak), rule, 100)
        assert weak_found.conclusion == "GAP"
        assert weak_found.conflicts == ()


def test_f3_conflicts_and_refutations_stay_visible():
    clash = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("audit", "allocated", False, frozenset({"auditor"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
        obs("relay", "open", False, frozenset({"other"})),
        obs("witness", "witness", True, frozenset({"clerk"})),
    )
    rule = policy(
        alternatives=(("witness",),),
        answers=ROOM + (
            ("audit", "allocated"), ("relay", "open"), ("witness", "witness"),
        ),
        assumption=None,
    )
    found = appraise(QUESTION, clash, rule, 100)
    assert found.conclusion == "YES"
    assert found.conflicts == ("allocated", "open")
    premise_rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("inn", "issuer_said"), ("audit", "issuer_said")),
    )
    premise = appraise(QUESTION, (
        obs("inn", "issuer_said", True, frozenset({"inn"})),
        obs("audit", "issuer_said", False, frozenset({"auditor"})),
    ), premise_rule, 100)
    assert premise.conflicts == ("issuer_said",)
    assert premise.assumptions == ()
    no_and_gap = appraise(QUESTION, (
        obs("calendar", "open", False, frozenset({"registrar"})),
    ), rule, 100)
    assert no_and_gap.conclusion == "GAP"
    assert no_and_gap.refuted == ("open",)


def test_f4_reliance_truth_is_the_rely_field():
    found = appraise(QUESTION, (), policy(), 100)
    refused = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100)
    assert refused.rely is False
    assert bool(refused) is False
    established = appraise(QUESTION, (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    ), policy(), 100)
    assert bool(may_rely(established, QUESTION, policy(), "guest-a", "status", 8, 100)) is True


def test_f5_reliance_is_bound_to_question_policy_and_appraisal_time():
    seen = (obs("monitor", "allocated", True, frozenset({"inspector"})),)
    rule = policy(needed=("allocated",), assumption=None)
    found = appraise(QUESTION, seen, rule, 100)
    assert found.question == QUESTION
    assert found.appraised_at == 100
    other = replace(QUESTION, scope=replace(QUESTION.scope, operation="stay-99"))
    assert may_rely(found, other, rule, "guest-a", "status", 8, 100).rely is False
    assert may_rely(found, QUESTION, policy(needed=("open",)), "guest-a", "status", 8, 100).rely is False
    assert may_rely(found, QUESTION, rule, "guest-a", "status", 8, 99).rely is False
    viewed = replace(QUESTION, scope=replace(QUESTION.scope, audience="someone-else"))
    audience_found = appraise(viewed, (
        obs("monitor", "allocated", True, frozenset({"inspector"}), scope=viewed.scope),
    ), rule, 100)
    assert may_rely(audience_found, viewed, rule, "guest-a", "status", 8, 100).rely is True


def test_f6_assumption_cannot_exceed_policy_limit():
    invalid = policy(assumption=Assumption(premise="issuer_said", bearer="guest-a", limit=9))
    with pytest.raises(ValueError, match="assumption limit exceeds policy limit"):
        appraise(QUESTION, (), invalid, 100)
    found = appraise(QUESTION, (), policy(), 100)
    with pytest.raises(ValueError, match="assumption limit exceeds policy limit"):
        may_rely(found, QUESTION, invalid, "guest-a", "status", 8, 100)


def test_f7_alternatives_must_be_a_tuple():
    with pytest.raises(ValueError, match="invalid policy paths"):
        appraise(QUESTION, (), policy(alternatives=[("witness",)]), 100)


def test_f8_receipt_scope_must_match_purchase_operation_and_terms():
    package, purchase, owner, verify = _signed("EFFECT_FINAL")
    for field in ("operation", "terms"):
        wrong = replace(QUESTION.scope, **{field: "different"})
        with pytest.raises(ValueError, match="receipt scope differs from purchase"):
            observation_from_receipt(package, purchase, owner, verify, wrong, 110)


def test_f9_ignored_reports_change_nothing_and_source_gaps_name_the_predicate():
    good = obs("calendar", "open", True, frozenset({"registrar"}))
    rule = policy(needed=("open",), assumption=None)
    alien = obs(
        "calendar", "open", False, frozenset({"registrar"}),
        scope=replace(QUESTION.scope, operation="stay-99"), until=250,
    )
    unauthorized = obs("stranger", "open", False, frozenset({"other"}), copy_of="calendar")
    assert appraise(QUESTION, (good, alien, unauthorized), rule, 100) == appraise(
        QUESTION, (good,), rule, 100)
    need_two = policy(
        needed=("open",), answers=(("calendar", "open"), ("relay", "open")),
        sources_each=2, assumption=None,
    )
    found = appraise(QUESTION, (good,), need_two, 100)
    assert "too few independent sources: open" in found.reasons
    assert "open" in found.settles[0]


def test_two_histories_and_every_visible_subset():
    names = ("inn", "monitor", "calendar")
    expect = {
        (): ("GAP", "GAP"),
        ("inn",): ("GAP", "GAP"),
        ("monitor",): ("GAP", "GAP"),
        ("calendar",): ("GAP", "NO"),
        ("inn", "monitor"): ("GAP", "GAP"),
        ("inn", "calendar"): ("GAP", "NO"),
        ("monitor", "calendar"): ("YES", "NO"),
        ("inn", "monitor", "calendar"): ("YES", "NO"),
    }
    rule = policy()
    checked = 0
    for mask in range(1 << len(names)):
        chosen = tuple(name for bit, name in enumerate(names) if mask & (1 << bit))
        opened = appraise(QUESTION, view(True, chosen), rule, 100)
        closed = appraise(QUESTION, view(False, chosen), rule, 100)
        assert (opened.conclusion, closed.conclusion) == expect[chosen]
        if "calendar" not in chosen:
            assert view(True, chosen) == view(False, chosen)
            assert opened == closed
            assert opened.conclusion != "YES"
        for found in (opened, closed):
            if found.conclusion == "GAP" and "inn" in chosen:
                assert found.assumptions == (TRUST,)
            else:
                assert found.assumptions == ()
            if found.conclusion == "YES":
                decision = may_rely(found, QUESTION, rule, "guest-a", "status", 8, 100)
                assert decision.rely is True
                assert decision.assumption is None
                assert tuple(item.source for item in found.used) == ("monitor", "calendar")
        checked += 1
    assert checked == 8


def test_unknown_independence_does_not_count():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("audit", "allocated", True, None),
    )
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("audit", "allocated")),
        sources_each=2,
        assumption=None,
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "GAP"
    assert "unknown independence" in found.reasons
    assert [item.source for item in found.used] == ["monitor", "audit"]


def test_unknown_control_can_still_refute():
    seen = (obs("calendar", "open", False, None),)
    found = appraise(QUESTION, seen, policy(), 100)
    assert found.conclusion == "NO"
    assert found.assumptions == ()
    assert [item.source for item in found.used] == ["calendar"]


def test_a_copy_adds_nothing():
    original = obs("monitor", "allocated", True, frozenset({"inspector"}))
    relay = obs("relay", "allocated", True, frozenset({"other"}), copy_of="monitor")
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("relay", "allocated")),
        sources_each=2,
        assumption=None,
    )
    assert appraise(QUESTION, (original, relay), rule, 100).conclusion == "GAP"
    assert appraise(QUESTION, (original, original, original), rule, 100) == appraise(
        QUESTION, (original,), rule, 100)


def test_other_scope_changes_nothing():
    good = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    alien = obs(
        "calendar", "open", False, frozenset({"registrar"}),
        scope=replace(QUESTION.scope, operation="stay-18"),
    )
    found = appraise(QUESTION, good + (alien,), policy(), 100)
    alone = appraise(QUESTION, good, policy(), 100)
    assert found.conclusion == "YES"
    assert found == alone


def test_source_cannot_answer_outside_its_pair():
    seen = (
        obs("inn", "allocated", True, frozenset({"inn"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    assert appraise(QUESTION, seen, policy(), 100).conclusion == "GAP"


def test_incomplete_observation_does_not_count():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"}), complete=False),
    )
    found = appraise(QUESTION, seen, policy(), 100)
    assert found.conclusion == "GAP"
    assert "incomplete" in found.reasons


def test_expired_evidence_is_not_used():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    found = appraise(QUESTION, seen, policy(), 110)
    assert found.conclusion == "GAP"
    assert "expired" in found.reasons
    assert found.used == ()


def test_contradiction_in_both_orders():
    yes = obs("monitor", "allocated", True, frozenset({"inspector"}))
    no = obs("audit", "allocated", False, frozenset({"auditor"}))
    opened = obs("calendar", "open", True, frozenset({"registrar"}))
    rule = policy(answers=(("monitor", "allocated"), ("audit", "allocated"), ("calendar", "open")))
    forward = appraise(QUESTION, (yes, no, opened), rule, 100)
    backward = appraise(QUESTION, (no, yes, opened), rule, 100)
    assert forward.conclusion == backward.conclusion == "CONFLICT"
    assert {item.source for item in forward.used} == {item.source for item in backward.used} == {
        "monitor", "audit", "calendar"}


def test_overlapping_control_is_one_source():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("audit", "allocated", True, frozenset({"inspector", "auditor"})),
    )
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("audit", "allocated")),
        sources_each=2,
        assumption=None,
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "GAP"
    assert any(reason.startswith("shared control") for reason in found.reasons)


def test_sources_for_different_facts_do_not_corroborate():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    found = appraise(QUESTION, seen, policy(sources_each=2), 100)
    assert found.conclusion == "GAP"
    assert "too few independent sources: allocated" in found.reasons
    assert "too few independent sources: open" in found.reasons


def test_two_disjoint_sources_of_one_fact():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("audit", "allocated", True, frozenset({"auditor"})),
    )
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"), ("audit", "allocated")),
        sources_each=2,
        assumption=None,
    )
    assert appraise(QUESTION, seen, rule, 100).conclusion == "YES"


def test_one_source_is_one_seat():
    early = obs("monitor", "allocated", True, frozenset({"inspector"}), until=120)
    late = obs("monitor", "allocated", True, frozenset({"auditor"}), until=180)
    rule = policy(
        needed=("allocated",),
        answers=(("monitor", "allocated"),),
        sources_each=2,
        assumption=None,
    )
    found = appraise(QUESTION, (early, late), rule, 100)
    assert found.conclusion == "GAP"
    assert found.fresh_until == 180
    assert set(found.used) == {early, late}  # both, because their united control decided


def test_closed_room_refutes_without_allocation():
    seen = (obs("calendar", "open", False, frozenset({"registrar"})),)
    found = appraise(QUESTION, seen, policy(), 100)
    assert found.conclusion == "NO"
    assert found.assumptions == ()
    assert found.used == seen


def test_one_no_still_refutes_when_more_sources_are_required():
    seen = (obs("calendar", "open", False, frozenset({"registrar"})),)
    assert appraise(QUESTION, seen, policy(sources_each=2), 100).conclusion == "NO"


def test_one_complete_alternative_is_enough():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("witness", "witness", True, frozenset({"clerk"})),
    )
    rule = policy(
        alternatives=(("witness",),),
        answers=(("monitor", "allocated"), ("witness", "witness")),
        assumption=None,
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "YES"
    assert [item.source for item in found.used] == ["witness"]


def test_partial_paths_do_not_combine():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("witness", "witness", True, frozenset({"clerk"})),
    )
    rule = policy(
        alternatives=(("witness", "seal"),),
        answers=(("monitor", "allocated"), ("witness", "witness"), ("seal", "seal")),
        assumption=None,
    )
    assert appraise(QUESTION, seen, rule, 100).conclusion == "GAP"


def test_a_complete_yes_survives_a_no_on_another_path():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", False, frozenset({"registrar"})),
        obs("witness", "witness", True, frozenset({"clerk"})),
    )
    rule = policy(
        alternatives=(("witness",),),
        answers=(("monitor", "allocated"), ("calendar", "open"), ("witness", "witness")),
        assumption=None,
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "YES"
    assert found.refuted == ("open",)
    assert {item.source for item in found.used} == {"calendar", "witness"}


def test_a_no_closes_only_its_own_way():
    seen = (obs("calendar", "open", False, frozenset({"registrar"})),)
    rule = policy(
        alternatives=(("witness",),),
        answers=ROOM + (("witness", "witness"),),
        assumption=None,
    )
    found = appraise(QUESTION, seen, rule, 100)
    assert found.conclusion == "GAP"
    assert found.settles == ("a complete in-time observation of witness",)


def test_a_conflict_stands_until_another_way_is_yes():
    clash = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("audit", "allocated", False, frozenset({"auditor"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    rule = policy(
        alternatives=(("witness",),),
        answers=ROOM + (("audit", "allocated"), ("witness", "witness")),
        assumption=None,
    )
    assert appraise(QUESTION, clash, rule, 100).conclusion == "CONFLICT"
    witness = obs("witness", "witness", True, frozenset({"clerk"}))
    found = appraise(QUESTION, clash + (witness,), rule, 100)
    assert found.conclusion == "YES"
    assert found.conflicts == ("allocated",)
    assert {item.source for item in found.used} == {"monitor", "audit", "witness"}


def test_assumption_remains_a_gap():
    found = appraise(QUESTION, (obs("inn", "issuer_said", True, frozenset({"inn"})),), policy(), 100)
    decision = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100)
    assert found.conclusion == "GAP"
    assert found.assumptions == (TRUST,)
    assert decision.rely is True
    assert decision.assumption is TRUST


def test_assumption_above_its_limit():
    found = appraise(QUESTION, (obs("inn", "issuer_said", True, frozenset({"inn"})),), policy(), 100)
    decision = may_rely(found, QUESTION, policy(), "guest-a", "status", 9, 100)
    assert found.conclusion == "GAP"
    assert decision.rely is False
    assert decision.assumption is TRUST
    assert decision.reason == "assumption above its limit"


def test_expiry_between_appraisal_and_use():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    found = appraise(QUESTION, seen, policy(), 100)
    assert found.conclusion == "YES"
    assert may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 109).rely is True
    later = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 110)
    assert later.rely is False
    assert later.reason == "expired before use"
    assert found.conclusion == "YES"


def test_a_different_use_is_refused():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    found = appraise(QUESTION, seen, policy(), 100)
    assert may_rely(found, QUESTION, policy(), "guest-a", "charge", 8, 100).rely is False
    assert may_rely(found, QUESTION, policy(), "other", "status", 8, 100).rely is False
    assert may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100).rely is True


def test_evidenced_reliance_stops_at_the_policy_limit():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    found = appraise(QUESTION, seen, policy(), 100)
    assert may_rely(found, QUESTION, policy(), "guest-a", "status", 9, 100).rely is False
    assert may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100).rely is True


def test_malformed_values_raise():
    good = obs("monitor", "allocated", True, frozenset({"inspector"}))
    rule = policy(needed=("allocated",), answers=(("monitor", "allocated"),), assumption=None)
    with pytest.raises(ValueError):
        appraise(QUESTION, (replace(good, value=1),), rule, 100)
    for bad in (
        replace(good, complete="yes"),
        replace(good, usable_until=True),
        replace(good, control="inspector"),
        replace(good, source=""),
        replace(good, control=frozenset()),
    ):
        with pytest.raises(ValueError):
            appraise(QUESTION, (bad,), rule, 100)
    with pytest.raises(ValueError):
        appraise(QUESTION, (good,), rule, -1)
    with pytest.raises(ValueError):
        appraise(replace(QUESTION, proposition=""), (good,), rule, 100)


def test_caller_that_ignores_the_result():
    account = {"balance": 8}
    found = appraise(QUESTION, (), policy(), 100)
    decision = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100)
    account["booked"] = True
    assert decision.rely is False
    assert account["balance"] == 8
    assert appraise(QUESTION, (), policy(), 100) == found


def test_a_weak_report_does_not_hide_a_stronger_one():
    other = replace(QUESTION.scope, operation="stay-18")
    weak = (
        obs("monitor", "allocated", True, frozenset({"inspector"}), complete=False),
        obs("monitor", "allocated", True, frozenset({"inspector"}), until=100),
        obs("monitor", "allocated", True, frozenset({"inspector"}), scope=other, until=250),
    )
    strong = obs("monitor", "allocated", True, frozenset({"inspector"}), until=180)
    calendar = obs("calendar", "open", True, frozenset({"registrar"}), until=200)
    forward = appraise(QUESTION, weak + (strong, calendar), policy(), 100)
    backward = appraise(QUESTION, (strong, calendar) + weak, policy(), 100)
    assert forward.conclusion == backward.conclusion == "YES"
    assert forward.fresh_until == backward.fresh_until == 180
    assert "incomplete" not in forward.reasons
    assert "expired" not in forward.reasons


def test_the_same_source_cannot_say_yes_and_no():
    seen = (
        obs("monitor", "allocated", True, frozenset({"inspector"})),
        obs("monitor", "allocated", False, frozenset({"inspector"})),
        obs("calendar", "open", True, frozenset({"registrar"})),
    )
    assert appraise(QUESTION, seen, policy(), 100).conclusion == "CONFLICT"


def test_order_does_not_change_the_conclusion():
    fresh = obs("monitor", "allocated", True, frozenset({"inspector"}), until=180)
    stale = obs("monitor", "allocated", True, frozenset({"inspector"}), until=100)
    calendar = obs("calendar", "open", True, frozenset({"registrar"}), until=200)
    copy = obs("relay", "allocated", True, frozenset({"other"}), copy_of="monitor")
    alien = obs(
        "calendar", "open", False, frozenset({"registrar"}),
        scope=replace(QUESTION.scope, operation="stay-18"),
    )
    rows = (fresh, stale, calendar, copy, alien)
    rule = policy(answers=ROOM + (("relay", "allocated"),))
    seen = set()
    for order in permutations(rows):
        found = appraise(QUESTION, order, rule, 100)
        seen.add((found.conclusion, found.fresh_until))
    assert seen == {("YES", 180)}


def _oracle_seats(groups):
    """Largest set of pairwise disjoint known groups. Equal groups overlap."""
    best = 0
    for mask in range(1 << len(groups)):
        picked = [groups[i] for i in range(len(groups)) if mask >> i & 1]
        if len(picked) <= best:
            continue
        disjoint = all(a.isdisjoint(b) for i, a in enumerate(picked) for b in picked[i + 1:])
        if disjoint:
            best = len(picked)
    return best


def _oracle(reports, ways, need):
    """Separate reading of the way and per-fact source rules.

    A way is one conjunction. A no on a way closes only that way. The
    conclusion is NO only when every way is NO. NO beside GAP is GAP.
    CONFLICT remains unless some way is YES. YES on one complete way is YES.
    sources_each counts disjoint known control groups inside one fact, and
    only reports of the winning value count. Two facts never share a seat.
    """

    def one_fact(predicate):
        rows = [row for key, row in reports.items() if key[1] == predicate]
        if not rows:
            return "GAP"
        values = {value for value, _control in rows}
        if len(values) > 1:
            return "CONFLICT"
        if False in values:
            return "NO"
        groups = [control for value, control in rows if value is True and control is not None]
        if _oracle_seats(groups) >= need:
            return "YES"
        return "GAP"

    def one_way(predicates):
        words = [one_fact(name) for name in predicates]
        if "CONFLICT" in words:
            return "CONFLICT"
        if "NO" in words:
            return "NO"
        if "GAP" in words or not words:
            return "GAP"
        return "YES"

    words = [one_way(way) for way in ways]
    if "YES" in words:
        return "YES"
    if "CONFLICT" in words:
        return "CONFLICT"
    if words and all(word == "NO" for word in words):
        return "NO"
    return "GAP"


def test_matches_a_separate_reading_of_the_rules():
    sources = ("s0", "s1", "s2")
    predicates = ("p0", "p1")
    controls = (frozenset({"a"}), frozenset({"b"}), None)
    slots = (None,) + tuple((value, control) for value in (True, False) for control in controls)
    keys = tuple((source, predicate) for source in sources for predicate in predicates)
    question = Question(
        proposition="p0 and p1",
        scope=Scope(
            operation="op", unit="unit", terms="terms",
            audience="guest", purpose="status", time=10,
        ),
    )
    scope = question.scope
    pool = {}
    for source, predicate in keys:
        for value, control in slots[1:]:
            pool[(source, predicate, value, control)] = Observation(
                source=source, control=control, scope=scope, predicate=predicate,
                value=value, complete=True, usable_until=20,
            )
    answers = tuple((source, predicate) for source in sources for predicate in predicates)
    policies = (
        ("needed", (("p0", "p1"),), Policy(
            needed=("p0", "p1"), answers=answers, party="guest", use="status",
            limit=1, sources_each=2,
        )),
        ("alternative", (("p0",), ("p1",)), Policy(
            needed=("p0",), answers=answers, party="guest", use="status",
            limit=1, alternatives=(("p1",),), sources_each=2,
        )),
    )
    checked = 0
    for choice in product(slots, repeat=len(keys)):
        reports = {}
        rows = []
        for key, slot in zip(keys, choice):
            if slot is None:
                continue
            value, control = slot
            reports[key] = slot
            rows.append(pool[(key[0], key[1], value, control)])
        seen = tuple(rows)
        for _name, ways, rule in policies:
            found = appraise(question, seen, rule, 10).conclusion
            assert found == _oracle(reports, ways, 2)
        checked += 1
    assert checked == 7 ** 6


def _extended_oracle(slots, need):
    """Independent reading with copies, two ways, and a trust premise."""
    usable = {}
    for (source, predicate), slot in slots.items():
        if slot is None:
            continue
        value, control, complete, until, copy_of = slot
        if not complete or until <= 10 or (copy_of is not None and value is True):
            continue
        usable.setdefault((source, predicate), []).append((value, control))

    def fact(predicate):
        rows = [row for (source, name), values in usable.items() if name == predicate for row in values]
        values = {value for value, _control in rows}
        if not values:
            return "GAP"
        if len(values) > 1:
            return "CONFLICT"
        if False in values:
            return "NO"
        groups = [control for value, control in rows if control is not None]
        return "YES" if _oracle_seats(groups) >= need else "GAP"

    facts = {name: fact(name) for name in ("p0", "p1", "issuer_said")}
    ways = (facts["p0"], facts["p1"])
    if "YES" in ways:
        conclusion = "YES"
    elif "CONFLICT" in ways:
        conclusion = "CONFLICT"
    elif all(kind == "NO" for kind in ways):
        conclusion = "NO"
    else:
        conclusion = "GAP"
    conflicts = tuple(sorted(name for name, kind in facts.items() if kind == "CONFLICT"))
    refuted = tuple(sorted(name for name, kind in facts.items() if kind == "NO"))
    issuer_values = {
        value for (_source, name), rows in usable.items() if name == "issuer_said"
        for value, _control in rows
    }
    assumption = conclusion == "GAP" and issuer_values == {True}
    return conclusion, conflicts, refuted, assumption


def test_extended_arrangements_match_the_separate_reading():
    variants = (
        None,
        (True, frozenset({"a"}), True, 20, None),
        (True, frozenset({"b"}), True, 20, None),
        (True, None, True, 20, None),
        (True, frozenset({"a"}), True, 20, "s0"),
        (False, frozenset({"b"}), True, 20, "s0"),
        (False, frozenset({"a"}), True, 20, None),
        (True, frozenset({"a"}), False, 20, None),
        (True, frozenset({"a"}), True, 10, None),
    )
    p1_variants = (
        None,
        (True, frozenset({"witness"}), True, 20, None),
        (False, frozenset({"witness"}), True, 20, None),
    )
    inn = (True, frozenset({"inn"}), True, 20, None)
    answers = (
        ("s0", "p0"), ("s1", "p0"), ("witness", "p1"), ("inn", "issuer_said"),
    )
    checked = 0
    for s0, s1, p1, has_inn, need in product(variants, variants, p1_variants, (False, True), (1, 2)):
        slots = {("s0", "p0"): s0, ("s1", "p0"): s1, ("witness", "p1"): p1}
        if has_inn:
            slots[("inn", "issuer_said")] = inn
        rows = tuple(
            Observation(
                source=source, predicate=predicate, value=slot[0], control=slot[1],
                complete=slot[2], usable_until=slot[3], copy_of=slot[4], scope=QUESTION.scope,
            )
            for (source, predicate), slot in slots.items() if slot is not None
        )
        rule = Policy(
            needed=("p0",), alternatives=(("p1",),), answers=answers,
            party="guest-a", use="status", limit=8, sources_each=need, assumption=TRUST,
        )
        found = appraise(QUESTION, rows, rule, 10)
        expected = _extended_oracle(slots, need)
        actual = (found.conclusion, found.conflicts, found.refuted, bool(found.assumptions))
        assert actual == expected
        decision = may_rely(found, QUESTION, rule, "guest-a", "status", 8, 10)
        assert decision.rely == (found.conclusion == "YES" or expected[3])
        checked += 1
    assert checked == 972


def _signed(state):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from wwaa_core.broker import Intent
    from wwaa_core.canonical import b64, unb64
    from wwaa_core.commerce import RECEIPT, Owner, Purchase, signed, statement

    key = Ed25519PrivateKey.generate()
    owner = Owner("inn", "ORDER", "stay-17-ORDER")
    purchase = Purchase(
        "guest-a",
        Intent("stay-17", "book", "inn", 8, "terms-1", "room-4"),
        "quote-1",
        (
            owner,
            Owner("stock", "INVENTORY", "stay-17-INVENTORY"),
            Owner("till", "PAYMENT", "stay-17-PAYMENT"),
        ),
        200,
        180,
    )

    def verify(issuer, message, signature):
        if issuer != owner.issuer:
            return False
        try:
            key.public_key().verify(unb64(signature, 64), message)
        except (ValueError, InvalidSignature):
            return False
        return True

    version = 0 if state == "PENDING" else 1
    extra = {"close_id": "close-1"} if state == "FENCED_UNUSED" else {}
    package = statement(purchase, owner, state, version, 6, **extra)
    package["receipt"] = signed(package["receipt"], RECEIPT, lambda message: b64(key.sign(message)))
    return package, purchase, owner, verify


def test_receipt_is_only_the_issuer_statement():
    package, purchase, owner, verify = _signed("EFFECT_FINAL")
    said = observation_from_receipt(package, purchase, owner, verify, QUESTION.scope, 110)
    assert said.predicate == "issuer_said"
    assert said.value is True
    assert said.control == frozenset({"inn"})
    fenced, fenced_purchase, fenced_owner, fenced_verify = _signed("FENCED_UNUSED")
    denied = observation_from_receipt(
        fenced, fenced_purchase, fenced_owner, fenced_verify, QUESTION.scope, 110)
    assert denied.predicate == "issuer_said"
    assert denied.value is False
    rule = policy()
    monitor = obs("monitor", "allocated", True, frozenset({"inspector"}))
    open_calendar = obs("calendar", "open", True, frozenset({"registrar"}))
    closed_calendar = obs("calendar", "open", False, frozenset({"registrar"}))
    receipt_only = appraise(QUESTION, (said,), rule, 100)
    established = appraise(QUESTION, (said, monitor, open_calendar), rule, 100)
    closed_room = appraise(QUESTION, (said, closed_calendar), rule, 100)
    assert receipt_only.conclusion == "GAP"
    assert receipt_only.assumptions == (TRUST,)
    assert established.conclusion == "YES"
    assert said not in established.used
    assert closed_room.conclusion == "NO"
    assert appraise(QUESTION, (denied,), rule, 100).assumptions == ()


def test_a_pending_receipt_is_no_answer():
    package, purchase, owner, verify = _signed("PENDING")
    waiting = observation_from_receipt(package, purchase, owner, verify, QUESTION.scope, 110)
    rule = policy(needed=("issuer_said",), assumption=None)
    found = appraise(QUESTION, (waiting,), rule, 100)
    assert (found.conclusion, "incomplete" in found.reasons) == ("GAP", True)


def test_an_appraisal_counts_only_under_its_own_policy():
    seen = (obs("monitor", "allocated", True, frozenset({"inspector"})),)
    weak = policy(needed=("allocated",))
    found = appraise(QUESTION, seen, weak, 100)
    assert may_rely(found, QUESTION, weak, "guest-a", "status", 8, 100).rely is True
    refused = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 100)
    assert (refused.rely, refused.reason) == (False, "appraised under another policy")


def test_an_assumption_ends_with_the_report_behind_it():
    said = obs("inn", "issuer_said", True, frozenset({"inn"}), until=110)
    longer = obs("monitor", "allocated", True, frozenset({"inspector"}), until=200)
    for seen in ((said,), (said, longer)):
        found = appraise(QUESTION, seen, policy(), 100)
        assert (found.conclusion, found.assumptions, found.fresh_until) == ("GAP", (TRUST,), 110)
        assert may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 109).rely is True
        late = may_rely(found, QUESTION, policy(), "guest-a", "status", 8, 110)
        assert (late.rely, late.reason) == (False, "expired before use")


def test_the_used_reports_alone_give_the_same_conclusion():
    rule = policy(needed=("open",), answers=(("calendar", "open"), ("audit", "open")), sources_each=2,
                  assumption=None)
    second = obs("audit", "open", True, frozenset({"registrar"}), until=180)
    for control in (frozenset({"registrar"}), None):
        seen = (obs("calendar", "open", True, control, until=120),
                obs("calendar", "open", True, frozenset({"other"}), until=180), second)
        found = appraise(QUESTION, seen, rule, 100)
        again = appraise(QUESTION, found.used, rule, 100)
        assert set(found.used) == set(seen)
        assert (found.conclusion, again.conclusion, again.reasons) == ("GAP", "GAP", found.reasons)


def test_a_source_lasts_as_long_as_its_last_usable_report():
    rule = policy(needed=("open",), assumption=None)
    seen = tuple(obs("calendar", "open", True, frozenset({"registrar"}), until=until) for until in (120, 180))
    assert appraise(QUESTION, seen, rule, 100).fresh_until == 180


def test_a_reversed_effect_is_neither_yes_nor_no():
    package, purchase, owner, verify = _signed("EFFECT_REVERSED")
    with pytest.raises(ValueError, match="reversed"):
        observation_from_receipt(package, purchase, owner, verify, QUESTION.scope, 110)


def test_a_question_and_a_scope_are_not_interchangeable():
    class Loose:
        def __eq__(self, other):
            return True
    good = obs("calendar", "open", True, frozenset({"registrar"}))
    for question in (QUESTION.scope, replace(QUESTION, scope=Loose()), replace(QUESTION, scope=QUESTION)):
        with pytest.raises(ValueError):
            appraise(question, (good,), policy(), 100)
    with pytest.raises(ValueError):
        appraise(QUESTION, (replace(good, scope=QUESTION),), policy(), 100)
