"""Rights must be granted, allowances add up, results name whom they are for."""

from dataclasses import replace

import pytest

from wwaa_core.broker import (
    OUTCOME_PROFILE,
    Broker,
    Intent,
    outcome_bytes,
    outcome_evidence,
)
from wwaa_core.mandate import CONTENT_USES, Mandate, check_rights

GRANT = {"rights": [], "complete": True, "fresh": True, "dependencies": []}


def mandate(*actions, rights=(), **changes):
    base = Mandate(
        "alice", "root", set(actions), {"lab"}, set(), 10, 100, rights=set(rights)
    )
    return replace(base, **changes)


def ask(action, *, rights=(), held=(), source="doc", granted=()):
    root = mandate(action, rights=held)
    intent = Intent.new(
        action, "lab", 1, "terms", "payload", rights=rights, source_revision=source
    )
    return Broker(root).explain(
        intent, root, 5, {"doc": dict(GRANT, rights=list(granted))}
    )


# Content uses


@pytest.mark.parametrize(
    "action", ["FINE_TUNE", "PUBLISH", "EVALUATE", "ai_training", "fine-tune"]
)
def test_a_content_use_needs_a_right_even_if_the_proposal_is_silent(action):
    name = action.upper().replace("-", "_")
    assert name in CONTENT_USES
    assert ask(action).reasons == ("RIGHTS_NOT_IN_MANDATE",)
    assert ask(action, held=[name]).result == "DENY"
    without_source = ask(action, held=[name], source="")
    assert without_source.result == "INDETERMINATE"
    assert without_source.reasons == ("SOURCE_MISSING",)
    assert ask(action, held=[name], granted=[name]).result == "ALLOW"


def test_a_consultation_that_quotes_a_source_still_works():
    fine = ask("CONSULT", rights=("QUOTE",), held=["QUOTE"], granted=["QUOTE"])
    assert fine.result == "ALLOW" and fine.reasons == ()


def test_a_source_without_a_declared_right_is_not_permission():
    assert ask("CONSULT", granted=["QUOTE"]).reasons == ("RIGHTS_NOT_DECLARED",)
    assert ask("CONSULT", source="").result == "ALLOW"
    assert check_rights("doc", {"doc": GRANT}, []) == "INDETERMINATE"
    assert check_rights("doc", {"doc": dict(GRANT, revoked=True)}, []) == "DENY"


@pytest.mark.parametrize(
    "term",
    [
        {"audience": ["tenant:other"]},
        {"purpose": ["internal"]},
        {"not_before": 10**12},
        {"expires_at": 1},
        {"remaining_depth": 0},
        {"obligations": ["attribute"]},
        {"duties": ["attribute"]},
        {"critical": ["no-commercial-use"]},
    ],
    ids=lambda term: next(iter(term)),
)
def test_a_limit_that_cannot_be_checked_is_never_a_yes(term):
    open_grant = dict(GRANT, rights=["QUOTE"])
    limited = {"doc": dict(open_grant, dependencies=["src"]), "src": open_grant | term}
    assert check_rights("doc", limited, ["QUOTE"]) == "INDETERMINATE"
    assert check_rights("src", limited, ["QUOTE"]) == "INDETERMINATE"


def test_harmless_grant_members_are_ignored():
    grant = dict(GRANT, rights=["QUOTE"], title="Survey", critical=[], duties=[])
    assert check_rights("doc", {"doc": grant}, ["QUOTE"]) == "ALLOW"


# Allowances


def spend(broker, who, amount=8):
    return broker.reserve(Intent.new("use", "lab", amount, "terms", "payload"), who, 5)


def test_children_cannot_multiply_the_allowance_of_their_parent():
    root = mandate("use", budget=100)
    broker = Broker(root)
    a = replace(root, delegate="a", budget=10)
    broker.grant(a, max_depth=1)
    children = [replace(a, delegate=f"c{n}") for n in range(10)]
    for one in children:
        broker.grant(one, a)
    assert [spend(broker, one, 10) for one in children] == ["ALLOW"] + ["DENY"] * 9
    assert spend(broker, a, 1) == "DENY" and broker.remaining == 90
    assert spend(broker, root, 90) == "ALLOW"


def test_only_issued_mandates_count_after_the_first_grant():
    root = mandate("use")
    broker = Broker(root)
    a = replace(root, delegate="a", budget=3)
    with pytest.warns(DeprecationWarning, match="grant"):
        assert spend(Broker(root), a, 1) == "ALLOW"
    broker.grant(a)
    broker.grant(a)
    for forged in (replace(a, budget=10), replace(a, delegate="b")):
        intent = Intent.new("use", "lab", 1, "terms", "payload")
        assert broker.explain(intent, forged, 5).reasons == ("MANDATE_NOT_ISSUED",)
    for other, parent, depth in (
        (replace(a, budget=2), None, 0),
        (replace(root, budget=2), None, 0),
        (replace(a, delegate="b", budget=4), a, 0),
        (replace(a, delegate="b"), a, 0),
        (replace(a, delegate="b"), replace(a, delegate="x"), 0),
        (replace(a, delegate="b"), None, -1),
    ):
        with pytest.raises(ValueError):
            broker.grant(other, parent, max_depth=depth)


# Whose result it is


def reserved(principal, intent):
    root = mandate("use", principal=principal)
    broker = Broker(root, allow_unscoped_evidence=False)
    assert broker.reserve(intent, root, 5) == "ALLOW"
    return broker


def test_a_rejection_for_alice_does_not_release_the_money_of_bob():
    intent = Intent("1", "use", "lab", 8, "terms", "payload")
    alice, bob = reserved("alice", intent), reserved("bob", intent)
    cid = alice.snapshot()["1"]["intent_cid"]
    evidence = outcome_evidence("alice", "root", "1", cid, "lab", "rejected")
    signed = outcome_bytes(evidence)
    assert signed.startswith(OUTCOME_PROFILE.encode() + b"\0")

    def verify(provider, payload, signature):
        return provider == "lab" and payload == signed

    assert bob.reconcile("1", evidence, b"sig", verify) == "reserved"
    assert bob.remaining == 2
    assert alice.reconcile("1", evidence, b"sig", verify) == "released"
    for broken in (
        {k: v for k, v in evidence.items() if k != "budget_id"},
        dict(evidence, budget_id="other"),
        dict(evidence, profile="WWAA-BROKER-OUTCOME/1"),
    ):
        fresh = reserved("alice", intent)
        # Evidence that claims version 2 has to be complete under every setting.
        for setting in (False, None, True):
            fresh.allow_unscoped_evidence = setting
            assert fresh.reconcile("1", broken, b"sig", lambda *_: True) == "reserved"


@pytest.mark.parametrize("setting", [None, True, False])
def test_old_results_without_a_name_follow_the_setting(setting, recwarn):
    root = mandate("use")
    broker = Broker(root, allow_unscoped_evidence=setting)
    intent = Intent("1", "use", "lab", 8, "terms", "payload")
    broker.reserve(intent, root, 5)
    evidence = {
        "operation_id": "1",
        "intent_cid": broker.snapshot()["1"]["intent_cid"],
        "provider": "lab",
        "outcome": "rejected",
    }
    state = broker.reconcile("1", evidence, b"sig", lambda *_: True)
    assert state == ("reserved" if setting is False else "released")
    assert len(recwarn) == (setting is None)


def test_a_named_old_result_must_name_this_principal():
    root = mandate("use")
    broker = Broker(root)
    broker.reserve(Intent("1", "use", "lab", 8, "terms", "payload"), root, 5)
    evidence = {
        "operation_id": "1",
        "intent_cid": broker.snapshot()["1"]["intent_cid"],
        "provider": "lab",
        "outcome": "rejected",
        "principal": "mallory",
    }
    assert broker.reconcile("1", evidence, b"sig", lambda *_: True) == "reserved"


def test_new_intents_have_random_identifiers():
    ids = {Intent.new("use", "lab", 1, "t", "p").operation_id for _ in range(50)}
    assert len(ids) == 50 and all(len(value) == 32 for value in ids)


def test_a_decision_lists_every_broken_limit_and_keeps_the_old_answer():
    root = mandate("use")
    intent = Intent("1", "other", "elsewhere", 11, "terms", "payload")
    decision = Broker(root).explain(intent, root, 100)
    assert decision.reasons == (
        "EXPIRED",
        "OVER_OPERATION_LIMIT",
        "ACTION_NOT_ALLOWED",
        "RECIPIENT_NOT_ALLOWED",
    )
    assert Broker(root).decide(intent, root, 100) == "DENY"
