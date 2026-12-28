"""Content uses and incomplete rights across a graph (RGT-007, TS-02)."""

from itertools import permutations

import pytest
from wwaa_core.broker import Broker, Intent
from wwaa_core.mandate import CONTENT_USES, Mandate, check_rights

GRANT = {"rights": [], "complete": True, "fresh": True, "dependencies": []}


def ask(action, *, rights=(), held=(), source="doc", granted=()):
    root = Mandate("alice", "root", {action}, {"lab"}, set(), 10, 100, rights=set(held))
    intent = Intent("1", action, "lab", 1, "terms", "payload", rights=rights, source_revision=source)
    return Broker(root).decide(intent, root, 5, {"doc": dict(GRANT, rights=list(granted))})


@pytest.mark.parametrize("action", sorted(CONTENT_USES) + ["ai_training", "fine-tune", "remote process"])
def test_a_content_use_needs_a_right_even_if_the_proposal_is_silent(action):
    name = action.upper().replace("-", "_").replace(" ", "_")
    assert ask(action) == "DENY"
    assert ask(action, held=[name]) == "DENY"
    assert ask(action, held=[name], source="") == "INDETERMINATE"
    assert ask(action, held=[name], granted=[name]) == "ALLOW"


def test_consultation_with_a_source_needs_the_intended_right():
    assert ask("CONSULT", rights=("QUOTE",), held=["QUOTE"], granted=["QUOTE"]) == "ALLOW"
    assert ask("CONSULT", granted=["QUOTE"]) == "INDETERMINATE"
    assert ask("CONSULT", source="") == "ALLOW"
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


def test_a_known_refusal_wins_over_an_unevaluated_term_in_either_order():
    base = dict(GRANT, rights=["QUOTE"])
    for order in permutations(("limited", "revoked", "loop")):
        grants = {
            "root": dict(base, dependencies=list(order)),
            "limited": dict(base, purpose="research"),
            "revoked": dict(base, revoked=True),
            "loop": dict(base, dependencies=["root"]),
        }
        assert check_rights("root", grants, ["QUOTE"]) == "DENY"
