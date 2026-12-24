"""One need, one purchase, and one allowance that nobody can widen."""

from dataclasses import replace

import pytest
from test_commerce import Rig, allowed, stay

from wwaa_core.commerce import PROFILE, Refused


@pytest.fixture
def r(tmp_path):
    return Rig(tmp_path, 100)


def night(op, name, price=8):
    return replace(stay(op, price), slice_id=name)


def reserve(r, plan, mandate=None, choice="need", now=3, **options):
    return r.b.reserve(plan, choice, mandate or r.auth, now, review_at=120, **options)


def child(r, name, budget=8, **changes):
    return replace(r.auth, delegate=name, budget=budget, **changes)


# One need, one purchase


@pytest.mark.parametrize("released", [False, True])
def test_a_part_cannot_be_bought_beside_the_whole(r, released):
    r.start()
    if released:
        r.all(r.close())
    with pytest.raises(Refused) as refused:
        reserve(r, night("B", "night-1"))
    assert refused.value.code == "SLICE_CONFLICT"
    assert r.b.remaining == (100 if released else 92)


def test_parts_are_fixed_by_the_first_purchase(r):
    parts = ("night-1", "night-2")
    reserve(r, night("A", "night-1"), slices=parts)
    reserve(r, night("B", "night-2"))
    for name in ("Night 1", "whole", "night-3"):
        with pytest.raises(Refused, match="slice"):
            reserve(r, night("C", name))
    with pytest.raises(Refused, match="another way"):
        reserve(r, night("C", "night-3"), slices=(*parts, "night-3"))
    with pytest.raises(Refused, match="unresolved"):
        reserve(r, night("C", "night-1"))


@pytest.mark.parametrize("slices", [(), ("a", "a"), ("a", ""), ("whole", "a")])
def test_invalid_divisions_are_refused(r, slices):
    with pytest.raises(Refused):
        reserve(r, night("A", "a"), slices=slices)
    assert r.b.remaining == 100


def test_an_undeclared_part_is_refused_with_the_way_out(r):
    with pytest.raises(Refused, match=r"slices=\(...\)"):
        reserve(r, night("A", "night-1"))


# Delegated allowances


def test_children_draw_on_the_allowance_of_their_parent(r):
    assistant = child(r, "assistant")
    r.b.grant(assistant, authorize=allowed, max_depth=1)
    results = []
    for n in range(6):
        helper = child(r, f"helper-{n}")
        r.b.grant(helper, assistant, authorize=allowed)
        offer = stay("A")
        plan = replace(offer, intent=replace(offer.intent, operation_id=f"op{n}"))
        try:
            results.append(reserve(r, plan, helper, choice=f"need-{n}"))
        except Refused as error:
            results.append(error.code)
    assert results == ["RESERVED"] + ["OVER_BUDGET"] * 5
    with pytest.raises(Refused, match="budget"):
        reserve(r, stay("B", 1), assistant, choice="other")
    assert reserve(r, stay("C", 8), choice="own") == "RESERVED"
    assert r.b.remaining == 84


def test_an_edited_copy_of_an_issued_mandate_is_refused(r):
    r.b.grant(child(r, "assistant", 3), authorize=allowed)
    for edited in (child(r, "assistant", 100), child(r, "assistant", 8)):
        with pytest.raises(Refused, match="never issued") as refused:
            reserve(r, stay("A"), edited)
        assert refused.value.code == "MANDATE_NOT_ISSUED"
    assert r.b.remaining == 100


def test_an_invented_delegate_is_refused(r):
    r.b.grant(child(r, "assistant", 3), authorize=allowed)
    with pytest.raises(Refused, match="never issued"):
        reserve(r, stay("A"), child(r, "stranger"))


def test_an_unissued_mandate_still_works_with_a_warning_before_the_first_grant(r):
    with pytest.warns(DeprecationWarning, match="grant"):
        assert reserve(r, stay("A"), child(r, "assistant")) == "RESERVED"


def test_grants_are_attenuated_named_once_and_authorized(r):
    assistant = child(r, "assistant")
    first = r.b.grant(assistant, authorize=allowed, max_depth=1)
    assert r.b.grant(assistant, authorize=allowed, max_depth=1) == first
    helper = child(r, "helper", 4)
    cases = [
        (child(r, "assistant", 5), None, 0, "already has"),
        (child(r, "desk", 5), None, 0, "already has"),
        (child(r, "wide", 9), assistant, 0, "more than its parent"),
        (child(r, "deep", 4), assistant, 1, "depth"),
        (helper, child(r, "nobody"), 0, "never issued"),
    ]
    for mandate, parent, depth, message in cases:
        with pytest.raises(Refused, match=message):
            r.b.grant(mandate, parent, authorize=allowed, max_depth=depth)
    with pytest.raises(Refused, match="not authorized"):
        r.b.grant(helper, assistant, authorize=lambda *_: False)
    r.b.grant(helper, assistant, authorize=allowed)
    with pytest.raises(Refused, match="depth"):
        r.b.grant(child(r, "last", 1), helper, authorize=allowed)


def test_the_allowance_of_the_parent_is_checked_again_before_sending(r):
    assistant, helper = child(r, "assistant"), child(r, "helper")
    r.b.grant(assistant, authorize=allowed, max_depth=1)
    r.b.grant(helper, assistant, authorize=allowed)
    reserve(r, stay("A"), assistant)
    r.b.execute("A", assistant, 4)
    r.all(r.close())
    reserve(r, stay("B", 6), helper, choice="other")
    # A was released, then its owner contradicts itself: its 8 count again.
    r.b.receive("A", r.signed_receipt(0, "EFFECT_FINAL", 2))
    with pytest.raises(Refused, match="budget"):
        r.b.execute("B", helper, 8)


# Renewal


def renewed(r, **changes):
    return replace(r.auth, policy_epoch=r.auth.policy_epoch + 1, **changes)


def reopen(r, root):
    r.auth = root
    r.b = r.broker()


def test_a_renewed_mandate_keeps_open_purchases_and_choices(r):
    r.start()
    old, before = r.b, r.auth
    root = renewed(r, expires_at=5000, budget=20)
    r.broker().renew(root, allowed, carry_spend=False)
    with pytest.raises(Refused, match="mismatch"):
        old.execute("A", before, 4, retry=True)
    with pytest.raises(Refused, match="mismatch"):
        r.broker()
    with pytest.raises(Refused, match="mismatch"):
        _ = old.remaining
    reopen(r, root)
    assert r.b.status("A", 5)["status"] == "UNKNOWN"
    assert r.b.remaining == 12
    with pytest.raises(Refused, match="unresolved"):
        reserve(r, stay("B", 7))
    for mandate in (before, root):
        with pytest.raises(Refused):
            r.b.execute("A", mandate, 5, retry=True)
    r.all(r.close())
    assert r.b.remaining == 20
    assert r.replace() == "RESERVED"


@pytest.mark.parametrize("carry,free", [(True, 2), (False, 10)])
def test_the_principal_says_whether_finished_spend_carries_over(tmp_path, carry, free):
    r = Rig(tmp_path)
    r.all(r.start())
    root = renewed(r)
    r.b.renew(root, allowed, carry_spend=carry)
    assert r.b.remaining == free
    reopen(r, root)
    assert r.b.remaining == free
    # A refund of the earlier period does not add to a new one.
    r.all(r.close(refund=8))
    assert r.b.remaining == 10


def test_a_renewal_cannot_change_the_principal_or_skip_an_epoch(r):
    r.start()
    for bad in (
        replace(r.auth, budget=500),
        replace(r.auth, policy_epoch=2),
        renewed(r, principal="other"),
        renewed(r, budget_id="other"),
    ):
        with pytest.raises(Refused, match="renewal"):
            r.b.renew(bad, allowed, carry_spend=True)
    with pytest.raises(Refused, match="not authorized"):
        r.b.renew(renewed(r), lambda *_: False, carry_spend=True)
    assert r.b.remaining == 92
    assert r.b.execute("A", r.auth, 4, retry=True)["kind"] == "EXECUTE"


def test_delegates_need_a_new_grant_after_a_renewal(r):
    assistant = child(r, "assistant")
    r.b.grant(assistant, authorize=allowed)
    reserve(r, stay("A"), assistant)
    root = renewed(r)
    r.b.renew(root, allowed, carry_spend=False)
    reopen(r, root)
    with pytest.raises(Refused):
        reserve(r, stay("B", 1), assistant, choice="other")
    again = child(r, "assistant")
    with pytest.raises(Refused, match="never issued"):
        reserve(r, stay("B", 1), again, choice="other")
    r.b.grant(again, authorize=allowed)
    # The open purchase of the earlier period still fills the allowance.
    with pytest.raises(Refused, match="budget"):
        reserve(r, stay("B", 1), again, choice="other")


# Approved issuers


def registry(unknown=(), terms="v1"):
    def lookup(provider, owner, asset):
        assert asset == "TEST" and provider.startswith("hotel-")
        if owner.issuer in unknown:
            return None
        return {"profile": PROFILE, "role": owner.role, "terms": terms}

    return lookup


def test_nothing_is_reserved_for_an_unknown_payment_issuer(tmp_path):
    r = Rig(tmp_path, authorities=registry(unknown={"payment"}))
    with pytest.raises(Refused, match="payment is not approved") as refused:
        r.start()
    assert refused.value.code == "AUTHORITY_NOT_APPROVED"
    assert r.b.remaining == 10


@pytest.mark.parametrize(
    "later,code",
    [
        (registry(unknown={"payment"}), "AUTHORITY_NOT_APPROVED"),
        (registry(terms="v2"), "AUTHORITY_CHANGED"),
        (None, "AUTHORITY_UNCHECKED"),
    ],
)
def test_the_approval_is_checked_again_before_signing(tmp_path, later, code):
    r = Rig(tmp_path, authorities=registry())
    reserve(r, r.p)
    r.b.authorities = later
    signatures = []
    r.b.signer = lambda message: signatures.append(message) or "x"
    with pytest.raises(Refused) as refused:
        r.b.execute("A", r.auth, 4)
    assert refused.value.code == code and signatures == []
    r.b = r.broker()
    assert r.b.status("A", 5)["status"] == "RESERVED"
    assert r.b.execute("A", r.auth, 5)["kind"] == "EXECUTE"


def test_a_wrong_role_is_not_an_approval(tmp_path):
    order_only = {"profile": PROFILE, "role": "ORDER"}
    r = Rig(tmp_path, authorities=lambda *_: order_only)
    with pytest.raises(Refused, match="not approved as INVENTORY"):
        r.start()


def test_an_existing_journal_can_start_to_check_issuers(tmp_path):
    r = Rig(tmp_path)
    reserve(r, r.p)
    r.options = {"authorities": registry()}
    assert r.broker().execute("A", r.auth, 4)["kind"] == "EXECUTE"


def test_open_settings_are_announced(tmp_path):
    with pytest.warns(UserWarning) as seen:
        Rig(tmp_path)
    text = " ".join(str(w.message) for w in seen)
    assert "decision_clock" in text and "authorities" in text
