"""Synthetic, caller-admitted evidence. No Harmonic deployment is invoked."""

from dataclasses import replace

import pytest

from wwaa_core.service_evidence import Subject, Track, Use, assess
from wwaa_core.vouch import ENDOWMENT

SERVICE = Subject("examiner", "service", "correct-refusal", "r1")
GOOD = Use(
    SERVICE, observer="client", scope="shop:refund:audit", authority="ledger",
    root="sale", unit="review", series="KNC-GENESIS", observed=1, mature=5,
    expires=10, outcome="useful", independent=True,
)
PAID = replace(GOOD, funding="independent_knc", group="outside", net_micro=30, final=True)


def view(*rows, now=7):
    return assess(rows, observer=GOOD.observer, scope=GOOD.scope, now=now)


def test_qualified_refusal_and_wrong_reason_are_different():
    wrong = replace(GOOD, root="another", outcome="adverse")
    unexamined = replace(GOOD, root="third", independent=False)
    assert view(GOOD, wrong, unexamined) == {SERVICE: Track(useful=1, adverse=1, unknown=1)}
    assert view(replace(PAID, outcome="adverse"))[SERVICE] == Track(adverse=1)
    assert view(replace(PAID, outcome="unknown"))[SERVICE] == Track(unknown=1)


def test_observer_scope_time_and_revision_separate():
    assert not view(replace(GOOD, observer="other"), replace(GOOD, scope="another"))
    assert not view(PAID, now=0)
    assert view(PAID, now=4)[SERVICE] == Track(useful=1)
    assert view(PAID, now=5)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)
    assert view(PAID, now=10)[SERVICE] == Track(expired=1)
    other = replace(SERVICE, release="r2")
    assert other not in view(PAID)
    assert view(PAID, replace(PAID, subject=other)) == {
        other: Track(unknown=1), SERVICE: Track(unknown=1)
    }


@pytest.mark.parametrize("change", [
    {"funding": "sponsored"}, {"funding": "related"}, {"funding": "free"},
    {"funding": "other"}, {"group": None},
    {"group": SERVICE.issuer}, {"group": ENDOWMENT}, {"net_micro": 0},
    {"final": False}, {"series": "PRIVATE"}, {"kind": "principal"}, {"kind": "turnover"},
])
def test_payment_never_substitutes_for_outcome(change):
    # Independent quality is still observable. Purchased rank is unavailable.
    assert view(replace(PAID, **change))[SERVICE] == Track(useful=1)
    assert view(replace(PAID, independent=False, **change))[SERVICE] == Track(unknown=1)


def test_cycles_do_not_buy_paid_support_even_when_intermediate_has_an_adverse_result():
    middle = replace(PAID, subject=replace(SERVICE, issuer="middle"),
                     group=SERVICE.issuer, root="s2", outcome="adverse")
    back = replace(PAID, subject=replace(SERVICE, issuer="outside"), group="middle", root="s3")
    assert all(t.knc_backers == t.knc_micro == 0 for t in view(PAID, middle, back).values())


def test_one_fee_across_roles_and_no_credit_for_an_unobserved_adapter():
    adapter = Subject("bridge", "adapter", "translate", "r3")
    rail = Subject("driver", "settlement", "reconcile", "r2")
    rows = PAID, replace(GOOD, subject=adapter, independent=False), replace(GOOD, subject=rail)
    current = view(*rows, *rows)
    assert current[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)
    assert current[adapter] == Track(unknown=1)
    assert current[rail] == Track(useful=1)
    competing = view(PAID, replace(PAID, subject=rail))
    assert competing == {SERVICE: Track(useful=1), rail: Track(useful=1)}
    assert view(PAID, replace(GOOD, subject=replace(adapter, issuer="outside")))[SERVICE] == Track(useful=1)


def test_net_revisions_recompute_prior_vintage_without_extra_demand():
    cut = PAID.correct(net_micro=12, observed=6)
    refund = cut.correct(net_micro=0, observed=8)
    rows = [cut, refund, PAID, PAID, cut]
    assert view(*rows, now=5)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)
    assert view(*rows)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=12)
    assert view(*rows, now=8)[SERVICE] == Track(useful=1)
    assert view(*reversed(rows), now=8) == view(*rows, now=8)


def test_distinct_funding_groups_and_units_survive_retries():
    same = replace(PAID, unit="another")
    distinct = replace(PAID, root="sale-2", group="independent")
    assert view(PAID, PAID, same, distinct, same)[SERVICE] == Track(
        useful=3, knc_backers=2, knc_micro=90
    )


def test_disputes_conflicts_and_missing_links_never_restore_an_older_positive():
    cut = PAID.correct(observed=6, net_micro=20)
    cases = [
        [cut], [PAID, replace(PAID, net_micro=15)], [PAID, cut.correct(observed=7)],
        [PAID, cut, PAID.correct(disputed=True)], [PAID, PAID.correct(disputed=True)],
        [PAID, replace(cut, prior="wrong")], [PAID, cut, cut.correct(observed=5)],
        [PAID, PAID.correct(group="different")], [PAID, PAID.correct(net_micro=100)],
    ]
    for history in cases:
        assert view(*history)[SERVICE] == Track(unknown=1)


@pytest.mark.parametrize("change", [
    {"net_micro": True}, {"net_micro": -1}, {"net_micro": 1.2}, {"revision": 0},
    {"group": ""}, {"root": "x "}, {"root": "two words"}, {"series": "é"},
    {"funding": "invoice"}, {"net_micro": 2**53}, {"independent": 1}, {"expires": 2**53},
])
def test_no_implicit_coercions(change):
    with pytest.raises(ValueError):
        replace(PAID, **change)


def test_pending_final_and_payment_only_dispute_keep_delivery_independent():
    pending = replace(PAID, final=False)
    settled = pending.correct(observed=6, final=True)
    disputed = settled.correct(observed=7, payment_disputed=True)
    history = pending, settled, disputed
    assert view(*history, now=5)[SERVICE] == Track(useful=1)
    assert view(*history, now=6)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)
    assert view(*history, now=7)[SERVICE] == Track(useful=1)
    assert view(*history, now=10)[SERVICE] == Track(expired=1)


def test_later_loss_of_reason_evidence_withdraws_support_for_refusal():
    lost = PAID.correct(observed=6, outcome="unknown")
    assert view(PAID, lost)[SERVICE] == Track(unknown=1)
    assert view(PAID, lost, now=5)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)
    extended = PAID.correct(observed=9, expires=20)
    assert view(PAID, extended, now=11)[SERVICE] == Track(unknown=1)


@pytest.mark.parametrize("field,value", [
    ("observer", "other"), ("scope", "other"), ("series", "OTHER"),
    ("authority", "other"), ("root", "other"), ("unit", "other"),
    ("subject", replace(SERVICE, issuer="other")),
])
def test_correct_refuses_identity_change(field, value):
    with pytest.raises(ValueError):
        PAID.correct(**{field: value})


def test_imported_cross_identity_prior_holds_both_histories():
    moved = replace(PAID, revision=2, prior=PAID.fingerprint(), unit="other", net_micro=0)
    result = view(PAID, moved)
    assert result == {SERVICE: Track(unknown=2)}
    # A cross-identity prior in another observer or scope never affects this observer/scope.
    other_scope = replace(moved, scope="unrelated")
    other_observer = replace(moved, observer="unrelated")
    assert view(PAID, other_scope, other_observer) == {
        SERVICE: Track(useful=1, knc_backers=1, knc_micro=30)
    }


def test_expired_and_refunded_edges_do_not_block_current_paid_support():
    buyer_subject = replace(SERVICE, issuer="outside")
    reverse_expired = replace(PAID, subject=buyer_subject, group=SERVICE.issuer,
                              root="rev-exp", observed=1, mature=2, expires=5)
    assert view(PAID, reverse_expired, now=7)[SERVICE] == Track(
        useful=1, knc_backers=1, knc_micro=30
    )
    reverse_live = replace(PAID, subject=buyer_subject, group=SERVICE.issuer,
                           root="rev-ref", observed=1, mature=2, expires=10)
    reverse_refunded = reverse_live.correct(observed=6, net_micro=0)
    assert view(PAID, reverse_live, reverse_refunded, now=7)[SERVICE] == Track(
        useful=1, knc_backers=1, knc_micro=30
    )
    # Disputed, payment-disputed, non-final and held reverse edges still block circular support.
    for edge in (
        [replace(reverse_live, disputed=True)],
        [replace(reverse_live, payment_disputed=True)],
        [replace(reverse_live, final=False)],
        [reverse_live, replace(reverse_live, net_micro=10)],
    ):
        assert view(PAID, *edge, now=7)[SERVICE] == Track(useful=1)


def test_a_second_fee_that_was_refunded_leaves_one_fee():
    adapter = replace(PAID, subject=replace(SERVICE, issuer="adapter", role="adapter"), net_micro=5)
    assert view(PAID, adapter)[SERVICE] == Track(useful=1)
    assert view(PAID, adapter, adapter.correct(net_micro=0))[SERVICE] == Track(
        useful=1, knc_backers=1, knc_micro=30
    )
    assert view(PAID, replace(adapter, expires=6))[SERVICE] == Track(useful=1)
    assert view(PAID, replace(adapter, expires=6, prior="missing", revision=2))[SERVICE] == Track(useful=1)


def test_expired_conflict_counts_as_expired_once_per_subject():
    old_a = replace(GOOD, root="old-unit", observed=1, mature=2, expires=5)
    old_b = replace(old_a, outcome="adverse")
    live = replace(GOOD, root="live-unit", observed=6, mature=6, expires=20)
    assert view(live, old_a, old_b, now=7)[SERVICE] == Track(useful=1, expired=1)
    # Two distinct subjects in an expired conflict each count once as expired.
    other_sub = replace(SERVICE, issuer="other")
    old_other = replace(old_a, subject=other_sub)
    assert view(old_a, old_other, now=7) == {
        SERVICE: Track(expired=1),
        other_sub: Track(expired=1),
    }


def test_censored_outcome_is_kept_and_counts_as_unknown():
    row = replace(PAID, outcome="censored")
    assert row.outcome == "censored" and view(row)[SERVICE] == Track(unknown=1)
    with pytest.raises(ValueError):
        replace(PAID, outcome="missed")


def test_immature_payment_preserves_useful_work():
    assert view(PAID, now=4)[SERVICE] == Track(useful=1)
    assert view(PAID, now=5)[SERVICE] == Track(useful=1, knc_backers=1, knc_micro=30)


def test_revision_rules_other_role_fork_excluded_seller_and_authority_gaps():
    for bad in (
        replace(PAID.correct(), revision=3),
        replace(PAID, revision=2, prior=PAID.fingerprint(), subject=replace(SERVICE, issuer="changed")),
        PAID.correct(mature=3),
        PAID.correct(kind="principal"),
        PAID.correct(funding="sponsored"),
    ):
        assert all(t == Track(unknown=1) for t in view(PAID, bad).values())
    adapter = replace(PAID, subject=replace(SERVICE, role="adapter"), net_micro=0)
    assert view(PAID, adapter, replace(adapter, outcome="unknown"))[SERVICE].knc_micro == 0
    endowment_seller = replace(PAID, subject=replace(SERVICE, issuer=ENDOWMENT))
    assert view(endowment_seller)[endowment_seller.subject].knc_micro == 0
    assert view(PAID, replace(PAID, authority="distinct-source"))[SERVICE].useful == 2


def test_a_wrong_link_between_histories_leaves_each_its_own_expiry():
    old = replace(GOOD, root="old")
    current = replace(GOOD, root="new", subject=replace(SERVICE, issuer="second"), expires=20,
                      revision=2, prior=old.fingerprint())
    assert view(old, current, now=12) == {
        SERVICE: Track(expired=1), current.subject: Track(unknown=1)}


def test_subject_roles_and_identifiers_are_checked_by_the_library():
    for change in ({"role": "owner"}, {"issuer": "bad space"}, {"capability": "é"}):
        with pytest.raises(ValueError):
            replace(SERVICE, **change)
