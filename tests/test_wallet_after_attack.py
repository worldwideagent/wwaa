"""Nine faults in how the wallet counted money. Each has two more orders of the same records and a second balance."""
import json
from pathlib import Path

import pytest

from test_store import at, limit, raw_digest, refused
from test_wallet import (Deal, Money, StillOpen, an_allowance, allow, amounts, apply, ask, bank, booked, buy,
                         buy_offline, checked, clock, credit, desk, digest, first_folder, identity, lost, me, money,
                         offline, pay, payment, presented, quick_signatures, records, refund, result, row, store, sums,
                         wallet, worker_with)  # noqa: F401

ALLOWANCE_CASES = [case for case in json.loads(
    (Path(__file__).resolve().parent / "charged_allowances.json").read_text())["cases"]
    if any("charged" in one for one in case["payments"])]


# 1. Contradicting payment results keep the fault and count the less favourable one (TRD-042, WIR-041)

def test_outgoing_payment_contradicting_results_counts_booked_after_refused(wallet, store, me, desk, bank):
    """refused -> booked -> refused again still counts as spent and records a fault."""
    record = payment(me, bank, desk)
    pay(wallet, bank, record)
    for outcome in ("refused", "booked", "refused"):
        wallet.take_result(checked(wallet, result(bank, record, outcome)))
    assert sums(wallet) == (50, 0)
    assert [(f.kind, f.party) for f in store.faults()] == [("contradiction", bank.id)]


@pytest.mark.parametrize("outcomes", [
    ("booked", "refused", "booked"),
    ("refused", "refused", "booked"),
])
def test_outgoing_payment_contradicting_results_other_orders(wallet, store, me, desk, bank, outcomes):
    record = payment(me, bank, desk)
    pay(wallet, bank, record)
    for outcome in outcomes:
        wallet.take_result(checked(wallet, result(bank, record, outcome)))
    assert sums(wallet) == (50, 0)
    assert len(store.faults()) == 1 and store.faults()[0].party == bank.id


def test_incoming_payment_contradicting_results_drops_credit_and_records_fault(wallet, store, me, desk, bank):
    """booked -> refused drops the credited balance and records the contradiction."""
    wallet.fund(credit(100), name="cash", record_keeper=bank.id)
    debt = payment(desk, bank, me, 80)
    booked(wallet, bank, debt)
    refused("BINDING_MISMATCH", wallet.take_payment, checked(wallet, debt),
            checked(wallet, result(bank, debt, "refused")))
    assert wallet.balance == credit(100)
    assert [(f.kind, f.party) for f in store.faults()] == [("contradiction", bank.id)]


@pytest.mark.parametrize("outcomes", [
    ("refused", "booked"),
    ("booked", "refused", "booked"),
])
def test_incoming_payment_contradicting_results_other_orders(wallet, store, me, desk, bank, outcomes):
    wallet.fund(credit(100), name="cash", record_keeper=bank.id)
    debt = payment(desk, bank, me, 80)
    for outcome in outcomes:
        try:
            wallet.take_payment(checked(wallet, debt), checked(wallet, result(bank, debt, outcome)))
        except Exception:
            pass
    assert wallet.balance == credit(100)
    assert [(f.kind, f.party) for f in store.faults()] == [("contradiction", bank.id)]


def test_contradicting_payment_results_with_two_balances_at_same_keeper(wallet, store, me, desk, bank):
    wallet.fund(credit(500), name="general")
    outgoing = payment(me, bank, desk, 50, 1)
    pay(wallet, bank, outgoing)
    wallet.fund(credit(300), name="special", record_keeper=bank.id)
    for outcome in ("refused", "booked", "refused"):
        wallet.take_result(checked(wallet, result(bank, outgoing, outcome)))
    incoming = payment(desk, bank, me, 80, 2)
    booked(wallet, bank, incoming)
    refused("BINDING_MISMATCH", wallet.take_payment, checked(wallet, incoming),
            checked(wallet, result(bank, incoming, "refused")))
    assert sums(wallet) == (50, 0) and wallet.balance == credit(750)
    assert len(store.faults()) == 2 and wallet.problems() == []


# 2. Refunds are counted once by payment digest, independent of balance pools (TRD-042)

def test_refund_not_double_counted_with_general_and_special_balance(wallet, me, desk, bank):
    """purchase in general pool, refund arriving after special balance at same keeper."""
    wallet.fund(credit(1000), name="general")
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    apply(wallet, first)
    wallet.fund(credit(500), name="more", record_keeper=bank.id)
    assert wallet.balance == credit(1300)
    booked(wallet, bank, refund(desk, bank, me, 50, first), receipt=deal.receipt(200, 50, previous=first))
    assert wallet.balance == credit(1350) and wallet.problems() == []


def test_refund_not_double_counted_when_special_balance_added_after_untracked_purchase(wallet, me, desk, bank):
    """late refund payment for an untracked purchase must not add to a later balance."""
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    second = deal.receipt(200, 50, previous=first)
    apply(wallet, first), apply(wallet, second)
    wallet.fund(credit(850), name="what the bank says now", record_keeper=bank.id)
    booked(wallet, bank, refund(desk, bank, me, 50, first))
    assert wallet.balance == credit(850) and wallet.problems() == []


def test_refund_not_double_counted_for_allowance_from_general_balance(wallet, me, desk, bank):
    """allowance from general balance, special balance added before refund."""
    wallet.fund(credit(1000), name="general")
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.fund(credit(100), name="special", record_keeper=bank.id)
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    first = deal.receipt(200)
    apply(wallet, first)
    booked(wallet, bank, refund(desk, bank, me, 50, first), receipt=deal.receipt(200, 50, previous=first))
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 200)))
    assert wallet.balance == credit(1100 - 150) and wallet.problems() == []


def test_refund_cross_pool_order_payment_before_receipts(wallet, me, desk, bank):
    wallet.fund(credit(1000), name="general")
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    second = deal.receipt(200, 50, previous=first)
    wallet.fund(credit(500), name="more", record_keeper=bank.id)
    booked(wallet, bank, refund(desk, bank, me, 50, first))
    apply(wallet, first)
    apply(wallet, second)
    assert wallet.balance == credit(1350) and wallet.problems() == []


def test_refund_allowance_cross_pool_order_settlement_before_refund(wallet, me, desk, bank):
    wallet.fund(credit(1000), name="general")
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.fund(credit(100), name="special", record_keeper=bank.id)
    first = deal.receipt(200)
    second = deal.receipt(200, 50, previous=first)
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 200)))
    booked(wallet, bank, refund(desk, bank, me, 50, first))
    apply(wallet, first)
    apply(wallet, second)
    assert wallet.balance == credit(1100 - 150) and wallet.problems() == []


def test_refund_with_two_balances_at_same_keeper_both_pools_active(wallet, me, desk, bank):
    wallet.fund(credit(1000), name="general")
    first_deal = Deal(me, desk, 200, number=1, keeper=bank)
    buy(wallet, first_deal, need="1")
    r1 = first_deal.receipt(200)
    apply(wallet, r1)
    wallet.fund(credit(500), name="special", record_keeper=bank.id)
    second_deal = Deal(me, desk, 100, number=2, keeper=bank)
    buy(wallet, second_deal, need="2")
    r2 = second_deal.receipt(100)
    apply(wallet, r2)
    booked(wallet, bank, refund(desk, bank, me, 50, r1, 1), receipt=first_deal.receipt(200, 50, previous=r1))
    booked(wallet, bank, refund(desk, bank, me, 30, r2, 2), receipt=second_deal.receipt(100, 30, previous=r2))
    assert wallet.balance == credit(1500 - 150 - 70) and wallet.problems() == []


# 3. False asset unit in one partner's open-operations list does not block another partner (WIR-055, WIR-007)

def test_false_unit_in_provider_list_does_not_block_keeper_list(lost, me, desk, bank):
    """desk lists a fake EUR unit, bank's list still succeeds."""
    deal, other = Deal(me, desk, 200, number=5, keeper=bank), Deal(me, bank, 300, number=6)
    ask(lost, me, desk, row(deal, still_chargeable=records.money("fiat:EUR", 6, 1)))
    ask(lost, me, bank, deal, other)
    assert lost.partners_to_ask() == []
    assert lost.reserved["test:credit"] == credit(700)  # 200 fixture + 200 deal + 300 other


def test_false_unit_order_bank_before_desk(lost, me, desk, bank):
    deal, other = Deal(me, desk, 200, number=5, keeper=bank), Deal(me, bank, 300, number=6)
    ask(lost, me, bank, deal, other)
    ask(lost, me, desk, row(deal, still_chargeable=records.money("fiat:EUR", 6, 1)))
    assert lost.partners_to_ask() == []
    assert lost.reserved["test:credit"] == credit(700)
    assert lost.reserved["fiat:EUR"] == Money.units(0, "fiat:EUR", exponent=6)


def test_false_unit_order_resolved_by_papers_and_receipt(lost, me, desk, bank):
    deal, other = Deal(me, desk, 200, number=5, keeper=bank), Deal(me, bank, 300, number=6)
    ask(lost, me, desk, row(deal, still_chargeable=records.money("fiat:EUR", 6, 1)))
    ask(lost, me, bank, deal, other)
    apply(lost, deal.receipt(200))
    lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    assert lost.partners_to_ask() == []
    assert lost.spent["test:credit"] == credit(200) and lost.reserved["test:credit"] == credit(500)


def test_false_unit_in_list_with_two_balances_at_same_keeper(lost, me, desk, bank):
    lost.fund(credit(1000), name="general")
    lost.fund(credit(500), name="special", record_keeper=bank.id)
    deal, other = Deal(me, desk, 200, number=5, keeper=bank), Deal(me, bank, 300, number=6)
    ask(lost, me, desk, row(deal, still_chargeable=records.money("fiat:EUR", 6, 1)))
    ask(lost, me, bank, deal, other)
    assert lost.partners_to_ask() == []
    assert lost.reserved["test:credit"] == credit(700) and lost.problems() == []


# 4. Receipt breaking its quote is kept as a fault even when arriving before take_papers (WIR-036, WIR-041)

def test_receipt_breaking_quote_before_papers_records_fault(lost, me, desk, bank):
    """3.00 receipt before take_papers is reported as a fault once the 2.00 quote arrives."""
    deal = Deal(me, desk, 200, number=5, keeper=bank)
    ask(lost, me, desk), ask(lost, me, bank, deal)
    apply(lost, deal.receipt(300, payees=[{**deal.payees[0], "amount": "300"}]))
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    assert amounts(op) == (0, 200, 0) and not op.settled
    assert [(f.kind, f.party) for f in lost.store.faults()] == [("breaks-quote", bank.id)]


def test_receipt_breaking_quote_order_papers_before_receipt(lost, me, desk, bank):
    deal = Deal(me, desk, 200, number=5, keeper=bank)
    ask(lost, me, desk), ask(lost, me, bank, deal)
    lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    got = apply(lost, deal.receipt(300, payees=[{**deal.payees[0], "amount": "300"}]))
    assert got.refused and amounts(got.operation) == (0, 200, 0)
    assert [(f.kind, f.party) for f in lost.store.faults()] == [("breaks-quote", bank.id)]


def test_receipt_breaking_quote_order_bank_receipt_then_desk_then_papers(lost, me, desk, bank):
    deal = Deal(me, desk, 200, number=5, keeper=bank)
    ask(lost, me, bank, deal)
    apply(lost, deal.receipt(300, payees=[{**deal.payees[0], "amount": "300"}]))
    ask(lost, me, desk)
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    assert amounts(op) == (0, 200, 0)
    assert [(f.kind, f.party) for f in lost.store.faults()] == [("breaks-quote", bank.id)]


def test_receipt_breaking_quote_with_two_balances_at_same_keeper(lost, me, desk, bank):
    lost.fund(credit(1000), name="general")
    lost.fund(credit(500), name="special", record_keeper=bank.id)
    deal = Deal(me, desk, 200, number=5, keeper=bank)
    ask(lost, me, desk), ask(lost, me, bank, deal)
    apply(lost, deal.receipt(300, payees=[{**deal.payees[0], "amount": "300"}]))
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    assert amounts(op) == (0, 200, 0) and lost.balance == credit(1500)
    assert [(f.kind, f.party) for f in lost.store.faults()] == [("breaks-quote", bank.id)]
    assert lost.problems() == []


# 5. Same need stays blocked while a charged purchase is not final (WIR-037)

def test_same_need_blocked_after_charge_without_final_state(wallet, me, desk):
    """charged purchase still in state accepted blocks a second purchase for the same need."""
    deal = Deal(me, desk)
    buy(wallet, deal)
    done = apply(wallet, deal.operation("accepted"), deal.receipt(200)).operation
    assert wallet.open_operations() == [done]
    with pytest.raises(StillOpen):
        buy(wallet, Deal(me, desk, number=2))


def test_same_need_blocked_order_receipt_before_accepted(wallet, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    apply(wallet, deal.receipt(200))
    with pytest.raises(StillOpen):
        buy(wallet, Deal(me, desk, number=2))
    apply(wallet, deal.operation("accepted"))
    with pytest.raises(StillOpen):
        buy(wallet, Deal(me, desk, number=2))


def test_same_need_allowed_once_ready_or_with_accept_both(wallet, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    receipt = deal.receipt(200)
    apply(wallet, deal.operation("accepted"), receipt)
    buy(wallet, Deal(me, desk, number=2), accept_both=True)
    apply(wallet, deal.operation("ready", 2, receipt=receipt))
    buy(wallet, Deal(me, desk, number=3), need="fresh")
    apply(wallet, Deal(me, desk, number=3).operation("ready", receipt=Deal(me, desk, number=3).receipt(200)),
          Deal(me, desk, number=3).receipt(200))
    buy(wallet, Deal(me, desk, number=4), need="fresh")


def test_same_need_blocked_with_two_balances_at_same_keeper(wallet, me, desk, bank):
    wallet.fund(credit(500), name="general")
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    wallet.fund(credit(500), name="special", record_keeper=bank.id)
    apply(wallet, deal.operation("accepted"), deal.receipt(200))
    with pytest.raises(StillOpen):
        buy(wallet, Deal(me, desk, 200, number=2, keeper=bank))
    assert wallet.balance == credit(800) and wallet.problems() == []


# 6. Recovered purchase counts against its signing working key (WIR-022)

def test_recovered_purchase_counts_for_its_working_key(lost, me, desk, bank):
    """acceptance restored via take_papers keeps its signing working key."""
    by = worker_with(lost.store, me, limit(200, 300))
    deal = Deal(me, desk, 200, number=5, by=by)
    ask(lost, me, desk, deal), ask(lost, me, bank)
    known = me.evidence()
    known = identity.Evidence(known.identity_records,
                              (*known.delegations, me.delegate("other", limits=(limit(200, 300),))), ())
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=known)
    lost.name_need(op, "back"), [lost.name_need(o, "x") for o in lost.open_operations()]
    lost.finish_recovery()
    lost.set_limit(credit(1000), credit(5000))
    refused("NOT_AUTHORIZED", buy, lost, Deal(me, desk, 200, number=6, by=by), need="next")


def test_recovered_purchase_key_order_receipt_before_papers(lost, me, desk, bank):
    by = worker_with(lost.store, me, limit(200, 300))
    deal = Deal(me, desk, 200, number=5, by=by)
    ask(lost, me, bank), ask(lost, me, desk, deal)
    apply(lost, deal.receipt(200))
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    lost.name_need(op, "back"), [lost.name_need(o, "x") for o in lost.open_operations()]
    lost.finish_recovery()
    lost.set_limit(credit(1000), credit(5000))
    refused("NOT_AUTHORIZED", buy, lost, Deal(me, desk, 200, number=6, by=by), need="next")
    buy(lost, Deal(me, desk, 100, number=7, by=by), need="fits")


def test_recovered_purchase_key_order_papers_before_receipt(lost, me, desk, bank):
    by = worker_with(lost.store, me, limit(200, 300))
    deal = Deal(me, desk, 200, number=5, by=by)
    ask(lost, me, desk, deal), ask(lost, me, bank)
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    apply(lost, deal.receipt(200))
    lost.name_need(op, "back"), [lost.name_need(o, "x") for o in lost.open_operations()]
    lost.finish_recovery()
    lost.set_limit(credit(1000), credit(5000))
    refused("NOT_AUTHORIZED", buy, lost, Deal(me, desk, 200, number=6, by=by), need="next")
    buy(lost, Deal(me, desk, 100, number=7, by=by), need="fits")


def test_recovered_purchase_counts_for_key_with_two_balances_at_same_keeper(lost, me, desk, bank):
    lost.fund(credit(500), name="general")
    lost.fund(credit(500), name="special", record_keeper=bank.id)
    by = worker_with(lost.store, me, limit(200, 300))
    deal = Deal(me, desk, 200, number=5, keeper=bank, by=by)
    ask(lost, me, desk, deal), ask(lost, me, bank, deal)
    op = lost.take_papers(deal.quote, deal.acceptance, evidence=me.evidence())
    lost.name_need(op, "back"), [lost.name_need(o, "x") for o in lost.open_operations()]
    lost.finish_recovery()
    lost.set_limit(credit(1000), credit(5000))
    refused("NOT_AUTHORIZED", buy, lost, Deal(me, desk, 200, number=6, keeper=bank, by=by), need="next")
    assert lost.problems() == []


# 7. Exact integer sums above 38 digits (WIR-006)

def test_sums_above_38_digits_do_not_overflow(lost, me, desk, bank):
    """two valid 38-digit operations sum cleanly in reserved."""
    big = [row(Deal(me, bank, 200, number=n), still_chargeable=money(9 * 10**37)) for n in (5, 6)]
    ask(lost, me, bank, *big)
    assert lost.reserved["test:credit"].amount == 18 * 10**37 + 200


def test_sums_above_38_digits_order_reversed(lost, me, desk, bank):
    big = [row(Deal(me, bank, 200, number=n), still_chargeable=money(9 * 10**37)) for n in (6, 5)]
    ask(lost, me, bank, *big)
    assert lost.reserved["test:credit"].amount == 18 * 10**37 + 200


def test_sums_above_38_digits_order_settled_to_spent(lost, me, desk, bank):
    deals = [Deal(me, bank, 200, number=n) for n in (5, 6)]
    ask(lost, me, bank, *(row(d, still_chargeable=money(9 * 10**37)) for d in deals))
    for d in deals:
        apply(lost, d.receipt(9 * 10**37, payees=[{**d.payees[0], "amount": str(9 * 10**37)}]))
    assert lost.spent["test:credit"].amount == 18 * 10**37
    assert lost.reserved["test:credit"].amount == 200


def test_sums_above_38_digits_with_two_balances_at_same_keeper(wallet, me, bank):
    big = Money.units(9 * 10**37, "test:credit")
    wallet.set_limit(big, big)
    wallet.set_limit(big, big, record_keeper=bank.id)
    wallet.fund(big, name="general")
    wallet.fund(big, name="special", record_keeper=bank.id)
    assert wallet.balance["test:credit"].amount == 18 * 10**37
    assert wallet.available["test:credit"].amount == 18 * 10**37
    assert wallet.problems() == []


# 8. Allowance ceiling frees unused part when a purchase charges less (TRD-026, charge/1)

def test_allowance_ceiling_returns_unused_part_after_smaller_charge(wallet, me, desk, bank):
    """only what was actually charged leaves the ceiling."""
    wallet.fund(credit(600), name="cash", record_keeper=bank.id)
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    apply(wallet, deal.receipt(150))
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 150)))
    assert sums(wallet) == (150, 0) and wallet.balance == credit(450)


@pytest.mark.parametrize("backwards", [False, True])
@pytest.mark.parametrize("case", ALLOWANCE_CASES, ids=[case["id"] for case in ALLOWANCE_CASES])
def test_published_charged_allowance_cases_with_named_payee(wallet, me, desk, bank, case, backwards):
    """(with TRD-026 compliant payee=desk): every charged vector matches ceiling - returned."""
    ceiling, seen = int(case["ceiling"]), {}
    wallet.set_limit(credit(10**9), credit(10**9))
    wallet.fund(credit(10**9), name="cash", record_keeper=bank.id)
    given = an_allowance(me, bank, ceiling, payee=desk, overflow=case["overflow"], by="me-first")
    allow(wallet, bank, given)
    steps = []
    for number, one in enumerate(case["payments"], 1):
        if one["digest"] in seen:
            continue
        amount = int(one["amount"])
        deal = Deal(me, desk, amount, number=number, keeper=bank, by="me-first") if "charged" in one else None
        paid = offline(given, desk, amount, payment_id=f"offline-{number}",
                       pays=deal.names["acceptance_digest"] if deal else None,
                       sequence=one["sequence"], previous=None if one["sequence"] == "1" else raw_digest(b"earlier"))
        seen[one["digest"]] = paid
        received = case["expect"]["paid"][one["digest"]]
        statement = presented(bank, paid, int(case["expect"]["total"]), int(received), presented_at=at(100))
        if deal:
            wallet.take_presented(checked(wallet, presented(bank, paid)), paid)
            buy_offline(wallet, deal, paid, need=str(number), approved=credit(amount))
            steps.append(lambda deal=deal, one=one: apply(wallet, deal.receipt(int(one["charged"]))))
        steps.append(lambda statement=statement, paid=paid: wallet.take_presented(checked(wallet, statement), paid))
    for step in reversed(steps) if backwards else steps:
        step()
    true = ceiling - int(case["expect"]["returned"])
    assert sums(wallet) == (true, 0) and wallet.balance == credit(10**9 - true)


def test_allowance_smaller_charge_order_settlement_before_receipt(wallet, me, desk, bank):
    wallet.fund(credit(600), name="cash", record_keeper=bank.id)
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 150)))
    apply(wallet, deal.receipt(150))
    assert sums(wallet) == (150, 0) and wallet.balance == credit(450)


def test_allowance_smaller_charge_order_receipt_before_presented(wallet, me, desk, bank):
    wallet.fund(credit(600), name="cash", record_keeper=bank.id)
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    apply(wallet, deal.receipt(150))
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 150)))
    assert sums(wallet) == (150, 0) and wallet.balance == credit(450)


def test_allowance_smaller_charge_with_two_balances_at_same_keeper(wallet, me, desk, bank):
    wallet.fund(credit(600), name="general")
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.fund(credit(200), name="special", record_keeper=bank.id)
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    apply(wallet, deal.receipt(150))
    wallet.take_presented(checked(wallet, presented(bank, paid, 200, 150)))
    assert sums(wallet) == (150, 0) and wallet.balance == credit(650) and wallet.problems() == []


# 9. Offline payment for an acceptance requires named payee and exact price match (TRD-026)

def test_offline_payment_for_acceptance_refuses_wrong_payee_or_price(wallet, me, desk, bank):
    """payment for an acceptance requires allowance payee == provider and amount == price."""
    unnamed, deal = an_allowance(me, bank), Deal(me, desk, 300, keeper=bank)
    allow(wallet, bank, unnamed)
    refused("BINDING_MISMATCH", buy_offline, wallet, deal,
            offline(unnamed, desk, 100, pays=deal.names["acceptance_digest"]))
    refused("BINDING_MISMATCH", buy_offline, wallet, deal,
            offline(unnamed, desk, 300, pays=deal.names["acceptance_digest"]))
    named = an_allowance(me, bank, payee=desk, allowance_id="allowance-2")
    allow(wallet, bank, named)
    refused("BINDING_MISMATCH", buy_offline, wallet, deal,
            offline(named, desk, 100, pays=deal.names["acceptance_digest"]))
    # Exact match succeeds
    buy_offline(wallet, deal, offline(named, desk, 300, pays=deal.names["acceptance_digest"]))


def test_offline_payment_refused_order_keep_offline_before_buy_offline(wallet, me, desk, bank):
    named, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 300, keeper=bank)
    allow(wallet, bank, named)
    wrong = offline(named, desk, 100, pays=deal.names["acceptance_digest"])
    wallet.keep_offline(wrong)
    refused("BINDING_MISMATCH", buy_offline, wallet, deal, wrong)


def test_offline_payment_refused_order_buy_before_keep_offline(wallet, me, desk, bank):
    unnamed, deal = an_allowance(me, bank), Deal(me, desk, 300, keeper=bank)
    allow(wallet, bank, unnamed)
    buy(wallet, deal)
    refused("BINDING_MISMATCH", wallet.keep_offline,
            offline(unnamed, desk, 100, pays=deal.names["acceptance_digest"]))
    refused("BINDING_MISMATCH", wallet.keep_offline,
            offline(unnamed, desk, 300, pays=deal.names["acceptance_digest"]))


def test_offline_payment_refused_with_two_balances_at_same_keeper(wallet, me, desk, bank):
    wallet.fund(credit(600), name="general")
    wallet.fund(credit(600), name="special", record_keeper=bank.id)
    named, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 300, keeper=bank)
    allow(wallet, bank, named)
    refused("BINDING_MISMATCH", buy_offline, wallet, deal,
            offline(named, desk, 100, pays=deal.names["acceptance_digest"]))
    assert wallet.allowance(digest(named)).left == credit(500)
    assert wallet.balance == credit(1200) and wallet.problems() == []
