"""One operation is one sum in the signer's count (WIR-022, WIR-041).

The fixtures are the ones in tests/test_keys.py and tests/test_agent.py.
There is no tests/test_signing.py. desk from test_agent is the Shop.
A selling party for the signer tests is party() from test_keys.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

import pytest
from test_agent import (PASSPHRASE, ask, credit, desk, make, net, nothing_twice,  # noqa: F401
                         quick_signatures, templates)
from test_keys import (PHRASE, _buy, allowance, at, bank, clock, count, deal, folder, holder,  # noqa: F401
                       keys, party, paying, quick, receipt, refused)

from wwaa.errors import KeyProblem
from wwaa.net.local import Crashed
from wwaa.signing import SignerUnreachable, SpendingCount
from wwaa.standard.encoding import digest
from wwaa.standard.records import build as build_record
from wwaa.store import StoreError


def used(count):
    """What this working key has promised and not been freed from, in the smallest unit.

    A purchase paid from an allowance has a note without a working key. It is counted in the allowance."""
    return sum(int(row["held"]) + int(row["spent"]) for row in count._purse._totals() if row["working_key"])


def signed(signer, owner, provider, price, operation_key, number, keeper=None):
    """Sign one acceptance. number keeps the quotes distinct. operation_key is the one under test."""
    quote, acceptance = deal(owner, provider, price, keeper=keeper, number=number)
    acceptance = {**acceptance, "operation_key": operation_key}
    return quote, signer.sign(acceptance, "spend", [quote])


def keeper_refusal(keeper, quote, acceptance):
    """A refusal by the record keeper of this quote, for this one acceptance."""
    return keeper.signer(PHRASE).sign(build_record(
        "wwap.operation", operation_id="keeper-1", operation_key=acceptance["operation_key"],
        issuer=quote["record_keeper"], caller=acceptance["caller"], acceptance_digest=digest(acceptance),
        state="refused", revision="1", recorded_at=at(keeper.clock), answer_digest=None,
        receipt_digest=None, code=None), "serve")


@pytest.fixture
def seller(tmp_path, clock):
    """A provider that can sign a quote, a receipt and a refusal. Not the Shop named desk."""
    return party(tmp_path, clock, "desk")


# (a) (b) The agent signed, stored nothing, and signed again.

def _counted_agent(net, make, tmp_path):
    me = make()
    count = SpendingCount.open(tmp_path / "count", me.identity, net.clock_of("me"), flush_disk=False)
    me.signer = me.keys.signer(PASSPHRASE, count=count)
    return me, count


def test_a_lost_reply_counts_the_purchase_once(net, make, desk, tmp_path):
    me, count = _counted_agent(net, make, tmp_path)
    honest, lost = me.signer.sign, False

    def sign(record, purpose, beside=()):
        nonlocal lost
        signed_record = honest(record, purpose, beside)
        if record["type"] == "wwap.acceptance" and not lost:
            lost = True
            raise SignerUnreachable("The signer counted the acceptance and the reply was lost.",
                                    "Ask again for the same record.")
        return signed_record

    me.signer.sign = sign
    try:
        with pytest.raises(KeyProblem):
            ask(me, desk)
        assert me.history() == []
        assert used(count) == 200

        net.advance(seconds=1)
        assert ask(me, desk).paid == credit(200)
        assert used(count) == 200
    finally:
        count.close()


def test_b_a_crash_between_signing_and_storing_counts_once(net, make, desk, tmp_path, monkeypatch):
    me, count = _counted_agent(net, make, tmp_path)
    purchase, calls = me.wallet.purchase, {"n": 0}

    def crash_once(*arguments, **options):
        calls["n"] += 1
        if calls["n"] == 1:
            raise Crashed("The process ended after the signature and before the purchase was stored.")
        return purchase(*arguments, **options)

    monkeypatch.setattr(me.wallet, "purchase", crash_once)
    try:
        with pytest.raises(Crashed):
            ask(me, desk)
        assert me.history() == []
        assert used(count) == 200

        net.advance(seconds=1)
        assert ask(me, desk).paid == credit(200)
        assert used(count) == 200
    finally:
        count.close()


def test_a_new_acceptance_after_the_papers_expired_counts_once(net, make, desk, tmp_path):
    """The quote lasts 600 seconds. The retry after that is new bytes and the same operation."""
    me, count = _counted_agent(net, make, tmp_path)
    honest, lost = me.signer.sign, False

    def sign(record, purpose, beside=()):
        nonlocal lost
        signed_record = honest(record, purpose, beside)
        if record["type"] == "wwap.acceptance" and not lost:
            lost = True
            raise SignerUnreachable("The signer counted the acceptance and the reply was lost.",
                                    "Ask again for the same record.")
        return signed_record

    me.signer.sign = sign
    try:
        with pytest.raises(KeyProblem):
            ask(me, desk)
        assert used(count) == 200

        net.advance(seconds=601)
        assert ask(me, desk).paid == credit(200)
        assert used(count) == 200
    finally:
        count.close()


# (c) Two prices, one operation. 300 counts, in either order.

def test_c_two_acceptances_count_the_larger_max_total(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    signed(signer, keys, seller, 200, "operation-1", 1)
    signed(signer, keys, seller, 300, "operation-1", 2)
    assert used(count) == 300
    assert _buy(signer, keys, seller, 200, 3)
    refused("NOT_AUTHORIZED", _buy, signer, keys, seller, 1, 4)


def test_c_a_later_smaller_acceptance_does_not_lower_the_count(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    signed(signer, keys, seller, 300, "operation-1", 1)
    signed(signer, keys, seller, 200, "operation-1", 2)
    assert used(count) == 300


# (d) One record of the keeper settles both acceptances, whichever was signed first.

@pytest.mark.parametrize("prices, index, reply, left", [
    ((200, 300), 0, "refusal", 0),
    ((200, 300), 1, "refusal", 0),
    ((300, 200), 0, "refusal", 0),
    ((300, 200), 1, "refusal", 0),
    ((200, 300), 0, "receipt", 200),
    ((200, 300), 1, "receipt", 300),
    ((300, 200), 0, "receipt", 300),
    ((300, 200), 1, "receipt", 200),
])
def test_d_one_record_settles_the_whole_operation(keys, count, seller, prices, index, reply, left):
    signer = keys.signer(PHRASE, count=count)
    pair = [signed(signer, keys, seller, price, "operation-1", number)
            for number, price in enumerate(prices, start=1)]
    quote, acceptance = pair[index]
    if reply == "refusal":
        record = keeper_refusal(seller, quote, acceptance)
    else:
        record = receipt(seller, quote, acceptance, charged=prices[index])
    signer.settle(quote, acceptance, [record], seller.evidence())
    assert used(count) == left


# (e) Guards. These hold before the repair and after it.

def test_e_the_same_operation_key_at_two_providers_counts_twice(keys, count, seller, bank, tmp_path, clock):
    shop = party(tmp_path, clock, "shop")
    signer = keys.signer(PHRASE, count=count)
    signed(signer, keys, seller, 200, "operation-1", 1, keeper=bank)
    signed(signer, keys, shop, 200, "operation-1", 2, keeper=bank)
    assert used(count) == 400


def test_e_two_record_keepers_count_twice(keys, count, seller, bank):
    signer = keys.signer(PHRASE, count=count)
    signed(signer, keys, seller, 200, "operation-1", 1, keeper=seller)
    signed(signer, keys, seller, 200, "operation-1", 2, keeper=bank)
    assert used(count) == 400


def test_e_a_missing_or_wrong_quote_is_not_signed(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = deal(keys, seller)
    other = deal(keys, seller, number=2)[0]
    refused("BINDING_MISMATCH", signer.sign, acceptance, "spend")
    refused("BINDING_MISMATCH", signer.sign, acceptance, "spend", [other])
    assert "signatures" not in acceptance
    assert used(count) == 0
    assert signer.sign(acceptance, "spend", [other, quote])
    assert used(count) == 200


def test_e_max_total_above_the_price_counts(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = deal(keys, seller, 200, most=300)
    signer.sign(acceptance, "spend", [quote])
    assert used(count) == 300


def test_e_the_same_acceptance_counts_once(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = _buy(signer, keys, seller, 200, 1)
    assert signer.sign(acceptance, "spend", [quote]) == acceptance
    row = count._purse.commitment(digest(acceptance) + "/0")
    assert row.held.amount == 200 and row.set_aside.amount == 200
    assert used(count) == 200


def test_e_an_allowance_purchase_counts_once(keys, count, seller, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=seller.identity), "spend")
    assert used(count) == 300
    refused("NOT_AUTHORIZED", _buy, signer, keys, seller, 201, 9)
    quote, accepted, paid = paying(signer, keys, seller, bank, holder, given)
    assert signer.sign(accepted, "spend", [paid, given, quote]) == accepted
    assert signer.sign(accepted, "spend", [quote]) == accepted
    assert used(count) == 300
    assert _buy(signer, keys, seller, 200, 5)
    assert used(count) == 500
    refused("NOT_AUTHORIZED", _buy, signer, keys, seller, 1, 6)


def test_d_a_receipt_that_holds_the_price_frees_the_rest(keys, count, seller):
    """charged 0 and still_chargeable equal to the cheap price settles. It is not an empty reply."""
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = signed(signer, keys, seller, 200, "operation-1", 1)
    signed(signer, keys, seller, 300, "operation-1", 2)
    signer.settle(quote, acceptance, [receipt(seller, quote, acceptance, still=200)], seller.evidence())
    assert used(count) == 200


def test_a_record_that_does_not_settle_leaves_the_larger_sum(keys, count, seller):
    """An empty reply, or an acceptance that is only 'accepted', frees nothing (WIR-041)."""
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = signed(signer, keys, seller, 200, "operation-1", 1)
    signed(signer, keys, seller, 300, "operation-1", 2)
    signer.settle(quote, acceptance, [], seller.evidence())
    assert used(count) == 300
    noted = seller.signer(PHRASE).sign(build_record(
        "wwap.operation", operation_id="keeper-2", operation_key=acceptance["operation_key"],
        issuer=quote["record_keeper"], caller=acceptance["caller"], acceptance_digest=digest(acceptance),
        state="accepted", revision="1", recorded_at=at(seller.clock), answer_digest=None,
        receipt_digest=None, code=None), "serve")
    signer.settle(quote, acceptance, [noted], seller.evidence())
    assert used(count) == 300


def test_e_an_uncounted_acceptance_cannot_be_settled(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    with pytest.raises(StoreError):
        signer.settle(*deal(keys, seller, number=9), [], seller.evidence())


def test_e_a_settlement_does_not_touch_another_operation(keys, count, seller):
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = _buy(signer, keys, seller, 200, 1)
    _, other = _buy(signer, keys, seller, 100, 2)
    signer.settle(quote, acceptance, [keeper_refusal(seller, quote, acceptance)], seller.evidence())
    assert count._purse.commitment(digest(other) + "/0").held.amount == 100
    assert used(count) == 100


def test_after_the_settlement_nothing_more_is_signed_for_the_operation(keys, count, seller):
    """Its result is final. A confirmation that nobody counts would let a key go above its total."""
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = signed(signer, keys, seller, 100, "one-operation-key", 1)
    signer.settle(quote, acceptance, [keeper_refusal(seller, quote, acceptance)], seller.evidence())
    assert used(count) == 0
    for number, price in ((2, 100), (3, 300)):
        refused("OPERATION_KEY_CONFLICT", signed, signer, keys, seller, price, "one-operation-key", number)
    assert signer.sign(acceptance, "spend", [quote]) == acceptance, "The same bytes again are the same confirmation"
    assert used(count) == 0
