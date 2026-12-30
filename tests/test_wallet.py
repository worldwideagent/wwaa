"""Money, limits, purchases and recovery of one agent, and what a crash does to them."""
import copy
import json
import pickle
import random
import shutil
from datetime import timedelta
from itertools import permutations
from types import SimpleNamespace

import pytest

from test_store import (NOTE, DyingLog, DyingNote, FakeClock, Party, at, crash_everywhere, dying_store, key, limit,
                        needs_fork, published, quick_signatures, refused, reopened, restore, sign)  # noqa: F401
from wwaa.standard import exchange, identity, records
from wwaa.standard.encoding import canonical, digest, parse_time, raw_digest
from wwaa.standard.errors import Contradiction, Refused
from wwaa.store import _SEAL, BUYING, FileOwnerLog, Restart, Store, StoreError, Verified
from wwaa.wallet import (Amounts, Money, NoLimit, NotEnough, OverLimit, Purse, RecoverFirst, StillOpen, Wallet,
                         _count_replies)

UNIT = ("test:credit", 2)


def credit(amount):
    return Money.units(amount, "test:credit")


def money(amount):
    return records.money(*UNIT, amount)


def content(data):
    return {"media_type": "text/plain", "size": str(len(data)), "digest": raw_digest(data)}


def body(record, *beside, evidence=identity.Evidence()):
    """The body of an acceptance or of a close (WIR-043)."""
    return {"record": record, "with": list(beside), "evidence": evidence.body()}


def submit(record, *beside, evidence=identity.Evidence()):
    return {**body(record, *beside, evidence=evidence), "objects": []}


class Deal:
    """One purchase: the records of the caller, and what the others can sign for it."""

    def __init__(self, me, desk, price=200, *, keeper=None, most=None, number=1, key=None, documents=(), by=None,
                 payees=None):
        self.me, self.desk, self.keeper, self.number = me, desk, keeper or desk, number
        self.price = price
        self.payees = payees or ([{"identity": desk.id, "role": "provider", "amount": str(price)}] if price else [])
        self.rail = "none" if not price else "clearing" if keeper else "prepaid"
        self.request = me.sign(
            "wwap.request", request_id=f"request-{number}", caller=me.id, audience=desk.id, service_id="beams",
            input=content(b"Which wall?"), usage=["read"], payment=[], required_profiles=["wwap:provider/1"],
            optional_profiles=[], issued_at=at(), expires_at=at(hours=1))
        self.quote = desk.sign(
            "wwap.quote", quote_id=f"quote-{number}", issuer=desk.id, caller=me.id,
            request_digest=digest(self.request), service_id="beams", price=money(price), rail=self.rail,
            record_keeper=self.keeper.id, selected_profiles=["wwap:provider/1"], issued_at=at(), expires_at=at(600),
            terms={"rights": ["read"], "deliver_within_seconds": 60, "retain_seconds": 86400,
                   "refund": "full-if-undelivered", "payees": self.payees,
                   "documents": [{"title": "Rules", "content": content(data)} for data in documents]})
        self.acceptance = me.sign(
            "wwap.acceptance", by=by, operation_key=key or f"operation-{number}", caller=me.id, audience=desk.id,
            quote_digest=digest(self.quote), max_total=money(price if most is None else most), issued_at=at(),
            expires_at=at(300))
        self.names = {"operation_key": self.acceptance["operation_key"], "acceptance_digest": digest(self.acceptance)}
        self.answer = desk.sign("wwap.answer", **self.names, issuer=desk.id, audience=me.id,
                                content=content(b"The north wall."), sources=[], limits=[], issued_at=at(30))

    @property
    def send(self):
        """The messages of the acceptance, in the order in which they leave."""
        accept = (self.desk.id, "accept", body(self.acceptance, evidence=self.me.evidence()))
        if self.keeper is self.desk:
            return [accept]
        return [(self.keeper.id, "submit", submit(self.acceptance, self.quote, evidence=self.me.evidence())), accept]

    def operation(self, state, revision=1, *, by=None, receipt=None, **members):
        by = by or self.desk
        return by.sign("wwap.operation", **{
            **self.names, "operation_id": "server-1", "issuer": by.id, "caller": self.me.id, "state": state,
            "revision": str(revision), "answer_digest": digest(self.answer) if state == "ready" else None,
            "receipt_digest": digest(receipt) if receipt else None, "code": None, "recorded_at": at(30), **members})

    def receipt(self, charged, returned=0, still=0, *, previous=None, by=None, **members):
        by = by or self.keeper
        return by.sign("wwap.receipt", **{
            **self.names, "receipt_id": "receipt-1", "issuer": by.id, "caller": self.me.id, "provider": self.desk.id,
            "revision": str(int(previous["revision"]) + 1) if previous else "1",
            "previous": digest(previous) if previous else None, "rail": self.rail,
            "answer_digest": digest(self.answer) if charged else None, "charged": money(charged),
            "returned": money(returned), "still_chargeable": money(still),
            "status": "reversed" if 0 < charged == returned else "booked",
            "payees": [{**self.payees[0], "amount": str(charged)}] if charged else [], "recorded_at": at(30),
            **members})

    def close(self, by=None):
        return self.me.sign("wwap.close", by=by, **self.names, caller=self.me.id, audience=self.desk.id,
                            nonce=f"close-{self.number}", issued_at=at(30))


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def me():
    return Party("me", [limit(1000, 100000)])


@pytest.fixture
def desk():
    return Party("desk")


@pytest.fixture
def bank():
    return Party("bank")


@pytest.fixture(scope="session")
def first_folder(tmp_path_factory):
    return tmp_path_factory.mktemp("first") / "agent"


@pytest.fixture
def store(tmp_path, first_folder, clock, me, desk, bank):
    """A store that knows the three parties. It is made once and then copied, which is quicker."""
    if not first_folder.exists():
        with Store.create(first_folder, clock=clock, flush_disk=False) as made:
            for party in (me, desk, bank):
                made.evidence.learn(party.evidence())
            made.evidence.take_manifest(bank.manifest())
    shutil.copytree(first_folder, tmp_path / "agent")
    with Store.open(tmp_path / "agent", clock=clock, flush_disk=False) as made:
        yield made


@pytest.fixture
def wallet(store, me):
    made = Wallet(store, me.id)
    made.set_limit(credit(1000), credit(5000))
    return made


def checked(wallet, record):
    return wallet.store.evidence.verify(record, record["type"])


def buy(wallet, deal, *, need="beams", **options):
    options.setdefault("request", deal.request)
    return wallet.purchase(checked(wallet, deal.quote), checked(wallet, deal.acceptance), deal.send, need=need,
                           **options)


def apply(wallet, *replies, **options):
    return wallet.apply(*(checked(wallet, reply) for reply in replies), **options)


def amounts(operation):
    return operation.spent.amount, operation.held.amount, operation.free.amount


def sums(wallet):
    assert wallet.problems() == []
    return wallet.spent["test:credit"].amount, wallet.reserved["test:credit"].amount


def answered(deal, charged=200):
    """The three records of a normal paid answer."""
    receipt = deal.receipt(charged)
    return deal.operation("ready", receipt=receipt), receipt, deal.answer


# Money

def test_money_is_exact_text():
    assert Money("2.00", "test:credit") == Money("2", "test:credit") == credit(200)
    assert Money("0.000001", "fiat:EUR").amount == 1
    assert [str(Money(text, "test:credit")) for text in ("2.00", "0.05", "10")] == \
        ["2.00 test:credit", "0.05 test:credit", "10.00 test:credit"]
    assert [str(Money(text, "fiat:EUR")) for text in ("2.5", "0.123456")] == ["2.50 fiat:EUR", "0.123456 fiat:EUR"]
    assert repr(credit(205)) == "Money('2.05', 'test:credit')" and eval(repr(credit(205))) == credit(205)
    other = Money("7", "urn:example:hour", exponent=0)
    assert eval(repr(other)) == other and str(other) == "7 urn:example:hour"
    assert credit(5).record() == money(5) and Money.from_record(money(5)) == credit(5)


@pytest.mark.parametrize("value", [2.0, 2, None, True])
def test_only_text_makes_money(value):
    with pytest.raises(TypeError, match="as text") as caught:
        Money(value, "test:credit")
    assert ("float cannot hold" in str(caught.value)) == isinstance(value, float)


def test_units_are_whole_numbers():
    for value in (2.0, "2", True):
        with pytest.raises(TypeError, match="whole number"):
            Money.units(value, "test:credit")


@pytest.mark.parametrize("text", ["-1", "1.234", "1,5", "1e3", "", " 1", "+1", "01", ".5", "1.", "١"])
def test_other_text_is_refused(text):
    with pytest.raises(ValueError):
        Money(text, "test:credit")


def test_amounts_have_bounds_and_a_known_exponent():
    with pytest.raises(ValueError, match="38 digits"):
        Money.units(10**38, "test:credit")
    with pytest.raises(ValueError, match="38 digits"):
        credit(1) - credit(2)
    with pytest.raises(ValueError, match="not known here"):
        Money("1", "urn:example:hour")


def test_different_assets_never_mix():
    euro = Money("1", "fiat:EUR")
    for mix in (lambda: credit(1) + euro, lambda: credit(1) - euro, lambda: credit(1) < euro):
        refused("ASSET_MISMATCH", mix)
    assert credit(1) != euro and credit(1) + credit(2) == credit(3) and credit(1) < credit(2) >= credit(1)
    with pytest.raises(TypeError):
        credit(1) + 1
    refused("ASSET_MISMATCH", lambda: credit(1) + Money.units(1, "test:credit", exponent=3))


def test_money_does_not_change():
    amount = credit(5)
    with pytest.raises(AttributeError):
        amount.amount = 6
    assert pickle.loads(pickle.dumps(amount)) == copy.deepcopy(amount) == amount
    assert len({amount, credit(5)}) == 1 and bool(amount) and not credit(0)


def test_several_assets_side_by_side():
    several = Amounts([credit(5), Money("1", "fiat:EUR")])
    assert several["test:credit"] == credit(5) and several["fiat:USD"] == Money("0", "fiat:USD")
    assert str(several) == "1.00 fiat:EUR, 0.05 test:credit" and len(several) == 2
    assert Amounts([credit(5)]) == credit(5) and several != credit(5) and str(Amounts()) == "nothing"


# Limits and balances

def test_without_a_limit_nothing_is_spent(store, me, desk):
    wallet = Wallet(store, me.id)
    with pytest.raises(NoLimit) as caught:
        buy(wallet, Deal(me, desk))
    assert caught.value.code == "LIMIT_TOO_LOW" and caught.value.asked == credit(200)
    assert store.outbox.waiting() == [] and wallet.open_operations() == []
    # A free service needs no limit, and the owner can approve one exact price.
    buy(wallet, Deal(me, desk, 0, number=2), need="free")
    buy(wallet, Deal(me, desk, number=3), need="approved", approved=credit(200))
    with pytest.raises(OverLimit):
        buy(wallet, Deal(me, desk, number=4), need="too little", approved=credit(199))


def test_the_limit_for_one_purchase(wallet, me, desk):
    wallet.set_limit(credit(200), credit(5000))
    with pytest.raises(OverLimit) as caught:
        buy(wallet, Deal(me, desk, 201))
    assert (caught.value.asked, caught.value.allowed) == (credit(201), credit(200))
    with pytest.raises(OverLimit):
        buy(wallet, Deal(me, desk, 200, most=201))  # What the acceptance allows counts, and not the price
    assert sums(wallet) == (0, 0)
    buy(wallet, Deal(me, desk, 200))


def test_the_limit_in_total_counts_what_is_set_aside_and_spent(wallet, me, desk):
    wallet.set_limit(credit(200), credit(500))
    first = Deal(me, desk)
    buy(wallet, first, need="1")
    apply(wallet, *answered(first))
    buy(wallet, Deal(me, desk, number=2), need="2")
    assert sums(wallet) == (200, 200) and wallet.available == credit(100)
    with pytest.raises(OverLimit, match="in total"):
        buy(wallet, Deal(me, desk, number=3), need="3")
    wallet.set_limit(credit(200), credit(600))
    buy(wallet, Deal(me, desk, number=3), need="3")
    assert wallet.available == credit(0)
    # The owner decides about one exact price, and it counts like the others afterwards.
    buy(wallet, Deal(me, desk, number=4), need="4", approved=credit(200))
    assert wallet.available == credit(0) and sums(wallet) == (200, 600)


def test_a_limit_for_one_record_keeper_is_apart(wallet, me, desk, bank):
    wallet.set_limit(credit(300), credit(300), record_keeper=bank.id)
    buy(wallet, Deal(me, desk, 300, keeper=bank), need="1")
    with pytest.raises(OverLimit):
        buy(wallet, Deal(me, desk, 1, keeper=bank, number=2), need="2")
    buy(wallet, Deal(me, desk, 1000, number=3), need="3")
    assert wallet.available == credit(4000)
    assert {(item.record_keeper, item.in_total) for item in wallet.limits} == \
        {(None, credit(5000)), (bank.id, credit(300))}


def test_the_balance_is_a_limit_when_the_owner_records_it(wallet, me, desk):
    assert wallet.balance == Amounts() and wallet.available == credit(5000)
    wallet.fund(credit(300), name="payment-1", record_keeper=desk.id)
    wallet.fund(credit(300), name="payment-1", record_keeper=desk.id)
    assert wallet.balance == credit(300) and wallet.available == credit(300)
    with pytest.raises(StoreError, match="Another payment"):
        wallet.fund(credit(301), name="payment-1", record_keeper=desk.id)
    first = Deal(me, desk)
    buy(wallet, first, need="1")
    assert wallet.available == credit(100) and wallet.balance == credit(300)
    with pytest.raises(NotEnough) as caught:
        buy(wallet, Deal(me, desk, number=2), need="2")
    assert caught.value.code == "FUNDS_NOT_AVAILABLE" and caught.value.allowed == credit(100)
    with pytest.raises(NotEnough):
        wallet.withdraw(credit(101), name="out-1", record_keeper=desk.id)
    wallet.withdraw(credit(100), name="out-1", record_keeper=desk.id)
    apply(wallet, *answered(first))
    assert wallet.balance == credit(0) and sums(wallet) == (200, 0)


def test_money_at_one_record_keeper_pays_nobody_elsewhere(wallet, me, desk, bank):
    wallet.fund(credit(500), name="a", record_keeper=bank.id)
    buy(wallet, Deal(me, desk, 200), need="1")  # Nothing is recorded for the desk, so only the limits count
    assert wallet.available_at(bank.id, UNIT) == credit(500) and wallet.available_at(desk.id, UNIT) == credit(1000)
    assert wallet.balance == credit(500)
    wallet.fund(credit(100), name="b")
    with pytest.raises(NotEnough):
        buy(wallet, Deal(me, desk, 200, number=2), need="2")
    buy(wallet, Deal(me, desk, 200, keeper=bank, number=3), need="3")
    assert wallet.available_at(bank.id, UNIT) == credit(300) and sums(wallet) == (0, 400)


def test_a_provider_can_keep_balances_for_its_callers(store, me):
    purse = Purse(store, me.id, needs_funds=True)
    with pytest.raises(NotEnough):
        purse.set_aside("one", credit(1), kind="purchase")
    purse.fund(credit(500), name="cash")
    assert purse.set_aside("one", credit(200), kind="purchase") == purse.set_aside("one", credit(200), kind="purchase")
    with pytest.raises(StoreError, match="Something else"):
        purse.set_aside("one", credit(201), kind="purchase")
    assert purse.settle("one", held=credit(50), spent=credit(100)).free == credit(50)
    assert purse.available_at(None, UNIT) == credit(350)
    with pytest.raises(StoreError, match="cannot be taken back"):
        purse.settle("one", held=credit(0), spent=credit(151))
    assert Purse(store, "somebody else").spent == Amounts() and purse.problems() == []


def test_a_promise_counts_against_the_limits_and_takes_no_money(wallet, desk):
    wallet.set_limit(credit(300), credit(300))
    wallet.fund(credit(100), name="cash")
    wallet.set_aside("debt-1", credit(250), kind="debt", record_keeper=desk.id, from_balance=False)
    assert wallet.reserved["test:credit"] == credit(0) and wallet.balance == credit(100)
    assert wallet.available == credit(50)
    with pytest.raises(OverLimit):
        wallet.set_aside("debt-2", credit(51), kind="debt", record_keeper=desk.id, from_balance=False)
    assert wallet.problems() == []


# Limits of a working key (WIR-022)

def worker_with(store, me, *limits, name="other", **members):
    delegation = me.delegate(name, limits=limits, **members)
    store.evidence.learn(identity.Evidence((), (delegation,)))
    return name


def test_the_total_of_a_working_key_counts_across_providers(wallet, store, me, desk, bank):
    by, another = worker_with(store, me, limit(200, 300)), worker_with(store, me, limit(200, 300), name="another")
    first = Deal(me, desk, 200, by=by)
    buy(wallet, first, need="1")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, bank, 200, by=by, number=2), need="2")
    apply(wallet, *answered(first))
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, bank, 200, by=by, number=2), need="2")
    buy(wallet, Deal(me, bank, 100, by=by, number=3), need="3")
    buy(wallet, Deal(me, bank, 200, number=4, by=another), need="4")  # Every key has its own total


def test_an_entry_for_one_record_keeper_has_its_own_total(wallet, store, me, desk, bank):
    by = worker_with(store, me, limit(200, 200), limit(200, 200, bank.id))
    buy(wallet, Deal(me, desk, 200, by=by), need="1")
    buy(wallet, Deal(me, desk, 200, by=by, keeper=bank, number=2), need="2")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 1, by=by, number=3), need="3")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 1, by=by, keeper=bank, number=4), need="4")


def test_two_delegations_of_one_key_count_together(wallet, store, me, desk):
    by = worker_with(store, me, limit(200, 300))
    buy(wallet, Deal(me, desk, 200, by=by), need="1")
    worker_with(store, me, limit(200, 1000), delegation_id="delegation-renewed")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 200, by=by, number=2), need="2")
    buy(wallet, Deal(me, desk, 100, by=by, number=3), need="3")


def test_promises_of_other_kinds_count_too(wallet, store, me, desk):
    by = worker_with(store, me, limit(200, 300))
    delegation = checked(wallet, Deal(me, desk, by=by).acceptance).delegation
    refused("NOT_AUTHORIZED", wallet.set_aside, "pledge", credit(201), kind="pledge", delegation=delegation)
    wallet.set_aside("debt", credit(200), kind="debt", delegation=delegation, from_balance=False)
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 200, by=by), need="1")


# Purchases

def test_a_purchase_is_complete_before_anything_can_leave(wallet, store, me, desk):
    deal = Deal(me, desk, 200, most=250)
    operation = buy(wallet, deal, files=[b"Which wall?"])
    assert amounts(operation) == (0, 250, 0) and sums(wallet) == (0, 250)
    assert (operation.operation_key, operation.provider, operation.need) == ("operation-1", desk.id, "beams")
    message, = store.outbox.waiting()
    assert (message.recipient, message.operation, message.attempts) == (desk.id, "accept", 0)
    assert message.body == deal.send[0][2]
    with reopened(store) as again:
        wallet = Wallet(again, me.id)
        assert wallet.papers(operation) == {"request": deal.request, "quote": deal.quote,
                                            "acceptance": deal.acceptance}
        assert again.file(raw_digest(b"Which wall?")) == b"Which wall?"
        assert wallet.open_operations() == [operation] and again.outbox.waiting() == [message]


def test_buying_the_same_again_changes_nothing(wallet, store, me, desk):
    deal = Deal(me, desk)
    assert buy(wallet, deal) == buy(wallet, deal)
    assert sums(wallet) == (0, 200) and len(store.outbox.waiting()) == 1
    apply(wallet, *answered(deal))
    assert buy(wallet, deal).settled and sums(wallet) == (200, 0) and store.outbox.waiting() == []


def test_the_acceptance_has_to_be_ours_and_fit(wallet, store, me, desk, bank):
    deal, other = Deal(me, desk), Deal(me, desk, number=2)
    refused("BINDING_MISMATCH", wallet.purchase, checked(wallet, other.quote), checked(wallet, deal.acceptance),
            deal.send, need="x")
    refused("BINDING_MISMATCH", Wallet(store, bank.id).purchase, checked(wallet, deal.quote),
            checked(wallet, deal.acceptance), deal.send, need="x")
    refused("BINDING_MISMATCH", buy, wallet, deal, request=other.request)
    with pytest.raises(TypeError, match="verify first"):
        wallet.purchase(deal.quote, deal.acceptance, deal.send, need="x")
    with pytest.raises(TypeError, match="Expected wwap.quote"):
        wallet.purchase(checked(wallet, deal.acceptance), checked(wallet, deal.acceptance), deal.send, need="x")
    store.clock.tick(3600)
    refused("NOT_CURRENT", buy, wallet, deal)
    assert sums(wallet) == (0, 0) and store.outbox.waiting() == []


def test_a_message_without_the_acceptance_is_an_error(wallet, store, me, desk, bank):
    deal, apart = Deal(me, desk), Deal(me, desk, keeper=bank, number=2)
    unsigned = {k: v for k, v in deal.acceptance.items() if k != "signatures"}
    for record in (Deal(me, desk, number=3).acceptance, unsigned):
        with pytest.raises(ValueError, match="does not contain"):
            wallet.purchase(checked(wallet, deal.quote), checked(wallet, deal.acceptance),
                            [(desk.id, "accept", body(record))], need="x")
    # The bytes never change after this, so a body that no receiver takes is refused now.
    for wrong in ({"record": deal.acceptance, "evidence": me.evidence().body()}, submit(deal.acceptance)):
        refused("MALFORMED", wallet.purchase, checked(wallet, deal.quote), checked(wallet, deal.acceptance),
                [(desk.id, "accept", wrong)], need="x")
    assert store.outbox.waiting() == [] and wallet.history() == []
    for send in (apart.send[::-1], apart.send[1:], apart.send[:1], []):
        with pytest.raises(ValueError, match="record keeper first"):
            wallet.purchase(checked(wallet, apart.quote), checked(wallet, apart.acceptance), send, need="x")


def test_a_second_purchase_waits_for_the_first(wallet, store, me, desk):
    first, second = Deal(me, desk, 200), Deal(me, desk, 150, number=2)
    buy(wallet, first)
    store.clock.tick(200)
    with pytest.raises(StillOpen) as caught:
        buy(wallet, second)
    assert caught.value.earlier.held == credit(200) and caught.value.new == credit(150)
    assert "2.00 test:credit" in str(caught.value) and "1.50 test:credit" in str(caught.value)
    apply(wallet, first.operation("accepted"))
    with pytest.raises(StillOpen):
        buy(wallet, second)
    buy(wallet, Deal(me, desk, 150, number=3), need="something else")
    apply(wallet, first.operation("refused"))
    buy(wallet, second)
    assert sums(wallet) == (0, 300)


def test_the_owner_can_accept_that_both_succeed(wallet, me, desk):
    wallet.set_limit(credit(1000), credit(300))
    buy(wallet, Deal(me, desk, 200))
    with pytest.raises(OverLimit):
        buy(wallet, Deal(me, desk, 150, number=2), accept_both=True)  # The limits have to cover both
    wallet.set_limit(credit(1000), credit(350))
    buy(wallet, Deal(me, desk, 150, number=2), accept_both=True)
    assert sums(wallet) == (0, 350)


def test_the_documents_of_a_quote_are_kept_first(wallet, store, me, desk):
    deal = Deal(me, desk, documents=[b"House rules"])
    with pytest.raises(StoreError, match="Rules"):
        buy(wallet, deal)
    assert sums(wallet) == (0, 0)
    buy(wallet, deal, files=[b"House rules"])
    assert store.file(raw_digest(b"House rules")) == b"House rules"


def test_the_record_keeper_gets_the_acceptance_first(wallet, store, me, desk, bank):
    deal = Deal(me, desk, 200, most=210, keeper=bank)
    buy(wallet, deal)
    first, = store.outbox.waiting()
    assert (first.recipient, first.operation) == (bank.id, "submit")
    held = apply(wallet, deal.receipt(0, still=200)).operation
    assert amounts(held) == (0, 200, 10)
    second, = store.outbox.waiting()
    assert (second.recipient, second.operation, store.outbox.get(first.id).finished) == (desk.id, "accept", True)


def a_hold(deal, by, name):
    return by.sign(
        "wwap.hold", hold_id="hold-1", issuer=by.id, caller=deal.me.id, subject=raw_digest(b"order"),
        acceptance_digest=name, revision="1", previous=None, state="reserved" if name else "confirmed", recorded_at=at(30),
        slices=[{"slice_id": "work" if name else "all", "state": "waiting", "result": None, "until": at(days=1), "released": "0",
                 "held": str(deal.price), "returned": "0"}])


def test_the_provider_gets_the_receipt_beside_the_acceptance(wallet, store, me, desk, bank, tmp_path):
    """It begins no work before it holds this receipt, and it may meet this record keeper for the first time."""
    deal = Deal(me, desk, keeper=bank)
    buy(wallet, deal)
    _, waiting = store.outbox.about(deal.names["acceptance_digest"])
    assert waiting.body["with"] == []
    first, hold = deal.receipt(0, still=200), a_hold(deal, bank, deal.names["acceptance_digest"])
    second = deal.receipt(0, still=200, previous=first, extensions={"charge-until/1": at(minutes=90)})
    with store.transaction():
        apply(wallet, first)
        wallet.put_beside(checked(wallet, hold))
    message, = store.outbox.waiting()
    assert message.body["with"] == [first, hold] and message.body["record"] == deal.acceptance
    for receipt in (second, first, second):  # An older one that arrives late does not come back
        apply(wallet, receipt)
        message, = store.outbox.waiting()
        assert message.body["with"] == [hold, second]
    with Store.create(tmp_path / "provider", clock=store.clock, flush_disk=False) as other:
        for record in message.body["with"]:
            other.evidence.verify(record, record["type"], evidence=message.body["evidence"])
        other.evidence.verify(message.body["record"], "wwap.acceptance")
    # What has left does not change any more.
    store.outbox.claim(message.id)
    apply(wallet, deal.receipt(0, still=150, previous=second))
    assert store.outbox.get(message.id).body == message.body
    for by, name in ((desk, deal.names["acceptance_digest"]), (bank, raw_digest(b"x")), (bank, None)):
        refused("BINDING_MISMATCH", wallet.put_beside, checked(wallet, a_hold(deal, by, name)))


def test_a_receipt_that_does_not_fit_beside_the_acceptance_still_counts(wallet, store, me, desk, bank, monkeypatch):
    deal = Deal(me, desk, 200, most=250, keeper=bank)
    buy(wallet, deal)
    receipt = deal.receipt(0, still=200)
    monkeypatch.setattr("wwaa.store.encoding.MAX_MESSAGE_BYTES", len(canonical(deal.send[1][2])) + 100)
    done = apply(wallet, receipt)
    assert done.refused == () and amounts(done.operation) == (0, 200, 50)
    assert store.outbox.waiting()[0].body == deal.send[1][2], "The provider asks the record keeper for it"


def test_a_provider_gets_no_copy_of_its_own_receipt(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal), buy(wallet, Deal(me, desk, 210, number=2, key="operation-1"))
    apply(wallet, deal.receipt(0, still=200))
    assert [message.body["with"] for message in store.outbox.waiting()] == [[]]


def test_a_record_keeper_without_an_address_is_refused(wallet, me, desk):
    refused("BINDING_MISMATCH", buy, wallet, Deal(me, desk, keeper=Party("bank-2")))


def test_nothing_is_bought_from_a_party_that_contradicts_itself(wallet, store, me, desk):
    store.evidence.take_manifest(desk.manifest(1))
    with pytest.raises(Contradiction):
        store.evidence.take_manifest(desk.manifest(1, expires_at=at(days=2)))
    refused("NOT_CURRENT", buy, wallet, Deal(me, desk))
    store.evidence.take_manifest(desk.manifest(2))
    buy(wallet, Deal(me, desk))


def test_money_that_nobody_could_release_has_its_own_limit(wallet, me, desk, bank):
    wallet.set_limit(credit(1000), credit(5000), without_end=credit(100))
    with pytest.raises(OverLimit, match="keeps its own payment records") as caught:
        buy(wallet, Deal(me, desk, 200), need="1")
    assert caught.value.allowed == credit(100)
    buy(wallet, Deal(me, desk, 100, number=2), need="2")
    buy(wallet, Deal(me, desk, 200, keeper=bank, number=3), need="3")
    buy(wallet, Deal(me, desk, 200, number=4), need="4", approved=credit(200))


def test_a_corrected_acceptance_shares_the_operation_key(wallet, store, me, desk, bank):
    first = Deal(me, desk, 200)
    second = Deal(me, desk, 250, number=2, key="operation-1")
    buy(wallet, first)
    both = buy(wallet, second)
    assert amounts(both) == (0, 250, 0) and sums(wallet) == (0, 250)
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 250, number=7, key="operation-1", by="me-first"))
    wallet.set_limit(credit(260), credit(5000), without_end=credit(1000))
    with pytest.raises(OverLimit):
        buy(wallet, Deal(me, desk, 270, number=6, key="operation-1"))
    assert len(store.outbox.waiting()) == 2 and wallet.open_operations() == [both]
    assert (both.acceptance_digest, both.earlier_acceptances) == \
        (digest(second.acceptance), (digest(first.acceptance),))
    settled = apply(wallet, *answered(second, 250)).operation
    assert amounts(settled) == (250, 0, 0) and settled.settled and store.outbox.waiting() == []
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 10, number=3, key="operation-1"))
    buy(wallet, Deal(me, desk, 100, number=4))
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 100, number=5, key="operation-4", keeper=bank))


@pytest.mark.parametrize("decided", ["the provider", "the record keeper"])
def test_an_acceptance_that_was_decided_cannot_be_corrected(wallet, store, me, desk, bank, decided):
    """Another digest under the same key is refused there for good (WIR-033, WIR-041). Close it, and use a new key."""
    first = Deal(me, desk, keeper=bank)
    buy(wallet, first)
    apply(wallet, first.operation("accepted") if decided == "the provider" else first.receipt(0, still=200))
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 250, number=2, key="operation-1", keeper=bank))
    assert sums(wallet) == (0, 200)


def test_a_smaller_second_acceptance_does_not_free_the_difference(wallet, me, desk):
    buy(wallet, Deal(me, desk, 200))
    assert amounts(buy(wallet, Deal(me, desk, 150, number=2, key="operation-1"))) == (0, 200, 0)


# Replies

GROUP = published("set-aside")


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in GROUP["cases"]])
def test_the_published_cases_of_money_set_aside(tmp_path, case, request):
    if "test-shake256-512" in case.get("algorithms", ()):
        request.getfixturevalue("another_name")
    named = GROUP["records"]
    quote, acceptance = named[case["quote"]], named[case["acceptance"]]
    clock = FakeClock(parse_time(acceptance["issued_at"]))
    with Store.create(tmp_path / "agent", clock=clock, flush_disk=False) as store:
        wallet = Wallet(store, acceptance["caller"])
        parties = [quote["issuer"]] if quote["record_keeper"] == quote["issuer"] else \
            [quote["record_keeper"], quote["issuer"]]
        # The vectors have neither the manifest nor the keys of the separate record keeper. Other tests look at
        # its address, and at the receipt that goes to the provider.
        wallet._check_partners = wallet._add_beside = wallet._check_answer = lambda *_: None
        wallet.purchase(as_verified(store, quote), as_verified(store, acceptance),
                        [(name, "accept", body(acceptance)) for name in parties], need="x",
                        approved=Money.from_record(acceptance["max_total"]),
                        files=[b"" for _ in quote["terms"]["documents"]])
        rejected, saved = [], ()
        for name in case["evidence"]:
            record = named[name]
            clock.time = max(clock.time, parse_time(record.get("recorded_at") or record["issued_at"]))
            try:
                applied = wallet.apply(as_verified(store, record))
            except Refused as error:
                rejected.append(error.code)
            else:
                # Contradictory receipts are kept. The case asks for the verdict after all records,
                # including a predecessor or an answer that can change an earlier decision.
                rejected.extend(error.code for error in applied.refused if not isinstance(error, Contradiction))
                saved = applied.stored_errors
        operation = wallet.for_acceptance(digest(acceptance))
        expected = case["expect"]
        assert [str(value) for value in amounts(operation)] == [expected[name] for name in ("spent", "held", "free")]
        assert [*rejected, *saved] == expected.get("errors", [])
        assert operation.settled == (expected["held"] == "0")
        assert wallet.problems() == []


def as_verified(store, record):
    """The record as if its signer had been checked. Not every key of these cases is published with them."""
    signer = record["caller" if record["type"] == "wwap.acceptance" else "issuer"]
    return Verified(record["type"], digest(record), signer, 0, None, store.clock.now(), canonical(record), _SEAL)


def test_a_paid_answer_settles_everything_at_once(wallet, store, me, desk):
    deal = Deal(me, desk, 200, most=250)
    operation = buy(wallet, deal)
    ready, receipt, answer = answered(deal)
    # The order of the arguments does not matter.
    done = apply(wallet, answer, receipt, ready, content=b"The north wall.")
    assert done.refused == () and amounts(done.operation) == (200, 0, 50) and done.operation.settled
    assert (done.operation.state, sums(wallet)) == ("ready", (200, 0))
    assert store.outbox.waiting() == [] and wallet.open_operations() == []
    assert wallet.answer(operation) == (answer, b"The north wall.")
    assert wallet.replies(operation) == [receipt, ready, answer]
    assert wallet.replies(operation, "wwap.receipt") == [receipt]
    assert apply(wallet, ready, receipt).operation == done.operation and sums(wallet) == (200, 0)


def test_only_the_named_records_count(wallet, me, desk, bank):
    deal, other = Deal(me, desk), Deal(me, desk, number=2)
    buy(wallet, deal)
    refused("BINDING_MISMATCH", apply, wallet, *answered(other))
    done = apply(wallet, deal.receipt(200, by=bank), deal.receipt(201), other.operation("refused"),
                 deal.operation("refused", by=bank), deal.operation("accepted"))
    assert [error.code for error in done.refused] == ["BINDING_MISMATCH"] * 4
    assert amounts(done.operation) == (0, 200, 0) and done.operation.state == "accepted"
    with pytest.raises(TypeError):
        apply(wallet, deal.acceptance)


@pytest.mark.parametrize("separate", [False, True])
def test_a_charged_receipt_can_name_the_answer_across_replies(wallet, me, desk, bank, separate):
    deal = Deal(me, desk, keeper=bank if separate else None)
    operation = buy(wallet, deal)
    _, receipt, answer = answered(deal)
    assert apply(wallet, receipt).refused == ()
    done = apply(wallet, answer, content=b"The north wall.")
    assert done.refused == () and amounts(done.operation) == (200, 0, 0)
    assert wallet.answer(operation) == (answer, b"The north wall.")


@pytest.mark.parametrize("alternate", ["answer", "receipt", "both"])
def test_supported_names_lead_to_one_purchase_after_restart(wallet, store, me, desk, another_name, alternate):
    """WIR-013. The acceptance is on file, and either party can use another supported name."""
    deal = Deal(me, desk)
    operation = buy(wallet, deal)
    other = another_name(deal.acceptance)
    if alternate in ("both", "answer"):
        deal.answer = sign(dict(deal.answer, acceptance_digest=other), desk.worker)
    if alternate in ("both", "receipt"):
        deal.names["acceptance_digest"] = other
    paid = deal.receipt(200)
    first = apply(wallet, paid)
    assert first.refused == first.stored_errors == ()
    assert amounts(first.operation) == (200, 0, 0)
    with reopened(store) as again:
        wallet = Wallet(again, me.id)
        result = apply(wallet, deal.answer, content=b"The north wall.")
        assert result.refused == result.stored_errors == ()
        assert wallet.for_acceptance(other) == wallet.for_acceptance(digest(deal.acceptance)) == result.operation
        assert wallet.answer(operation) == (deal.answer, b"The north wall.")
        assert amounts(apply(wallet, paid).operation) == (200, 0, 0)
        assert wallet.replies(operation) == [paid, deal.answer]


def test_direct_acceptance_lookup_only_reads_one_purchase(wallet, store, me, desk, monkeypatch):
    deal = Deal(me, desk)
    known = buy(wallet, deal)
    other = Deal(me, desk, number=2)
    assert buy(wallet, other, need="another").id != known.id
    absent = digest(Deal(me, desk, number=3).acceptance)
    rows = store.rows

    def scoped(sql, parameters=()):
        if "FROM acceptances" in sql:
            assert known.id in parameters or known.acceptance_digest in parameters, sql
        return rows(sql, parameters)

    monkeypatch.setattr(store, "rows", scoped)
    assert wallet.for_acceptance(absent) is None
    result = apply(wallet, deal.receipt(200), other.receipt(150))
    assert result.operation.id == known.id
    assert [error.code for error in result.refused] == ["BINDING_MISMATCH"]
    assert len(wallet.replies(known)) == 1


def test_different_names_need_the_paper_and_must_both_fit(me, desk, another_name):
    deal = Deal(me, desk)
    paid = deal.receipt(200, acceptance_digest=another_name(deal.acceptance))
    assert not exchange.answer_counts(deal.answer, [paid])
    assert not exchange.answer_counts(deal.answer, [paid], acceptance=Deal(me, desk, number=2).acceptance)
    assert exchange.answer_counts(deal.answer, [paid], acceptance=deal.acceptance)


def test_two_names_of_one_operation_do_not_hide_a_conflict(wallet, store, me, desk, another_name):
    deal = Deal(me, desk)
    buy(wallet, deal)
    first = deal.operation("accepted")
    next_state = deal.operation("ready", 2, receipt=deal.receipt(200), acceptance_digest=another_name(deal.acceptance))
    assert apply(wallet, first, next_state).refused == ()
    conflict = deal.operation("accepted", 2)
    verdict = apply(wallet, conflict)
    assert len(verdict.refused) == 1 and isinstance(verdict.refused[0], Contradiction)
    assert len(store.faults()) == 1


@pytest.mark.parametrize("backwards", [False, True])
def test_another_name_of_a_receipt_is_still_its_predecessor(wallet, store, me, desk, another_name, backwards):
    deal = Deal(me, desk)
    buy(wallet, deal)
    first = deal.receipt(100, still=100)
    later = sign(dict(deal.receipt(200, previous=first), previous=another_name(first)), desk.worker)
    replies = [later, first] if backwards else [first, later]
    first_result = apply(wallet, replies[0])
    assert first_result.refused == first_result.stored_errors == ()
    with reopened(store) as again:
        wallet = Wallet(again, me.id)
        result = apply(wallet, replies[1])
        assert result.refused == result.stored_errors == ()
        assert amounts(result.operation) == (200, 0, 0)
        assert amounts(apply(wallet, replies[0]).operation) == (200, 0, 0)
        assert again.faults() == []
    assert exchange.newest_receipts(replies) == [later]


@pytest.mark.parametrize("answer_first", [False, True])
def test_another_name_of_the_answer_still_limits_a_charge(wallet, store, me, desk, another_name, answer_first):
    deal = Deal(me, desk)
    buy(wallet, deal)
    deal.answer = answer_for(deal, 120)
    wrong = deal.receipt(200, answer_digest=another_name(deal.answer), acceptance_digest=another_name(deal.acceptance))
    ready = deal.operation("ready", receipt=wrong)
    if answer_first:
        assert apply(wallet, ready, deal.answer).refused == ()
        result = apply(wallet, wrong)
        assert [error.code for error in result.refused] == ["BINDING_MISMATCH"]
    else:
        assert apply(wallet, wrong).refused == ()
        result = apply(wallet, ready, deal.answer)
        assert result.stored_errors == ("BINDING_MISMATCH",)
    assert amounts(result.operation) == (0, 200, 0)
    fault, = store.faults()
    assert (fault.kind, fault.first, fault.second) == ("charged-too-much", deal.answer, wrong)
    right = deal.receipt(120)
    assert apply(wallet, right).refused == ()
    assert store.faults() == [fault]


def test_an_uncharged_receipt_does_not_establish_an_answer(wallet, me, desk):
    deal = Deal(me, desk)
    operation = buy(wallet, deal)
    receipt = deal.receipt(0, answer_digest=digest(deal.answer))
    assert apply(wallet, receipt).refused == ()
    done = apply(wallet, deal.answer, content=b"The north wall.")
    assert [error.code for error in done.refused] == ["BINDING_MISMATCH"]
    assert wallet.answer(operation) is None


def test_an_answer_needs_its_operation_and_its_bytes(wallet, store, me, desk):
    deal = Deal(me, desk)
    operation = buy(wallet, deal)
    _, receipt, answer = answered(deal)
    ready = deal.operation("ready", 2, receipt=receipt)
    done = apply(wallet, answer, deal.operation("accepted"), content=b"The north wall.")
    assert [error.code for error in done.refused] == ["BINDING_MISMATCH"] and wallet.answer(operation) is None
    done = apply(wallet, ready, receipt, answer, content=b"The south wall.")
    assert [error.code for error in done.refused] == ["BINDING_MISMATCH"] and wallet.answer(operation) is None
    assert store.file(raw_digest(b"The south wall.")) is None
    assert done.operation.settled, "The payment was made, whatever became of the bytes"
    assert apply(wallet, answer).refused == () and wallet.answer(operation) == (answer, None)
    assert apply(wallet, answer, content=b"The north wall.").refused == ()
    assert wallet.answer(operation) == (answer, b"The north wall.")


def test_a_failure_frees_money_only_with_a_receipt(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    store.clock.tick(days=20)
    nothing = deal.receipt(0)
    assert amounts(apply(wallet, deal.operation("failed", receipt=nothing)).operation) == (0, 200, 0)
    done = apply(wallet, nothing).operation
    assert amounts(done) == (0, 0, 200) and done.settled and sums(wallet) == (0, 0)


def test_a_refund_comes_back_once(wallet, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    ready, receipt, _ = answered(deal)
    back = deal.receipt(200, 200, previous=receipt)
    apply(wallet, back, ready)
    for _ in range(2):
        done = apply(wallet, receipt, back)
        assert amounts(done.operation) == (0, 0, 200) and sums(wallet) == (0, 0)
    assert wallet.available == credit(5000)


def test_a_provider_that_contradicts_itself_costs_the_larger_amount(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    freed = apply(wallet, deal.operation("refused")).operation
    assert amounts(freed) == (0, 0, 200)
    done = apply(wallet, deal.receipt(200))
    assert amounts(done.operation) == (200, 0, 0) and sums(wallet) == (200, 0)
    fault, = store.faults(untold=True)
    assert (fault.kind, fault.party) == ("contradiction", desk.id)
    other = Deal(me, desk, number=2)
    buy(wallet, other, need="2")
    apply(wallet, other.receipt(200))
    done = apply(wallet, other.receipt(0, receipt_id="receipt-2"))
    assert isinstance(done.refused[0], Contradiction) and amounts(done.operation) == (200, 0, 0)
    assert len(store.faults()) == 2


def test_a_revision_with_another_missing_predecessor_starts_a_second_line(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    free = deal.receipt(0)
    apply(wallet, free)
    other_first = deal.receipt(0, recorded_at=at(31))
    charged = deal.receipt(200, previous=other_first)
    done = apply(wallet, charged)
    assert amounts(done.operation) == (200, 0, 0)
    assert wallet.replies(done.operation, "wwap.receipt") == [free, charged]
    fault, = store.faults(untold=True)
    assert (fault.kind, fault.party, fault.first, fault.second) == ("contradiction", desk.id, free, charged)


def test_a_predecessor_can_disprove_a_saved_receipt_after_restart(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    first = deal.receipt(200)
    lower = deal.receipt(100, previous=first)
    seen = apply(wallet, lower)
    assert seen.refused == seen.stored_errors == ()
    assert amounts(seen.operation) == (100, 0, 100)
    with reopened(store) as again:
        wallet = Wallet(again, me.id)
        done = apply(wallet, first)
        assert done.refused == ()
        assert done.stored_errors == ("BINDING_MISMATCH",)
        assert amounts(done.operation) == (200, 0, 0)
        repeated = apply(wallet, lower)
        assert isinstance(repeated.refused[0], Contradiction)
        assert repeated.stored_errors == done.stored_errors
        fault, = again.faults()
        assert (fault.first, fault.second) == (first, lower)


def test_another_line_can_clear_a_gap_error(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    first = deal.receipt(200)
    other = deal.receipt(100)
    middle = deal.receipt(100, returned=25, previous=other)
    end = deal.receipt(100, returned=50, previous=middle)
    apply(wallet, first)
    before = apply(wallet, end)
    assert isinstance(before.refused[0], Contradiction)
    assert before.stored_errors == ("BINDING_MISMATCH",)
    after = apply(wallet, other)
    assert isinstance(after.refused[0], Contradiction)
    assert after.stored_errors == ()
    assert amounts(after.operation) == (200, 0, 0)
    assert apply(wallet, middle).stored_errors == ()


def test_a_state_that_goes_back_is_a_contradiction(wallet, store, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    apply(wallet, *answered(deal))
    done = apply(wallet, deal.operation("accepted", 2))
    assert isinstance(done.refused[0], Contradiction) and len(store.faults()) == 1
    assert amounts(done.operation) == (200, 0, 0)


def test_the_newest_state_counts_in_any_order(wallet, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    receipt = deal.receipt(0)
    assert apply(wallet, deal.operation("failed", 3, receipt=receipt)).operation.state == "failed"
    assert apply(wallet, deal.operation("unknown", 2)).operation.state == "failed"


def test_a_provider_cannot_fill_the_store_with_replies(wallet, me, desk, bank, monkeypatch):
    monkeypatch.setattr("wwaa.wallet.MAX_REPLIES", 2)
    deal = Deal(me, desk, keeper=bank)
    buy(wallet, deal)
    for revision in (1, 2):
        assert apply(wallet, deal.operation("accepted", revision)).refused == ()
    assert [error.code for error in apply(wallet, deal.operation("accepted", 3)).refused] == ["TOO_LARGE"]
    assert apply(wallet, deal.operation("accepted", 2)).refused == ()
    assert apply(wallet, deal.receipt(0)).operation.settled, "The record keeper still gets through"


def test_a_free_service_ends_with_its_final_state(wallet, me, desk):
    deal = Deal(me, desk, 0)
    assert not buy(wallet, deal).settled
    assert not apply(wallet, deal.operation("accepted")).operation.settled
    assert apply(wallet, deal.operation("ready", 2), deal.answer).operation.settled and sums(wallet) == (0, 0)


# What an answer asks for, and the date that can move

def answer_for(deal, *amounts, **members):
    return deal.desk.sign("wwap.answer", **{name: value for name, value in deal.answer.items()
                                            if name not in ("type", "version", "signatures")},
                          extensions={"charge/1": [str(amount) for amount in amounts]},
                          critical_extensions=["charge/1"], **members)


@pytest.mark.parametrize("separate", [True, False])
def test_an_answer_can_charge_less(wallet, store, me, desk, bank, separate):
    deal = Deal(me, desk, 200, keeper=bank if separate else None)
    buy(wallet, deal)
    deal.answer = answer_for(deal, 120)
    receipt = deal.receipt(120)
    done = apply(wallet, deal.operation("ready", receipt=receipt), receipt, deal.answer)
    assert done.refused == () and amounts(done.operation) == (120, 0, 80) and store.faults() == []


@pytest.mark.parametrize("asked", [(201,), (100, 100), ()])
def test_an_answer_cannot_charge_more_or_someone_else(wallet, me, desk, asked):
    deal = Deal(me, desk, 200)
    buy(wallet, deal)
    deal.answer = answer_for(deal, *asked)
    done = apply(wallet, deal.operation("ready", receipt=deal.receipt(0)), deal.answer)
    assert [error.code for error in done.refused] == ["BINDING_MISMATCH"]


@pytest.mark.parametrize("after_a_loss", [False, True])
def test_a_charge_above_the_answer_is_shown_as_a_fault(wallet, store, me, desk, bank, after_a_loss):
    deal = Deal(me, desk, 200, keeper=bank)
    if after_a_loss:
        wallet.take_log([{**deal.names, "provider": desk.id, "record_keeper": bank.id, "set_aside": money(200),
                          "stored_at": at()}])
        wallet.take_papers(deal.quote, deal.acceptance)
    else:
        buy(wallet, deal)
    deal.answer = answer_for(deal, 120)
    receipt = deal.receipt(200)
    done = apply(wallet, receipt, deal.operation("ready", receipt=receipt), deal.answer)
    assert amounts(done.operation) == (0, 200, 0), "The overcharging receipt changes nothing (WIR-041)"
    fault, = store.faults()
    assert (fault.kind, fault.party, fault.first, fault.second) == ("charged-too-much", bank.id, deal.answer, receipt)


@pytest.mark.parametrize("answer_first", [True, False])
def test_a_correct_total_can_overpay_one_payee(wallet, store, me, desk, bank, answer_first):
    provider = {"identity": desk.id, "role": "provider", "amount": "100"}
    source = {"identity": desk.id, "role": "source", "amount": "100"}
    deal = Deal(me, desk, 200, keeper=bank, payees=[provider, source])
    buy(wallet, deal)
    deal.answer = answer_for(deal, 70, 50)
    receipt = deal.receipt(120, payees=[{**source, "amount": "51"}, {**provider, "amount": "69"}])
    ready = deal.operation("ready", receipt=receipt)
    if answer_first:
        assert apply(wallet, ready, deal.answer).refused == ()
        done = apply(wallet, receipt)
        assert [error.code for error in done.refused] == ["BINDING_MISMATCH"]
        assert done.stored_errors == ()
    else:
        seen = apply(wallet, receipt)
        assert amounts(seen.operation) == (120, 0, 80)
        done = apply(wallet, ready, deal.answer)
        assert done.refused == ()
        assert done.stored_errors == ("BINDING_MISMATCH",)
    assert amounts(done.operation) == (0, 200, 0)
    fault, = store.faults()
    assert (fault.kind, fault.party, fault.first, fault.second) == ("charged-too-much", bank.id, deal.answer, receipt)
    # The refused receipt is evidence. It cannot compete with the valid receipt.
    right = deal.receipt(120, payees=[{**provider, "amount": "70"}, {**source, "amount": "50"}])
    later = apply(wallet, right)
    assert amounts(later.operation) == (120, 0, 80)
    assert later.refused == ()
    assert later.stored_errors == done.stored_errors
    assert store.faults() == [fault]


def test_the_end_of_the_delivery_time_is_known_and_can_move(wallet, store, me, desk, bank):
    deal = Deal(me, desk, 200, keeper=bank)
    operation = buy(wallet, deal)
    assert wallet.charge_ends(operation) == parse_time(at(360)), "60 seconds from the end of the acceptance"
    first = deal.receipt(0, still=200)
    apply(wallet, first, deal.operation("accepted"))
    assert wallet.charge_ends(operation) == parse_time(at(360))
    for minutes in (90, 80):  # A later revision never states an earlier date
        first = deal.receipt(0, still=200, previous=first, extensions={"charge-until/1": at(minutes=minutes)})
        done = apply(wallet, first)
        assert done.refused == () and wallet.charge_ends(operation) == parse_time(at(minutes=90))
    store.clock.tick(days=400)
    assert amounts(wallet.operation("operation-1")) == (0, 200, 0), "No date frees money"


def test_a_provider_that_keeps_the_record_counts_from_its_decision(wallet, me, desk):
    deal = Deal(me, desk, 200)
    operation = buy(wallet, deal)
    assert wallet.charge_ends(operation) == parse_time(at(360))
    apply(wallet, deal.operation("accepted", 2, recorded_at=at(50)), deal.operation("accepted", recorded_at=at(30)))
    assert wallet.charge_ends(operation) == parse_time(at(90))


# Payments to another account (TRD-042)

def payment(me, bank, payee, amount=50, number=1, by=None, **members):
    return me.sign("wwap.payment", by=by, **{
        "payment_id": f"payment-{number}", "issuer": me.id, "record_keeper": bank.id, "payee": payee.id,
        "amount": money(amount), "for": None, "issued_at": at(), "expires_at": at(600), **members})


def result(bank, record, outcome="booked", seconds=5):
    return bank.sign("wwap.payment-result", payment_digest=digest(record), issuer=bank.id, result=outcome,
                     recorded_at=at(seconds))


def pay(wallet, bank, record, **options):
    return wallet.pay(checked(wallet, record), [(bank.id, "submit", submit(record))], **options)


def test_a_payment_is_set_aside_before_it_leaves(wallet, store, me, desk, bank):
    record = payment(me, bank, desk)
    for _ in range(2):
        assert pay(wallet, bank, record).held == credit(50) and sums(wallet) == (0, 50)
        message, = store.outbox.waiting()
    assert (message.recipient, message.body["record"]) == (bank.id, record)
    refused("OPERATION_KEY_CONFLICT", pay, wallet, bank, payment(me, bank, desk, 51))
    assert pay(wallet, bank, record).held == credit(50)
    with reopened(store) as again:
        assert Wallet(again, me.id).commitment(f"payment:{digest(record)}").held == credit(50)
        assert again.outbox.waiting() == [message]


def test_only_a_signed_result_decides_about_a_payment(wallet, store, me, desk, bank):
    one, two = payment(me, bank, desk), payment(me, bank, desk, 70, 2)
    pay(wallet, bank, one), pay(wallet, bank, two)
    store.clock.tick(days=20)
    assert sums(wallet) == (0, 120), "Neither an error nor the end of the payment frees the money"
    refused("BINDING_MISMATCH", wallet.take_result, checked(wallet, result(desk, one)))
    refused("BINDING_MISMATCH", wallet.take_result, checked(wallet, result(bank, payment(me, bank, desk, number=3))))
    for _ in range(2):
        assert wallet.take_result(checked(wallet, result(bank, one))).spent == credit(50)
        assert wallet.take_result(checked(wallet, result(bank, two, "refused"))).free == credit(70)
    assert sums(wallet) == (50, 0) and store.outbox.waiting() == [] and store.faults() == []


@pytest.mark.parametrize("outcomes", [("booked", "refused"), ("refused", "booked")])
def test_two_results_cost_the_larger_amount(wallet, store, me, desk, bank, outcomes):
    record = payment(me, bank, desk)
    pay(wallet, bank, record)
    for outcome in outcomes:
        wallet.take_result(checked(wallet, result(bank, record, outcome)))
    assert sums(wallet) == (50, 0) and [fault.party for fault in store.faults()] == [bank.id]


def test_a_payment_counts_like_a_purchase(wallet, store, me, desk, bank):
    wallet.set_limit(credit(60), credit(100))
    with pytest.raises(OverLimit):
        pay(wallet, bank, payment(me, bank, desk, 61))
    pay(wallet, bank, payment(me, bank, desk, 61), approved=credit(61))
    with pytest.raises(OverLimit):
        pay(wallet, bank, payment(me, bank, desk, 50, 2))
    by = worker_with(store, me, limit(200, 30))
    refused("NOT_AUTHORIZED", pay, wallet, bank, payment(me, bank, desk, 31, 3, by=by), approved=credit(99))
    wallet.fund(credit(80), name="cash", record_keeper=bank.id)
    with pytest.raises(NotEnough):
        pay(wallet, bank, payment(me, bank, desk, 81, 4), approved=credit(99))
    refused("BINDING_MISMATCH", pay, wallet, bank, payment(desk, bank, me, 5, 5))
    refused("NOT_CURRENT", pay, wallet, bank, payment(me, bank, desk, 5, 6, issued_at=at(-60), expires_at=at()))
    record = payment(me, bank, desk, 5, 7)
    for send in ([], [(desk.id, "submit", submit(record))], [(bank.id, "submit", submit({**record, "x": 1}))]):
        with pytest.raises(ValueError):
            wallet.pay(checked(wallet, record), send)
    assert sums(wallet) == (0, 61)
    good = checked(wallet, record)
    store.declare_loss()
    with pytest.raises(RecoverFirst):
        wallet.pay(good, [(bank.id, "submit", submit(record))])


def test_a_refund_through_a_record_keeper_counts_once(wallet, me, desk, bank):
    """The provider sends the money back with a payment. The new receipt lowers the cost, and the balance is right."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    receipt = deal.receipt(200)
    apply(wallet, receipt)
    back = payment(desk, bank, me, 80, **{"for": digest(receipt)})
    booked, corrected = result(bank, back), deal.receipt(200, 80, previous=receipt)
    for _ in range(2):
        # Without the receipt, it is known at least that this is a refund.
        assert wallet.take_payment(checked(wallet, back), checked(wallet, booked)) == credit(80)
        assert wallet.balance == credit(300) and sums(wallet) == (200, 0)
    for _ in range(2):
        wallet.take_payment(checked(wallet, back), checked(wallet, booked), checked(wallet, corrected))
        assert wallet.balance == credit(380) and sums(wallet) == (120, 0)


def test_a_payment_that_arrives_raises_a_balance_that_is_known(wallet, me, desk, bank):
    debt = payment(desk, bank, me, 80)
    refused("NOT_AUTHORIZED", wallet.take_payment, checked(wallet, debt), checked(wallet, result(bank, debt)))
    wallet.fund(credit(100), name="cash", record_keeper=bank.id)
    for _ in range(2):
        wallet.take_payment(checked(wallet, debt), checked(wallet, result(bank, debt)))
        assert wallet.balance == credit(180) and sums(wallet) == (0, 0)
    other = payment(desk, bank, me, 81)
    refused("OPERATION_KEY_CONFLICT", wallet.take_payment, checked(wallet, other), checked(wallet, result(bank, other)))
    fresh = payment(desk, bank, me, 5, 2)
    for proof in (result(bank, fresh, "refused"), result(desk, fresh), result(bank, debt)):
        refused("BINDING_MISMATCH", wallet.take_payment, checked(wallet, fresh), checked(wallet, proof))
    foreign = payment(me, bank, desk, 5, 3)
    refused("BINDING_MISMATCH", wallet.take_payment, checked(wallet, foreign), checked(wallet, result(bank, foreign)))
    assert wallet.balance == credit(180)


def test_an_unknown_balance_stays_unknown(wallet, me, desk, bank):
    """A first entry of 0.80 would say that there is nothing else, and stop every larger purchase there."""
    pay(wallet, bank, payment(me, bank, desk))
    debt = payment(desk, bank, me, 80)
    assert wallet.take_payment(checked(wallet, debt), checked(wallet, result(bank, debt))) == credit(80)
    assert wallet.balance == Amounts() and wallet.available_at(bank.id, UNIT) == credit(1000)


# Allowances for payments while offline (TRD-024 to TRD-026)

def an_allowance(me, bank, ceiling=500, payee=None, by=None, names=None, **members):
    record = {"type": "wwap.allowance", "version": 1, "allowance_id": "allowance-1", "issuer": bank.id, "owner": me.id,
              "holder": identity.key_object(key("device")), "payee": payee and payee.id, "ceiling": money(ceiling),
              "not_before": at(), "expires_at": at(days=2), "present_by": at(days=4), "overflow": "share",
              "issued_at": at(), **members}
    return sign(record, *(names or [by or me.worker]))


def owned(wallet, record):
    return wallet.store.evidence.verify_all(record, "wwap.allowance", {"owner": "spend"})


def allow(wallet, bank, record, **options):
    return wallet.allow(owned(wallet, record), [(bank.id, "submit", submit(record))], **options)


def offline(allowance, payee, amount=200, *, pays=None, after=None, holder="device", **members):
    return sign({"type": "wwap.offline-payment", "version": 1, "payment_id": "offline-1", "payee": payee.id,
                 "allowance_digest": digest(allowance), "amount": money(amount), "pays": pays,
                 "sequence": str(int(after["sequence"]) + 1) if after else "1",
                 "previous": digest(after) if after else None, "issued_at": at(), **members}, holder)


def presented(bank, paid, total=None, received=None, **members):
    return bank.sign("wwap.payment-presented", **{
        "payment_digest": digest(paid), "issuer": bank.id, "presented_at": at(100), "present_by": at(days=4),
        "total": None if total is None else str(total), "paid": None if total is None else str(received), **members})


def buy_offline(wallet, deal, paid, **options):
    return wallet.purchase(checked(wallet, deal.quote), checked(wallet, deal.acceptance),
                           [(deal.desk.id, "accept", body(deal.acceptance, paid))],
                           need=options.pop("need", "beams"), offline=paid, **options)


def test_the_ceiling_of_an_allowance_is_set_aside_first(wallet, store, me, desk, bank):
    record = an_allowance(me, bank)
    for _ in range(2):
        given = allow(wallet, bank, record)
        assert (given.ceiling, given.left, given.ended) == (credit(500), credit(500), False)
        assert sums(wallet) == (0, 500) and store.outbox.waiting()[0].body["record"] == record
    signed = an_allowance(me, bank, names=[me.worker, bank.worker])
    both = store.evidence.verify_all(signed, "wwap.allowance", {"owner": "spend", "issuer": "record-payment"})
    assert both.digest == digest(record) and wallet.allow(both, []) == given
    wallet.set_limit(credit(600), credit(1000))
    with pytest.raises(OverLimit):
        allow(wallet, bank, an_allowance(me, bank, 501, allowance_id="allowance-2"))
    refused("BINDING_MISMATCH", allow, wallet, bank, an_allowance(desk, bank))
    refused("NOT_CURRENT", allow, wallet, bank, an_allowance(me, bank, 5, issued_at=at(-60), expires_at=at(),
                                                             not_before=at(-60)))
    by = worker_with(store, me, limit(1000, 1000), expires_at=at(3599, days=3, hours=23))
    refused("NOT_AUTHORIZED", allow, wallet, bank, an_allowance(me, bank, 5, by=by))
    wallet.set_limit(credit(600), credit(1100))
    allow(wallet, bank, an_allowance(me, bank, 5, by=by, present_by=at(3599, days=3, hours=23)))
    with pytest.raises(StoreError, match="not known here"):
        wallet.allowance(raw_digest(b"x"))


def test_an_allowance_that_came_back_takes_no_new_payment(lost, me, desk, bank):
    """The payments from before the loss are not known, and a second one with their number looks like a fraud."""
    given = an_allowance(me, bank)
    before = offline(given, desk, 150)
    ask(lost, me, desk), ask(lost, me, bank, other=[{"type": "wwap.allowance", "digest": digest(given),
                                                    "open": money(500)}])
    lost.finish_recovery()
    assert allow(lost, bank, given).ceiling == credit(500) and sums(lost) == (0, 700)
    with pytest.raises(RecoverFirst, match="look like a fraud"):
        lost.keep_offline(offline(given, desk, 10))
    ended = lost.take_presented(checked(lost, presented(bank, before, 150, 150)), before)
    assert ended.ended and sums(lost) == (150, 200)


def test_a_key_that_may_spend_for_a_shorter_time_signs_no_allowance(wallet, store, me, bank):
    longer = me.delegate(me.worker, ["ask"], [limit()], delegation_id="only-questions")
    shorter = me.delegate(me.worker, ["spend"], delegation_id="short", expires_at=at(3599, days=3, hours=23))
    store.evidence.learn(identity.Evidence((), (longer, shorter), (me.revoke(*me.delegations),)))
    given = an_allowance(me, bank, 5)
    refused("NOT_AUTHORIZED", allow, wallet, bank, given)
    # The caller of verify_all names the purpose. A key that can only ask lasts long enough, and may not spend.
    asked = store.evidence.verify_all(given, "wwap.allowance", {"owner": "ask"})
    refused("NOT_AUTHORIZED", wallet.allow, asked, [(bank.id, "submit", submit(given))])
    refused("MALFORMED", wallet.keep_offline, {"type": "wwap.offline-payment"})


def test_an_allowance_pays_a_purchase_and_counts_once(wallet, store, me, desk, bank):
    """The whole balance is in the allowance. The provider gets the payment or the charge, and never both."""
    wallet.set_limit(credit(500), credit(500))
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 200, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    operation = buy_offline(wallet, deal, paid)
    assert amounts(operation) == (0, 200, 0) and operation.paid_offline is None
    assert sums(wallet) == (0, 500) and wallet.available == credit(0) and wallet.balance == credit(500)
    assert wallet.allowance(digest(given)).left == credit(300)
    assert [message.recipient for message in store.outbox.waiting()] == [bank.id, desk.id]
    # The record keeper confirms the payment. Its refusal then ends the purchase like every other one.
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    operation = wallet.operation("operation-1")
    assert operation.paid_offline == credit(200) and amounts(operation) == (0, 200, 0) and not operation.settled
    done = apply(wallet, deal.operation("accepted"), deal.operation("refused", by=bank)).operation
    assert done.settled and done.paid_offline == credit(200) and done.state == "accepted"
    ended = wallet.take_presented(checked(wallet, presented(bank, paid, 200, 200)))
    assert ended.ended and sums(wallet) == (200, 0) and wallet.balance == credit(300)
    assert wallet.available == credit(300) and store.faults() == []


def test_a_charge_in_spite_of_the_payment_counts_as_well(wallet, me, desk, bank):
    """The provider can use the acceptance and leave the payment. The ceiling comes back with the settlement only."""
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 200, keeper=bank)
    allow(wallet, bank, given)
    buy_offline(wallet, deal, offline(given, desk, pays=deal.names["acceptance_digest"]))
    apply(wallet, deal.receipt(0, still=200))
    assert sums(wallet) == (0, 700)
    apply(wallet, deal.receipt(200, previous=deal.receipt(0, still=200)))
    assert sums(wallet) == (200, 500)


def test_a_payment_has_to_fit_its_purchase(wallet, store, me, desk, bank):
    given, open_to_all = an_allowance(me, bank, payee=desk), an_allowance(me, bank)
    deal = Deal(me, desk, 200, keeper=bank)
    allow(wallet, bank, given)
    name = deal.names["acceptance_digest"]
    for wrong in (offline(given, desk), offline(given, bank, pays=name), offline(given, desk, pays=raw_digest(b"x")),
                  offline(given, desk, 501, pays=name), offline(an_allowance(me, bank, 1), desk, 1, pays=name),
                  # The amount is the price, and the allowance names the provider (TRD-026).
                  offline(given, desk, 199, pays=name), offline(given, desk, 201, pays=name),
                  offline(open_to_all, desk, pays=name)):
        refused("BINDING_MISMATCH", buy_offline, wallet, deal, wrong)
    refused("SIGNATURE_INVALID", buy_offline, wallet, deal, offline(given, desk, pays=name, holder="thief"))
    good = offline(given, desk, pays=name)
    refused("BINDING_MISMATCH", buy_offline, wallet, Deal(me, desk, 200), good)
    with pytest.raises(ValueError, match="goes to the provider only"):
        buy(wallet, deal, offline=good)
    with pytest.raises(ValueError, match="does not contain"):
        wallet.purchase(checked(wallet, deal.quote), checked(wallet, deal.acceptance), deal.send[1:], need="x",
                        offline=good)
    wallet.set_limit(credit(199), credit(5000))
    with pytest.raises(OverLimit):
        buy_offline(wallet, deal, good)
    assert sums(wallet) == (0, 500) and wallet.history() == []
    buy_offline(wallet, deal, good, approved=credit(200))
    # The operation has this one acceptance, because the payment names it.
    other = Deal(me, desk, 100, number=3, key="operation-1", keeper=bank)
    refused("OPERATION_KEY_CONFLICT", buy, wallet, other)
    refused("OPERATION_KEY_CONFLICT", buy_offline, wallet, other,
            offline(given, desk, 100, after=good, pays=other.names["acceptance_digest"]))


def test_payments_under_one_allowance_stay_below_the_ceiling(wallet, store, me, desk, bank):
    given = an_allowance(me, bank, payee=desk)
    allow(wallet, bank, given)
    first = offline(given, desk, 150)
    refused("BINDING_MISMATCH", wallet.keep_offline, offline(given, desk, 150, after=first))
    for _ in range(2):
        assert wallet.keep_offline(first).left == credit(350)
    refused("BINDING_MISMATCH", wallet.keep_offline, offline(given, desk, 100, payment_id="offline-2"))
    deal = Deal(me, desk, 300, keeper=bank)
    second = offline(given, desk, 300, after=first, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, second)
    assert wallet.allowance(digest(given)).left == credit(50)
    refused("BINDING_MISMATCH", wallet.keep_offline, offline(given, desk, 51, after=second))
    wallet.keep_offline(offline(given, desk, 50, after=second))
    store.declare_loss()
    with pytest.raises(RecoverFirst, match="look like a fraud"):
        wallet.keep_offline(offline(given, desk, 1, after=offline(given, desk, 50, after=second)))


def test_the_settlement_gives_back_the_rest_of_the_ceiling(wallet, store, me, desk, bank):
    given = an_allowance(me, bank)
    allow(wallet, bank, given)
    first = offline(given, desk, 150)
    second = offline(given, bank, 30, after=first)
    refused("BINDING_MISMATCH", wallet.take_presented, checked(wallet, presented(bank, first)))
    refused("BINDING_MISMATCH", wallet.take_presented, checked(wallet, presented(desk, first)), first)
    # Another device signed both. The record keeper could not be reached for a while, so the date moved.
    now = wallet.take_presented(checked(wallet, presented(bank, first, present_by=at(days=5))), first)
    assert now.present_by == parse_time(at(days=5)) and now.left == credit(350) and sums(wallet) == (0, 500)
    wallet.take_presented(checked(wallet, presented(bank, second)), second)
    assert wallet.allowance(now.digest).present_by == parse_time(at(days=5)), "It never moves back"
    store.clock.tick(days=20)
    assert sums(wallet) == (0, 500)
    for paid, amount in ((first, 150), (second, 30), (first, 150)):
        done = wallet.take_presented(checked(wallet, presented(bank, paid, 180, amount)))
        assert done.ended and sums(wallet) == (180, 0)
    refused("BINDING_MISMATCH", wallet.keep_offline, offline(given, desk, 1, after=second))
    assert store.faults() == [] and store.outbox.waiting() == []


@pytest.mark.parametrize("totals", [(180, 150), (150, 180)])
def test_two_totals_of_one_allowance_cost_the_larger_one(wallet, store, me, desk, bank, totals):
    given = an_allowance(me, bank)
    allow(wallet, bank, given)
    first = offline(given, desk, 150)
    for paid, total in zip((first, offline(given, desk, 30, after=first)), totals):
        wallet.take_presented(checked(wallet, presented(bank, paid, total, 30)), paid)
    assert sums(wallet) == (180, 0) and [fault.party for fault in store.faults()] == [bank.id]


def test_a_ceiling_that_was_used_twice_costs_no_more(wallet, me, desk, bank):
    """A thief paid 900 with an allowance of 500. The payments are shared, and the owner loses the ceiling (TRD-026)."""
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 200, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.take_presented(checked(wallet, presented(bank, paid, 900, 111)))
    assert sums(wallet) == (500, 0) and wallet.operation("operation-1").paid_offline == credit(111)


# Ending

def close(wallet, operation, deal, *recipients):
    record = deal.close()
    return wallet.close(operation, checked(wallet, record),
                        [(party.id, "close", body(record)) for party in recipients or (deal.desk,)])


def test_a_close_keeps_the_money_until_the_reply(wallet, store, me, desk):
    deal = Deal(me, desk)
    operation = close(wallet, buy(wallet, deal), deal)
    assert operation.closing and amounts(operation) == (0, 200, 0) and not operation.settled
    # The acceptance does not leave after the wish to end it.
    message, = store.outbox.waiting()
    assert message.operation == "close"
    assert close(wallet, operation, deal) == operation and len(store.outbox.waiting()) == 1
    with pytest.raises(StillOpen):
        buy(wallet, Deal(me, desk, number=2))
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, number=3, key="operation-1"))
    done = apply(wallet, deal.operation("refused")).operation
    assert amounts(done) == (0, 0, 200) and store.outbox.waiting() == []
    buy(wallet, Deal(me, desk, number=2))


def test_every_acceptance_of_an_operation_can_be_closed(wallet, store, me, desk):
    first, second = Deal(me, desk), Deal(me, desk, 250, number=2, key="operation-1")
    buy(wallet, first)
    operation = buy(wallet, second)
    close(wallet, operation, first), close(wallet, operation, second)
    assert [message.operation for message in store.outbox.waiting()] == ["close", "close"]
    done = apply(wallet, first.operation("refused")).operation
    assert amounts(done) == (0, 0, 250) and store.outbox.waiting() == []


def test_a_charge_without_a_final_state_stays_open(wallet, me, desk):
    deal = Deal(me, desk)
    buy(wallet, deal)
    receipt = deal.receipt(200)
    operation = apply(wallet, deal.operation("accepted"), receipt).operation
    assert operation.settled and wallet.open_operations() == [operation]
    apply(wallet, deal.operation("ready", 2, receipt=receipt), deal.answer)
    assert wallet.open_operations() == []


def test_a_close_names_its_own_operation(wallet, me, desk):
    deal, other = Deal(me, desk), Deal(me, desk, number=2)
    operation = buy(wallet, deal)
    refused("BINDING_MISMATCH", close, wallet, operation, other)
    assert not wallet.open_operations()[0].closing


def test_a_close_leaves_in_its_message(wallet, store, me, desk):
    deal = Deal(me, desk)
    operation = buy(wallet, deal)
    good = checked(wallet, deal.close())
    with pytest.raises(ValueError, match="does not contain"):
        wallet.close(operation, good, [(desk.id, "close", body(Deal(me, desk, number=2).close()))])
    refused("MALFORMED", wallet.close, operation, good, [(desk.id, "close", {"record": deal.close()})])
    assert not wallet.open_operations()[0].closing and store.outbox.waiting()[0].operation == "accept"


def test_a_close_that_came_too_late_ends_with_the_charge(wallet, me, desk):
    deal = Deal(me, desk)
    operation = close(wallet, buy(wallet, deal), deal)
    done = apply(wallet, *answered(deal)).operation
    assert amounts(done) == (200, 0, 0) and done.settled and done.id == operation.id


def test_only_the_record_keeper_releases_money(wallet, me, desk, bank):
    deal = Deal(me, desk, 200, keeper=bank)
    operation = buy(wallet, deal)
    apply(wallet, deal.receipt(0, still=200))
    close(wallet, operation, deal, desk, bank)
    assert amounts(apply(wallet, deal.operation("refused")).operation) == (0, 200, 0)
    done = apply(wallet, deal.operation("refused", by=bank)).operation
    assert amounts(done) == (0, 0, 200) and done.settled


def test_what_is_written_off_is_spent_and_not_free(wallet, me, desk):
    deal = Deal(me, desk)
    done = wallet.write_off(buy(wallet, deal))
    assert amounts(done) == (200, 0, 0) and done.written_off and not done.settled and sums(wallet) == (200, 0)
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 300, number=3, key="operation-1"))
    with pytest.raises(StillOpen, match="2.00 test:credit"):
        buy(wallet, Deal(me, desk, number=2))
    assert amounts(apply(wallet, deal.operation("accepted")).operation) == (200, 0, 0)
    assert amounts(apply(wallet, deal.operation("refused")).operation) == (0, 0, 200), "A late refusal corrects it"
    assert sums(wallet) == (0, 0)


def test_operations_are_found_by_key(wallet, me, desk, bank):
    one = buy(wallet, Deal(me, desk), need="1")
    two = buy(wallet, Deal(me, bank, number=2, key="operation-1"), need="2")
    with pytest.raises(ValueError, match="Name the provider"):
        wallet.operation("operation-1")
    assert wallet.operation("operation-1", desk.id) == one and wallet.operation("operation-1", bank.id) == two
    assert wallet.operation("operation-9") is None and wallet.for_acceptance(raw_digest(b"x")) is None
    assert wallet.history() == [two, one] and wallet.history(1) == [two] and wallet.history(5, before=two) == [one]


# After a loss of records (WIR-055)

def question(party, audience, after=None, number=1, since=at(days=-11)):
    return party.sign("wwap.open-operations", by=f"{party.name}-first", caller=party.id, audience=audience.id,
                      since=since, after=after, nonce=f"open-{number}", issued_at=at(60))


def row(deal, state="accepted", still=None, keeper=None, **members):
    """One entry of a list of open operations."""
    return {**deal.names, "caller": deal.me.id, "provider": deal.desk.id, "record_keeper": (keeper or deal.keeper).id,
            "order_digest": None, "state": state, "still_chargeable": money(deal.price if still is None else still),
            "delegation": None, **members}


def listing(by, asked, *deals, more=False, sequence=0, revocations=(), other=(), balances=(), recorded_at=at(61),
            **options):
    rows = [deal if isinstance(deal, dict) else row(deal, **options) for deal in deals]
    return by.sign("wwap.open-operations-list", issuer=by.id, caller=asked["caller"], nonce=asked["nonce"],
                   identity_sequence=str(sequence), revocations=sorted(map(digest, revocations)), more=more,
                   recorded_at=recorded_at, operations=sorted(rows, key=lambda item: item["acceptance_digest"]),
                   other=sorted(other, key=lambda item: item["digest"]), balances=list(balances))


@pytest.fixture
def lost(wallet, store, me, desk, bank, tmp_path):
    """The agent bought once, a copy was made, it bought again, and the copy came back."""
    buy(wallet, Deal(me, desk), need="known")
    store.copy_to(tmp_path / "copy.db")
    buy(wallet, Deal(me, desk, 300, number=2), need="forgotten")
    restore(store, tmp_path / "copy.db")
    store.clock.tick(60)
    with Store.open(store.folder, clock=store.clock, flush_disk=False) as again:
        again.evidence.confirm(me.id)
        yield Wallet(again, me.id)


def ask(wallet, me, party, *deals, after=None, number=1, **options):
    """What the wallet makes of the list of this party."""
    asked = question(me, party, after, number)
    return wallet.take_list(asked, checked(wallet, listing(party, asked, *deals, **options)))


def by_digest(*deals):
    return sorted(deals, key=lambda deal: deal.names["acceptance_digest"])


def test_after_a_loss_nothing_is_bought_until_all_have_answered(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2)
    for attempt in (lambda: buy(lost, missing), lambda: lost.set_aside("debt", credit(1), kind="debt"),
                    lambda: buy(lost, Deal(me, desk, 250, number=4, key="operation-1"))):
        with pytest.raises(RecoverFirst):
            attempt()
    assert lost.partners_to_ask() == [desk.id] and sums(lost) == (0, 200)
    lost.add_partner(bank.id)
    assert set(lost.partners_to_ask()) == {desk.id, bank.id}
    found = ask(lost, me, desk, Deal(me, desk), missing)
    assert sorted((item.operation_key, item.adopted, item.held) for item in found.purchases) == \
        [("operation-1", False, credit(200)), ("operation-2", True, credit(300))]
    assert found.applied and found.ask_after is None and sums(lost) == (0, 500)
    with pytest.raises(RecoverFirst, match="have not said"):
        lost.finish_recovery()
    ask(lost, me, bank)
    lost.finish_recovery()
    assert not lost.store.restart.pending(BUYING) and lost.partners_to_ask() == []
    with pytest.raises(StillOpen):
        buy(lost, Deal(me, desk, 300, number=3), need="forgotten")  # It can be the operation that came back


def test_the_question_reaches_back_before_the_first_loss(lost, me, desk):
    """The copy was made at the start, 60 seconds before it was opened again. Two clocks can differ by 300 more."""
    assert lost.ask_since == parse_time(at(-300))
    for since in (None, at(-299)):
        asked = question(me, desk, since=since)
        with pytest.raises(StoreError, match="reach back far enough"):
            lost.take_list(asked, checked(lost, listing(desk, asked)))
    asked = question(me, desk, since=at(-300))
    lost.take_list(asked, checked(lost, listing(desk, asked)))
    assert lost.partners_to_ask() == []


def test_an_empty_store_asks_since_the_identity_began(tmp_path, clock, me):
    with Store.create(tmp_path / "new", clock=clock, after_loss=True, flush_disk=False) as store:
        with pytest.raises(StoreError, match="own evidence"):
            Wallet(store, me.id).ask_since
        store.evidence.learn(me.evidence())
        assert Wallet(store, me.id).ask_since == parse_time(at(-300, days=-10))


def test_a_finished_purchase_is_seen_before_it_is_bought_again(lost, me, desk, bank):
    done, = ask(lost, me, desk, Deal(me, desk, 300, number=2, keeper=bank), state="ready", still=0).purchases
    assert (done.state, done.settled, done.adopted, amounts(done)) == ("ready", True, True, (0, 0, 0))
    assert lost.history()[0] == done and sums(lost) == (0, 200)
    assert lost.partners_to_ask() == [bank.id], "The list names one more party that was used"


def test_a_list_shows_everything_that_is_open_there(lost, me, desk):
    sold = Deal(desk, me, 70, number=5)
    pledge = {"type": "wwap.pledge", "digest": raw_digest(b"pledge"), "open": money(40)}
    allowance = {"type": "wwap.allowance", "digest": raw_digest(b"allowance"), "open": money(60)}
    found = ask(lost, me, desk, Deal(me, desk), other=[pledge, allowance], balances=[money(900)])
    assert [item.operation_key for item in found.purchases] == ["operation-1"]
    assert found.others == () and sorted(item["type"] for item in found.other) == ["wwap.allowance", "wwap.pledge"]
    assert found.balances == credit(900)
    with pytest.raises(Refused, match="operation of another party"):
        ask(lost, me, desk, sold, number=2)
    assert ask(lost, me, me, sold, number=3).others == (row(sold),)
    # The purchases and the ceiling of an allowance are set aside again, once.
    ask(lost, me, desk, other=[allowance], number=2)
    assert sums(lost) == (0, 260) and lost.commitment(f"allowance:{allowance['digest']}").held == credit(60)


def test_the_owner_can_go_on_without_a_silent_partner(lost, me, desk):
    lost.finish_recovery(except_for=[desk.id])
    assert not lost.store.restart.pending(BUYING)
    buy(lost, Deal(me, desk, number=3), need="new", approved=credit(200))


def test_limits_from_before_the_loss_have_ended(lost, me, desk):
    """Nobody knows how much of them was used."""
    ask(lost, me, desk)
    lost.finish_recovery()
    assert lost.limits == []
    with pytest.raises(NoLimit, match="since records were lost"):
        buy(lost, Deal(me, desk, number=3), need="new")
    lost.set_limit(credit(1000), credit(1000))
    buy(lost, Deal(me, desk, number=3), need="new")


def test_a_limit_set_before_the_recovery_counts_after_it(tmp_path, clock, me, desk):
    with Store.create(tmp_path / "new", clock=clock, after_loss=True, flush_disk=False) as store:
        wallet = Wallet(store, me.id)
        wallet.set_limit(credit(300), credit(300))
        for party in (me, desk):
            store.evidence.learn(party.evidence())
        wallet.finish_recovery()
        assert not store.restart.pending(BUYING) and wallet.available == credit(300)
        buy(wallet, Deal(me, desk))


def test_an_operation_that_came_back_is_settled_by_its_records(lost, me, desk):
    missing = Deal(me, desk, 300, number=2)
    found, = ask(lost, me, desk, missing).purchases
    lost.finish_recovery()
    assert lost.papers(found) == {"request": None, "quote": None, "acceptance": None}
    assert lost.charge_ends(found) is None
    done = apply(lost, *answered(missing, 300), content=b"The north wall.")
    assert done.refused == () and amounts(done.operation) == (300, 0, 0) and done.operation.settled
    assert (done.operation.provider, done.operation.record_keeper) == (desk.id, desk.id)
    assert sums(lost) == (300, 200) and lost.answer(found)[1] == b"The north wall."
    back = missing.receipt(300, 300, previous=missing.receipt(300))
    assert amounts(apply(lost, back).operation) == (0, 0, 300)
    lower = missing.receipt(100, previous=back, receipt_id="receipt-1")
    assert isinstance(apply(lost, lower).refused[0], Contradiction) and sums(lost) == (0, 200)


def test_the_owner_names_what_came_back(lost, me, desk):
    found, = ask(lost, me, desk, Deal(me, desk, 300, number=2)).purchases
    lost.finish_recovery()
    lost.set_limit(credit(1000), credit(1000))
    assert lost.name_need(found, "forgotten").need == "forgotten"
    buy(lost, Deal(me, desk, number=3), need="another")
    with pytest.raises(StillOpen):
        buy(lost, Deal(me, desk, number=4), need="forgotten")


def test_a_list_names_the_record_keeper(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    operation, = ask(lost, me, desk, missing, state="unknown").purchases
    assert amounts(operation) == (0, 300, 0) and operation.record_keeper == bank.id
    assert lost.partners_to_ask() == [bank.id], "The provider has answered, and the record keeper has not"
    operation, = ask(lost, me, bank, missing).purchases
    assert operation.state == "unknown", "A record keeper always says accepted, and the provider knows better"
    assert amounts(apply(lost, missing.operation("refused")).operation) == (0, 300, 0), "The provider frees nothing"
    late = apply(lost, missing.receipt(0, by=desk))
    assert [error.code for error in late.refused] == ["BINDING_MISMATCH"] and sums(lost) == (0, 500)
    done = apply(lost, missing.receipt(300)).operation
    assert amounts(done) == (300, 0, 0) and done.record_keeper == bank.id


def test_nobody_can_pose_as_the_record_keeper(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, desk, missing, keeper=desk, still=0), ask(lost, me, bank, missing)
    assert sums(lost) == (0, 500) and lost.operation("operation-2").record_keeper is None
    apply(lost, missing.receipt(0, still=300))
    for lie in (missing.receipt(0, by=desk), missing.operation("refused")):
        assert apply(lost, lie).refused == ()
        assert sums(lost) == (0, 500), "Both say that they keep the record, so nothing is freed"
    assert sums(lost) == (0, 500) and amounts(apply(lost, missing.operation("refused", by=bank)).operation) == \
        (0, 0, 300), "Now both of them have freed it"


def test_a_stranger_cannot_change_a_known_purchase(lost, me, desk, bank):
    """The bank keeps no record of the first purchase, so its row does not belong to that one."""
    false = Deal(me, desk, 900, number=7, key="operation-1", keeper=bank)
    apart, = ask(lost, me, bank, false).purchases
    known = lost.operation("operation-1", desk.id)
    assert apart.id != known.id and not known.adopted and amounts(known) == (0, 200, 0) and sums(lost) == (0, 1100)


def test_a_long_list_comes_in_parts(lost, me, desk, bank):
    first, second, last = by_digest(*(Deal(me, desk, amount, number=number)
                                      for amount, number in ((300, 2), (10, 3), (20, 4))))
    cut = ask(lost, me, desk, first, more=True)
    assert cut.ask_after == first.names["acceptance_digest"] and lost.partners_to_ask() == [desk.id]
    with pytest.raises(StoreError, match="part of the list is missing"):
        ask(lost, me, desk, last, after=second.names["acceptance_digest"], number=2)
    refused("BINDING_MISMATCH", ask, lost, me, desk, first, after=cut.ask_after, number=2)
    # The last digest can be one of the other entries as well.
    between = {"type": "wwap.pledge", "digest": "shake256-512:" + "f" * 128, "open": money(1)}
    cut = ask(lost, me, desk, second, other=[between], after=cut.ask_after, number=2, more=True)
    assert cut.ask_after == between["digest"] and lost.partners_to_ask() == [desk.id]
    ask(lost, me, desk, after=cut.ask_after, number=3)
    assert lost.partners_to_ask() == []


def test_a_list_counts_only_with_the_newest_keys(lost, me, desk):
    revocation = me.revoke(*me.delegations)
    old = me.revoke(me.delegate("long-ago", expires_at=at(1)))
    lost.store.evidence.learn(identity.Evidence((), (me.delegate("long-ago", expires_at=at(1)),), (revocation, old)))
    missing = Deal(me, desk, 300, number=2, by="me-first")
    found = ask(lost, me, desk, missing, more=True)
    assert not found.applied and found.ask_again_at is None and lost.partners_to_ask() == [desk.id]
    assert sums(lost) == (0, 500), "What it lists can be charged all the same"
    with pytest.raises(StoreError, match="part of the list is missing"):  # It begins again
        ask(lost, me, desk, after=found.ask_after, number=2, revocations=[revocation])
    assert ask(lost, me, desk, missing, revocations=[revocation], number=3).applied
    assert lost.partners_to_ask() == []
    lost.store.evidence.learn(identity.Evidence((me.replace_keys(),)))
    lost.store.declare_loss()
    asked = question(me, desk)
    for sequence, applied in ((0, False), (1, True)):
        reply = listing(desk, asked, revocations=[revocation], sequence=sequence)
        assert lost.take_list({**asked, "since": at(days=-20)}, checked(lost, reply)).applied == applied


def test_a_revocation_that_is_still_to_come_does_not_count_yet(lost, me, desk):
    """An acceptance with the lost key is good until then, so the list has to be asked for again."""
    later, now = me.revoke(*me.delegations, effective_at=at(120)), me.revoke(*me.delegations)
    lost.store.evidence.learn(identity.Evidence((), (), (later, now)))
    found = ask(lost, me, desk, revocations=[later], recorded_at=at(119))
    assert not found.applied and found.ask_again_at is None, "Send it the other revocation instead of waiting"
    found = ask(lost, me, desk, revocations=[later, now], recorded_at=at(119), number=2)
    assert not found.applied and found.ask_again_at == parse_time(at(120)) and lost.partners_to_ask() == [desk.id]
    assert ask(lost, me, desk, revocations=[later, now], recorded_at=at(120), number=3).applied
    assert lost.partners_to_ask() == []


def test_when_to_ask_again_does_not_depend_on_the_name_of_a_revocation(lost, me, desk, another_name):
    later = me.revoke(*me.delegations, effective_at=at(120))
    now = me.revoke(*me.delegations)
    lost.store.evidence.learn(identity.Evidence((), (), (later, now)))

    def read(number, when, *names):
        asked = question(me, desk, number=number)
        reply = listing(desk, asked, recorded_at=at(when))
        signed = sign(dict(reply, revocations=sorted(names)), desk.worker)
        return lost.take_list(asked, checked(lost, signed))

    partial = read(1, 119, another_name(later))
    assert not partial.applied and partial.ask_again_at is None
    waiting = read(2, 119, another_name(later), digest(now))
    assert not waiting.applied and waiting.ask_again_at == parse_time(at(120))
    assert lost.partners_to_ask() == [desk.id]
    ready = read(3, 120, another_name(later), digest(now))
    assert ready.applied and ready.ask_again_at is None and not lost.partners_to_ask()


LISTS = published("lists")


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in LISTS["cases"]])
def test_the_published_lists(tmp_path, case, request):
    if "test-shake256-512" in case.get("algorithms", ()):
        request.getfixturevalue("another_name")
    named, expected = LISTS["records"], case["expect"]
    asked, reply = named[case["question"]], named[case["list"]]
    with Store.create(tmp_path / "agent", clock=FakeClock(parse_time(reply["recorded_at"])), after_loss=True,
                      flush_disk=False) as store:
        wallet = Wallet(store, asked["caller"])
        own = SimpleNamespace(sequence=int(case["identity_sequence"]), records=[{"issued_at": at(days=-9)}])
        store.evidence.state = lambda name: own
        store.evidence.known = lambda names: SimpleNamespace(
            state=store.evidence.state, delegations=(), revocations=[named[name] for name in case["revocations"]])
        with store.transaction() as tx:  # The case begins in the middle of a list
            wallet._add_partner(tx, reply["issuer"], -1)
            tx.execute("UPDATE partners SET listed_to = ?", (asked["after"],))
        take = lambda: wallet.take_list({**asked, "since": at(days=-10)}, as_verified(store, reply))  # noqa: E731
        if "error" in expected:
            refused(expected["error"], take)
            return
        found = take()
        assert {"change_applied": found.applied, "ask_after": found.ask_after} == expected
        assert (reply["issuer"] not in wallet.partners_to_ask()) == (found.applied and found.ask_after is None)


def test_a_second_acceptance_of_a_known_operation_comes_back(lost, me, desk):
    first, second = Deal(me, desk), Deal(me, desk, 250, number=2, key="operation-1")
    operation, = ask(lost, me, desk, second).purchases
    assert amounts(operation) == (0, 250, 0) and sums(lost) == (0, 250)
    assert operation.earlier_acceptances == (digest(first.acceptance),)
    log = {**Deal(me, desk, 260, number=3, key="operation-1").names, "provider": desk.id, "record_keeper": desk.id,
           "set_aside": money(260), "stored_at": at()}
    assert amounts(lost.take_log([log])[0]) == (0, 260, 0) and len(lost.open_operations()) == 1
    assert amounts(apply(lost, *answered(second, 250)).operation) == (250, 0, 10) and sums(lost) == (250, 0)


def test_a_list_never_lowers_an_amount(lost, me, desk):
    missing = Deal(me, desk, 300, number=2)
    ask(lost, me, desk, missing)
    assert amounts(ask(lost, me, desk, missing, still=100, number=2).purchases[0]) == (0, 300, 0)
    assert amounts(ask(lost, me, desk, missing, still=310, number=3).purchases[0]) == (0, 310, 0)
    assert sums(lost) == (0, 510)


def test_a_partner_cannot_fill_the_store_with_its_list(lost, me, desk, monkeypatch):
    monkeypatch.setattr("wwaa.wallet.MAX_LISTED", 1)
    refused("TOO_LARGE", ask, lost, me, desk, Deal(me, desk, number=2), Deal(me, desk, number=3))
    assert sums(lost) == (0, 200) and lost.partners_to_ask() == [desk.id]


def test_a_second_loss_starts_again(lost, me, desk):
    ask(lost, me, desk)
    lost.finish_recovery()
    lost.store.declare_loss()
    assert lost.partners_to_ask() == [desk.id]


def test_the_log_of_the_owner_brings_back_what_nobody_listed(tmp_path, clock, me, desk, bank):
    log = FileOwnerLog(tmp_path / "log")
    deal = Deal(me, desk, 200, most=220, keeper=bank)
    with Store.create(tmp_path / "gone", clock=clock, owner_log=log, own_host=False, flush_disk=False) as store:
        for party in (me, desk, bank):
            store.evidence.learn(party.evidence())
        store.evidence.take_manifest(bank.manifest())
        wallet = Wallet(store, me.id)
        wallet.set_limit(credit(1000), credit(1000))
        with pytest.raises(StoreError, match="address of the provider"):
            buy(wallet, deal)
        assert sums(wallet) == (0, 0) and store.outbox.waiting() == []
        store.evidence.take_manifest(desk.manifest(endpoints={"https": ["https://desk.example"]}))
        buy(wallet, deal)
        number = store.outbox.waiting()[0].id
        store.outbox.send(number, lambda message: None)
    entry, = log.entries()
    assert entry == {**deal.names, "provider": desk.id, "record_keeper": bank.id, "set_aside": money(220),
                     "stored_at": at(), "addresses": {desk.id: {"https": ["https://desk.example"]},
                                                      bank.id: {"https": ["https://provider.example"]}}}
    with Store.create(tmp_path / "new", clock=clock, after_loss=True, flush_disk=False) as store:
        wallet = Wallet(store, me.id)
        for _ in range(2):
            found, = wallet.take_log(log.entries())
            assert (found.provider, found.record_keeper, amounts(found)) == (desk.id, bank.id, (0, 220, 0))
        assert set(wallet.partners_to_ask()) == {desk.id, bank.id} and sums(wallet) == (0, 220)
        assert wallet.address_of(desk.id) == {"https": ["https://desk.example"]} and wallet.address_of(me.id) == {}
        for party in (me, desk, bank):
            store.evidence.learn(party.evidence())
            store.evidence.confirm(party.id)
        store.evidence.take_manifest(desk.manifest(2, endpoints={"https": ["https://moved.example"]}))
        assert wallet.address_of(desk.id) == {"https": ["https://moved.example"]}
        assert amounts(apply(wallet, deal.operation("refused")).operation) == (0, 220, 0)
        assert amounts(apply(wallet, deal.operation("refused", by=bank)).operation) == (0, 0, 220)


def test_the_own_log_says_more_than_a_list(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, desk, missing, keeper=desk)
    entry = {**missing.names, "provider": desk.id, "record_keeper": bank.id, "set_aside": money(310),
             "stored_at": at()}
    operation, = lost.take_log([entry])
    assert operation.record_keeper == bank.id and amounts(operation) == (0, 310, 0)
    assert amounts(apply(lost, missing.operation("refused")).operation) == (0, 310, 0)
    assert amounts(apply(lost, missing.operation("refused", by=bank)).operation) == (0, 0, 310)


@pytest.mark.parametrize("order", ["other", "both", "primary-first", "restored"])
def test_lists_under_two_names_lead_back_to_one_purchase(lost, me, desk, bank, another_name, order):
    """Only the signed acceptance can show that two names on lists refer to the same purchase."""
    lost.store.evidence.take_manifest(bank.manifest())
    missing = Deal(me, desk, 300, most=320, number=2, keeper=bank)
    name = digest(missing.acceptance)
    other = another_name(missing.acceptance)
    alternate = row(missing, acceptance_digest=other, still=900)
    if order in ("primary-first", "restored"):
        ask(lost, me, bank, missing)
    if order == "restored":
        lost.take_papers(missing.quote, missing.acceptance)
    ask(lost, me, desk, alternate)
    if order == "both":
        ask(lost, me, bank, missing)
    if order == "other":
        assert lost.for_acceptance(name) is None
    back = lost.take_papers(missing.quote, missing.acceptance)
    assert not back.adopted and not back.earlier_acceptances
    assert lost.for_acceptance(name) == lost.for_acceptance(other) == back
    assert sums(lost) == (0, 520)
    done = apply(lost, *answered(missing, 300)).operation
    assert done.settled and amounts(done) == (300, 0, 20)
    ask(lost, me, desk, alternate, number=2)
    assert lost.take_papers(missing.quote, missing.acceptance) == done
    assert lost.for_acceptance(other) == done and sums(lost) == (300, 200)


def test_a_receipt_kept_under_the_list_name_survives_getting_the_papers(lost, me, desk, bank, another_name):
    lost.store.evidence.take_manifest(bank.manifest())
    missing = Deal(me, desk, 300, most=320, number=2, keeper=bank)
    other = another_name(missing.acceptance)
    ask(lost, me, bank, row(missing, acceptance_digest=other))
    paid = missing.receipt(300, acceptance_digest=other)
    before = apply(lost, paid)
    assert before.operation.adopted and not before.refused
    # A second attempt on the same operation key is not evidence for the first.
    retry = Deal(me, desk, 300, most=320, number=3, keeper=bank, key=missing.names["operation_key"])
    refused("BINDING_MISMATCH", lost.take_papers, retry.quote, retry.acceptance)
    assert lost.for_acceptance(other) == before.operation
    # Interrupt before commit. Either name must lead to the same signed receipt after retry.
    with pytest.raises(InterruptedError), lost.store.transaction():
        back = lost.take_papers(missing.quote, missing.acceptance)
        assert lost.replies(back) == [paid]
        raise InterruptedError
    with reopened(lost.store) as store:
        wallet = Wallet(store, me.id)
        assert wallet.for_acceptance(digest(missing.acceptance)) is None
        assert wallet.replies(wallet.for_acceptance(other)) == [paid]
        back = wallet.take_papers(missing.quote, missing.acceptance)
        assert back.settled and amounts(back) == (300, 0, 20)
        assert wallet.for_acceptance(other) == wallet.for_acceptance(digest(missing.acceptance)) == back
        again = apply(wallet, paid)
        assert not again.refused and again.operation == back
        assert wallet.replies(back) == [paid] and sums(wallet) == (300, 200)


def test_the_papers_of_a_lost_purchase_come_back(lost, me, desk, bank):
    """A lookup returns them. They show the rights, and the purchase counts by its own terms again (WIR-038)."""
    lost.store.evidence.take_manifest(bank.manifest())
    missing = Deal(me, desk, 300, most=320, number=2, keeper=bank, documents=[b"House rules"])
    found, = ask(lost, me, desk, row(missing, still=900)).purchases
    assert found.adopted and amounts(found) == (0, 900, 0) and lost.charge_ends(found) is None
    # The key that signed it was on the lost computer. It was good at that time.
    lost.store.evidence.learn(identity.Evidence((), (), (me.revoke(*me.delegations),)))
    refused("NOT_AUTHORIZED", checked, lost, missing.acceptance)
    for _ in range(2):
        back = lost.take_papers(missing.quote, missing.acceptance, files=[b"House rules"])
        assert not back.adopted and back.need is None and amounts(back) == (0, 320, 0), "The own limit of this purchase"
        assert (back.id, back.record_keeper, back.service_id) == (found.id, bank.id, "beams")
        assert sums(lost) == (0, 520)
    assert lost.papers(back) == {"request": None, "quote": missing.quote, "acceptance": missing.acceptance}
    assert lost.store.file(raw_digest(b"House rules")) == b"House rules"
    assert lost.charge_ends(back) == parse_time(at(360))
    # Now a receipt can be checked against the quote.
    assert [error.code for error in apply(lost, missing.receipt(301), missing.receipt(0, by=desk)).refused] == \
        ["BINDING_MISMATCH"] * 2
    done = apply(lost, *answered(missing, 300)).operation
    assert amounts(done) == (300, 0, 20) and done.settled
    assert lost.take_papers(missing.quote, missing.acceptance) == done
    ask(lost, me, desk, row(missing, still=900), number=2, revocations=[me.revoke(*me.delegations)])
    assert sums(lost) == (300, 200), "A later list does not change it"


def test_nobody_else_makes_up_papers(lost, me, desk, bank):
    """With a false quote, a partner could name itself as the record keeper and free the money."""
    for by in ("desk-worker", worker_with(lost.store, me, name="reader", purposes=["ask"])):
        false = Deal(me, desk, 300, number=2, by=by)
        ask(lost, me, desk, false)
        refused("SIGNATURE_INVALID", lost.take_papers, false.quote, false.acceptance)
    good, other = Deal(me, desk, 300, number=2), Deal(me, desk, 300, number=3)
    ask(lost, me, desk, good, number=2)
    refused("BINDING_MISMATCH", lost.take_papers, other.quote, good.acceptance)
    refused("BINDING_MISMATCH", lost.take_papers, other.quote, other.acceptance)
    refused("MALFORMED", lost.take_papers, {**good.quote, "x": 1}, good.acceptance)
    assert lost.for_acceptance(good.names["acceptance_digest"]).adopted
    assert not lost.take_papers(good.quote, good.acceptance).adopted


def test_papers_signed_with_an_older_key_come_back(lost, me, desk):
    """The list goes back for months. The evidence of the reply holds the delegation that has ended since then."""
    ended = me.delegate("long-ago", expires_at=at(300))
    by_worker = Deal(me, desk, 300, number=2, by="long-ago")
    by_identity = Deal(me, desk, 10, number=3, by="me-first")
    ask(lost, me, desk, by_worker, by_identity)
    lost.store.evidence.learn(identity.Evidence((me.replace_keys(),)))
    lost.store.clock.tick(days=200)
    refused("SIGNATURE_INVALID", lost.take_papers, by_worker.quote, by_worker.acceptance)
    evidence = identity.Evidence((), (ended,)).body()
    assert not lost.take_papers(by_worker.quote, by_worker.acceptance, evidence=evidence).adopted
    assert not lost.take_papers(by_identity.quote, by_identity.acceptance).adopted


def test_every_acceptance_of_an_operation_needs_its_papers(lost, me, desk, bank):
    first, second = Deal(me, desk, 300, number=2), Deal(me, desk, 350, number=3, key="operation-2")
    ask(lost, me, desk, first, second)
    assert lost.take_papers(first.quote, first.acceptance).adopted, "The other one can still take effect"
    assert sums(lost) == (0, 550)
    both = lost.take_papers(second.quote, second.acceptance)
    assert not both.adopted and amounts(both) == (0, 350, 0)
    assert amounts(apply(lost, first.operation("refused")).operation) == (0, 0, 350)
    third, fourth = (Deal(me, desk, 10, number=number, key="operation-4", keeper=keeper)
                     for number, keeper in ((4, None), (5, bank)))
    ask(lost, me, desk, third, fourth, number=2)
    assert not lost.take_papers(third.quote, third.acceptance).adopted
    apart = lost.take_papers(fourth.quote, fourth.acceptance)
    assert (apart.adopted, apart.provider, amounts(apart)) == (False, None, (0, 10, 0)), "It has another record keeper"


def test_a_promise_from_before_the_loss_is_set_aside_again(lost, me, desk, bank):
    """Its money is held already, so neither a limit nor the balance decides about it."""
    lost.fund(credit(230), name="cash", record_keeper=bank.id)
    for _ in range(2):
        assert lost.set_aside_again("pledge", credit(40), kind="pledge", record_keeper=bank.id).held == credit(40)
        lost.set_aside_again("debt", credit(70), kind="debt", from_balance=False)
    assert sums(lost) == (0, 240) and lost.available_at(bank.id, UNIT) == credit(190)
    assert lost.settle("pledge", held=credit(0), spent=credit(40)).spent == credit(40)


def test_without_a_loss_no_promise_goes_round_the_limits(wallet):
    with pytest.raises(StoreError, match="lost no records"):
        wallet.set_aside_again("pledge", credit(40), kind="pledge")


@pytest.mark.parametrize("name", ["paid", "order-does-not-matter", "two-first-receipts", "charge-beside-a-refusal",
                                  "correction-of-one-of-two-first-receipts", "correction-that-still-frees-less",
                                  "correction-lowers-the-charge", "correction-of-another-receipt"])
def test_contradicting_receipts_count_the_same_after_a_loss(tmp_path, name):
    """The quote is gone, and the published amounts are the same (WIR-041)."""
    case, = (case for case in GROUP["cases"] if case["id"] == name)
    named = GROUP["records"]
    quote, acceptance = named[case["quote"]], named[case["acceptance"]]
    with Store.create(tmp_path / "agent", clock=FakeClock(parse_time(at(days=1))), after_loss=True,
                      flush_disk=False) as store:
        wallet = Wallet(store, acceptance["caller"])
        wallet.take_log([{"operation_key": acceptance["operation_key"], "acceptance_digest": digest(acceptance),
                          "provider": quote["issuer"], "record_keeper": quote["record_keeper"],
                          "set_aside": acceptance["max_total"], "stored_at": at()}])
        wallet.apply(*(as_verified(store, named[item]) for item in case["evidence"]))
        operation = wallet.for_acceptance(digest(acceptance))
        assert [str(value) for value in amounts(operation)] == \
            [case["expect"][member] for member in ("spent", "held", "free")]
        assert wallet.problems() == []


def test_both_ways_to_count_receipts_agree(me, desk):
    """Chance builds trees of receipts, with gaps and contradictions. `exchange.set_aside` is the measure."""
    chance, deal = random.Random(7), Deal(me, desk, 9)
    several = 0
    for _ in range(150):
        made = []
        for number in range(chance.randint(1, 6)):
            before = chance.choice([None, *made])
            charged = chance.randint(int(before["charged"]["amount"]) if before else 0, 9)
            made.append({**deal.receipt(0), "revision": str(int(before["revision"]) + 1 if before else 1),
                         "previous": digest(before) if before else None, "charged": money(charged),
                         "still_chargeable": money(chance.randint(0, 9 - charged)), "number": number})
        held = chance.sample(made, chance.randint(1, len(made)))
        expected = exchange.set_aside(deal.quote, deal.acceptance, held)
        assert _count_replies(held, 9) == (expected.held, expected.spent)
        several += len({item["revision"] for item in held}) < len(held)
    assert several > 25


# Crashes. The other parties keep a list of everything they received, outside the agent.

class World:
    """The provider and the record keeper of one deal, and the network. They survive the agent."""

    def __init__(self, place, clock, deal, dying=None, late=False):
        self.place, self.clock, self.deal, self.dying, self.late = place, clock, deal, dying, late

    def received(self):
        path = self.place / "received"
        return [tuple(line.split(" ")) for line in path.read_text().splitlines()] if path.exists() else []

    def deliver(self, message):
        if self.dying:
            self.dying.step()
            self.check_before(message)
        with open(self.place / "received", "a", encoding="utf-8") as file:
            file.write(f"{message.operation} {message.recipient}\n")
        if self.dying:
            self.dying.step()
        return self.reply(message)

    def check_before(self, message):
        """At this moment the message leaves. Everything about it has to be durable."""
        deal = self.deal
        with Store.look(self.place / "agent", clock=self.clock) as seen:
            wallet = Wallet(seen, deal.me.id)
            operation = wallet.for_acceptance(digest(deal.acceptance))
            state = seen.row("SELECT number, digest FROM state")
            assert operation.held + operation.spent == credit(deal.price)
            assert seen.outbox.get(message.id).attempts >= 1
            assert wallet.papers(operation)["acceptance"] == deal.acceptance
        note = json.loads((self.place / "agent" / NOTE).read_text())
        assert (note["number"], note["digest"]) == tuple(state)
        entry, = FileOwnerLog(self.place / "owner.log").entries()
        assert entry["acceptance_digest"] == digest(deal.acceptance)

    def reply(self, message):
        deal, separate = self.deal, self.deal.keeper is not self.deal.desk
        kinds = [kind for kind, _ in self.received()]
        if message.operation == "submit":
            return [deal.receipt(0, still=deal.price)]
        if message.operation == "accept" and self.late:
            raise ConnectionError("No reply")
        if message.operation == "accept":
            first = deal.receipt(0, still=deal.price) if separate else None
            assert message.body["with"] == ([first] if separate else [])
            receipt = deal.receipt(deal.price, previous=first)
            return [deal.operation("ready", receipt=receipt), receipt, deal.answer]
        assert message.operation == "close" and "accept" in kinds
        return [deal.operation("refused")]


def live(store, world, deal, *, closes=False):
    """What an agent does after every start: decide if it has not yet, then send what waits."""
    wallet = Wallet(store, deal.me.id)
    operation = wallet.for_acceptance(digest(deal.acceptance)) or buy(wallet, deal)
    while waiting := store.outbox.waiting():
        for message in waiting:
            try:
                replies = store.outbox.send(message.id, world.deliver)
            except ConnectionError:
                record = deal.close()
                wallet.close(operation, checked(wallet, record), [(deal.desk.id, "close", body(record))])
                break
            apply(wallet, *replies, content=b"The north wall." if message.operation == "accept" else None)
            break
    return wallet


def crash_a_purchase(tmp_path, clock, deal, parties, *, late=False):
    prepared = tmp_path / "prepared"
    with Store.create(prepared / "agent", clock=clock, flush_disk=False) as store:
        for party in parties:
            store.evidence.learn(party.evidence())
            store.evidence.take_manifest(party.manifest())
        Wallet(store, deal.me.id).set_limit(credit(1000), credit(1000))

    def run(place, dying):
        kind = dying_store(dying)
        with kind.open(place / "agent", clock=clock, note=DyingNote(place / "agent" / NOTE, dying),
                       owner_log=DyingLog(place / "owner.log", dying), flush_disk=False) as store:
            live(store, World(place, clock, deal, dying, late), deal)

    seen = set()

    def check(place):
        world = World(place, clock, deal, late=late)
        sent = world.received()
        with Store.open(place / "agent", clock=clock, owner_log=FileOwnerLog(place / "owner.log"),
                        flush_disk=False) as store:
            wallet = Wallet(store, deal.me.id)
            assert store.restart == Restart() and store.problems() == []
            operation = wallet.for_acceptance(digest(deal.acceptance))
            spent, held = sums(wallet)
            seen.add((len(sent), spent, held))
            assert operation is not None or not sent, "It was sent and is not stored"
            if operation is None or late and operation.settled:
                assert (spent, held) == (0, 0)
            else:
                assert spent + held == deal.price, "Money was freed or counted twice"
            # The agent starts again and goes on.
            live(store, world, deal)
            assert sums(wallet) == ((0, 0) if late else (deal.price, 0))
            assert store.outbox.waiting() == [] and store.problems() == [] and store.faults() == []
            assert wallet.for_acceptance(digest(deal.acceptance)).settled
            assert wallet.available == credit(1000 if late else 1000 - deal.price)
            assert len(wallet.history()) == 1
    return crash_everywhere(prepared, tmp_path, run, check), seen


@needs_fork
def test_a_crash_at_any_step_of_a_purchase(tmp_path, clock, me, desk):
    steps, seen = crash_a_purchase(tmp_path, clock, Deal(me, desk), [me, desk])
    assert steps >= 13
    assert {(0, 0, 0), (0, 0, 200), (1, 0, 200), (1, 200, 0)} <= seen, "Every stage was reached"


@needs_fork
def test_a_crash_at_any_step_with_a_separate_record_keeper(tmp_path, clock, me, desk, bank):
    steps, seen = crash_a_purchase(tmp_path, clock, Deal(me, desk, keeper=bank), [me, desk, bank])
    assert steps >= 21
    assert {(0, 0, 200), (1, 0, 200), (2, 0, 200), (2, 200, 0)} <= seen


@needs_fork
def test_a_crash_at_any_step_of_a_close(tmp_path, clock, me, desk):
    steps, seen = crash_a_purchase(tmp_path, clock, Deal(me, desk), [me, desk], late=True)
    assert steps >= 21
    assert {(1, 0, 200), (2, 0, 200), (2, 0, 0)} <= seen


@needs_fork
def test_a_crash_during_the_recovery_keeps_purchases_closed(tmp_path, clock, me, desk):
    prepared = tmp_path / "prepared"
    first, missing = Deal(me, desk), Deal(me, desk, 300, number=2)
    with Store.create(prepared / "agent", clock=clock, flush_disk=False) as store:
        for party in (me, desk):
            store.evidence.learn(party.evidence())
        wallet = Wallet(store, me.id)
        wallet.set_limit(credit(1000), credit(1000))
        buy(wallet, first, need="1")
        store.copy_to(tmp_path / "copy.db")
        buy(wallet, missing, need="2")
        restore(store, tmp_path / "copy.db")
    asked = question(me, desk)
    answer = listing(desk, asked, first, missing)

    def recover(store):
        wallet = Wallet(store, me.id)
        wallet.take_list(asked, checked(wallet, answer))
        wallet.finish_recovery()

    def run(place, dying):
        with dying_store(dying).open(place / "agent", clock=clock, note=DyingNote(place / "agent" / NOTE, dying),
                                     flush_disk=False) as store:
            recover(store)

    def check(place):
        with Store.open(place / "agent", clock=clock, flush_disk=False) as store:
            wallet = Wallet(store, me.id)
            if store.restart.pending(BUYING):
                with pytest.raises(RecoverFirst):
                    buy(wallet, Deal(me, desk, number=3, by="me-first"), need="3")
                recover(store)
            assert sums(wallet) == (0, 500) and len(wallet.open_operations()) == 2 and store.losses == 1
            wallet.set_limit(credit(1000), credit(1000))
            with pytest.raises(StillOpen):
                buy(wallet, Deal(me, desk, number=3), need="2")
    assert crash_everywhere(prepared, tmp_path, run, check) >= 9


# What the owner is told

def test_a_charge_beside_a_refusal_is_told_after_a_loss(lost, me, desk):
    """WIR-041: keep both as evidence and tell the user. The wallet does it as long as it has the quote."""
    missing = Deal(me, desk, 300, number=2)
    ask(lost, me, desk, missing)
    apply(lost, missing.operation("refused"), missing.receipt(300))
    assert sums(lost) == (300, 200)
    assert [(fault.kind, fault.party) for fault in lost.store.faults()] == [("contradiction", desk.id)]


def test_a_charge_stays_open_while_the_provider_is_silent(wallet, me, desk, bank):
    """`open_operations`: "or was charged and has no final state". WIR-034: the provider owes the answer or the money."""
    deal = Deal(me, desk, keeper=bank)
    buy(wallet, deal)
    done = apply(wallet, deal.receipt(200)).operation
    assert done.state is None and wallet.open_operations() == [done]


def test_nothing_is_available_before_it_is_paid_in(store, me):
    """`Purse`: "what was not paid in cannot be set aside". `available_at` knows it and `available` does not."""
    purse = Purse(store, me.id, needs_funds=True)
    purse.set_limit(credit(500), credit(500))
    assert purse.available_at(None, UNIT) == credit(0)
    assert purse.available == credit(0)


# Papers in any order. Each of them counts once.

def booked(wallet, bank, *paid, receipt=None):
    """These payments arrive, and the record keeper has booked them."""
    for record in paid:
        wallet.take_payment(checked(wallet, record), checked(wallet, result(bank, record)),
                            receipt and checked(wallet, receipt))


def refund(desk, bank, me, amount, receipt, number=1):
    return payment(desk, bank, me, amount, number, **{"for": digest(receipt)})


def test_a_refund_that_comes_before_every_receipt_counts_once(wallet, me, desk, bank):
    """The returned amount is in the next receipt (TRD-042). The first one never came here."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    booked(wallet, bank, refund(desk, bank, me, 80, first))
    apply(wallet, deal.receipt(200, 80, previous=first))
    assert (sums(wallet), wallet.balance) == ((120, 0), credit(380))


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_a_refund_counts_the_same_in_every_order(wallet, me, desk, bank, order):
    """Two refunds and a debt that was paid back. Nobody can see from a payment what its `for` names."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    second = deal.receipt(200, 80, previous=first)
    last = deal.receipt(200, 120, previous=second)
    steps = [lambda: apply(wallet, last), lambda: booked(wallet, bank, refund(desk, bank, me, 80, first)),
             lambda: booked(wallet, bank, refund(desk, bank, me, 40, second, 2)),
             lambda: booked(wallet, bank, payment(desk, bank, me, 30, 3, **{"for": raw_digest(b"debt")}))]
    for step in order:
        steps[step]()
        sums(wallet)
    assert wallet.balance["test:credit"] <= credit(450), "The first revision is missing, and what is not sure is less"
    apply(wallet, first)
    assert (sums(wallet), wallet.balance) == ((80, 0), credit(450))


def test_a_debt_that_is_paid_back_is_new_money_beside_a_refund(wallet, me, desk, bank):
    """The payment of the refund never came here, and no revision is missing. So the other payment is no refund."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    first = deal.receipt(200)
    booked(wallet, bank, payment(desk, bank, me, 30, **{"for": raw_digest(b"debt")}))
    apply(wallet, first, deal.receipt(200, 80, previous=first))
    assert (sums(wallet), wallet.balance) == ((120, 0), credit(410))


def test_a_contradiction_that_comes_with_a_refund_is_kept(wallet, store, me, desk, bank):
    """Refuse the revision, keep both records as evidence and tell the user (WIR-036, WIR-041)."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    deal = Deal(me, desk, 200, keeper=bank)
    buy(wallet, deal)
    receipt = deal.receipt(200)
    apply(wallet, receipt)
    back, lower = refund(desk, bank, me, 80, receipt), deal.receipt(120, previous=receipt)
    for _ in range(2):
        refused("BINDING_MISMATCH", booked, wallet, bank, back, receipt=lower)
        assert [fault.party for fault in store.faults()] == [bank.id] and wallet.balance == credit(300)
    stranger = Deal(me, desk, number=2, keeper=bank).receipt(200)
    refused("BINDING_MISMATCH", booked, wallet, bank, payment(desk, bank, me, 7, 2), receipt=stranger)
    assert wallet.balance == credit(307), "The payment is booked, whatever came with it"


def test_the_result_of_a_payment_that_arrived_lasts(wallet, store, me, desk, bank):
    """A statement that has to last is recorded, and stays good after its signer has changed the keys (WIR-021)."""
    wallet.fund(credit(500), name="cash", record_keeper=bank.id)
    debt, given = payment(desk, bank, me, 80), an_allowance(me, bank)
    proof = result(bank, debt)
    booked(wallet, bank, debt), allow(wallet, bank, given)
    store.evidence.learn(identity.Evidence((), (), (desk.revoke(*desk.delegations), bank.revoke(*bank.delegations))))
    for record in (debt, proof):
        assert store.evidence.verdict(record, record["type"], max_age=timedelta(days=1)).result == "as-of"
    assert store.row("SELECT 1 FROM statements WHERE digest = ?", (digest(given),))


def test_a_payment_goes_to_the_balance_that_is_known(wallet, me, desk, bank):
    """The owner recorded one balance for all places. A second place with 0.80 in it would stop larger purchases."""
    wallet.fund(credit(500), name="everywhere")
    buy(wallet, Deal(me, desk, 100, keeper=bank))
    booked(wallet, bank, payment(desk, bank, me, 80))
    assert wallet.balance == credit(580) and wallet.available_at(bank.id, UNIT) == credit(480)
    buy(wallet, Deal(me, desk, 200, number=2, keeper=bank), need="2")


def test_a_payment_from_before_the_first_balance_is_not_added_later(wallet, me, desk, bank):
    """What the owner records contains it. The same payment again changes nothing."""
    wallet.add_partner(bank.id)
    booked(wallet, bank, payment(desk, bank, me, 80))
    wallet.fund(credit(580), name="cash", record_keeper=bank.id)
    booked(wallet, bank, payment(desk, bank, me, 80))
    assert wallet.balance == credit(580)


def test_a_receipt_that_was_signed_again_takes_the_place_of_the_old_one(wallet, store, me, desk, bank, tmp_path):
    """After a change of its keys the record keeper signs its latest receipt again, with the same digest (WIR-041)."""
    deal = Deal(me, desk, keeper=bank)
    buy(wallet, deal)
    receipt = deal.receipt(0, still=200)
    apply(wallet, receipt)
    fresh = bank.delegate("bank-fresh")
    changed = identity.Evidence((bank.first,), (fresh,), (bank.revoke(*bank.delegations),))
    store.evidence.learn(changed)
    again = sign(receipt, "bank-fresh")
    assert apply(wallet, again).refused == () and again in wallet.replies(wallet.operation("operation-1"))
    message, = store.outbox.waiting()
    with Store.create(tmp_path / "provider", clock=store.clock, flush_disk=False) as provider:
        provider.evidence.learn(changed)
        provider.evidence.verify(message.body["with"][0], "wwap.receipt", evidence=message.body["evidence"])
    other = sign({**receipt, "still_chargeable": money(199)}, "bank-fresh")
    assert isinstance(apply(wallet, other).refused[0], Contradiction)
    assert store.outbox.waiting() == [message], "The first one stays beside another one with the same revision"


def test_a_charge_that_has_to_come_back_stays_open(wallet, me, desk):
    """After `failed` the whole charge MUST be returned by a new receipt (WIR-034). Somebody has to ask for it."""
    deal = Deal(me, desk)
    buy(wallet, deal)
    receipt = deal.receipt(200)
    done = apply(wallet, deal.operation("failed", receipt=receipt), receipt).operation
    assert done.settled and amounts(done) == (200, 0, 0) and wallet.open_operations() == [done]
    apply(wallet, deal.receipt(200, 200, previous=receipt))
    assert wallet.open_operations() == []


def test_an_order_that_failed_in_part_is_finished(wallet, me, desk, bank):
    """The record keeper has decided what comes back of an order, so nobody owes the rest."""
    deal = Deal(me, desk, keeper=bank)
    deal.quote = sign({**{name: value for name, value in deal.quote.items() if name != "signatures"},
                       "extensions": {"order/1": {"order_digest": raw_digest(b"order")}},
                       "critical_extensions": ["order/1"]}, desk.worker)
    deal.acceptance = sign({**{name: value for name, value in deal.acceptance.items() if name != "signatures"},
                            "quote_digest": digest(deal.quote)}, me.worker)
    deal.names["acceptance_digest"] = digest(deal.acceptance)
    offer = wallet.store.evidence.verify(deal.quote, "wwap.quote", known_extensions=["order/1"])
    wallet.purchase(offer, checked(wallet, deal.acceptance), deal.send, need="beams")
    receipt = deal.receipt(120)
    done = apply(wallet, receipt, deal.operation("failed", receipt=receipt))
    assert done.refused == () and amounts(done.operation) == (120, 0, 80) and wallet.open_operations() == []


# Payments from an allowance in any order

def test_a_second_payment_with_one_sequence_is_refused_in_any_order(wallet, me, desk, bank):
    """Two payments with one sequence prove a fraud of the holder (TRD-027). Another device signed the first two."""
    given = an_allowance(me, bank)
    allow(wallet, bank, given)
    first = offline(given, desk, 150)
    second = offline(given, desk, 30, after=first)
    for paid in (second, first):  # The payee presented the second one first
        wallet.take_presented(checked(wallet, presented(bank, paid)), paid)
    refused("BINDING_MISMATCH", wallet.keep_offline, offline(given, desk, 10, after=first))
    third = offline(given, desk, 10, after=second)
    assert wallet.keep_offline(third).left == credit(310), "It follows the highest sequence"
    twice = offline(given, bank, 5, after=first)
    wallet.take_presented(checked(wallet, presented(bank, twice)), twice)
    with pytest.raises(Refused, match="used twice"):
        wallet.keep_offline(offline(given, desk, 1, after=third))


def test_a_payment_that_is_missing_stops_the_next_one(wallet, me, desk, bank):
    """TRD-025: when one could be lost, the software MUST NOT pay with this allowance again."""
    given = an_allowance(me, bank)
    allow(wallet, bank, given)
    first = offline(given, desk, 150)
    second = offline(given, desk, 30, after=first)
    wallet.take_presented(checked(wallet, presented(bank, second)), second)
    with pytest.raises(RecoverFirst, match="missing here"):
        wallet.keep_offline(offline(given, desk, 10, after=second))
    wallet.take_presented(checked(wallet, presented(bank, first)), first)
    wallet.keep_offline(offline(given, desk, 10, after=second))


def test_a_payment_that_was_kept_before_belongs_to_its_purchase(wallet, me, desk, bank):
    """The holder stores the payment before it hands it over, and it takes the place of the charge (TRD-026)."""
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, 200, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    wallet.take_presented(checked(wallet, presented(bank, paid)), paid)
    wallet.keep_offline(paid)
    refused("BINDING_MISMATCH", buy, wallet, deal)
    other = offline(given, desk, after=paid, pays=deal.names["acceptance_digest"], payment_id="offline-2")
    refused("BINDING_MISMATCH", buy_offline, wallet, deal, other)
    assert wallet.history() == []
    assert buy_offline(wallet, deal, paid).paid_offline == credit(200) and sums(wallet) == (0, 500)
    assert wallet.allowance(digest(given)).left == credit(300)
    refused("OPERATION_KEY_CONFLICT", buy, wallet, Deal(me, desk, 100, number=3, key="operation-1", keeper=bank))
    wallet.keep_offline(paid)
    assert wallet.allowance(digest(given)).left == credit(300) and buy_offline(wallet, deal, paid).held == credit(200)


def test_a_price_above_the_rest_of_the_ceiling_is_not_covered(wallet, me, desk, bank):
    given, deal = an_allowance(me, bank), Deal(me, desk, 300, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, 100, pays=deal.names["acceptance_digest"])
    wallet.keep_offline(paid), wallet.keep_offline(offline(given, desk, 250, after=paid, payment_id="offline-2"))
    refused("BINDING_MISMATCH", buy_offline, wallet, deal, paid)


def test_a_purchase_that_was_sent_is_not_paid_offline_too(wallet, me, desk, bank):
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    buy(wallet, deal)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    refused("BINDING_MISMATCH", wallet.keep_offline, paid)
    refused("BINDING_MISMATCH", buy_offline, wallet, deal, paid)
    assert sums(wallet) == (0, 700)
    # Another device paid all the same. The record keeper charges the ceiling and frees what it had set aside.
    wallet.take_presented(checked(wallet, presented(bank, paid)), paid)
    assert sums(wallet) == (0, 500) and wallet.operation("operation-1").paid_offline == credit(200)


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_a_charge_from_the_ceiling_counts_once(wallet, me, desk, bank, order):
    """The record keeper charges a presented payment at once and returns the receipt (TRD-026)."""
    wallet.fund(credit(600), name="cash", record_keeper=bank.id)
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    receipt = deal.receipt(200)
    corrected = deal.receipt(200, 80, previous=receipt)
    steps = [lambda: wallet.take_presented(checked(wallet, presented(bank, paid))), lambda: apply(wallet, receipt),
             lambda: booked(wallet, bank, refund(desk, bank, me, 80, receipt), receipt=corrected),
             lambda: wallet.take_presented(checked(wallet, presented(bank, paid, 230, 200)))]
    for step in order:
        steps[step]()
        sums(wallet)
    assert (sums(wallet), wallet.balance) == ((150, 0), credit(450))
    assert amounts(wallet.operation("operation-1")) == (120, 0, 80)


def test_the_ceiling_shows_what_was_charged_before_the_settlement(wallet, me, desk, bank):
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    apply(wallet, deal.receipt(200))
    assert sums(wallet) == (200, 300)


def test_a_payment_that_came_too_late_leaves_the_purchase_open(wallet, me, desk, bank):
    """After the settlement nothing is left of the ceiling, and the provider can still charge the acceptance."""
    given, deal = an_allowance(me, bank, payee=desk), Deal(me, desk, keeper=bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    operation = buy_offline(wallet, deal, paid)
    late = wallet.take_presented(checked(wallet, presented(bank, paid, presented_at=at(days=4))))
    assert not late.ended and wallet.operation("operation-1") == operation and sums(wallet) == (0, 500)
    wallet.take_presented(checked(wallet, presented(bank, paid, 0, 0, presented_at=at(days=4))))
    assert sums(wallet) == (0, 200)
    apply(wallet, deal.operation("refused", by=bank))
    assert sums(wallet) == (0, 0)


@pytest.mark.parametrize("totals", [(180, 150), (150, 180)])
def test_two_settlements_of_one_payment_cost_the_larger_one(wallet, store, me, desk, bank, totals):
    given = an_allowance(me, bank)
    allow(wallet, bank, given)
    paid = offline(given, desk, 150)
    for total in totals:
        wallet.take_presented(checked(wallet, presented(bank, paid, total, 150)), paid)
    assert sums(wallet) == (180, 0) and [fault.party for fault in store.faults()] == [bank.id]


# A key that accepts what another key's allowance pays (WIR-022)

def test_a_purchase_from_an_allowance_counts_for_its_key(wallet, store, me, desk, bank):
    """The acceptance alone lets the provider charge, so it counts for the key that signed it."""
    by, given = worker_with(store, me, limit(200, 300)), an_allowance(me, bank, payee=desk)
    allow(wallet, bank, given)
    first, second = (Deal(me, desk, 200, number=number, keeper=bank, by=by) for number in (1, 2))
    paid = offline(given, desk, pays=first.names["acceptance_digest"])
    buy_offline(wallet, first, paid, need="1")
    assert sums(wallet) == (0, 500), "For the limits of the owner and for the balance it counts once"
    refused("NOT_AUTHORIZED", buy_offline, wallet, second,
            offline(given, desk, pays=second.names["acceptance_digest"], after=paid), need="2")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 101, number=3, by=by), need="3")
    wallet.take_presented(checked(wallet, presented(bank, paid)))
    apply(wallet, first.receipt(200))
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 101, number=4, by=by), need="4")
    buy(wallet, Deal(me, desk, 100, number=5, by=by), need="5")


def test_a_key_stays_below_its_total_at_two_record_keepers(wallet, store, me, desk, bank):
    """Each record keeper sees only its own part. Neither payment is presented, and each charges one purchase."""
    store.evidence.take_manifest(desk.manifest())
    by = worker_with(store, me, limit(200, 300))
    for number, (seller, keeper) in enumerate(((desk, bank), (bank, desk)), 1):
        given, deal = an_allowance(me, keeper, payee=seller), Deal(me, seller, number=number, keeper=keeper, by=by)
        allow(wallet, keeper, given)
        paid = offline(given, seller, pays=deal.names["acceptance_digest"])
        if number == 2:
            refused("NOT_AUTHORIZED", buy_offline, wallet, deal, paid, need="2")
        else:
            buy_offline(wallet, deal, paid, need="1")
            apply(wallet, deal.receipt(200))
    assert sums(wallet) == (200, 1000)


def test_a_key_that_gave_the_allowance_counts_it_once(wallet, store, me, desk, bank):
    """Also when the payment is never presented and the provider charges, the key ends at its total and not above."""
    by = worker_with(store, me, limit(500, 700))
    given, deal = an_allowance(me, bank, payee=desk, by=by), Deal(me, desk, keeper=bank, by=by)
    allow(wallet, bank, given)
    paid = offline(given, desk, pays=deal.names["acceptance_digest"])
    buy_offline(wallet, deal, paid)
    other = Deal(me, desk, number=2, by=by)
    buy(wallet, other, need="2")
    apply(wallet, *answered(other)), apply(wallet, deal.receipt(200))
    wallet.take_presented(checked(wallet, presented(bank, paid, 0, 0)))
    assert sums(wallet) == (400, 0)
    buy(wallet, Deal(me, desk, 300, number=3, by=by), need="3")
    refused("NOT_AUTHORIZED", buy, wallet, Deal(me, desk, 1, number=4, by=by), need="4")


# After a loss, whoever answers first

def entry(deal, amount=None):
    """What the log of the owner says about this purchase."""
    return {**deal.names, "provider": deal.desk.id, "record_keeper": deal.keeper.id,
            "set_aside": money(deal.price if amount is None else amount), "stored_at": at()}


def test_the_own_records_correct_a_false_provider(lost, me, desk, bank):
    """A list named another provider before. The true receipt counts, and the amount is not held for ever."""
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, bank, row(missing, provider=bank.id))
    operation, = lost.take_log([entry(missing)])
    assert (operation.provider, operation.record_keeper) == (desk.id, bank.id)
    assert amounts(apply(lost, missing.receipt(300)).operation) == (300, 0, 0)
    other = Deal(me, desk, 100, number=3, keeper=bank)
    ask(lost, me, bank, row(other, provider=bank.id), number=2)
    back = lost.take_papers(other.quote, other.acceptance)
    assert (back.adopted, back.provider, amounts(back)) == (False, desk.id, (0, 100, 0))


def test_a_receipt_counts_whatever_a_list_says_about_the_provider(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, bank, row(missing, provider=bank.id))
    done = apply(lost, missing.receipt(300))
    assert done.refused == () and amounts(done.operation) == (300, 0, 0) and done.operation.provider == desk.id


@pytest.mark.parametrize("first", ["desk", "bank"])
def test_lists_that_name_two_providers_leave_it_open(lost, me, desk, bank, first):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    said = {"desk": (desk, row(missing)), "bank": (bank, row(missing, provider=bank.id))}
    for name in sorted(said, reverse=first == "desk"):
        ask(lost, me, *said[name])
    operation = lost.for_acceptance(missing.names["acceptance_digest"])
    assert operation.provider is None and amounts(operation) == (0, 300, 0)
    assert amounts(lost.take_papers(missing.quote, missing.acceptance)) == (0, 300, 0)


@pytest.mark.parametrize("listed_first", [True, False])
@pytest.mark.parametrize("papers", [True, False])
def test_a_second_acceptance_under_a_false_name_joins_its_operation(lost, me, desk, bank, listed_first, papers):
    """One key at one provider is one operation, so the largest amount counts once (WIR-041)."""
    second = Deal(me, desk, 250, number=2, key="operation-1")
    if listed_first:
        apart, = ask(lost, me, desk, row(second, provider=bank.id)).purchases
        assert sums(lost) == (0, 450) and apart.provider == bank.id
    if papers and listed_first:
        operation = lost.take_papers(second.quote, second.acceptance)
    else:
        operation, = lost.take_log([entry(second)])
    assert amounts(operation) == (0, 250, 0) and sums(lost) == (0, 250) and len(lost.history()) == 1
    assert operation.earlier_acceptances == (digest(Deal(me, desk).acceptance),)
    if listed_first:
        assert lost.name_need(apart, "x").id == operation.id and lost.write_off(apart).spent == credit(250)
    assert amounts(apply(lost, *answered(second, 250)).operation) == (250, 0, 0)


def test_papers_end_the_doubt_about_a_purchase_that_stands_apart(lost, me, desk, bank):
    """`max_total` is set aside, and a list does not change it. The known purchase has this key at another keeper."""
    apart = Deal(me, desk, 300, most=320, number=7, key="operation-1", keeper=bank)
    found, = ask(lost, me, bank, row(apart, still=900)).purchases
    assert found.provider is None and amounts(found) == (0, 900, 0)
    back = lost.take_papers(apart.quote, apart.acceptance)
    assert (back.adopted, back.provider, amounts(back)) == (False, None, (0, 320, 0)) and sums(lost) == (0, 520)
    assert amounts(apply(lost, apart.receipt(300)).operation) == (300, 0, 20)


def test_a_false_list_does_not_take_the_name_of_an_own_purchase(lost, me, desk, bank):
    false, true = (Deal(me, desk, 300, number=number, key="operation-9", keeper=keeper)
                   for number, keeper in ((2, bank), (3, None)))
    ask(lost, me, bank, false)
    operation, = lost.take_log([entry(true)])
    assert operation.provider == desk.id and amounts(operation) == (0, 300, 0)


@pytest.mark.parametrize("charged_first", [True, False])
def test_a_purchase_never_counts_more_than_its_limit(lost, me, desk, bank, charged_first):
    """Two parties say that they keep the record, and one of them charged. `max_total` counts once (WIR-041)."""
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    said = [lambda: ask(lost, me, desk, missing, keeper=desk), lambda: ask(lost, me, bank, missing),
            lambda: apply(lost, missing.receipt(300))]
    for step in (1, 2, 0) if charged_first else (0, 1, 2):
        said[step]()
    operation = lost.for_acceptance(missing.names["acceptance_digest"])
    assert amounts(operation) == (300, 0, 0) and not operation.settled, "The other one could still charge it"
    assert apply(lost, missing.receipt(0, by=desk)).operation.settled and sums(lost) == (300, 200)


def test_the_own_log_ends_what_a_false_list_added(lost, me, desk, bank):
    """The bank was never the record keeper, so its receipt counts neither for the charge nor for the limit."""
    missing = Deal(me, desk, 300, number=2)
    ask(lost, me, bank, missing, keeper=bank, still=900)
    assert amounts(apply(lost, missing.receipt(200, by=bank)).operation) == (200, 0, 700)
    operation, = lost.take_log([entry(missing)])
    assert (operation.record_keeper, amounts(operation), sums(lost)) == (desk.id, (0, 300, 0), (0, 500))
    ask(lost, me, bank, missing, keeper=bank, still=900, number=2)
    assert sums(lost) == (0, 500), "The own log says more than any list"


@pytest.mark.parametrize("log_first", [True, False])
def test_two_record_keepers_never_share_an_operation(lost, me, desk, bank, log_first):
    """Only acceptances with the same record keeper count once (WIR-041). Each of these two could still charge."""
    false, true = Deal(me, desk, 300, number=2, keeper=bank), Deal(me, desk, 250, number=3, key="operation-2")
    steps = [lambda: ask(lost, me, bank, false), lambda: lost.take_log([entry(true)])]
    for step in reversed(steps) if log_first else steps:
        step()
    assert sums(lost) == (0, 750)
    names = [lost.for_acceptance(deal.names["acceptance_digest"]).provider for deal in (false, true)]
    assert names == [None, desk.id]


@pytest.mark.parametrize("order", list(permutations(range(3))))
def test_a_false_list_does_not_hide_a_purchase_behind_another(lost, me, desk, bank, order):
    """The desk says that the purchase at the bank is an acceptance of its own operation. Both can be charged."""
    missing = Deal(me, bank, 300, number=2, key="operation-1")
    said = [lambda: ask(lost, me, desk, row(missing, provider=desk.id, record_keeper=desk.id)),
            lambda: ask(lost, me, bank, missing), lambda: lost.take_log([entry(missing)])]
    for step in order:
        said[step]()
    known, back = (lost.for_acceptance(deal.names["acceptance_digest"]) for deal in (Deal(me, desk), missing))
    assert (known.provider, known.adopted, amounts(known)) == (desk.id, False, (0, 200, 0))
    assert (back.provider, back.record_keeper, amounts(back)) == (bank.id, bank.id, (0, 300, 0))
    assert amounts(apply(lost, missing.receipt(300)).operation) == (300, 0, 0) and sums(lost) == (300, 200)
    assert lost.problems() == []


@pytest.mark.parametrize("honest_first", [True, False])
def test_what_two_lists_deny_each_other_counts_alone(lost, me, desk, bank, honest_first):
    missing = Deal(me, bank, 300, number=2, key="operation-1")
    lists = [(bank, row(missing)), (desk, row(missing, provider=desk.id, record_keeper=desk.id))]
    for party, listed in lists if honest_first else reversed(lists):
        ask(lost, me, party, listed)
    assert sums(lost) == (0, 500) and lost.for_acceptance(missing.names["acceptance_digest"]).provider is None
    refused("OPERATION_KEY_CONFLICT", lambda: (lost.finish_recovery(), buy(
        lost, Deal(me, bank, 300, number=9, key="operation-1"), approved=credit(300))))


@pytest.mark.parametrize("order", list(permutations(range(4))))
def test_the_own_log_ends_a_doubt_that_a_false_list_made(lost, me, desk, bank, order):
    """Two acceptances of one operation count once, also when a list has named another record keeper in between."""
    first, second = (Deal(me, desk, price, number=number, keeper=bank, key="operation-7")
                     for number, price in ((2, 100), (3, 300)))
    said = [lambda: ask(lost, me, bank, first), lambda: ask(lost, me, bank, second, number=2),
            lambda: ask(lost, me, desk, second, keeper=desk, still=900), lambda: lost.take_log([entry(second)])]
    for step in order:
        said[step]()
    one, two = (lost.for_acceptance(deal.names["acceptance_digest"]) for deal in (first, second))
    assert one == two and (one.provider, one.record_keeper, amounts(one)) == (desk.id, bank.id, (0, 300, 0))
    assert sums(lost) == (0, 500) and lost.problems() == []


@pytest.mark.parametrize("desk_first", [True, False])
def test_a_purchase_is_open_while_one_of_two_lists_says_so(lost, me, desk, bank, desk_first):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    lists = [(desk, row(missing, still=0)), (bank, row(missing, provider=bank.id, state="ready", still=0))]
    for party, listed in lists if desk_first else reversed(lists):
        ask(lost, me, party, listed)
    back = lost.for_acceptance(missing.names["acceptance_digest"])
    assert (back.provider, back.state, back.settled, amounts(back)) == (None, "accepted", False, (0, 0, 0))
    assert apply(lost, missing.receipt(0, still=0)).operation.settled


def test_the_own_papers_say_who_has_to_be_asked_too(lost, me, desk, bank):
    """The desk hides that the bank keeps the payment record. The agent buys nothing before the bank was asked."""
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, desk, missing, keeper=desk)
    assert lost.partners_to_ask() == []
    lost.take_papers(missing.quote, missing.acceptance)
    assert lost.partners_to_ask() == [bank.id]
    with pytest.raises(RecoverFirst):
        lost.finish_recovery()
    ask(lost, me, bank, missing)
    lost.finish_recovery()


def test_a_receipt_says_who_has_to_be_asked_too(lost, me, desk, bank):
    missing = Deal(me, bank, 300, number=2, keeper=desk)
    ask(lost, me, desk, row(missing, provider=desk.id))
    assert lost.partners_to_ask() == []
    apply(lost, missing.receipt(300))
    assert lost.partners_to_ask() == [bank.id]


def test_the_lists_that_an_earlier_version_stored_still_count(lost, me, desk, bank):
    """It wrote the name of the record keeper only, and nothing when that was the issuer."""
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, desk, missing)
    ask(lost, me, bank, missing)
    with lost.store.within() as tx:
        tx.execute("UPDATE listed SET record_keeper = CASE issuer WHEN ? THEN '' ELSE ? END", (bank.id, bank.id))
    back = lost.take_log([entry(missing)])[0]
    assert (back.provider, back.operation_key, back.record_keeper) == (desk.id, "operation-2", bank.id)
    ask(lost, me, bank, missing, number=2)
    done = apply(lost, missing.receipt(200, still=0))
    assert done.refused == () and amounts(done.operation) == (200, 0, 100) and lost.problems() == []


def test_a_false_key_in_a_list_does_not_bar_the_receipt(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    for party in (bank, desk):
        ask(lost, me, party, row(missing, operation_key="operation-9"))
    done = apply(lost, missing.receipt(200, still=100))
    assert done.refused == () and done.operation.operation_key == "operation-2" and sums(lost) == (200, 300)
    other = Deal(me, desk, 50, number=3)
    ask(lost, me, desk, row(other, operation_key="operation-1"), number=2)
    back = lost.take_papers(other.quote, other.acceptance)
    assert (back.operation_key, back.adopted, sums(lost)) == ("operation-3", False, (200, 350))


@pytest.mark.parametrize("true_first", [True, False])
def test_a_party_that_names_two_record_keepers_frees_nothing(lost, me, desk, bank, true_first):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    for number, options in enumerate(({}, {"keeper": desk, "still": 0}) if true_first else
                                     ({"keeper": desk, "still": 0}, {}), 1):
        ask(lost, me, desk, missing, number=number, **options)
    operation = apply(lost, missing.receipt(0, by=desk)).operation
    assert (operation.record_keeper, operation.settled, sums(lost)) == (None, False, (0, 500))
    assert amounts(apply(lost, missing.receipt(300)).operation) == (300, 0, 0)


def test_a_list_by_somebody_else_is_refused(lost, me, desk, bank):
    """The issuer of the list is the provider or the record keeper of each row (WIR-055)."""
    refused("BINDING_MISMATCH", ask, lost, me, bank, Deal(me, desk, 300, number=2))
    assert sums(lost) == (0, 200) and lost.partners_to_ask() == [desk.id]


def test_a_list_in_another_unit_does_not_stop_the_own_log(lost, me, desk, bank):
    missing = Deal(me, desk, 300, number=2, keeper=bank)
    ask(lost, me, bank, row(missing, still_chargeable=records.money("test:other", 2, 5)))
    operation, = lost.take_log([entry(missing)])
    assert (operation.provider, amounts(operation), sums(lost)) == (desk.id, (0, 300, 0), (0, 500))
    assert lost.problems() == [] and len(lost.history()) == 2


def test_the_documents_come_back_with_the_second_reply(lost, me, desk, bank):
    """The caller keeps the documents (WIR-030). The bank has none of them, and the desk has all."""
    missing = Deal(me, desk, 300, number=2, keeper=bank, documents=[b"House rules"])
    ask(lost, me, desk, missing)
    lost.take_papers(missing.quote, missing.acceptance)
    lost.take_papers(missing.quote, missing.acceptance, files=[b"House rules", b"Something else"])
    assert lost.store.file(raw_digest(b"House rules")) == b"House rules"
    assert lost.store.file(raw_digest(b"Something else")) is None


@pytest.mark.parametrize("state", ["accepted", "ready"])
def test_a_key_that_a_signed_list_has_decided_takes_no_other_acceptance(lost, me, desk, state):
    """A row of the list is the signed word that this key was decided (WIR-033)."""
    paid = Deal(me, desk, 300, number=2)
    ask(lost, me, desk, row(paid, state=state), row(Deal(me, desk), state=state))
    lost.finish_recovery()
    assert not lost.take_papers(paid.quote, paid.acceptance).adopted and sums(lost) == (0, 500)
    for number, operation_key in ((4, "operation-2"), (5, "operation-1")):
        refused("OPERATION_KEY_CONFLICT", buy, lost, Deal(me, desk, 350, number=number, key=operation_key),
                approved=credit(350))
