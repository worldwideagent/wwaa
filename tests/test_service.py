"""Selling: one decision for each acceptance, the answer before the charge, and a separate record keeper.

Everything runs on a `LocalNetwork` with a fake clock and quick signatures. A `Buyer` sends the
records one by one, so that a test can lose, repeat or change each of them.
"""
import asyncio
import itertools
import shutil
import threading
from datetime import timedelta
from hashlib import shake_256

import pytest
from test_store import Party, key, limit, quick_signatures, sign  # noqa: F401

from wwaa import service as service_module
from wwaa.errors import NoReply, WWAPError
from wwaa.net.local import Crashed, LocalNetwork
from wwaa.rails import (Accounts, Charged, ChargeRefused, Clearing, OutsideRail, Prepaid, TestCredit,
                        reversible_until)
from wwaa.service import Context, CouldNotComplete, RecordKeeper, Service, Source
from wwaa.standard import data, encoding, exchange, records, suites
from wwaa.standard.encoding import b64, digest, format_time, parse_time, raw_digest, unb64
from wwaa.standard.errors import Refused
from wwaa.store import DATABASE, SELLING, Store, StoreError
from wwaa.testing import FakeClock, crash_at
from wwaa.wallet import Money

QUESTION = "Which wall can carry the beam?"
TERMS = "Test units without value. They come from the test itself."


def credit(text):
    return Money(text, "test:credit")


def soon(net, seconds=0, **parts):
    return format_time(net.clock.now() + timedelta(seconds=seconds, **parts))


class Keys:
    """The `Signer` of a `Party`. `worker_of` names other keys for some purposes."""

    def __init__(self, party):
        self.party, self.worker_of, self.signed = party, {}, []

    @property
    def identity(self):
        return self.party.id

    def evidence(self):
        return self.party.evidence()

    def sign(self, record, purpose, beside=()):
        assert purpose == data.registry("record-types")[record["type"]]["purpose"], record["type"]
        self.signed.append(record["type"])
        return sign(record, self.worker_of.get(purpose, self.party.worker))


class Buyer:
    """Somebody who asks, accepts and looks up, one message at a time."""

    def __init__(self, net, name="buyer", **options):
        self.net, self.name = net, name
        self.party = Party(name, **{"limits": [limit(5_000, 20_000)], **options})
        self.id = self.party.id
        self.transport = net.transport(name)
        self.numbers = itertools.count(1)
        self.by = None

    def sign(self, kind, **members):
        return self.party.sign(kind, by=self.by, **members)

    def evidence(self, *others):
        found = [self.party.evidence(), *(other.evidence() for other in others)]
        return {"identity_records": [item for one in found for item in one.identity_records],
                "delegations": [item for one in found for item in one.delegations],
                "revocations": [item for one in found for item in one.revocations]}

    def send(self, to, operation, body):
        return self.transport.send(self.net.locator(to), operation, body)

    def request(self, to, service="check", text=QUESTION, **members):
        raw = text if isinstance(text, bytes) else text.encode()
        kind = members.pop("media_type", "text/plain; charset=utf-8")
        record = self.sign("wwap.request", **{
            "request_id": f"request-{self.name}-{next(self.numbers)}", "caller": self.id, "audience": to.identity,
            "service_id": service, "input": {"media_type": kind, "size": str(len(raw)), "digest": raw_digest(raw)},
            "usage": ["read"], "required_profiles": [], "optional_profiles": [], "payment": [],
            "issued_at": soon(self.net), "expires_at": soon(self.net, 600), **members})
        return {"record": record, "with": [], "input": b64(raw), "evidence": self.evidence()}

    def quote(self, to, service="check", text=QUESTION, **members):
        return self.send(to, "quote", self.request(to, service, text, **members))["record"]

    def accept(self, quote, **members):
        """The signed acceptance, which is not sent yet."""
        return self.sign("wwap.acceptance", **{
            "operation_key": f"key-{self.name}-{next(self.numbers)}-{digest(quote)[-12:]}", "caller": self.id,
            "audience": quote["issuer"], "quote_digest": digest(quote), "max_total": quote["price"],
            "issued_at": soon(self.net), "expires_at": min(soon(self.net, 300), quote["expires_at"]), **members})

    def hand_in(self, to, acceptance, *beside, evidence=None):
        return self.send(to, "accept", {"record": acceptance, "with": list(beside),
                                        "evidence": evidence or self.evidence()})

    def question(self, to, acceptance, kind="wwap.lookup", **members):
        return self.sign(kind, **{
            "caller": self.id, "audience": to.identity, "operation_key": acceptance["operation_key"],
            "acceptance_digest": digest(acceptance), "nonce": encoding.new_identifier(), "issued_at": soon(self.net),
            **members})

    def lookup(self, to, acceptance, **members):
        return self.send(to, "lookup", {"record": self.question(to, acceptance, **members),
                                        "evidence": self.evidence()})

    def close(self, to, acceptance, *beside, audience=None):
        record = self.question(audience or to, acceptance, "wwap.close")
        return self.send(to, "close", {"record": record, "with": list(beside), "evidence": self.evidence()})

    def submit(self, to, record, *beside, evidence=None):
        return self.send(to, "submit", {"record": record, "with": list(beside), "objects": [],
                                        "evidence": evidence or self.evidence()})["records"]

    def buy(self, to, service="check", text=QUESTION, **members):
        """Everything at once at a provider that keeps the payment record itself."""
        quote = self.quote(to, service, text, **members)
        acceptance = self.accept(quote)
        return quote, acceptance, self.hand_in(to, acceptance)


class Place:
    """One party with a store that can be opened again, on the network."""

    def __init__(self, net, folder, name, make):
        self.net, self.name, self.folder, self.make = net, name, folder / name, make
        self.party = Party(name, limits=[limit(5_000, 20_000)])
        self.keys = Keys(self.party)
        self.store = Store.create(self.folder, clock=net.clock_of(name), flush_disk=False)
        self.start()

    def start(self, **details):
        self.desk = self.make(name=self.name, store=self.store, signer=self.keys,
                              endpoints={"https": [self.net.locator(self.name)]},
                              transport=self.net.transport(self.name), **details)
        self.net.attach(self.name, self.desk)
        return self.desk

    def restart(self, **details):
        self.store.close()
        self.store = Store.open(self.folder, clock=self.net.clock_of(self.name), flush_disk=False)
        return self.start(**details)

    def crash_everywhere(self, act, check, *beside):
        """End this process at every step of `act`, each time from the same beginning. Returns how many there are.

        `beside` are other places that begin again each time as well.
        """
        places = [(place, place.folder) for place in (self, *beside)]
        for place, _ in places:
            place.store.close()
        for point in itertools.count():
            for place, prepared in places:
                place.folder = prepared.with_name(f"{prepared.name}-{point}")
                shutil.copytree(prepared, place.folder)
                place.restart()
            with crash_at(self.store, point) as crash:
                try:
                    act()
                except NoReply:
                    pass
            self.restart()
            check(point)
            for place, _ in places:
                place.store.close()
            if not crash.reached:
                return point


@pytest.fixture
def net():
    with LocalNetwork(clock=FakeClock("2026-12-22T10:00:00Z")) as made:
        yield made


@pytest.fixture
def buyer(net):
    return Buyer(net)


@pytest.fixture
def seller(net, tmp_path):
    """Makes a provider: `seller(set_up)` calls `set_up(desk)` at each start."""
    places = []

    def make(set_up, name="desk", **options):
        def start(**details):
            desk = Service(**details, **options)
            set_up(desk)
            return desk
        places.append(Place(net, tmp_path, name, start))
        return places[-1]
    yield make
    for place in places:
        place.desk.close()
        place.store.close()


def checks(price="2.00", calls=None, **options):
    """A service that answers one question about a wall."""
    def set_up(desk):
        @desk.service("check", price=credit(price) if price else None, **options)
        def check(question: str, ctx: Context) -> str:
            """Say which wall is named."""
            if calls is not None:
                calls.append(ctx.attempt)
            return f"The north wall. ({question})"
    return set_up


def amounts(receipt):
    return tuple(int(receipt[name]["amount"]) for name in ("charged", "returned", "still_chargeable"))


def refused(code, run, *arguments, **options):
    with pytest.raises(Refused) as caught:
        run(*arguments, **options)
    assert caught.value.code == code, str(caught.value)
    return caught.value


# One purchase

def test_a_purchase_from_the_request_to_the_receipt(seller, buyer):
    place = seller(checks())
    quote, acceptance, reply = buyer.buy(place.desk)
    records.check(quote, "wwap.quote")
    assert quote["terms"]["payees"] == [{"identity": place.party.id, "role": "provider", "amount": "200"}]
    assert (quote["rail"], quote["record_keeper"]) == ("test-credit", place.party.id)
    assert reply["operation"]["state"] == "ready"
    assert unb64(reply["content"]) == f"The north wall. ({QUESTION})".encode()
    for record in (reply["operation"], reply["answer"], reply["receipt"]):
        exchange.check_reply(quote, acceptance, record, at=place.net.clock.now(), content=unb64(reply["content"]))
    assert amounts(reply["receipt"]) == (200, 0, 0)
    assert reply["receipt"]["answer_digest"] == digest(reply["answer"]) == reply["operation"]["answer_digest"]
    assert reply["operation"]["receipt_digest"] == digest(reply["receipt"])
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.00")
    assert place.desk.accounts.balance(place.party.id, "test:credit").free == credit("2.00")
    [sale] = place.desk.sales()
    assert (sale.state, sale.charged, sale.returned) == ("ready", credit("2.00"), credit("0"))
    assert sale.reversible_until is None
    assert place.desk.problems() == []


def test_the_same_acceptance_again_costs_nothing_and_shows_no_answer(seller, buyer):
    calls = []
    place = seller(checks(calls=calls))
    _, acceptance, first = buyer.buy(place.desk)
    again = buyer.hand_in(place.desk, acceptance)
    # Anybody can hold a copy of an acceptance, so only a lookup gets the answer a second time.
    assert (again["answer"], again["content"]) == (None, None)
    assert again["operation"] == first["operation"] and again["receipt"] == first["receipt"]
    found = buyer.lookup(place.desk, acceptance)
    assert (found["answer"], found["content"]) == (first["answer"], first["content"])
    assert calls == [1] and place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.00")
    refused("MALFORMED", place.desk.handle, "lookup", {"record": found["answer"]})


def test_a_lost_reply_is_found_again(seller, buyer, net):
    calls = []
    place = seller(checks(calls=calls))
    quote = buyer.quote(place.desk)
    acceptance = buyer.accept(quote)
    net.drop_reply(to="desk", operation="accept")
    with pytest.raises(NoReply):
        buyer.hand_in(place.desk, acceptance)
    found = buyer.lookup(place.desk, acceptance)
    assert found["operation"]["state"] == "ready" and amounts(found["receipt"]) == (200, 0, 0) and calls == [1]
    assert [item["type"] for item in found["with"]] == ["wwap.quote", "wwap.acceptance"]
    assert found["with"] == [quote, acceptance]


def test_the_same_request_gets_the_same_quote(seller, buyer, net):
    place = seller(checks(stock=1, quote_seconds=60))
    body = buyer.request(place.desk)
    first = buyer.send(place.desk, "quote", body)
    net.advance(5)
    assert buyer.send(place.desk, "quote", body) == first
    net.advance(60)
    # Another quote for the same request could be accepted beside the first one.
    refused("NOT_CURRENT", buyer.send, place.desk, "quote", body)


def finished(place, buyer, acceptance):
    """What the buyer finds out in the end. An acceptance that never arrived is sent again."""
    for _ in range(3):
        try:
            found = buyer.lookup(place.desk, acceptance)
        except Refused as error:
            assert error.code == "OPERATION_NOT_FOUND"
            found = buyer.hand_in(place.desk, acceptance)
        if found["operation"]["state"] in ("ready", "failed"):
            return found
        place.net.advance(15)
    raise AssertionError("The operation does not end")


def test_a_crash_at_any_step_loses_nothing_and_charges_once(seller, buyer):
    calls = []
    place = seller(checks(calls=calls, quote_seconds=3_600))
    acceptance = buyer.accept(buyer.quote(place.desk), expires_at=soon(place.net, 3_600))

    def check(point):
        found = finished(place, buyer, acceptance)
        assert found["operation"]["state"] == "ready" and amounts(found["receipt"]) == (200, 0, 0), point
        assert unb64(found["content"]).startswith(b"The north wall.")
        assert 1 <= len(calls) <= 2 and calls == sorted(calls)
        assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.00"), point
        assert place.desk.accounts.balance(place.party.id, "test:credit").free == credit("2.00"), point
        assert place.desk.problems() == []
        calls.clear()
    assert place.crash_everywhere(lambda: buyer.hand_in(place.desk, acceptance), check) > 8


def test_an_answer_is_stored_before_it_is_charged(seller, buyer, net):
    """Without the stored answer a crash after the charge would leave a caller that paid for nothing (WIR-035)."""
    seen = []

    class Watched(OutsideRail):
        def charge(self, payment):
            seen.append(place.store.row("SELECT data FROM sales_contents")["data"])
            return Charged()

        def give_back(self, payment, total):
            raise AssertionError

    place = seller(checks(), rails=[Watched("https://pay.example/card/1", ["test:credit"])])
    _, _, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "ready" and seen == [f"The north wall. ({QUESTION})".encode()]


# When there is no answer

def failing(error, kind="answer", calls=None, **options):
    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind=kind, **options)
        def check(question: str) -> str:
            if calls is not None:
                calls.append(question)
            raise error
    return set_up


@pytest.mark.parametrize("error", [ValueError("secret detail"), CouldNotComplete("no plan")])
def test_a_service_that_fails_charges_nothing(seller, buyer, error):
    place = seller(failing(error))
    _, acceptance, reply = buyer.buy(place.desk)
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "COULD_NOT_COMPLETE")
    assert amounts(reply["receipt"]) == (0, 0, 0) and reply["receipt"]["revision"] == "2" and reply["answer"] is None
    assert "secret" not in str(reply)
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00")
    assert buyer.lookup(place.desk, acceptance)["operation"] == reply["operation"]


def test_an_answer_after_the_delivery_time_is_not_charged(seller, buyer, net):
    def set_up(desk):
        @desk.service("check", price=credit("2.00"), deliver_within=60)
        def check(question: str) -> str:
            net.clock.advance(60)
            return "Too late"
    place = seller(set_up)
    _, acceptance, reply = buyer.buy(place.desk)
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "NOT_DELIVERED_IN_TIME")
    assert amounts(reply["receipt"]) == (0, 0, 0) and reply["answer"] is None
    assert place.store.rows("SELECT * FROM sales_contents") == []


def test_the_delivery_time_ends_work_that_nobody_did(seller, buyer, net):
    place = seller(checks(deliver_within=60))
    acceptance = buyer.accept(buyer.quote(place.desk))
    with crash_at(place.store, 3):  # The decision is durable, and the work has not begun
        with pytest.raises(NoReply):
            buyer.hand_in(place.desk, acceptance)
    net.clock.advance(61)
    place.restart()
    found = buyer.lookup(place.desk, acceptance)
    assert (found["operation"]["state"], found["operation"]["code"]) == ("failed", "NOT_DELIVERED_IN_TIME")
    assert amounts(found["receipt"]) == (0, 0, 0)


def test_an_answer_that_is_too_large_is_not_charged(seller, buyer):
    def set_up(desk):
        @desk.service("check", price=credit("2.00"))
        def check(question: str) -> bytes:
            return bytes(records.MAX_CONTENT_BYTES + int(question))
    place = seller(set_up)
    assert buyer.buy(place.desk, text="1")[2]["operation"]["state"] == "failed"
    reply = buyer.buy(place.desk, text="0")[2]
    assert reply["operation"]["state"] == "ready" and len(unb64(reply["content"])) == records.MAX_CONTENT_BYTES


# Actions, which can have happened although nobody knows

def test_an_action_runs_once_and_waits_for_its_owner(seller, buyer, net):
    calls = []
    place = seller(failing(RuntimeError("The line broke"), "action", calls))
    _, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "unknown" and amounts(reply["receipt"]) == (0, 0, 200)
    net.advance(30)
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "unknown" and len(calls) == 1
    assert [text for text in place.desk.problems() if acceptance["operation_key"] in text]
    sale = place.desk.deliver(buyer.id, acceptance["operation_key"], "Order 17 was placed", limits=["Seen by hand"])
    assert (sale.state, sale.charged) == ("ready", credit("2.00")) and place.desk.problems() == []
    found = buyer.lookup(place.desk, acceptance)
    assert unb64(found["content"]) == b"Order 17 was placed" and found["answer"]["limits"] == ["Seen by hand"]
    with pytest.raises(StoreError):
        place.desk.deliver(buyer.id, acceptance["operation_key"], "Again")


def test_an_action_that_did_not_happen_can_be_failed(seller, buyer):
    place = seller(failing(RuntimeError("The line broke"), "action"))
    _, acceptance, _ = buyer.buy(place.desk)
    sale = place.desk.fail(buyer.id, acceptance["operation_key"])
    assert (sale.state, sale.code, sale.still_chargeable) == ("failed", "COULD_NOT_COMPLETE", credit("0"))
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00")


def test_an_action_that_says_that_nothing_happened_has_failed(seller, buyer):
    place = seller(failing(CouldNotComplete("Sold out"), "action"))
    assert buyer.buy(place.desk)[2]["operation"]["state"] == "failed"


@pytest.mark.parametrize("repeatable, runs", [(True, 2), (False, 1)])
def test_the_owner_says_whether_an_action_may_run_again(seller, buyer, repeatable, runs):
    calls = []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind="action", repeatable=repeatable)
        def check(question: str) -> str:
            calls.append(question)
            if len(calls) == 1:
                raise Crashed("The computer went out")
            return "Done"
    place = seller(set_up)
    acceptance = buyer.accept(buyer.quote(place.desk))
    with pytest.raises(NoReply):
        buyer.hand_in(place.desk, acceptance)
    place.restart()
    state = buyer.lookup(place.desk, acceptance)["operation"]["state"]
    assert (state, len(calls)) == ("ready" if repeatable else "unknown", runs)


def test_an_action_never_runs_twice_after_a_crash(seller, buyer):
    calls, waited = [], []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind="action", quote_seconds=3_600)
        def act(question: str) -> str:
            calls.append(question)
            return "Done"
    place = seller(set_up)
    acceptance = buyer.accept(buyer.quote(place.desk), expires_at=soon(place.net, 3_600))

    def check(point):
        try:
            found = buyer.lookup(place.desk, acceptance)
        except Refused:
            found = buyer.hand_in(place.desk, acceptance)
        assert len(calls) <= 1, point
        if found["operation"]["state"] == "unknown":
            waited.append(point)
            assert place.desk.problems()
            place.desk.deliver(buyer.id, acceptance["operation_key"], "Done")
            found = buyer.lookup(place.desk, acceptance)
        assert found["operation"]["state"] == "ready" and amounts(found["receipt"]) == (200, 0, 0), point
        calls.clear()
    place.crash_everywhere(lambda: buyer.hand_in(place.desk, acceptance), check)
    assert waited


# What is charged

def cited(*used, price="2.00"):
    """A service with two paid sources. `used` says which of them an answer uses."""
    def set_up(desk):
        def paid(name, share):
            return Source(f"Notes of {name}", raw_digest(name.encode()), Party(name).id, credit(share))
        sources = [paid("ann", "0.50"), paid("ben", "0.30")]

        @desk.service("check", price=credit(price), sources=sources)
        def check(question: str, context: Context) -> str:
            context.source("The drawings", raw_digest(b"drawings"))
            for number in used:
                context.source(sources[number])
            context.limit("Only the drawings of 2024 were read.")
            return "The north wall."
    return set_up


def test_a_source_is_paid_once_although_another_one_has_the_same_share(seller, buyer):
    ann = Party("ann").id
    first, second = (Source(f"Part {number}", raw_digest(b"%d" % number), ann, credit("0.50")) for number in (1, 2))

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), sources=[first, second])
        def check(question: str, context: Context) -> str:
            context.source(first)
            return "The north wall."
    place = seller(set_up)
    receipt = buyer.buy(place.desk)[2]["receipt"]
    assert [payee["amount"] for payee in receipt["payees"]] in (["100", "50", "0"], ["100", "50"])
    assert place.desk.accounts.balance(ann, "test:credit").free == credit("0.50")


def test_nothing_is_asked_outside_when_an_answer_costs_nothing(seller, buyer):
    card, ann = Card(), Source("Notes of ann", raw_digest(b"1"), Party("ann").id, credit("2.00"))
    card.splits = True

    def set_up(desk):  # The whole price is for a source, and this answer does not use it
        desk.service("check", price=credit("2.00"), sources=[ann])(lambda question: question)
    reply = buyer.buy(seller(set_up, rails=[card]).desk)[2]
    assert reply["operation"]["state"] == "ready" and amounts(reply["receipt"]) == (0, 0, 0) and not card.taken


def test_every_source_that_was_used_gets_its_share(seller, buyer):
    place = seller(cited(0, 1))
    quote, _, reply = buyer.buy(place.desk)
    assert [payee["amount"] for payee in quote["terms"]["payees"]] == ["120", "50", "30"]
    assert amounts(reply["receipt"]) == (200, 0, 0) and "extensions" not in reply["answer"]
    assert [item["title"] for item in reply["answer"]["sources"]] == ["The drawings", "Notes of ann", "Notes of ben"]
    assert reply["answer"]["limits"] == ["Only the drawings of 2024 were read."]
    assert place.desk.accounts.balance(Party("ann").id, "test:credit").free == credit("0.50")


def test_a_source_that_was_not_used_costs_nothing(seller, buyer):
    place = seller(cited(1))
    quote, acceptance, reply = buyer.buy(place.desk)
    assert reply["answer"]["extensions"] == {"charge/1": ["120", "0", "30"]}
    assert reply["answer"]["critical_extensions"] == ["charge/1"]
    assert amounts(reply["receipt"]) == (150, 0, 0)
    assert [payee["amount"] for payee in reply["receipt"]["payees"]] == ["120", "0", "30"]
    exchange.check_reply(quote, acceptance, reply["receipt"], at=place.net.clock.now())
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.50")
    assert place.desk.accounts.balance(Party("ann").id, "test:credit").free == credit("0")


def test_what_a_service_says_about_its_answer(seller, buyer):
    paid = Source("Work of ann", raw_digest(b"1"), Party("ann").id, credit("0.50"))
    calls = []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), sources=[paid], output_types=["text/plain", "text/csv"])
        def check(question: str, context: Context) -> str:
            unlisted = Source("Not listed", raw_digest(b"2"), paid.identity, credit("0.50"))
            for mistake in (lambda: context.source("Something"), lambda: context.limit(""),
                            lambda: context.source(unlisted), lambda: context.limit("x" * 1_001)):
                with pytest.raises(ValueError):
                    mistake()
            context.source("Named by its digest", paid.digest)
            for _ in range(64):
                context.limit("x" * 1_000)
            with pytest.raises(ValueError):
                context.limit("One more")
            calls.append(question)
            context.media_type = question
            return "wall,north"
    place = seller(set_up)
    reply = buyer.buy(place.desk, text="text/csv")[2]
    assert reply["answer"]["sources"] == [{"digest": paid.digest, "title": paid.title, "role": "source"}]
    assert reply["answer"]["content"]["media_type"] == "text/csv" and len(reply["answer"]["limits"]) == 64
    assert amounts(reply["receipt"]) == (200, 0, 0)
    reply = buyer.buy(place.desk, text="image/png")[2]  # The quote does not name this type
    assert len(calls) == 2 and reply["operation"]["state"] == "failed" and amounts(reply["receipt"]) == (0, 0, 0)


def test_a_free_service_has_no_receipt(seller, buyer):
    place = seller(checks(price=None))
    quote, acceptance, reply = buyer.buy(place.desk)
    assert (quote["rail"], quote["price"]["amount"], quote["terms"]["payees"]) == ("none", "0", [])
    assert reply["operation"]["state"] == "ready" and reply["receipt"] is None and reply["content"]
    assert place.desk.manifest()["payment"] == [{"rail": "none", "record_keeper": place.party.id}]
    assert buyer.lookup(place.desk, acceptance)["content"] == reply["content"]


@pytest.mark.parametrize("by_input", [False, True])
def test_zero_price_matches_the_free_providers_manifest(seller, buyer, by_input):
    def set_up(desk):
        price = (lambda text: credit("0.00")) if by_input else None
        desk.service("check", price=price)(lambda text: text)
    place = seller(set_up, rails=[])
    manifest = place.desk.manifest()
    request = buyer.request(place.desk)
    quote = buyer.send(place.desk, "quote", request)["record"]
    assert quote["rail"] == "none" and quote["price"]["amount"] == "0"
    exchange.check_quote(request["record"], quote, buyer.net.clock.now(), manifest["assets"])


def test_price_function_cannot_quote_an_unlisted_asset_even_at_zero(seller, buyer):
    def set_up(desk):
        desk.service("check", price=lambda text: Money.units(0, "test:other", exponent=0))(lambda q: q)
    place = seller(set_up, rails=[TestCredit()])
    with pytest.raises(ValueError, match="test:other"):
        place.desk.handle("quote", buyer.request(place.desk))
    assert place.store.rows("SELECT * FROM sales_quotes") == []


def test_a_price_can_depend_on_the_input(seller, buyer):
    def set_up(desk):
        @desk.service("count", price=lambda text: Money.units(len(text.split()), "test:credit"))
        def count(text: str) -> dict:
            return {"words": len(text.split())}
    place = seller(set_up, rails=[TestCredit()])
    quote, _, reply = buyer.buy(place.desk, "count", "one two three")
    assert quote["price"]["amount"] == "3" and unb64(reply["content"]) == b'{"words":3}'
    assert reply["answer"]["content"]["media_type"] == "application/json"
    assert buyer.buy(place.desk, "count", "")[0]["rail"] == "none"


def test_a_price_function_can_make_no_offer(seller, buyer):
    """Declining is a normal answer and leaves nothing behind. A price that no caller could accept is a mistake."""
    def set_up(desk):
        @desk.service("count", price=price)
        def count(text: str) -> str:
            return text

    def price(text):
        if not text:
            raise CouldNotComplete("There is nothing to count")
        return Money.units(1, "test:credit", exponent=2) if text == "one" else Money.units(1, "test:other", exponent=0)
    place = seller(set_up, rails=[TestCredit()])
    assert "nothing to count" not in str(refused("NOT_AVAILABLE", buyer.quote, place.desk, "count", ""))
    with pytest.raises(ValueError, match="test:other"):
        place.desk.handle("quote", buyer.request(place.desk, "count", "two"))
    assert place.store.rows("SELECT * FROM sales_quotes") == []
    assert buyer.quote(place.desk, "count", "one")["price"]["amount"] == "1"


def test_input_and_output_types_follow_the_function(seller, buyer):
    def set_up(desk):
        @desk.service("json")
        def swap(value: dict) -> list:
            return sorted(value.items())

        @desk.service("bytes")
        async def turn(value: bytes) -> bytes:
            return value[::-1]
    place = seller(set_up)
    reply = buyer.buy(place.desk, "json", '{"b": 1, "a": 2}', media_type="application/json")[2]
    assert unb64(reply["content"]) == b'[["a",2],["b",1]]'
    reply = buyer.buy(place.desk, "bytes", b"\xff\x00", media_type="application/octet-stream")[2]
    assert unb64(reply["content"]) == b"\x00\xff"
    refused("MALFORMED", buyer.quote, place.desk, "json", "{", media_type="application/json")
    refused("MALFORMED", buyer.quote, place.desk, "json", "[" * 100_000, media_type="application/json")
    refused("BINDING_MISMATCH", buyer.quote, place.desk, "json", "{}")


# Requests and acceptances that are refused

def test_requests_that_do_not_fit(seller, buyer, net):
    place = seller(checks())
    refused("USE_NOT_OFFERED", buyer.quote, place.desk, usage=["read", "train"])
    refused("UNSUPPORTED_PROFILE", buyer.quote, place.desk, required_profiles=["wwap:set-off/1"])
    refused("BINDING_MISMATCH", buyer.quote, place.desk, "other")
    refused("NOT_AVAILABLE", buyer.quote, place.desk, "account", usage=[])
    refused("NOT_AVAILABLE", buyer.quote, place.desk, payment=[{"rail": "prepaid", "record_keeper": place.party.id}])
    body = buyer.request(place.desk)
    refused("BINDING_MISMATCH", buyer.send, place.desk, "quote", {**body, "input": b64(b"other")})
    other = Buyer(net, "other")
    forged = {**body, "record": other.sign("wwap.request", **{
        name: value for name, value in body["record"].items() if name not in ("type", "version", "signatures")})}
    refused("SIGNATURE_INVALID", buyer.send, place.desk, "quote", forged)
    net.advance(600)
    refused("NOT_CURRENT", buyer.send, place.desk, "quote", body)
    assert place.store.rows("SELECT * FROM sales_quotes WHERE expires_at > ?", (soon(net),)) == []


def test_acceptances_that_do_not_fit(seller, buyer, net):
    calls = []
    place = seller(checks("60.00", calls))
    other = Buyer(net, "other")
    quote = buyer.quote(place.desk)
    refused("BINDING_MISMATCH", other.hand_in, place.desk, other.accept(quote))
    refused("LIMIT_TOO_LOW", buyer.hand_in, place.desk,
            buyer.accept(quote, max_total={**quote["price"], "amount": "5999"}))
    refused("NOT_AUTHORIZED", buyer.hand_in, place.desk, buyer.accept(quote))  # The working key may spend 50 at once
    buyer.by = "buyer-first"
    acceptance = buyer.accept(quote)
    assert buyer.hand_in(place.desk, acceptance)["operation"]["state"] == "ready"
    second = refused("OPERATION_KEY_CONFLICT", buyer.hand_in, place.desk, buyer.accept(quote))
    assert second.members["operation_key"] == acceptance["operation_key"]
    refused("OPERATION_KEY_CONFLICT", buyer.hand_in, place.desk,
            buyer.accept(buyer.quote(place.desk), operation_key=acceptance["operation_key"]))
    late = buyer.accept(buyer.quote(place.desk))
    refused("FUNDS_NOT_AVAILABLE", buyer.hand_in, place.desk, late)
    net.advance(300)
    refused("NOT_CURRENT", buyer.hand_in, place.desk, late)
    refused("BINDING_MISMATCH", buyer.hand_in, place.desk, buyer.accept({**quote, "quote_id": "somebody-elses"}))
    assert calls == [1]


def test_stock_is_set_aside_with_the_quote(seller, buyer, net):
    place = seller(checks(stock=2, quote_seconds=120))
    first, _ = buyer.quote(place.desk), buyer.quote(place.desk)
    refused("NOT_AVAILABLE", buyer.quote, place.desk)
    assert buyer.hand_in(place.desk, buyer.accept(first))["operation"]["state"] == "ready"
    net.advance(120)  # The second quote has expired, and its unit is free again
    assert buyer.buy(place.desk)[2]["operation"]["state"] == "ready"
    refused("NOT_AVAILABLE", buyer.quote, place.desk)
    assert place.restart() and refused("NOT_AVAILABLE", buyer.quote, place.desk)


def test_a_service_can_be_sold_out_from_the_beginning(seller, buyer):
    refused("NOT_AVAILABLE", buyer.quote, seller(checks(stock=0)).desk)


def test_places_are_free_again_after_the_work(seller, buyer, net):
    place = seller(checks(at_once=1))
    acceptance = buyer.accept(buyer.quote(place.desk))
    assert refused("BUSY", buyer.quote, place.desk).members["retry_after_seconds"]
    buyer.hand_in(place.desk, acceptance)
    assert buyer.quote(place.desk)


@pytest.mark.parametrize("bound, code", [("stock", "NOT_AVAILABLE"), ("at_once", "BUSY")])
def test_work_and_open_quotes_count_together(seller, buyer, bound, code):
    place = seller(failing(RuntimeError("The line broke"), "action", **{bound: 2}))
    _, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "unknown"
    buyer.quote(place.desk)
    refused(code, buyer.quote, place.desk)
    place.desk.fail(buyer.id, acceptance["operation_key"])
    assert buyer.quote(place.desk)  # What did not take place is free again


def test_a_provider_can_decline_only_when_the_quote_says_so(seller, buyer):
    free = [False]
    place = seller(checks(available=lambda: free[0]))
    quote = buyer.quote(place.desk)
    assert quote["critical_extensions"] == ["subject-to-availability/1"]
    acceptance = buyer.accept(quote)
    reply = buyer.hand_in(place.desk, acceptance)
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("refused", "NO_CAPACITY")
    assert reply["receipt"] is None and place.desk.accounts.balance(buyer.id, "test:credit").held == credit("0")
    free[0] = True
    # The refusal is a decision, and it stays.
    assert buyer.hand_in(place.desk, acceptance)["operation"]["state"] == "refused"
    assert buyer.buy(place.desk)[2]["operation"]["state"] == "ready"
    assert "critical_extensions" not in buyer.quote(seller(checks(), "other").desk)


def test_a_document_comes_with_the_quote_and_again_until_the_end(seller, buyer):
    place = seller(failing(RuntimeError("The line broke"), "action", documents={"Terms": "No warranty."}))
    body = buyer.send(place.desk, "quote", buyer.request(place.desk))
    assert [unb64(item) for item in body["objects"]] == [b"No warranty."]
    assert body["record"]["terms"]["documents"][0]["title"] == "Terms"
    acceptance = buyer.accept(body["record"])
    buyer.hand_in(place.desk, acceptance)
    assert buyer.lookup(place.desk, acceptance)["objects"] == body["objects"]
    place.desk.fail(buyer.id, acceptance["operation_key"])
    assert buyer.lookup(place.desk, acceptance)["objects"] == []


# Close and lookup

def test_a_close_before_the_acceptance_bars_it(seller, buyer, net):
    calls = []
    place = seller(checks(calls=calls))
    acceptance = buyer.accept(buyer.quote(place.desk))
    closed = buyer.close(place.desk, acceptance)
    assert (closed["operation"]["state"], closed["operation"]["code"]) == ("refused", "CLOSED_BY_CALLER")
    assert place.restart()
    assert buyer.hand_in(place.desk, acceptance)["operation"]["state"] == "refused" and calls == []
    assert buyer.close(place.desk, acceptance)["operation"]["state"] == "refused"
    assert len(place.desk.sales("refused")) == 1
    net.advance(600)  # The quote has expired, and the refusal still has to hold for a slower clock
    assert len(place.desk.sales("refused")) == 1
    net.advance(601)
    assert place.desk.sales("refused") == [] == place.store.rows("SELECT * FROM sales_signed WHERE kind = 'quote'")
    # Now no acceptance can take effect any more, and nothing has to be stored.
    assert buyer.close(place.desk, acceptance)["operation"]["state"] == "refused" and place.desk.sales() == []


def test_a_close_after_the_decision_shows_the_state_and_no_answer(seller, buyer):
    place = seller(checks())
    _, acceptance, reply = buyer.buy(place.desk)
    closed = buyer.close(place.desk, acceptance)
    assert closed["operation"] == reply["operation"] and closed["receipt"] == reply["receipt"]
    assert (closed["answer"], closed["content"]) == (None, None)


def test_an_ordinary_miss_does_not_read_every_sale_or_quote(seller, buyer, monkeypatch):
    place = seller(checks())
    quote, acceptance, _ = buyer.buy(place.desk)
    book = service_module._Book(place.desk)
    rows = place.store.rows

    def bounded(sql, parameters=()):
        if any(table in sql for table in ("sales_operations", "sales_quotes")):
            assert parameters, sql
        return rows(sql, parameters)

    monkeypatch.setattr(place.store, "rows", bounded)
    missing = raw_digest(b"No purchase")
    assert digest(book.quote(digest(quote))) == digest(quote)
    assert book.quote(missing) is None
    assert book.about(digest(acceptance))[0].operation_key == acceptance["operation_key"]
    assert book.about(missing) == []


def test_lookup_after_restart_accepts_a_newly_supported_name_for_the_stored_paper(seller, buyer, request):
    calls = []
    place = seller(checks(calls=calls))
    quote, acceptance, first = buyer.buy(place.desk)
    place.restart()
    another_name = request.getfixturevalue("another_name")
    other = another_name(acceptance)
    found = buyer.lookup(place.desk, acceptance, acceptance_digest=other)
    assert (found["answer"], found["receipt"]) == (first["answer"], first["receipt"])
    book = service_module._Book(place.desk)
    assert book.about(other) == book.about(digest(acceptance))
    assert digest(book.quote(another_name(quote))) == digest(quote)
    refused("OPERATION_KEY_CONFLICT", buyer.lookup, place.desk, acceptance,
            acceptance_digest=another_name(dict(acceptance, operation_key="different")))
    assert calls == [1] and place.desk.accounts.balance(buyer.id, "test:credit").free == credit("98.00")


def test_a_lookup_is_new_fresh_and_by_the_caller(seller, buyer, net):
    place = seller(checks())
    _, acceptance, _ = buyer.buy(place.desk)
    question = buyer.question(place.desk, acceptance)
    body = {"record": question, "evidence": buyer.evidence()}
    buyer.send(place.desk, "lookup", body)
    assert refused("NOT_CURRENT", buyer.send, place.desk, "lookup", body).members["provider_time"] == soon(net)
    refused("NOT_CURRENT", buyer.lookup, place.desk, acceptance, issued_at=soon(net, -301))
    refused("NOT_CURRENT", buyer.lookup, place.desk, acceptance, issued_at=soon(net, 301))
    refused("OPERATION_KEY_CONFLICT", buyer.lookup, place.desk, acceptance, acceptance_digest=raw_digest(b"other"))
    refused("OPERATION_NOT_FOUND", Buyer(net, "other").lookup, place.desk, acceptance)
    refused("OPERATION_NOT_FOUND", buyer.lookup, place.desk, acceptance, operation_key="key-of-something-else",
            acceptance_digest=raw_digest(b"other"))


def test_the_content_goes_after_its_time_and_the_rest_stays(seller, buyer, net):
    place = seller(checks(retain=86_400))
    _, acceptance, reply = buyer.buy(place.desk)
    net.advance(86_399)
    assert buyer.lookup(place.desk, acceptance)["content"] == reply["content"]
    net.advance(1)
    found = buyer.lookup(place.desk, acceptance)
    assert found["content"] is None and found["answer"] == reply["answer"] and found["receipt"] == reply["receipt"]
    assert place.store.rows("SELECT * FROM sales_contents") == []


def test_an_answer_that_was_lost_too_early_is_paid_back(seller, buyer):
    place = seller(checks(refund="none-after-ready"))
    _, acceptance, reply = buyer.buy(place.desk)
    with place.store.transaction() as tx:
        tx.execute("DELETE FROM sales_contents")
    found = buyer.lookup(place.desk, acceptance)
    assert found["content"] is None and amounts(found["receipt"]) == (200, 200, 0)
    assert (found["receipt"]["status"], found["receipt"]["previous"]) == ("reversed", digest(reply["receipt"]))
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00")


def test_a_refund_revises_the_operation_but_not_the_retention_period(seller, buyer, net):
    place = seller(checks(retain=86_400))
    _, acceptance, first = buyer.buy(place.desk)
    operation = first["operation"]
    net.advance(86_399)
    for _ in range(2):
        place.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
        later = buyer.lookup(place.desk, acceptance)
        current = later["operation"]
        assert int(current["revision"]) == int(operation["revision"]) + 1
        assert current["receipt_digest"] == digest(later["receipt"])
        assert current["operation_id"] == operation["operation_id"]
        assert current["recorded_at"] == operation["recorded_at"]
        assert current["answer_digest"] == operation["answer_digest"]
        assert later["content"] == first["content"]
    net.advance(1)
    last = buyer.lookup(place.desk, acceptance)
    assert last["content"] is None and digest(last["operation"]) == digest(current)


def test_a_refund_is_paid_once(seller, buyer):
    place = seller(checks())
    _, acceptance, reply = buyer.buy(place.desk)
    name = acceptance["operation_key"]
    for _ in range(2):
        assert place.desk.refund(buyer.id, name, credit("0.50")).returned == credit("0.50")
    found = buyer.lookup(place.desk, acceptance)
    exchange.check_receipt_change(reply["receipt"], found["receipt"])
    assert amounts(found["receipt"]) == (200, 50, 0) and found["receipt"]["status"] == "booked"
    assert found["content"] == reply["content"]
    assert place.desk.refund(buyer.id, name).returned == credit("2.00")
    assert buyer.lookup(place.desk, acceptance)["receipt"]["status"] == "reversed"
    with pytest.raises(ValueError):
        place.desk.refund(buyer.id, name, credit("2.01"))
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00")
    assert place.desk.accounts.problems() == []


# Keys and the manifest

def test_an_owner_cannot_decide_twice(seller, buyer):
    ann = Source("Work of ann", raw_digest(b"1"), Party("ann").id, credit("0.50"))
    attempts = []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind="action", sources=[ann],
                      output_types=["text/plain", "text/csv"])
        def check(question: str, context: Context) -> str:
            for decide in (lambda *names: desk.deliver(*names, "Done"), desk.fail):
                with pytest.raises(StoreError, match="still running"):
                    decide(context.caller, context.operation_key)
                attempts.append(decide)
            raise RuntimeError("The line broke")
    place = seller(set_up)
    desk, _, acceptance = place.desk, *buyer.buy(place.desk)[:2]
    name = acceptance["operation_key"]
    assert len(attempts) == 2 and desk.sales()[0].state == "unknown"
    barred = buyer.accept(buyer.quote(desk))
    buyer.close(desk, barred)
    for key_, words in (("something-else", "no such purchase"), (barred["operation_key"], "no such purchase")):
        with pytest.raises(StoreError, match=words):
            desk.deliver(buyer.id, key_, "Done")
    sale = desk.deliver(buyer.id, name, "wall,north", media_type="text/csv", sources=[ann])
    answer = buyer.lookup(desk, acceptance)["answer"]
    assert answer["content"]["media_type"] == "text/csv" and len(answer["sources"]) == 1
    assert (sale.state, sale.charged) == ("ready", credit("2.00"))
    for decide in (lambda: desk.deliver(buyer.id, name, "Again"), lambda: desk.fail(buyer.id, name)):
        with pytest.raises(StoreError, match="state is ready"):
            decide()
    with pytest.raises(ValueError, match="price was in"):
        desk.refund(buyer.id, name, Money.units(100, "test:other", exponent=2))
    with pytest.raises(ValueError, match="more than"):
        desk.refund(buyer.id, name, credit("2.01"))
    assert desk.refund(buyer.id, name, credit("0")).returned == credit("0") and desk.problems() == []


def test_after_a_change_of_keys_the_same_records_are_signed_again(seller, buyer, net):
    place = seller(checks())
    quote = buyer.quote(place.desk)
    _, acceptance, reply = buyer.buy(place.desk)
    old = place.desk.manifest()
    place.party.delegations = [place.party.delegate("desk-second", delegation_id="another-delegation",
                                                    limits=[limit(5_000, 20_000)])]
    place.party.worker = "desk-second"
    found = buyer.lookup(place.desk, acceptance)
    for name in ("operation", "receipt", "answer"):
        assert digest(found[name]) == digest(reply[name])
        assert found[name]["signatures"] == sign(reply[name], "desk-second")["signatures"], name
    # The holder of a quote gets it signed again (WIR-029), and can still accept it.
    [again] = buyer.submit(place.desk, quote)
    assert digest(again) == digest(quote) and again["signatures"] != quote["signatures"]
    assert buyer.hand_in(place.desk, buyer.accept(again))["operation"]["state"] == "ready"
    refused("BINDING_MISMATCH", buyer.submit, place.desk, {**quote, "quote_id": "somebody-elses"})
    new = place.desk.manifest()
    assert int(new["revision"]) > int(old["revision"]) and new["delegations"] == place.party.delegations
    net.advance(600)
    refused("QUOTE_EXPIRED", buyer.submit, place.desk, quote)


def test_nothing_is_signed_twice_without_a_reason(seller, buyer):
    place = seller(checks())
    _, acceptance, _ = buyer.buy(place.desk)
    place.keys.signed.clear()
    buyer.lookup(place.desk, acceptance)
    place.desk.manifest()
    assert place.keys.signed == []


def test_a_manifest_gets_a_new_revision_only_when_something_changed(seller, buyer, net):
    place = seller(checks())
    first = buyer.send(place.desk, "manifest", {})
    records.check(first, "wwap.manifest")
    # The number of seconds since 1970, so that a restored backup never repeats a revision (WIR-025).
    assert int(first["revision"]) == int(parse_time(first["issued_at"]).timestamp())
    assert {service["service_id"] for service in first["services"]} == {"account", "check"}
    assert place.restart() and place.desk.manifest() == first
    place.desk.service("more")(lambda question: question)
    second = place.desk.manifest()
    assert int(second["revision"]) == int(first["revision"]) + 1
    assert parse_time(second["issued_at"]) - net.clock.now() <= timedelta(seconds=1)
    net.clock.advance(days=16)
    third = place.desk.manifest()
    assert third != second and parse_time(third["expires_at"]) > net.clock.now() + timedelta(days=16)


def test_a_clock_that_is_behind_stops_the_manifest(seller, net):
    place = seller(checks())
    place.desk.manifest()
    net.set_clock("desk", -3_600)
    place.desk.service("more")(lambda question: question)
    with pytest.raises(StoreError, match="clock"):
        place.desk.manifest()


# After records were lost (WIR-053)

def restored(place, copy):
    """Start with an older copy of the database. The restart note shows that it is one."""
    place.store.close()
    for item in place.folder.glob(DATABASE + "*"):
        item.unlink()
    shutil.copyfile(copy, place.folder / DATABASE)
    return place.restart()


def test_after_a_loss_nothing_that_could_be_missing_is_decided(seller, buyer, net, tmp_path):
    place = seller(checks())
    place.desk.service("free")(lambda question: "Free")
    before, older = buyer.quote(place.desk), buyer.quote(place.desk)
    place.store.copy_to(tmp_path / "copy")
    acceptance = buyer.accept(before)
    buyer.hand_in(place.desk, acceptance)
    net.advance(10)
    restored(place, tmp_path / "copy")
    place.desk.service("free")(lambda question: "Free")
    assert "missing" in place.desk.problems()[0]
    refused("BUSY", buyer.lookup, place.desk, acceptance)
    refused("BUSY", buyer.close, place.desk, acceptance)
    buyer.by = "buyer-first"  # The working key could have been revoked in the lost records
    refused("BUSY", buyer.close, place.desk, acceptance)
    refused("BUSY", buyer.quote, place.desk)
    refused("BUSY", buyer.submit, place.desk, paying(buyer, place.desk, Party("friend").id, "1.00"))
    refused("BUSY", buyer.send, place.desk, "open-operations", listing(buyer, place.desk))
    refused("QUOTE_EXPIRED", buyer.hand_in, place.desk, acceptance)
    refused("QUOTE_EXPIRED", buyer.hand_in, place.desk, buyer.accept(older))
    with pytest.raises(StoreError):
        place.desk.accounts.pay_in(buyer.id, credit("1.00"), name="new money")
    net.clock.advance(1)
    assert buyer.buy(place.desk, "free")[2]["operation"]["state"] == "ready"
    place.desk.rebuilt()  # The owner says that every record is here again
    refused("QUOTE_EXPIRED", buyer.hand_in, place.desk, buyer.accept(older))
    assert buyer.buy(place.desk)[2]["operation"]["state"] == "ready"


def test_the_caller_gives_back_the_records_that_were_lost(seller, buyer, net, tmp_path):
    calls = []
    place = seller(checks(calls=calls))
    place.store.copy_to(tmp_path / "copy")
    quote, acceptance, reply = buyer.buy(place.desk)
    net.advance(10)
    restored(place, tmp_path / "copy")
    manifest = place.desk.announce_loss()
    assert parse_time(manifest["extensions"]["records-lost/1"]) <= parse_time(quote["issued_at"])
    question = buyer.question(place.desk, acceptance)
    papers = reply["receipt"], quote, acceptance, question
    stranger = Buyer(net, "stranger")
    refused("NOT_AUTHORIZED", stranger.submit, place.desk, reply["operation"], reply["receipt"], quote, acceptance,
            stranger.question(place.desk, acceptance), evidence=buyer.evidence(stranger.party, place.party))
    assert buyer.submit(place.desk, reply["operation"], *papers) == [reply["operation"], reply["receipt"]]
    found = buyer.lookup(place.desk, acceptance)
    # The answer is gone, so its price goes back (WIR-035). Nobody pays twice and nothing runs again.
    assert found["content"] is None and calls == [1]
    # Only the receipt link and revision change. The signed answer digest survives the loss.
    expected = dict(reply["operation"], revision=str(int(reply["operation"]["revision"]) + 1),
                    receipt_digest=digest(found["receipt"]), signatures=found["operation"]["signatures"])
    assert found["operation"] == expected
    assert amounts(found["receipt"]) == (200, 200, 0) and found["receipt"]["previous"] == digest(reply["receipt"])
    refused("BUSY", buyer.quote, place.desk)
    announced = parse_time(place.store.setting(service_module._LOST)["announced_at"])
    net.clock.advance((announced + timedelta(days=90) - net.clock.now()).total_seconds() - 1)
    place.desk.tick()
    assert place.store.restart.pending(SELLING)  # Somebody may still send what is missing
    net.clock.advance(1)
    place.desk.tick()
    assert not place.store.restart.pending(SELLING) and "extensions" not in place.desk.manifest()
    with pytest.raises(StoreError, match="No records"):
        place.desk.announce_loss()
    again = buyer.send(place.desk, "open-operations", listing(buyer, place.desk, since=acceptance["issued_at"]))
    # The working key counts for what it bought before the loss as well.
    assert again["record"]["operations"][0]["delegation"] == digest(buyer.party.delegations[0])
    assert place.desk.accounts.problems() == []


def test_records_that_somebody_changed_do_not_come_back(seller, buyer, net, tmp_path):
    place = seller(checks())
    place.store.copy_to(tmp_path / "copy")
    quote, acceptance, reply = buyer.buy(place.desk)
    net.advance(10)
    restored(place, tmp_path / "copy")
    forged = {**reply["receipt"], "returned": {**reply["receipt"]["returned"], "amount": "100"}}
    refused("SIGNATURE_INVALID", buyer.submit, place.desk, forged, quote, acceptance,
            buyer.question(place.desk, acceptance))
    refused("BINDING_MISMATCH", buyer.submit, place.desk, reply["receipt"], quote, acceptance)


# What is open (WIR-055)

def listing(buyer, to, since=None, by=None):
    record = records.build("wwap.open-operations", caller=buyer.id, audience=to.identity, since=since, after=None,
                           nonce=encoding.new_identifier(), issued_at=soon(buyer.net))
    return {"record": sign(record, by or f"{buyer.name}-first"), "evidence": buyer.evidence()}


def test_an_owner_gets_the_list_of_what_is_open(seller, buyer, net, monkeypatch):
    place = seller(checks(retain=86_400))
    _, acceptance, _ = buyer.buy(place.desk)
    extra = buyer.sign("wwap.lookup", caller=buyer.id, audience=buyer.id, operation_key="something",
                       acceptance_digest=raw_digest(b""), nonce="1234567890123456", issued_at=soon(net))
    row = {"type": "wwap.allowance", "digest": digest(extra), "open": credit("0.10").record()}
    place.desk.other_money.append(lambda identity: [(row, extra)] if identity == buyer.id else [])
    reply = buyer.send(place.desk, "open-operations", listing(buyer, place.desk))
    stated = reply["record"]
    [entry] = stated["operations"]
    assert (entry["acceptance_digest"], entry["state"]) == (digest(acceptance), "ready")
    assert entry["delegation"] == digest(buyer.party.delegations[0])
    assert stated["balances"] == [credit("98.00").record()] and stated["other"] == [row] and reply["with"] == [extra]
    refused("NOT_AUTHORIZED", buyer.send, place.desk, "open-operations", listing(buyer, place.desk, by="buyer-worker"))
    # The records come along as far as they fit into one message.
    second = {**row, "digest": raw_digest(b"second")}
    place.desk.other_money.append(lambda identity: [(second, extra)])
    full = buyer.send(place.desk, "open-operations", listing(buyer, place.desk))
    size = len(encoding.canonical([full["record"], full["evidence"]])) + 1_000 + len(encoding.canonical(extra)) + 1
    for room, count in ((size, 1), (size - 1, 0)):
        with monkeypatch.context() as patch:
            patch.setattr(service_module, "MAX_MESSAGE_BYTES", room)
            reply = buyer.send(place.desk, "open-operations", listing(buyer, place.desk))
        assert reply["with"] == [extra] * count
    del place.desk.other_money[-1]
    net.advance(86_400)
    assert buyer.send(place.desk, "open-operations", listing(buyer, place.desk))["record"]["operations"] == []
    later = listing(buyer, place.desk, since=acceptance["issued_at"])
    assert len(buyer.send(place.desk, "open-operations", later)["record"]["operations"]) == 1


# Money that a caller holds with the provider

def prepaid():
    return Prepaid(TERMS, ["test:credit"])


def paying(buyer, keeper, payee, text, **members):
    return buyer.sign("wwap.payment", **{
        "payment_id": f"payment-{next(buyer.numbers)}", "issuer": buyer.id, "record_keeper": keeper.identity,
        "payee": payee, "amount": credit(text).record(), "for": None, "issued_at": soon(buyer.net),
        "expires_at": soon(buyer.net, 600), **members})


def test_a_prepaid_balance_pays_for_purchases(seller, buyer, net):
    place = seller(lambda desk: None, rails=[prepaid()])
    checks()(place.desk)
    manifest = place.desk.manifest()
    assert exchange.account_terms(manifest) == TERMS
    assert manifest["payment"] == [{"rail": "prepaid", "record_keeper": place.party.id}]
    acceptance = buyer.accept(buyer.quote(place.desk))
    refused("FUNDS_NOT_AVAILABLE", buyer.hand_in, place.desk, acceptance)
    for _ in range(2):  # The same transfer counts once
        assert place.desk.accounts.pay_in(buyer.id, credit("3.00"), name="transfer 1").free == credit("3.00")
    assert buyer.hand_in(place.desk, acceptance)["operation"]["state"] == "ready"
    refused("FUNDS_NOT_AVAILABLE", buyer.buy, place.desk)
    refused("FUNDS_NOT_AVAILABLE", place.desk.accounts.pay_out, buyer.id, credit("1.01"), name="out 1")
    assert place.desk.accounts.pay_out(buyer.id, credit("1.00"), name="out 1").free == credit("0")
    assert [(move.kind, move.amount) for move in place.desk.accounts.statement(buyer.id)] == [
        ("paid-out", credit("1.00")), ("charged", credit("2.00")), ("set-aside", credit("2.00")),
        ("paid-in", credit("3.00"))]


def test_the_book_refuses_what_cannot_be_true(seller, buyer, net):
    place = seller(checks(), rails=[prepaid()])
    accounts = place.desk.accounts
    for owner, amount, name in (("somebody", credit("1.00"), "a"), (buyer.id, credit("1.00"), ""),
                                (buyer.id, credit("0"), "a")):
        with pytest.raises(ValueError):
            accounts.pay_in(owner, amount, name=name)
    # A date that has passed leaves no mark.
    paid = accounts.pay_in(buyer.id, credit("1.00"), name="a", note="first", reversible_until=net.clock.now())
    assert (paid.free, paid.reversible, paid.overdrawn) == (credit("1.00"), (), None)
    for act in (accounts.pay_in, accounts.pay_out):  # The name belongs to another payment
        with pytest.raises(StoreError, match="name a"):
            act(buyer.id, credit("0.50"), name="a")
    accounts.pay_in(buyer.id, Money.units(10**38 - 101, "test:credit", exponent=2), name="b")
    with pytest.raises(ValueError, match="38 digits"):
        accounts.pay_in(buyer.id, credit("0.01"), name="c")
    accounts.pay_out(buyer.id, Money.units(10**38 - 101, "test:credit", exponent=2), name="d", note="back")
    assert [move.note for move in accounts.statement(buyer.id)] == ["back", "b", "first"]
    assert accounts.problems() == []
    until = net.clock.now() + timedelta(days=60)
    accounts.pay_in(buyer.id, credit("1.00"), name="e", reversible_until=until)
    refused("FUNDS_NOT_AVAILABLE", accounts.pay_out, buyer.id, credit("2.00"), name="f")
    assert accounts.pay_out(buyer.id, credit("2.00"), name="f", also_reversible=True).free == credit("0")
    with place.store.transaction() as tx:
        tx.execute("UPDATE accounts_parts SET amount = '7' WHERE owner = ?", (buyer.id,))
    assert "do not add up" in place.desk.problems()[0]


def test_a_provider_can_owe_itself_a_refund(seller, buyer):
    """It pays the caller back also when it took its earnings out before (WIR-036)."""
    place = seller(checks())
    _, acceptance, _ = buyer.buy(place.desk)
    accounts = place.desk.accounts
    accounts.pay_out(place.party.id, credit("1.50"), name="earnings")
    assert place.desk.refund(buyer.id, acceptance["operation_key"]).returned == credit("2.00")
    own = accounts.balance(place.party.id, "test:credit")
    assert (own.free, own.overdrawn) == (credit("0"), credit("1.50")) and accounts.problems() == []
    assert accounts.balance(buyer.id, "test:credit").free == credit("100.00")


def test_a_payment_between_accounts_is_booked_once(seller, buyer, net):
    place = seller(checks())
    buyer.buy(place.desk)
    friend = Buyer(net, "friend")
    payment = paying(buyer, place.desk, friend.id, "5.00")
    first = buyer.submit(place.desk, payment)
    records.check(first[0], "wwap.payment-result")
    assert first[0]["result"] == "booked" and buyer.submit(place.desk, payment) == first
    assert place.desk.accounts.balance(friend.id, "test:credit").free == credit("5.00")
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("93.00")
    refused("OPERATION_KEY_CONFLICT", buyer.submit, place.desk,
            paying(buyer, place.desk, friend.id, "6.00", payment_id=payment["payment_id"]))
    refused("FUNDS_NOT_AVAILABLE", friend.submit, place.desk, paying(friend, place.desk, buyer.id, "5.01"))
    refused("BINDING_MISMATCH", buyer.submit, place.desk, paying(buyer, place.desk, friend.id, "1.00",
                                                                **{"for": raw_digest(b"unknown")}))
    late = paying(buyer, place.desk, friend.id, "1.00")
    net.advance(600)
    assert buyer.submit(place.desk, late)[0]["result"] == "refused"
    assert place.desk.accounts.balance(friend.id, "test:credit").free == credit("5.00")


def test_payments_and_purchases_of_a_working_key_count_together(seller, net):
    place = seller(checks())
    buyer = Buyer(net, "careful", limits=[limit(300, 500)])
    buyer.by = "careful-first"  # What the identity itself buys does not count for the working key
    buyer.buy(place.desk)
    buyer.by = None
    buyer.buy(place.desk)
    buyer.submit(place.desk, paying(buyer, place.desk, Party("friend").id, "2.00"))
    late = paying(buyer, place.desk, Party("friend").id, "1.00")
    net.advance(600)
    assert buyer.submit(place.desk, late)[0]["result"] == "refused"  # Nothing was spent with it
    refused("NOT_AUTHORIZED", buyer.buy, place.desk)
    refused("NOT_AUTHORIZED", buyer.submit, place.desk, paying(buyer, place.desk, Party("friend").id, "1.01"))
    assert buyer.submit(place.desk, paying(buyer, place.desk, Party("friend").id, "1.00"))[0]["result"] == "booked"


# Money that can be taken back (WIR-036)

def test_money_that_can_be_taken_back_is_marked_until_its_date(seller, buyer, net):
    place = seller(lambda desk: None, rails=[prepaid()])
    checks()(place.desk)
    accounts, until = place.desk.accounts, net.clock.now() + timedelta(days=60)
    accounts.pay_in(buyer.id, credit("1.00"), name="cash")
    accounts.pay_in(buyer.id, credit("5.00"), name="debit 1", reversible_until=until)
    balance = accounts.balance(buyer.id, "test:credit")
    assert (balance.free, balance.firm, balance.reversible_until) == (credit("6.00"), credit("1.00"), until)
    assert f"5.00 test:credit can be taken back until {format_time(until)}" in str(balance)
    # It does not leave, because this party would lose it.
    refused("FUNDS_NOT_AVAILABLE", accounts.pay_out, buyer.id, credit("2.00"), name="out")
    _, acceptance, reply = buyer.buy(place.desk)
    records.check(reply["receipt"], "wwap.receipt")
    assert reply["receipt"]["extensions"] == {"reversible-until/1": format_time(until)}
    assert "critical_extensions" not in reply["receipt"]
    assert reversible_until(reply["receipt"], net.clock.now()) == until
    [sale] = place.desk.sales()
    assert sale.reversible_until == until
    assert [move.reversible_until for move in accounts.statement(buyer.id)[:2]] == [until, None]
    # What the provider received is marked as well: one unit was firm, and the other was not.
    earned = accounts.balance(place.party.id, "test:credit")
    assert (earned.free, earned.firm, earned.reversible_until) == (credit("2.00"), credit("1.00"), until)
    buyer.by, place.party.worker = "buyer-first", "desk-first"  # The working keys end earlier
    net.clock.advance(days=60)  # The last second at which it can still be taken back
    assert reversible_until(reply["receipt"], net.clock.now()) == until
    assert accounts.balance(place.party.id, "test:credit").firm == credit("1.00")
    assert reversible_until(buyer.buy(place.desk)[2]["receipt"], net.clock.now()) == until
    net.clock.advance(1)
    assert reversible_until(reply["receipt"], net.clock.now()) is None
    for status in ("settled", "reversed"):  # The bank can only take back what is booked
        final = {"status": status, "extensions": {"reversible-until/1": format_time(until)}}
        assert reversible_until(final, until - timedelta(days=1)) is None
    assert place.desk.sales()[1].reversible_until is None
    assert accounts.balance(place.party.id, "test:credit").firm == credit("4.00")
    assert accounts.pay_out(buyer.id, credit("2.00"), name="out").free == credit("0")


def test_firm_money_pays_first_and_carries_no_mark(seller, buyer, net):
    place = seller(lambda desk: None, rails=[prepaid()])
    checks()(place.desk)
    until = net.clock.now() + timedelta(days=60)
    place.desk.accounts.pay_in(buyer.id, credit("5.00"), name="debit 1", reversible_until=until)
    place.desk.accounts.pay_in(buyer.id, credit("2.00"), name="cash")
    assert "extensions" not in buyer.buy(place.desk)[2]["receipt"]
    assert "extensions" in buyer.buy(place.desk)[2]["receipt"]


def test_a_refund_does_not_make_money_firm(seller, buyer, net):
    place = seller(lambda desk: None, rails=[prepaid()])
    checks()(place.desk)
    accounts, until = place.desk.accounts, net.clock.now() + timedelta(days=60)
    accounts.pay_in(buyer.id, credit("2.00"), name="debit 1", reversible_until=until)
    accounts.pay_in(place.party.id, credit("9.00"), name="own cash")
    _, acceptance, _ = buyer.buy(place.desk)
    place.desk.refund(buyer.id, acceptance["operation_key"])
    balance = accounts.balance(buyer.id, "test:credit")
    assert (balance.free, balance.firm) == (credit("2.00"), credit("0"))
    receipt = buyer.lookup(place.desk, acceptance)["receipt"]
    # A reversed receipt has no such date, because it belongs to the status booked alone.
    assert receipt["status"] == "reversed" and "extensions" not in receipt


def test_a_hold_says_already_that_its_money_can_be_taken_back(seller, buyer, net):
    place = seller(failing(RuntimeError("The line broke"), "action"), rails=[prepaid()])
    until = net.clock.now() + timedelta(days=60)
    place.desk.accounts.pay_in(buyer.id, credit("2.00"), name="debit 1", reversible_until=until)
    reply = buyer.buy(place.desk)[2]
    assert amounts(reply["receipt"]) == (0, 0, 200)
    assert reversible_until(reply["receipt"], net.clock.now()) == until


# A payment service outside

class Card(OutsideRail):
    """A card processor that remembers payments by their names, as a real one does with its references."""

    def __init__(self, asset="test:credit", name="https://pay.example/card/1", **options):
        super().__init__(name, [asset])
        self.taken, self.returned, self.trouble, self.can_pay, self.questions = {}, {}, [], True, 0
        self.outcome = Charged(**options)

    def covers(self, payment):
        self.questions += 1
        return self.can_pay

    def charge(self, payment):
        self.taken.setdefault(payment.name, payment.amount)
        if self.trouble:
            raise self.trouble.pop(0)
        return self.outcome

    def give_back(self, payment, total):
        if self.trouble:
            raise self.trouble.pop(0)
        self.returned[payment.name] = total


def test_an_outside_charge_with_a_lost_reply_is_asked_again_with_its_name(seller, buyer, net):
    card = Card(settled=True)
    place = seller(checks(), rails=[card])
    card.trouble = [ConnectionError("lost"), ConnectionError("lost")]
    quote, acceptance, reply = buyer.buy(place.desk)
    assert quote["rail"] == "https://pay.example/card/1" and quote["record_keeper"] == place.party.id
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("unknown", "WAITING_FOR_RECORD_KEEPER")
    # The answer is stored, and nobody sees it before the charge is certain (WIR-038).
    assert (reply["answer"], reply["content"]) == (None, None) and amounts(reply["receipt"]) == (0, 0, 200)
    assert buyer.lookup(place.desk, acceptance)["answer"] is None
    place.restart()
    net.advance(120)
    found = buyer.lookup(place.desk, acceptance)
    assert found["operation"]["state"] == "ready" and found["receipt"]["status"] == "settled"
    assert list(card.taken.values()) == [credit("2.00")] and place.desk.accounts.balances(buyer.id) == []


class Meanwhile:
    """Another thread that acts once, from beginning to end, while the first one is at some place."""

    def __init__(self, act):
        self.act, self.result, self.error = act, None, None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            self.result = self.act()
        except BaseException as error:  # `Crashed` is no Exception
            self.error = error

    def __call__(self):
        if self.thread.ident is None:
            self.thread.start()
            self.thread.join(10)
            assert not self.thread.is_alive()


class SlowCard(Card):
    """Something else happens after a return and before the provider books it."""
    meanwhile = staticmethod(lambda: None)

    def give_back(self, payment, total):
        super().give_back(payment, total)
        self.meanwhile()


@pytest.mark.parametrize("why", ["refund", "lost"])
def test_a_larger_refund_during_a_smaller_one_is_not_forgotten(seller, buyer, net, why):
    card = SlowCard()
    place = seller(checks(), rails=[card])
    _, acceptance, _ = buyer.buy(place.desk)
    name = acceptance["operation_key"]
    if why == "lost":  # The disk has lost the answer, and a lookup finds that out (WIR-035)
        with place.store.transaction() as tx:
            tx.execute("DELETE FROM sales_contents")
    card.meanwhile = Meanwhile(lambda: place.desk.refund(buyer.id, name) if why == "refund" else
                               buyer.lookup(place.desk, acceptance))
    sale = place.desk.refund(buyer.id, name, credit("0.50"))
    assert (sale.returned, sale.to_return) == (credit("0.50"), credit("1.50")) and place.desk.problems()
    net.advance(60)
    assert list(card.returned.values()) == [credit("2.00")] and place.desk.problems() == []
    assert amounts(buyer.lookup(place.desk, acceptance)["receipt"]) == (200, 200, 0)


def test_a_larger_refund_at_a_separate_record_keeper_is_not_forgotten(trio, buyer, net):
    three = trio(checks())
    _, acceptance, _ = three.buy()
    line, larger = three.desk.transport, Meanwhile(lambda: three.desk.refund(buyer.id, acceptance["operation_key"]))

    class SlowLine:
        def send(self, locator, operation, body, **options):
            reply = line.send(locator, operation, body, **options)
            if operation == "submit" and body["record"]["type"] == "wwap.payment":
                larger()
            return reply
    three.desk.transport = SlowLine()
    assert three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50")).to_return == credit("1.50")
    net.advance(60)
    assert three.kept(buyer) == credit("20.00") and three.desk.sales()[0].to_return == credit("0")
    assert three.accounts.problems() == []


def test_a_larger_refund_during_a_smaller_one_survives_a_crash(seller, buyer, net):
    card = SlowCard()
    place = seller(checks(), rails=[card])
    _, acceptance, _ = buyer.buy(place.desk)
    name, told = acceptance["operation_key"], []

    def act():
        told.append(Meanwhile(lambda: place.desk.refund(buyer.id, name)))
        card.meanwhile = told[-1]
        place.desk.refund(buyer.id, name, credit("0.50"))

    def check(point):
        card.meanwhile = lambda: None
        net.advance(60)
        if told[-1].result is not None:  # The owner knows that all of it goes back
            assert list(card.returned.values()) == [credit("2.00")], point
        card.returned.clear()  # The next round begins again with the same sale
    assert place.crash_everywhere(act, check) > 4


@pytest.mark.parametrize("number", range(4))
def test_two_refunds_at_once_from_a_balance_return_everything(seller, buyer, net, number):
    """The larger refund comes just before one of the transactions of the smaller one."""
    place = seller(checks())
    _, acceptance, _ = buyer.buy(place.desk)
    larger = Meanwhile(lambda: place.desk.refund(buyer.id, acceptance["operation_key"]))
    this, begin, count = threading.get_ident(), place.store.transaction, itertools.count()

    def transaction():
        if threading.get_ident() == this and next(count) == number:
            larger()
        return begin()
    place.store.transaction = transaction
    place.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    del place.store.transaction
    assert larger.error is None and (larger.result is not None) == (next(count) > number)
    net.advance(60)
    everything = larger.result is not None
    assert place.desk.accounts.balance(buyer.id, "test:credit").free == credit("100.00" if everything else "98.50")
    assert everything or number == 3  # So the numbers cover each of them


def test_the_first_way_to_pay_that_fits_is_in_the_quote(seller, buyer):
    ann = Source("Work of ann", raw_digest(b"1"), Party("ann").id, credit("0.10"))

    def set_up(desk):
        desk.service("check", price=credit("2.00"))(lambda question: question)
        desk.service("shared", price=credit("2.00"), sources=[ann])(lambda question: question)
    card = Card()
    place = seller(set_up, rails=[Card("test:other", "https://pay.example/card/2"), prepaid(), card])
    here = place.party.id
    assert buyer.quote(place.desk)["rail"] == "prepaid"
    by_card = [{"rail": card.name, "record_keeper": here}]
    place.desk._rails = [place.desk._rails[2], place.desk._rails[1]]
    assert buyer.quote(place.desk)["rail"] == card.name
    assert buyer.quote(place.desk, payment=[{"rail": "prepaid", "record_keeper": here}])["rail"] == "prepaid"
    assert buyer.quote(place.desk, "shared")["rail"] == "prepaid"  # This card cannot pay two people
    refused("NOT_AVAILABLE", buyer.quote, place.desk, "shared", payment=by_card)
    quote = buyer.quote(place.desk, payment=by_card)
    # Nobody asks the payment service about an acceptance that cannot take effect.
    refused("LIMIT_TOO_LOW", buyer.hand_in, place.desk,
            buyer.accept(quote, max_total={**quote["price"], "amount": "199"}))
    assert card.questions == 0 and buyer.hand_in(place.desk, buyer.accept(quote))["operation"]["state"] == "ready"
    assert card.questions == 1


def test_no_outside_charge_begins_after_the_delivery_time(seller, buyer, net):
    """The caller holds a receipt that says that nothing can be charged any more (WIR-034)."""
    card = Card()
    place = seller(failing(RuntimeError("The line broke"), "action", deliver_within=60), rails=[card])
    _, acceptance, _ = buyer.buy(place.desk)
    net.advance(60)
    found = buyer.lookup(place.desk, acceptance)
    assert found["operation"]["state"] == "unknown" and amounts(found["receipt"]) == (0, 0, 0)
    sale = place.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")
    assert (sale.state, sale.charged, card.taken) == ("ready", credit("0"), {})
    last = buyer.lookup(place.desk, acceptance)
    assert last["content"] and last["receipt"] == found["receipt"]


def test_an_outside_charge_waits_when_its_rail_is_gone(seller, buyer, net):
    """Nobody else knows what this rail has taken, so nothing is guessed."""
    card = Card()
    place = seller(checks(), rails=[card])
    card.trouble = [ConnectionError("lost")]
    _, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "unknown"
    place.desk._rails = [prepaid()]
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "unknown"
    place.desk._rails = [card]
    assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "ready"
    place.desk._rails = []
    assert place.desk.refund(buyer.id, acceptance["operation_key"]).to_return == credit("2.00")
    assert "has not gone back" in place.desk.problems()[0]
    place.desk._rails = [card]
    net.advance(60)
    assert place.desk.sales()[0].returned == credit("2.00") and list(card.returned.values()) == [credit("2.00")]


def test_an_outside_charge_can_be_refused(seller, buyer):
    card = Card()
    place = seller(checks(), rails=[card])
    card.can_pay = False
    refused("FUNDS_NOT_AVAILABLE", buyer.buy, place.desk)
    card.can_pay, card.trouble = True, [ChargeRefused("The card has expired")]
    reply = buyer.buy(place.desk)[2]
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "CHARGE_REFUSED")
    assert amounts(reply["receipt"]) == (0, 0, 0) and reply["answer"] is None
    assert reply["receipt"]["answer_digest"] is None  # It pays for no answer


def test_an_outside_charge_shows_until_when_it_can_be_taken_back(seller, buyer, net):
    until = net.clock.now() + timedelta(days=56)
    card = Card(reversible_until=until)
    place = seller(checks(), rails=[card])
    _, acceptance, reply = buyer.buy(place.desk)
    assert reversible_until(reply["receipt"], net.clock.now()) == until
    assert place.desk.sales()[0].reversible_until == until
    card.trouble = [ConnectionError("lost")]
    sale = place.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    assert (sale.returned, sale.to_return) == (credit("0"), credit("0.50"))
    assert any("has not gone back" in text for text in place.desk.problems())
    net.advance(60)
    assert place.desk.sales()[0].returned == credit("0.50") and list(card.returned.values()) == [credit("0.50")]
    assert reversible_until(buyer.lookup(place.desk, acceptance)["receipt"], net.clock.now()) == until


# Mistakes of the owner, found when the program starts

def test_a_service_that_cannot_work_is_an_error_at_once(seller):
    place = seller(checks())

    def offer(handler=lambda question: question, name="new", **options):
        place.desk.service(name, **options)(handler)
    for options in ({"price": credit("0")}, {"price": Money("1.00", "fiat:EUR")}, {"kind": "magic"}, {"stock": -1},
                    {"refund": "maybe"}, {"deliver_within": 0}, {"name": "check"}, {"name": ""}, {"at_once": 0},
                    {"quote_seconds": 0}, {"title": "x" * 201}, {"documents": {"Terms": bytes(2_097_153)}},
                    {"price": credit("1.00"), "sources": [Source("Work", raw_digest(b"1"), "nobody", credit("2.00"))]},
                    {"sources": [Source("Work", raw_digest(b"1"))]}):
        with pytest.raises(ValueError):
            offer(**options)
    for handler in (lambda: "", lambda one, two: "", "text"):
        with pytest.raises(TypeError):
            offer(handler)
    with pytest.raises(TypeError):
        offer(price="2.00")
    assert [service["service_id"] for service in place.desk.manifest()["services"]] == ["check", "account"]


def test_a_mistake_about_the_payment_is_explained(seller):
    ann, work = Party("ann").id, raw_digest(b"1")
    place = seller(checks())

    def offer(desk, **options):
        desk.service("new", **options)(lambda question: question)
    shared, other = credit("0.10"), Money.units(10, "test:other", exponent=2)
    for source, price, words in ((Source("Work", work, ann), credit("1.00"), "an identity and a share"),
                                 (Source("Work", work, None, shared), credit("1.00"), "an identity and a share"),
                                 (Source("Work", work, ann, shared), None, "free service"),
                                 (Source("Work", work, ann, other), credit("1.00"), "asset of the price")):
        with pytest.raises(ValueError, match=words):
            offer(place.desk, price=price, sources=[source])
    paid = seller(lambda desk: None, "paid", rails=[Card()]).desk
    with pytest.raises(ValueError, match="several people"):
        offer(paid, price=credit("1.00"), sources=[Source("Work", work, ann, shared)])
    with pytest.raises(ValueError, match="here already"):
        paid.add_rail(Card())
    for keeper in ("one", "two"):  # The same rail at two record keepers is no repetition
        paid.add_rail(Clearing(Party(keeper).id, "https://bank.example", ["test:credit"]))
    with pytest.raises(ValueError, match="another party"):
        seller(checks(), "own", rails=[Clearing(Party("own").id, "https://bank.example", ["test:credit"])])


def test_a_rail_that_cannot_work_is_an_error_at_once():
    credits = ["test:credit"]
    assert Prepaid("x" * 2_000, credits)
    for make, words in ((lambda: Prepaid(" ", credits), "1 to 2000"),
                        (lambda: Prepaid("x" * 2_001, credits), "1 to 2000"),
                        (lambda: Prepaid(None, credits), "1 to 2000"), (lambda: Prepaid(TERMS, "test:credit"), "list"),
                        (lambda: Prepaid(TERMS, []), "one asset"),
                        (lambda: TestCredit(Money("1.00", "fiat:EUR")), "gift"),
                        (lambda: Clearing("bank", "https://bank.example", credits), "name of an identity"),
                        (lambda: Card(name="prepaid"), "absolute URI"), (lambda: Card(name="my card"), "absolute URI")):
        with pytest.raises((TypeError, ValueError), match=words):
            make()


def test_a_function_that_nobody_could_call_is_an_error(seller, buyer):
    class Checker:
        def __call__(self, question: str) -> str:
            return "The north wall."

    def number(question: int) -> str: ...

    def result(question: str) -> int: ...

    def set_up(desk):
        for handler in (number, result):
            with pytest.raises(TypeError, match="str, bytes, dict or list"):
                desk.service("wrong")(handler)
        desk.service("check", price=credit("2.00"))(Checker())
        desk.service("length", price=credit("2.00"))(lambda question: len(question))
        desk.service("style")(lambda question, style="short", *rest, **more: style)
    place = seller(set_up)
    assert unb64(buyer.buy(place.desk)[2]["content"]) == b"The north wall."
    assert unb64(buyer.buy(place.desk, "style")[2]["content"]) == b"short"
    reply = buyer.buy(place.desk, "length")[2]  # A number is no answer, and nobody pays for it
    assert reply["operation"]["state"] == "failed" and amounts(reply["receipt"]) == (0, 0, 0)


def test_an_async_service_can_run_beside_a_loop(seller, buyer):
    def set_up(desk):
        @desk.service("check", price=credit("2.00"))
        async def check(question: str) -> str:
            await asyncio.sleep(0)
            return "The north wall."
    place = seller(set_up)

    async def everything():
        return buyer.buy(place.desk)[2]
    assert unb64(asyncio.run(everything())["content"]) == b"The north wall."


def test_the_manifest_says_what_a_service_is(seller, buyer):
    def set_up(desk):
        desk.service("a", price=credit("2.00"), title="Walls", description="Names a wall.", retain=60)(lambda q: q)
        desk.service("b", retain=60, input_types=["text/markdown"])(lambda q: q)
        desk.service("c", title="Only a title")(lambda q: q)
    place = seller(set_up)
    first, second, third, account = place.desk.manifest()["services"]
    assert (first["title"], first["description"], first["price_hint"]) == (
        "Walls", "Names a wall.", credit("2.00").record())
    assert (second["title"], second["description"], third["description"]) == ("b", "b", "Only a title")
    assert (first["input_types"], second["input_types"]) == (["text/plain; charset=utf-8"], ["text/markdown"])
    assert "price_hint" not in second and account["service_id"] == "account"
    # What was paid for can be fetched again for a day at least (WIR-030).
    assert buyer.quote(place.desk, "a")["terms"]["retain_seconds"] == 86_400
    elsewhere = [{"rail": "prepaid", "record_keeper": place.party.id}]  # It does not matter for a free service
    assert buyer.quote(place.desk, "b", media_type="text/markdown", payment=elsewhere)["terms"]["retain_seconds"] == 60
    free = seller(lambda desk: desk.service("b")(lambda q: q), "free", rails=[prepaid()]).desk.manifest()
    # A zero amount still needs the advertised asset and exponent (WIR-007, WIR-050).
    assert [item["service_id"] for item in free["services"]] == ["b"]
    assert free["assets"] == [{"asset_id": "test:credit", "exponent": 2}]
    assert free["payment"] == [{"rail": "none", "record_keeper": free["issuer"]}]


def test_real_money_needs_a_restart_note_on_other_storage(seller):
    with pytest.raises(StoreError, match="note"):
        seller(lambda desk: None, rails=[Prepaid(TERMS, ["fiat:EUR"])])


def test_a_store_belongs_to_one_identity(seller, net):
    place = seller(checks())
    with pytest.raises(StoreError, match="another identity"):
        Service(name="other", store=place.store, signer=Keys(Party("other")))


# Strangers cannot fill the store

def test_open_quotes_are_bounded(seller, buyer, net):
    place = seller(checks(quote_seconds=60))
    place.desk.MAX_QUOTES_OF_ONE = 2
    place.desk.MAX_WAITING_BYTES = 100
    refused("BUSY", buyer.quote, place.desk, text="x" * 101)
    buyer.quote(place.desk)
    buyer.quote(place.desk)
    refused("BUSY", buyer.quote, place.desk)
    Buyer(net, "other").quote(place.desk)
    place.desk.MAX_WAITING_BYTES = 10_000
    place.desk.MAX_QUOTES = 3
    refused("BUSY", Buyer(net, "third").quote, place.desk)
    net.advance(60)
    assert buyer.quote(place.desk)


def test_refusals_for_strangers_are_bounded(seller, buyer):
    place = seller(checks())
    quote = buyer.quote(place.desk)
    place.desk.MAX_BARRED_OF_ONE = 1
    first = buyer.accept(quote)
    buyer.close(place.desk, first)
    refused("BUSY", buyer.close, place.desk, buyer.accept(quote))
    assert buyer.close(place.desk, first)["operation"]["state"] == "refused"
    place.desk.MAX_BARRED, place.desk.MAX_BARRED_OF_ONE = 1, 10
    refused("BUSY", buyer.close, place.desk, buyer.accept(quote))
    place.desk.accounts.pay_in(buyer.id, credit("1.00"), name="transfer")  # A customer is no stranger
    assert buyer.close(place.desk, buyer.accept(quote))["operation"]["state"] == "refused"


def test_questions_of_one_identity_are_bounded(seller, buyer, net, monkeypatch):
    place = seller(checks())
    _, acceptance, _ = buyer.buy(place.desk)
    monkeypatch.setattr(service_module, "_MAX_NONCES", 2)
    buyer.lookup(place.desk, acceptance)
    buyer.lookup(place.desk, acceptance)
    refused("BUSY", buyer.lookup, place.desk, acceptance)
    refused("OPERATION_NOT_FOUND", Buyer(net, "other").lookup, place.desk, acceptance)
    net.advance(3_600)
    assert place.store.rows("SELECT * FROM sales_nonces") == []
    assert buyer.lookup(place.desk, acceptance)["operation"]


def test_what_nobody_needs_any_more_is_deleted(seller, buyer, net):
    place = seller(checks())

    def rows(table):
        return len(place.store.rows(f"SELECT * FROM sales_{table}"))
    buyer.buy(place.desk)
    assert (rows("quotes"), rows("inputs")) == (1, 0)
    unused = buyer.quote(place.desk)
    assert (rows("quotes"), rows("inputs")) == (2, 1)
    net.advance(599)
    assert rows("inputs") == 1
    net.advance(1)
    assert (rows("quotes"), rows("inputs")) == (2, 0)  # The quote stays for a slower clock of its holder
    buyer.close(place.desk, buyer.accept(unused, expires_at=soon(net, 300)))
    net.advance(86_400)
    assert (rows("quotes"), rows("operations")) == (0, 1)
    assert place.store.rows("SELECT * FROM sales_signed WHERE kind = 'quote'") == []


# Several things at once

def test_two_copies_of_one_message_run_the_service_once(seller, buyer, net):
    begun, go_on, calls = threading.Event(), threading.Event(), []

    def set_up(desk):
        @desk.service("check", price=credit("2.00"))
        def check(question: str) -> str:
            calls.append(question)
            begun.set()
            assert go_on.wait(5)
            return "The north wall."
    place = seller(set_up)
    acceptance = buyer.accept(buyer.quote(place.desk))
    replies = []
    first = threading.Thread(target=lambda: replies.append(buyer.hand_in(place.desk, acceptance)))
    first.start()
    assert begun.wait(5)
    # The second copy gets the state at once and does not wait for the first one.
    assert buyer.hand_in(place.desk, acceptance)["operation"]["state"] == "accepted"
    assert buyer.lookup(place.desk, acceptance)["answer"] is None
    go_on.set()
    first.join(5)
    assert replies[0]["operation"]["state"] == "ready" and calls == [QUESTION]


def test_slow_work_can_run_in_the_background(seller, buyer):
    go_on = threading.Event()

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), background=True)
        def check(question: str) -> str:
            assert go_on.wait(5)
            return "The north wall."
    place = seller(set_up)
    _, acceptance, reply = buyer.buy(place.desk)
    assert reply["operation"]["state"] == "accepted" and amounts(reply["receipt"]) == (0, 0, 200)
    go_on.set()
    place.desk.close()  # It waits for the work
    assert place.desk.sales()[0].state == "ready"
    assert unb64(buyer.lookup(place.desk, acceptance)["content"]) == b"The north wall."


def test_waiting_work_stands_in_the_queue_once(seller, buyer):
    go_on = threading.Event()

    def set_up(desk):
        @desk.service("check", price=credit("2.00"), background=True)
        def check(question: str) -> str:
            assert go_on.wait(90)
            return "The north wall."
    place = seller(set_up)
    # Hold the eight workers until the queue is inspected, even on a busy host.
    try:
        bought = [buyer.buy(place.desk)[1] for _ in range(10)]  # Eight of them can run at once
        for _ in range(3):
            for acceptance in bought:
                assert buyer.lookup(place.desk, acceptance)["operation"]["state"] == "accepted"
        assert place.desk._helpers._work_queue.qsize() == 2
    finally:
        go_on.set()
    place.desk.close()
    assert [buyer.lookup(place.desk, item)["operation"]["state"] for item in bought] == ["ready"] * 10


def test_other_records_can_be_added_and_the_rest_is_refused(seller, buyer):
    place = seller(checks())
    other = paying(buyer, place.desk, buyer.id, "1.00")
    place.desk.accepts("wwap.payment", lambda body: [body["record"]])
    assert buyer.submit(place.desk, other) == [other]
    quote = buyer.quote(place.desk)
    refused("UNSUPPORTED_RECORD", buyer.submit, place.desk, buyer.accept(quote))
    refused("UNSUPPORTED_RECORD", buyer.submit, place.desk, {"type": "wwap.something", "version": 1})


# A separate record keeper (WIR-041)

class Trio:
    """A provider and a record keeper with a balance of the buyer."""

    def __init__(self, net, seller, folder, buyer, set_up, paid_in="20.00", recover=False):
        self.net, self.buyer = net, buyer

        def keep(**details):
            return RecordKeeper(**details, terms=TERMS, assets={"test:credit": 2})
        self.keeper = Place(net, folder, "keeper", keep)
        self.rail = Clearing(self.keeper.party.id, net.locator("keeper"), ["test:credit"])
        self.seller = seller(set_up, rails=[self.rail])
        if recover:
            self.seller.party.delegations.append(self.seller.party.delegate(
                "desk-recovery", purposes=["recover"], expires_at=format_time(net.clock.now() + timedelta(days=20))))
        self.accounts.pay_in(buyer.id, credit(paid_in), name="transfer 1")

    @property
    def accounts(self):
        return self.keeper.desk.accounts

    @property
    def desk(self):
        return self.seller.desk

    def order(self, **members):
        quote = self.buyer.quote(self.desk)
        return quote, self.buyer.accept(quote, **members)

    def set_aside(self, quote, acceptance):
        [receipt] = self.buyer.submit(self.keeper.desk, acceptance, quote, evidence=self.evidence())
        return receipt

    def evidence(self):
        return self.buyer.evidence(self.seller.party, self.keeper.party)

    def buy(self):
        quote, acceptance = self.order()
        receipt = self.set_aside(quote, acceptance)
        reply = self.buyer.hand_in(self.desk, acceptance, receipt, evidence=self.evidence())
        return quote, acceptance, reply

    def kept(self, who):
        return self.accounts.balance(who.id, "test:credit").free


@pytest.fixture
def trio(net, seller, tmp_path, buyer):
    made = []

    def make(set_up, **options):
        made.append(Trio(net, seller, tmp_path, buyer, set_up, **options))
        return made[-1]
    yield make
    for item in made:
        item.keeper.store.close()


def test_a_record_keeper_sets_aside_charges_and_pays_the_provider(trio, buyer, net):
    three = trio(cited(1))
    quote, acceptance = three.order()
    assert (quote["rail"], quote["record_keeper"]) == ("clearing", three.keeper.party.id)
    receipt = three.set_aside(quote, acceptance)
    exchange.check_money_is_held(quote, acceptance, receipt)
    assert receipt["issuer"] == three.keeper.party.id and three.kept(buyer) == credit("18.00")
    assert three.set_aside(quote, acceptance) == receipt  # The same record again changes nothing
    reply = buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence())
    assert reply["operation"]["state"] == "ready" and unb64(reply["content"]) == b"The north wall."
    # The unused source costs nothing, and the rest is free in the same receipt.
    assert amounts(reply["receipt"]) == (150, 0, 0) and reply["receipt"]["issuer"] == three.keeper.party.id
    assert reply["receipt"]["answer_digest"] == digest(reply["answer"])
    exchange.check_reply(quote, acceptance, reply["receipt"], at=net.clock.now())
    exchange.check_receipt_change(receipt, reply["receipt"])
    assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("18.50"), credit("1.20"))
    assert three.accounts.balance(Party("ben").id, "test:credit").free == credit("0.30")
    assert three.accounts.problems() == [] and three.desk.accounts.balances(buyer.id) == []
    # The record keeper has the answer record and never the content.
    assert b"The north wall." not in b"".join(item.read_bytes() for item in three.keeper.folder.iterdir())
    manifest = buyer.send(three.keeper.desk, "manifest", {})
    records.check(manifest, "wwap.manifest")
    assert exchange.account_terms(manifest) == TERMS
    found = buyer.lookup(three.keeper.desk, acceptance)
    assert found["operation"] is None and found["answer"] is None and found["receipt"] == reply["receipt"]
    assert found["with"] == [quote, acceptance]
    # The caller can check the receipt with the reply of the provider alone, which asked for this manifest once.
    three.buy()
    assert three.keeper.party.first in buyer.lookup(three.desk, acceptance)["evidence"]["identity_records"]
    assert net.count("manifest", sender="desk", to="keeper") == 1
    refused("NOT_AVAILABLE", buyer.quote, three.keeper.desk, "account")
    refused("BINDING_MISMATCH", buyer.hand_in, three.keeper.desk, acceptance)


def test_no_work_begins_before_the_money_is_held(trio, buyer, net):
    calls = []
    three = trio(checks(calls=calls))
    quote, acceptance = three.order()
    reply = buyer.hand_in(three.desk, acceptance)
    assert reply["operation"]["state"] == "accepted" and reply["receipt"] is None and calls == []
    # Later the provider asks the record keeper itself (WIR-033).
    three.set_aside(quote, acceptance)
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "ready" and amounts(found["receipt"]) == (200, 0, 0) and calls == [1]


def test_a_receipt_of_somebody_else_does_not_count(trio, buyer, net):
    calls = []
    three = trio(checks(calls=calls))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    other = Party("other-keeper")
    net.stop("keeper")
    forged = changed(other, receipt, issuer=other.id)
    reply = buyer.hand_in(three.desk, acceptance, forged, evidence=buyer.evidence(other))
    assert reply["operation"]["state"] == "accepted" and reply["receipt"] is None and calls == []


def changed(party, record, **members):
    """A changed copy of a record with a good signature of this party."""
    return party.sign(record["type"], **{**{name: value for name, value in record.items() if name not in (
        "type", "version", "signatures")}, **members})


def test_what_a_record_keeper_refuses(trio, buyer, net):
    three = trio(checks(), paid_in="3.00")
    quote, acceptance = three.order()
    keeper = three.keeper.desk
    refused("BINDING_MISMATCH", buyer.submit, keeper, acceptance)  # Without the quote
    own = Party("own")
    elsewhere = changed(own, quote, issuer=own.id, record_keeper=own.id, rail="prepaid", terms={
        **quote["terms"], "payees": [{"identity": own.id, "role": "provider", "amount": "200"}]})
    refused("BINDING_MISMATCH", buyer.submit, keeper, buyer.accept(elsewhere), elsewhere,
            evidence=buyer.evidence(own))
    forged = {**quote, "price": {**quote["price"], "amount": "0"}, "terms": {**quote["terms"], "payees": []}}
    refused("SIGNATURE_INVALID", buyer.submit, keeper, buyer.accept(forged), forged, evidence=three.evidence())
    for rail in ("prepaid", "https://pay.example/card/1"):  # The accounts here would not pay it (WIR-048)
        other = changed(three.seller.party, quote, rail=rail)
        refused("UNSUPPORTED_CRITICAL", buyer.submit, keeper, buyer.accept(other), other, evidence=three.evidence())
    other = changed(three.seller.party, quote, price=Money.units(200, "test:other", exponent=2).record())
    refused("ASSET_MISMATCH", buyer.submit, keeper, buyer.accept(other), other, evidence=three.evidence())
    assert three.accounts.balance(buyer.id, "test:credit").held == credit("0")
    three.set_aside(quote, acceptance)
    refused("OPERATION_KEY_CONFLICT", three.set_aside, quote, buyer.accept(quote))
    second = buyer.quote(three.desk)
    refused("OPERATION_KEY_CONFLICT", three.set_aside, second,
            buyer.accept(second, operation_key=acceptance["operation_key"]))
    late = buyer.accept(second)
    refused("FUNDS_NOT_AVAILABLE", three.set_aside, second, late)
    revoked = buyer.party.revoke(*buyer.party.delegations)
    buyer.party.revocations.append(revoked)
    refused("NOT_AUTHORIZED", three.set_aside, second, late)
    buyer.by = "buyer-first"
    net.advance(300)
    refused("NOT_CURRENT", three.set_aside, second, buyer.accept(second, issued_at=late["issued_at"],
                                                                 expires_at=late["expires_at"]))


def test_a_record_keeper_counts_payments_and_purchases_together(trio, net):
    """The total of a working key holds for everything that it spends at this record keeper (WIR-022)."""
    buyer = Buyer(net, "careful", limits=[limit(300, 500)])
    three = trio(checks())
    three.buyer = buyer
    three.accounts.pay_in(buyer.id, credit("20.00"), name="transfer 2")
    buyer.submit(three.keeper.desk, paying(buyer, three.keeper.desk, Party("friend").id, "3.00"))
    assert amounts(three.set_aside(*three.order())) == (0, 0, 200)
    refused("NOT_AUTHORIZED", three.set_aside, *three.order())


def test_a_record_keeper_bounds_what_strangers_store(trio, buyer, net):
    three = trio(checks())
    keeper, stranger = three.keeper.desk, Buyer(net, "stranger")
    keeper.MAX_BARRED = 0
    quote, acceptance = three.order()
    refused("BUSY", stranger.close, keeper, stranger.accept(quote), audience=three.desk)
    ended = three.seller.party.sign("wwap.operation", **{
        "operation_id": "desk-1", "operation_key": "a-key-that-nobody-used", "issuer": three.seller.party.id,
        "caller": stranger.id, "acceptance_digest": raw_digest(b"unknown"), "state": "failed", "revision": "2",
        "recorded_at": soon(net), "answer_digest": None, "receipt_digest": None, "code": None})
    refused("BUSY", buyer.submit, keeper, ended, evidence=three.evidence())

    def close(seconds):
        record = buyer.question(three.desk, acceptance, "wwap.close", issued_at=soon(net, seconds))
        return buyer.send(keeper, "close", {"record": record, "with": [], "evidence": buyer.evidence()})
    refused("NOT_CURRENT", close, 301)
    assert close(-86_400)["operation"]["state"] == "refused"  # At any age (WIR-040), and this one is a customer
    receipt = three.buy()[2]["receipt"]
    refused("BINDING_MISMATCH", buyer.submit, keeper, changed(
        three.seller.party, receipt, issuer=three.seller.party.id), evidence=three.evidence())


def answered(three, quote, acceptance, text=b"The north wall.", **members):
    """The signed answer of the provider, made outside of its program."""
    return three.seller.party.sign("wwap.answer", **{
        "operation_key": acceptance["operation_key"], "issuer": three.seller.party.id, "audience": three.buyer.id,
        "acceptance_digest": digest(acceptance), "sources": [], "limits": [], "issued_at": soon(three.net),
        "content": {"media_type": "text/plain", "size": str(len(text)), "digest": raw_digest(text)}, **members})


def test_only_the_answer_of_the_provider_is_charged(trio, buyer, net):
    three = trio(checks())
    quote, acceptance = three.order()
    keeper = three.keeper.desk
    answer = answered(three, quote, acceptance)
    refused("NOT_AUTHORIZED", buyer.submit, keeper, answer, evidence=three.evidence())  # Nothing is set aside
    three.set_aside(quote, acceptance)
    refused("SIGNATURE_INVALID", buyer.submit, keeper, {**answer, "signatures": acceptance["signatures"]},
            evidence=three.evidence())
    refused("OPERATION_KEY_CONFLICT", buyer.submit, keeper,
            answered(three, quote, acceptance, acceptance_digest=raw_digest(b"other")), evidence=three.evidence())
    for charge in (["201"], ["100", "100"]):
        refused("BINDING_MISMATCH", buyer.submit, keeper, answered(
            three, quote, acceptance, extensions={"charge/1": charge}, critical_extensions=["charge/1"]),
            evidence=three.evidence())
    assert three.accounts.balance(buyer.id, "test:credit").held == credit("2.00")
    [receipt] = buyer.submit(keeper, answer, evidence=three.evidence())
    assert amounts(receipt) == (200, 0, 0) and receipt["answer_digest"] == digest(answer)
    net.advance(86_400)  # Also long after the delivery time the same answer gets the current receipt
    assert buyer.submit(keeper, answer, evidence=three.evidence()) == [receipt]


def test_a_charge_with_a_lost_reply_is_found_again(trio, buyer, net):
    three = trio(checks())
    net.drop_reply(sender="desk", to="keeper", operation="submit")
    quote, acceptance, reply = three.buy()
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("unknown", "WAITING_FOR_RECORD_KEEPER")
    assert reply["answer"] is None and three.kept(three.seller.party) == credit("2.00")
    assert three.desk.problems() == []  # The owner has nothing to do about that
    net.advance(30)  # The provider sends the same answer again by itself
    assert three.desk.sales()[0].state == "ready"
    found = buyer.lookup(three.desk, acceptance)
    assert amounts(found["receipt"]) == (200, 0, 0) and found["content"]
    assert three.kept(three.seller.party) == credit("2.00")


@pytest.mark.parametrize("alternate", [False, True])
def test_a_buyer_can_forward_the_missing_keeper_reply_after_restart(trio, buyer, net, request, alternate):
    three = trio(checks())
    keeper = three.keeper.party
    net.drop_reply(sender="desk", to="keeper", operation="submit")
    quote, acceptance, reply = three.buy()
    second = buyer.accept(quote)
    assert reply["operation"]["state"] == "unknown"
    receipt = buyer.lookup(three.keeper.desk, acceptance)["receipt"]
    assert amounts(receipt) == (200, 0, 0)
    net.stop("keeper")
    net.advance(1_800)
    assert not three.seller.store.rows("SELECT * FROM sales_quotes")
    three.seller.restart()
    refused("OPERATION_KEY_CONFLICT", buyer.hand_in, three.desk, second)

    # The restarted seller can now use a second name for the acceptance and the stored answer.
    name = request.getfixturevalue("another_name") if alternate else digest
    stored = encoding.parse(three.seller.store.row("SELECT answer FROM sales_operations")["answer"])
    forwarded = changed(keeper, receipt, acceptance_digest=name(acceptance), answer_digest=name(stored))
    for wrong in (changed(keeper, forwarded, acceptance_digest=name(dict(acceptance, operation_key="other"))),
                  changed(keeper, forwarded, answer_digest=raw_digest(b"another answer"))):
        refused("BINDING_MISMATCH", buyer.submit, three.desk, wrong, evidence=three.evidence())
    assert three.desk.sales()[0].state == "unknown"
    before = net.count("submit", sender="desk")
    for _ in range(2):
        [operation] = buyer.submit(three.desk, forwarded, evidence=three.evidence())
        assert operation["state"] == "ready"
    assert net.count("submit", sender="desk") == before
    found = buyer.lookup(three.desk, acceptance)
    assert found["receipt"] == forwarded and found["content"]
    assert three.kept(three.seller.party) == credit("2.00")
    assert not three.seller.store.faults()


def test_a_forwarded_refusal_ends_the_wait_for_the_keeper(trio, buyer, net, request):
    three = trio(checks())
    net.drop_request(sender="desk", to="keeper", operation="submit")
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "unknown"
    net.stop("keeper")
    three.seller.restart()
    name = request.getfixturevalue("another_name")(acceptance)
    refusal = refusal_of(three, acceptance, acceptance_digest=name)
    [failed] = buyer.submit(three.desk, refusal, evidence=three.evidence())
    assert (failed["state"], failed["code"], failed["receipt_digest"]) == ("failed", "CHARGE_REFUSED", None)
    three.seller.restart()
    assert buyer.lookup(three.desk, acceptance)["answer"] is None
    assert three.kept(three.seller.party) == credit("0")


@pytest.mark.parametrize("charged", [True, False])
def test_a_keeper_decision_survives_an_interrupted_submit(trio, buyer, net, charged):
    three = trio(checks())
    lose = net.drop_reply if charged else net.drop_request
    lose(sender="desk", to="keeper", operation="submit")
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "unknown"
    decision = (buyer.lookup(three.keeper.desk, acceptance)["receipt"] if charged
                else refusal_of(three, acceptance))
    net.stop("keeper")

    def forward():
        buyer.submit(three.desk, decision, evidence=three.evidence())

    def check(point):
        if charged:
            row = three.seller.store.row("SELECT receipt FROM sales_operations")
            saved = encoding.parse(row["receipt"]) == decision
        else:
            saved = three.seller.store.row("SELECT 1 FROM sales_signed WHERE kind = 'keeper-refusal'")
        if not saved:
            forward()
        found = buyer.lookup(three.desk, acceptance)
        assert found["operation"]["state"] == ("ready" if charged else "failed"), point
        assert bool(found["answer"]) == charged
        assert three.kept(three.seller.party) == credit("2.00" if charged else "0")
        assert three.seller.desk.problems() == []

    assert three.seller.crash_everywhere(forward, check) > 2


def test_a_record_keeper_that_contradicts_itself_is_shown_to_the_owner(trio, buyer, net):
    """Both records are kept as evidence, and the one that came first still counts (WIR-036, WIR-041)."""
    three = trio(failing(RuntimeError("The line broke"), "action"))
    _, acceptance, reply = three.buy()
    keeper, first = three.keeper.party, reply["receipt"]
    twice = changed(keeper, first, receipt_id="another-receipt")
    refused("BINDING_MISMATCH", buyer.submit, three.desk, twice, evidence=three.evidence())
    [fault] = three.seller.store.faults()
    assert (fault.party, fault.about, fault.first, fault.second) == (keeper.id, digest(acceptance), first, twice)
    assert buyer.lookup(three.desk, acceptance)["receipt"] == first


def test_a_record_keeper_cannot_refuse_what_it_has_charged(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action"))
    keeper = three.keeper.party
    _, acceptance, reply = three.buy()
    first = reply["receipt"]
    three.desk.deliver(buyer.id, acceptance["operation_key"], "Done")
    charged = buyer.lookup(three.desk, acceptance)["receipt"]
    assert buyer.submit(three.desk, first, evidence=three.evidence())[0]["state"] == "ready"  # An old one that is late
    refusal = keeper.sign("wwap.operation", **{
        "operation_id": "bank-1", "operation_key": acceptance["operation_key"], "issuer": keeper.id, "caller": buyer.id,
        "acceptance_digest": digest(acceptance), "state": "refused", "revision": "1", "recorded_at": soon(net),
        "answer_digest": None, "receipt_digest": None, "code": None})
    buyer.submit(three.desk, refusal, evidence=three.evidence())
    [fault] = three.seller.store.faults()
    assert (fault.party, fault.first, fault.second) == (keeper.id, refusal, charged)
    assert buyer.lookup(three.desk, acceptance)["receipt"] == charged and three.desk.sales()[0].state == "ready"


def wrong(three, kind, change):
    """Let the record keeper change its replies to `lookup`, or to Submit with this type of record. Returns the cure."""
    desk = three.keeper.desk
    table = desk._answers if kind == "lookup" else desk._takes
    honest = table[kind]
    table[kind] = lambda body: change(honest(body))

    def cure():
        table[kind] = honest
    return cure


def refusal_of(three, acceptance, **members):
    party = three.keeper.party
    return party.sign("wwap.operation", **{
        "operation_id": "bank-1", "operation_key": acceptance["operation_key"], "issuer": party.id,
        "caller": three.buyer.id, "acceptance_digest": digest(acceptance), "state": "refused", "revision": "1",
        "recorded_at": soon(three.net), "answer_digest": None, "receipt_digest": None, "code": None, **members})


def test_no_work_begins_for_a_part_of_the_price(trio, buyer, net):
    calls = []
    three = trio(checks(calls=calls))
    quote, acceptance = three.order()
    three.set_aside(quote, acceptance)
    keeper = three.keeper.party
    cure = wrong(three, "lookup", lambda reply: {
        **reply, "receipt": changed(keeper, reply["receipt"], still_chargeable=credit("1.99").record())})
    assert buyer.hand_in(three.desk, acceptance)["operation"]["state"] == "accepted" and calls == []
    cure()
    cure = wrong(three, "lookup", lambda reply: {
        **reply, "receipt": None, "operation": refusal_of(three, acceptance, acceptance_digest=raw_digest(b"other"))})
    assert buyer.lookup(three.desk, acceptance)["operation"]["state"] == "accepted"  # A refusal of something else
    cure()
    assert calls == []


def test_a_wrong_receipt_beside_the_acceptance_changes_nothing(trio, buyer, net):
    calls = []
    three = trio(checks(calls=calls))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    net.stop("keeper")
    other = changed(three.keeper.party, receipt, rail="prepaid")
    reply = buyer.hand_in(three.desk, acceptance, other, evidence=three.evidence())
    assert reply["operation"]["state"] == "accepted" and reply["receipt"] is None and calls == []
    three.keeper.restart()
    assert buyer.lookup(three.desk, acceptance)["operation"]["state"] == "ready"
    assert three.seller.store.faults() == []  # The wrong one was never kept


@pytest.mark.parametrize("found", ["less", "refusal", "both"])
def test_an_answer_that_is_not_paid_is_not_shown(trio, buyer, net, found):
    three = trio(checks())
    keeper = three.keeper.party
    cure = wrong(three, "wwap.answer", lambda records_: [
        changed(keeper, records_[0], charged=credit("1.99").record(),
                payees=[{**records_[0]["payees"][0], "amount": "199"}])
        if found == "less" else refusal_of(three, buyer.last), *(records_ if found == "both" else ())])
    quote, buyer.last = three.order()
    receipt = three.set_aside(quote, buyer.last)
    reply = buyer.hand_in(three.desk, buyer.last, receipt, evidence=three.evidence())
    if found == "both":
        # The paid receipt still counts. Keep the refusal as evidence of the contradiction.
        assert reply["operation"]["state"] == "ready" and reply["answer"] is not None
        assert amounts(reply["receipt"]) == (200, 0, 0)
        assert len(three.seller.store.faults()) == 1
        cure()
        net.advance(60)
        assert three.desk.sales()[0].returned == credit("0") and three.kept(buyer) == credit("18.00")
        return
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "CHARGE_REFUSED")
    assert buyer.lookup(three.desk, buyer.last)["answer"] is None
    cure()
    net.advance(60)
    [sale] = three.desk.sales()
    assert len(three.seller.store.faults()) == {"less": 0, "refusal": 1}[found]
    if found != "less":  # The provider learns that it was paid, and gives it back
        assert (sale.returned, sale.to_return) == (credit("2.00"), credit("0")) and three.kept(buyer) == credit("20.00")
    else:  # The record keeper does not know its own receipt, so the owner has to look at this
        assert sale.to_return == credit("1.99") and "1.99" in three.desk.problems()[0]


@pytest.mark.parametrize("result", ["wrong", "missing"])
def test_a_wrong_result_does_not_pay_a_refund_twice(trio, buyer, net, result):
    three = trio(checks())
    _, acceptance, _ = three.buy()
    keeper = three.keeper.party
    cure = wrong(three, "wwap.payment", lambda found: [
        changed(keeper, found[0], payment_digest=raw_digest(b"other")), *found[1:]] if result == "wrong" else found[1:])
    sale = three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    assert (sale.returned, sale.to_return) == (credit("0"), credit("0.50"))
    cure()
    net.advance(30)
    assert three.desk.sales()[0].returned == credit("0.50") and three.kept(buyer) == credit("18.50")


def test_a_refund_waits_until_the_provider_has_the_money(trio, buyer, net):
    """A record keeper does not lend, so the provider owes it to the caller until then (TRD-042)."""
    three = trio(checks())
    _, acceptance, _ = three.buy()
    seller = three.seller.party.id
    three.accounts.pay_out(seller, credit("2.00"), name="earnings")
    sale = three.desk.refund(buyer.id, acceptance["operation_key"])
    assert (sale.returned, sale.to_return) == (credit("0"), credit("2.00"))
    assert "2.00 test:credit for operation" in three.desk.problems()[0] and three.kept(buyer) == credit("18.00")
    three.accounts.pay_in(seller, credit("2.00"), name="more")
    net.advance(30)
    assert three.desk.sales()[0].returned == credit("2.00") and three.kept(buyer) == credit("20.00")
    assert three.desk.problems() == [] == three.accounts.problems()


def test_a_key_that_may_not_spend_makes_no_refund(trio, buyer, net):
    three = trio(checks())
    _, acceptance, _ = three.buy()
    honest = three.seller.keys.sign

    def careful(record, purpose, beside=()):
        if purpose == "spend":
            raise Refused("NOT_AUTHORIZED", "This key does not spend")
        return honest(record, purpose, beside)
    three.seller.keys.sign = careful
    assert three.desk.refund(buyer.id, acceptance["operation_key"]).to_return == credit("2.00")
    three.seller.keys.sign = honest
    net.advance(30)
    assert three.desk.sales()[0].returned == credit("2.00")


def test_what_waits_for_the_record_keeper_is_signed_again_after_a_change_of_keys(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=86_400))
    _, acceptance, _ = three.buy()
    party, name = three.seller.party, acceptance["operation_key"]

    def new_keys(worker):
        party.revocations.append(party.revoke(*party.delegations))
        party.delegations, party.worker = [party.delegate(worker, limits=[limit(5_000, 20_000)])], worker

    def later():
        three.keeper.restart()
        three.keeper.store.evidence.learn(party.evidence().body())  # It knows already that the old key is gone
        for _ in range(4):
            net.advance(15)
        return three.desk.sales()[0]
    net.stop("keeper")
    assert three.desk.deliver(buyer.id, name, "Done").state == "unknown"
    for decide in (lambda: three.desk.deliver(buyer.id, name, "Other"), lambda: three.desk.fail(buyer.id, name)):
        with pytest.raises(StoreError, match="Its state is unknown"):  # The charge may have taken place
            decide()
    new_keys("desk-second")
    assert (later().state, later().charged) == ("ready", credit("2.00"))
    net.stop("keeper")
    assert three.desk.refund(buyer.id, name).to_return == credit("2.00")
    new_keys("desk-third")
    assert later().returned == credit("2.00") and three.kept(buyer) == credit("20.00")
    assert three.accounts.problems() == []


@pytest.mark.parametrize("change", ["keys", "expired"])
def test_a_refund_whose_result_was_lost_is_booked_once(trio, buyer, net, change):
    """After a change of keys the payment keeps its name, and only a signed `refused` ends it (TRD-042)."""
    three = trio(checks())
    _, acceptance, _ = three.buy()
    party = three.seller.party
    three.accounts.pay_in(party.id, credit("5.00"), name="savings")  # So it could pay too much
    if change == "keys":
        net.drop_reply(sender="desk", to="keeper", operation="submit")
    else:
        net.stop("keeper")
    assert three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50")).to_return == credit("0.50")
    if change == "expired":
        net.advance(timedelta(days=31).total_seconds())
        three.keeper.restart()
    for one in (party, three.keeper.party):  # The first working keys end after 30 days
        one.worker = f"{one.name}-second"
        one.delegations = [one.delegate(one.worker, limits=[limit(5_000, 20_000)], expires_at=soon(net, days=30))]
    for _ in range(3):
        net.advance(3_600)
    [sale] = three.desk.sales()
    assert (sale.returned, sale.to_return) == (credit("0.50"), credit("0"))
    assert (three.kept(buyer), three.kept(party)) == (credit("18.50"), credit("6.50"))


@pytest.mark.parametrize("waits_for", ["hold", "charge", "release"])
def test_a_silent_record_keeper_is_asked_less_and_less(trio, buyer, net, waits_for):
    three = trio(failing(ValueError("No idea"), "action" if waits_for == "charge" else "answer", deliver_within=86_400))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    beside = () if waits_for == "hold" else (receipt,)
    net.stop("keeper")
    reply = buyer.hand_in(three.desk, acceptance, *beside, evidence=three.evidence())
    if waits_for == "charge":
        assert three.desk.deliver(buyer.id, acceptance["operation_key"], "Done").state == "unknown"
    before = net.count(sender="desk", to="keeper")
    for _ in range(80):  # 20 minutes. The waits are 20, 40, 80, 160, 320 and 640 seconds.
        net.advance(15)
    assert 4 <= net.count(sender="desk", to="keeper") - before <= 7, reply["operation"]["state"]
    three.keeper.restart()
    if waits_for != "release":  # A question of the caller does not wait
        buyer.lookup(three.desk, acceptance)
    else:
        net.advance(3_600)
    assert three.desk.sales()[0].state == ("ready" if waits_for == "charge" else "failed")
    assert three.kept(buyer) == credit("18.00" if waits_for == "charge" else "20.00")


def test_a_provider_that_crashes_is_paid_once(trio, buyer):
    three = trio(checks(quote_seconds=3_600))
    quote, acceptance = three.order(expires_at=soon(three.net, 3_600))
    receipt = three.set_aside(quote, acceptance)

    def check(point):
        found = finished(three.seller, buyer, acceptance)
        assert found["operation"]["state"] == "ready" and amounts(found["receipt"]) == (200, 0, 0), point
        assert found["content"] and three.kept(three.seller.party) == credit("2.00")
    points = three.seller.crash_everywhere(
        lambda: buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence()), check, three.keeper)
    assert points > 12


def test_a_record_keeper_that_crashes_charges_once(trio, buyer):
    three = trio(checks())
    quote, acceptance = three.order()
    answer = answered(three, quote, acceptance)

    def act():
        three.set_aside(quote, acceptance)
        buyer.submit(three.keeper.desk, answer, evidence=three.evidence())

    def check(point):
        act()
        assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("18.00"), credit("2.00")), point
        assert three.accounts.problems() == [] == three.keeper.desk.problems()
        assert amounts(buyer.lookup(three.keeper.desk, acceptance)["receipt"]) == (200, 0, 0)
    assert three.keeper.crash_everywhere(act, check) > 5


def test_a_close_waits_for_the_provider_or_the_delivery_time(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    quote, acceptance, reply = three.buy()
    keeper = three.keeper.desk
    closed = buyer.close(keeper, acceptance, audience=three.desk)
    assert closed["operation"] is None and amounts(closed["receipt"]) == (0, 0, 200)
    for _ in range(59):  # Both are reachable all the time, so no date moves
        net.advance(15)
    assert amounts(buyer.close(keeper, acceptance, audience=three.desk)["receipt"]) == (0, 0, 200)
    net.advance(15)
    closed = buyer.close(keeper, acceptance, audience=three.desk)
    assert (closed["operation"]["state"], closed["operation"]["issuer"]) == ("refused", three.keeper.party.id)
    assert amounts(closed["receipt"]) == (0, 0, 0) and closed["receipt"]["revision"] == "2"
    assert closed["operation"]["receipt_digest"] == digest(closed["receipt"])
    exchange.check_reply(quote, acceptance, closed["operation"], at=net.clock.now())
    assert three.kept(buyer) == credit("20.00")
    # The provider can deliver now, and it is not paid any more. Its caller sees that nothing was sold.
    refused("NOT_AUTHORIZED", buyer.submit, keeper, answered(three, quote, acceptance), evidence=three.evidence())
    sale = three.desk.deliver(buyer.id, acceptance["operation_key"], "Done")
    assert (sale.state, sale.code) == ("failed", "CHARGE_REFUSED")
    assert buyer.lookup(three.desk, acceptance)["answer"] is None


def test_a_close_without_any_papers_bars_the_key(trio, buyer, net):
    three = trio(checks())
    quote, acceptance = three.order()
    closed = buyer.close(three.keeper.desk, acceptance, audience=three.desk)
    assert (closed["operation"]["state"], closed["receipt"]) == ("refused", None)
    three.keeper.restart()
    repeated = three.set_aside(quote, acceptance)
    assert digest(repeated) == digest(closed["operation"])
    # The provider asks, gets the signed refusal and ends the operation.
    reply = buyer.hand_in(three.desk, acceptance)
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "CHARGE_REFUSED")


def test_a_provider_that_fails_frees_the_money_elsewhere(trio, buyer, net):
    three = trio(failing(ValueError("No idea")))
    net.refuse_connection(sender="desk", to="keeper", times=1)
    quote, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "failed" and three.kept(buyer) == credit("18.00")
    # The receipt of the money that is still set aside is not the one that ends this operation (WIR-034).
    assert amounts(reply["receipt"]) == (0, 0, 200) and reply["operation"]["receipt_digest"] is None
    net.advance(30)
    assert three.kept(buyer) == credit("20.00")
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"] == reply["operation"]
    assert amounts(found["receipt"]) == (0, 0, 0) and found["receipt"]["issuer"] == three.keeper.party.id
    refusal = buyer.lookup(three.keeper.desk, acceptance)["operation"]
    assert refusal["state"] == "refused" and refusal["issuer"] == three.keeper.party.id
    assert three.seller.store.rows("SELECT * FROM sales_operations WHERE todo = 1") == []


def test_the_signed_end_beside_a_close_frees_the_money(trio, buyer, net):
    three = trio(failing(ValueError("No idea")))
    net.partition([three.seller.name], [three.keeper.name])
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "failed" and three.kept(buyer) == credit("18.00")
    forged = {**reply["operation"], "revision": "9"}
    record = buyer.question(three.desk, acceptance, "wwap.close")
    body = {"record": record, "with": [forged], "evidence": three.evidence()}
    assert buyer.send(three.keeper.desk, "close", body)["operation"] is None
    closed = buyer.send(three.keeper.desk, "close", {**body, "with": [reply["operation"]]})
    assert closed["operation"]["state"] == "refused" and three.kept(buyer) == credit("20.00")


def test_a_refund_through_the_record_keeper(trio, buyer, net):
    three = trio(checks())
    _, acceptance, reply = three.buy()
    name = acceptance["operation_key"]
    net.drop_reply(sender="desk", to="keeper", operation="submit")
    sale = three.desk.refund(buyer.id, name, credit("0.50"))
    assert (sale.returned, sale.to_return) == (credit("0"), credit("0.50"))
    net.advance(60)
    assert three.desk.sales()[0].returned == credit("0.50") and three.kept(buyer) == credit("18.50")
    assert three.desk.refund(buyer.id, name, credit("0.50")).to_return == credit("0")
    assert three.desk.refund(buyer.id, name).returned == credit("2.00")
    after = buyer.lookup(three.desk, acceptance)
    found = after["receipt"]
    assert after["operation"]["receipt_digest"] == digest(found)
    assert int(after["operation"]["revision"]) > int(reply["operation"]["revision"])
    assert (found["status"], found["revision"]) == ("reversed", "4") and three.kept(buyer) == credit("20.00")
    assert found == buyer.lookup(three.keeper.desk, acceptance)["receipt"]


def test_a_payee_hears_of_a_payment(trio, buyer, net):
    """The record keeper sends the payment, the result and the new receipt to whoever got the money (TRD-042)."""
    three = trio(checks())
    received, errors = [], []

    class Listener:
        def handle(self, operation, body):
            received.append((operation, [body["record"]["type"], *(item["type"] for item in body["with"])]))
            if errors:
                raise Refused(errors.pop(0), "Not now")
            return {"records": [], "objects": [], "evidence": buyer.evidence()}
    net.attach("buyer", Listener())
    three.keeper.store.evidence.take_manifest(buyer.party.manifest(
        endpoints={"https": [net.locator("nobody"), net.locator("buyer")]}, issued_at=soon(net), revision=1))
    _, acceptance, _ = three.buy()
    net.drop_reply(sender="keeper", to="buyer")
    three.desk.refund(buyer.id, acceptance["operation_key"])
    for _ in range(4):
        net.advance(30)
    assert received == [("submit", ["wwap.payment", "wwap.payment-result", "wwap.receipt"])] * 2
    _, second, _ = three.buy()
    net.stop("buyer")
    three.desk.refund(buyer.id, second["operation_key"])
    before = net.count(sender="keeper", to="buyer")
    for _ in range(40):  # 20 minutes
        net.advance(30)
    assert 3 <= net.count(sender="keeper", to="buyer") - before <= 7
    errors += ["BUSY", "MALFORMED"]
    net.attach("buyer", Listener())
    for _ in range(6):
        net.advance(3_600)
    assert len(received) == 4  # Once more after BUSY, and never again after another refusal


def test_marked_money_stays_marked_at_the_provider(trio, buyer, net):
    three = trio(checks(), paid_in="1.00")
    until = net.clock.now() + timedelta(days=60)
    three.accounts.pay_in(buyer.id, credit("5.00"), name="debit", reversible_until=until)
    _, acceptance, reply = three.buy()
    assert reversible_until(reply["receipt"], net.clock.now()) == until
    assert three.desk.sales()[0].reversible_until == until == three.keeper.desk.sales()[0].reversible_until
    earned = three.accounts.balance(three.seller.party.id, "test:credit")
    assert (earned.free, earned.firm) == (credit("2.00"), credit("1.00"))


# The clock of a record keeper (WIR-057)

def test_an_answer_that_was_stored_in_time_is_paid_after_an_outage(trio, buyer, net):
    """The time moved at the record keeper, and what counts for the provider is when it stored the answer."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    quote, acceptance, _ = three.buy()
    known = parse_time(acceptance["expires_at"]) + timedelta(seconds=600)
    net.stop("keeper")
    net.advance(599)
    sale = three.desk.deliver(buyer.id, acceptance["operation_key"], "Done")
    assert (sale.state, sale.charged) == ("unknown", credit("0"))
    net.advance(7_200)
    three.keeper.restart()
    three.seller.restart()
    net.advance(3_600)
    [sale] = three.desk.sales()
    assert net.clock.now() > known and (sale.state, sale.charged) == ("ready", credit("2.00"))


def later(net, seconds, then):
    """`then`, but with a clock that has moved on before it."""
    def slow(*given, **options):
        net.clock.advance(seconds)
        return then(*given, **options)
    return slow


@pytest.mark.parametrize("how", ["owner", "handler", "keys"])
def test_a_late_answer_costs_nothing_at_a_separate_record_keeper(trio, buyer, net, how):
    """The record keeper would still charge, because it counts from the end of the acceptance (WIR-034)."""
    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind="action", deliver_within=60)
        def check(question: str) -> str:
            if how == "owner":
                raise RuntimeError("The line broke")
            net.clock.advance(60 if how == "handler" else 0)
            return "It took place"
    three = trio(set_up)
    if how == "keys":  # Somebody has to touch the key
        sign_now = three.seller.keys.sign
        slowly = later(net, 60, sign_now)
        three.seller.keys.sign = lambda record, *given, **options: (
            slowly if record["type"] == "wwap.answer" else sign_now)(record, *given, **options)
    _, acceptance, _ = three.buy()
    if how == "owner":
        net.advance(60)
        three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place")
    # The action took place, so the caller learns of it and pays nothing.
    found = buyer.lookup(three.desk, acceptance)
    assert (found["operation"]["state"], unb64(found["content"])) == ("ready", b"It took place")
    assert found["answer"]["extensions"] == {"charge/1": ["0"]} and amounts(found["receipt"]) == (0, 0, 0)
    assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("20.00"), credit("0"))


def test_a_late_check_has_failed_at_a_separate_record_keeper(trio, buyer, net):
    three = trio(checks(deliver_within=60))
    three.seller.keys.sign = later(net, 60, three.seller.keys.sign)
    _, acceptance, reply = three.buy()
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "NOT_DELIVERED_IN_TIME")
    assert reply["answer"] is None and three.kept(buyer) == credit("20.00")


@pytest.mark.parametrize("last", [59, 60])
def test_the_delivery_time_ends_at_its_last_instant(trio, buyer, net, last):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, _ = three.buy()
    net.clock.advance(last)
    sale = three.desk.deliver(buyer.id, acceptance["operation_key"], "Done")
    assert sale.state == "ready" and sale.charged == (credit("2.00") if last == 59 else credit("0"))


def test_a_new_delivery_time_stands_in_the_receipt(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    _, acceptance, reply = three.buy()
    net.stop("keeper")
    net.advance(7_200)
    three.keeper.restart()
    closed = buyer.close(three.keeper.desk, acceptance, audience=three.desk)
    until = parse_time(acceptance["expires_at"]) + timedelta(seconds=600 + 7_200 + 3_600)
    assert closed["operation"] is None and amounts(closed["receipt"]) == (0, 0, 200)
    assert closed["receipt"]["extensions"] == {"charge-until/1": format_time(until)}
    assert closed["receipt"]["previous"] == digest(reply["receipt"])
    records.check(closed["receipt"], "wwap.receipt")


def test_a_quiet_record_keeper_calls_its_own_address(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    _, acceptance, _ = three.buy()
    for _ in range(80):
        net.advance(15)
    assert 20 < net.count("manifest", sender="keeper", to="keeper") <= 40  # Every 30 seconds is enough
    # It was reachable all the time, so the delivery time has passed.
    assert buyer.close(three.keeper.desk, acceptance, audience=three.desk)["operation"]["state"] == "refused"


def test_a_test_that_does_not_come_back_is_no_note(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    _, acceptance, _ = three.buy()
    net.drop_reply(sender="keeper", to="keeper", times=1_000)
    for _ in range(80):
        net.advance(15)
    assert buyer.close(three.keeper.desk, acceptance, audience=three.desk)["operation"] is None


def test_a_message_from_the_own_network_is_no_note(trio, buyer, net):
    """It does not show that others can reach the record keeper, so their time can still move."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=600))
    _, acceptance, _ = three.buy()
    keeper, last = three.keeper.desk, net.clock.now()
    net.clock.advance(7_200)
    inside = keeper.handle("close", {"record": buyer.question(three.desk, acceptance, "wwap.close"), "with": [],
                                     "evidence": buyer.evidence()})
    assert (inside["operation"], keeper.clock.now()) == (None, last)
    outside = buyer.close(keeper, acceptance, audience=three.desk)
    assert (outside["operation"], keeper.clock.now()) == (None, net.clock.now())
    until = parse_time(acceptance["expires_at"]) + timedelta(seconds=600 + 7_200 + 3_600)
    assert outside["receipt"]["extensions"] == {"charge-until/1": format_time(until)}


# Lost records, with a separate record keeper

def test_a_record_keeper_signs_its_receipt_again_with_new_keys(trio, buyer, net):
    three = trio(checks())
    _, acceptance, reply = three.buy()
    party = three.keeper.party
    party.delegations = [party.delegate("keeper-second", delegation_id="another-delegation")]
    party.worker = "keeper-second"
    found = buyer.lookup(three.keeper.desk, acceptance)["receipt"]
    assert digest(found) == digest(reply["receipt"])
    assert found["signatures"] == sign(reply["receipt"], "keeper-second")["signatures"]
    # The provider learns the new keys with the reply that they signed.
    assert three.desk.refund(buyer.id, acceptance["operation_key"]).returned == credit("2.00")


def test_a_record_keeper_takes_its_records_back_from_both_sides(trio, buyer, net, tmp_path):
    three = trio(checks())
    three.keeper.store.copy_to(tmp_path / "copy")
    quote, acceptance, reply = three.buy()
    net.advance(10)
    restored(three.keeper, tmp_path / "copy")
    keeper = three.keeper.desk
    refused("BUSY", buyer.lookup, keeper, acceptance)
    manifest = keeper.announce_loss()
    assert "records-lost/1" in manifest["extensions"]
    papers = quote, acceptance

    def give_back(who, evidence):
        question = who.sign("wwap.lookup", caller=who.id, audience=keeper.identity,
                            operation_key=acceptance["operation_key"], acceptance_digest=digest(acceptance),
                            nonce=encoding.new_identifier(), issued_at=soon(net))
        return buyer.submit(keeper, reply["receipt"], *papers, question, evidence=evidence)
    refused("BUSY", give_back, buyer, three.evidence())
    # The provider can lose by it as well, so its signature is needed too.
    assert give_back(three.seller.party, three.evidence()) == [reply["receipt"]]
    assert buyer.lookup(keeper, acceptance)["receipt"] == reply["receipt"]
    assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("18.00"), credit("2.00"))
    assert three.accounts.problems() == []
    # The provider names this receipt when it returns the money. A revocation of its working key can be among the
    # lost records, so its identity keys have to show themselves there first (WIR-021).
    keeper.rebuilt()
    assert three.desk.refund(buyer.id, acceptance["operation_key"]).to_return == credit("2.00")
    party = three.seller.party
    question = party.sign("wwap.lookup", by="desk-first", caller=party.id, audience=keeper.identity,
                          operation_key=acceptance["operation_key"], acceptance_digest=digest(acceptance),
                          nonce=encoding.new_identifier(), issued_at=soon(net))
    net.transport("desk").send(net.locator("keeper"), "lookup", {"record": question, "evidence": three.evidence()})
    net.advance(30)
    revised = buyer.lookup(keeper, acceptance)["receipt"]
    assert revised["answer_digest"] == reply["receipt"]["answer_digest"] == digest(reply["answer"])
    assert revised["previous"] == digest(reply["receipt"])
    assert three.desk.sales()[0].returned == credit("2.00") and three.kept(buyer) == credit("20.00")
    assert three.kept(three.seller.party) == credit("0")


@pytest.mark.parametrize("newest_first", [True, False])
def test_the_newest_receipt_counts_after_a_loss(trio, buyer, net, tmp_path, newest_first):
    """The caller holds the receipt for the hold, and the provider the one for the charge (WIR-053)."""
    three = trio(checks())
    three.keeper.store.copy_to(tmp_path / "copy")
    quote, acceptance = three.order()
    hold = three.set_aside(quote, acceptance)
    charge = buyer.hand_in(three.desk, acceptance, hold, evidence=three.evidence())["receipt"]
    net.advance(10)
    restored(three.keeper, tmp_path / "copy")
    keeper, provider = three.keeper.desk, three.seller.party
    keeper.announce_loss()

    def give_back(who, receipt):
        question = who.sign("wwap.lookup", caller=who.id, audience=keeper.identity, nonce=encoding.new_identifier(),
                            operation_key=acceptance["operation_key"], acceptance_digest=digest(acceptance),
                            issued_at=soon(net))
        return buyer.submit(keeper, receipt, quote, acceptance, question, evidence=three.evidence())
    first, second = ((provider, charge), (buyer, hold)) if newest_first else ((buyer, hold), (provider, charge))
    refused("BUSY", give_back, *first)
    assert give_back(*second) == [charge]
    assert buyer.lookup(keeper, acceptance)["receipt"] == charge
    assert (three.kept(buyer), three.kept(provider)) == (credit("18.00"), credit("2.00"))
    assert three.accounts.problems() == []


def test_a_receipt_for_a_charge_from_before_a_loss_gives_the_money_back(trio, buyer, net, tmp_path):
    """The answer is gone, so a caller that asks for it gets its money, and nothing is made twice (WIR-035)."""
    calls = []
    three = trio(checks(calls=calls), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    _, acceptance, _ = three.buy()
    net.advance(10)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    assert three.desk.recover().found == 1
    net.advance(60)
    # The caller may have the answer already. As long as it does not ask, nothing changes.
    assert three.desk.sales()[0].state == "unknown" and three.kept(buyer) == credit("18.00")
    found = buyer.lookup(three.desk, acceptance)
    assert (found["operation"]["state"], found["content"]) == ("failed", None) and calls == [1]
    net.advance(60)
    assert amounts(buyer.lookup(three.desk, acceptance)["receipt"]) == (200, 200, 0)
    assert three.kept(buyer) == credit("20.00") and three.desk.problems() == []


def test_an_owner_can_say_at_once_that_every_record_is_here(seller, buyer, tmp_path):
    place = seller(checks())
    place.store.copy_to(tmp_path / "copy")
    buyer.quote(place.desk)
    restored(place, tmp_path / "copy").rebuilt()  # Before anything else is written
    assert not place.store.restart.pending(SELLING) and place.desk.problems() == []


def test_a_sale_whose_input_was_lost_is_failed_and_costs_nothing(trio, buyer, net, tmp_path):
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    quote, acceptance = three.order()
    three.set_aside(quote, acceptance)
    net.advance(10)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    assert three.desk.recover().found == 1
    net.advance(30)
    found = buyer.lookup(three.desk, acceptance)
    assert (found["operation"]["state"], found["operation"]["code"]) == ("failed", "COULD_NOT_COMPLETE")
    assert three.kept(buyer) == credit("20.00")


def test_a_record_keeper_cannot_invent_a_sale(trio, buyer, net, tmp_path):
    """A quote without a good signature of the provider binds it to nothing, whoever sends it."""
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    quote, acceptance = three.order()
    three.set_aside(quote, acceptance)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    cure = wrong(three, "lookup", lambda reply: {
        **reply, "with": [{**quote, "signatures": acceptance["signatures"]}, acceptance]})
    result = three.desk.recover()
    assert (result.found, result.silent) == (0, (three.keeper.party.id,)) and three.desk.sales() == []
    cure()
    assert three.desk.recover().complete and len(three.desk.sales()) == 1


def test_a_sale_after_a_loss_can_use_a_quote_checked_before_the_key_change(trio, buyer, net, tmp_path):
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    party = three.seller.party
    quote, acceptance = three.order()
    three.set_aside(quote, acceptance)
    with Store.create(tmp_path / "prior", clock=net.clock, flush_disk=False) as prior:
        prior.evidence.remember(prior.evidence.verify(quote, "wwap.quote", evidence=party.evidence()))

    net.advance(2)
    party.records.append(party.replace_keys(issued_at=soon(net)))
    party.worker, party.delegations = "desk-next", []
    restored(three.seller, tmp_path / "copy")
    assert not three.desk.recover().complete and not three.desk.sales()
    with Store.create(tmp_path / "empty", clock=net.clock, flush_disk=False) as empty:
        assert not three.desk.recover(prior_quotes=empty.evidence).complete
        assert not three.desk.sales()
    with Store.look(tmp_path / "prior", clock=net.clock) as prior:
        restore = wrong(three, "lookup", lambda reply: {
            **reply, "with": [{**quote, "signatures": acceptance["signatures"]}, acceptance]})
        assert not three.desk.recover(prior_quotes=prior.evidence).complete
        assert not three.desk.sales()
        restore()
        report = three.desk.recover(prior_quotes=prior.evidence)
        assert report.complete and report.found == 1
    sale, = three.desk.sales()
    assert sale.operation_key == acceptance["operation_key"] and sale.state == "unknown"
    assert three.kept(buyer) == credit("18.00")
    assert three.desk.recover().found == 0


@pytest.mark.parametrize("incomplete", ["missing", "different"])
def test_keeper_receipt_is_required_before_a_recovered_sale_is_visible(trio, buyer, tmp_path, incomplete):
    three = trio(checks(), recover=True)
    other_quote, other_acceptance = three.order()
    other = three.set_aside(other_quote, other_acceptance)
    buyer.hand_in(three.desk, other_acceptance, other, evidence=three.evidence())
    three.seller.store.copy_to(tmp_path / "copy")
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    restore = wrong(three, "lookup", lambda reply: {**reply, "receipt": other if incomplete == "different" else None})
    failed = three.desk.recover()
    assert not failed.complete
    assert [s.operation_key for s in three.desk.sales()] == [other_acceptance["operation_key"]]
    restore()
    report = three.desk.recover()
    assert report.complete and report.found == 1
    recovered, = three.desk.sales("unknown")
    assert recovered.operation_key == acceptance["operation_key"]
    assert digest(recovered.receipt) == digest(receipt)


def test_an_interrupted_recovery_keeps_the_sale_and_receipt_together(trio, buyer, tmp_path):
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}

    def check(point):
        before = three.desk.sales()
        assert not before or before[0].receipt is not None, point
        report = three.desk.recover()
        assert report.complete and report.found + len(before) == 1, point
        sale, = three.desk.sales()
        assert sale.state == "unknown" and digest(sale.receipt) == digest(receipt), point
        assert three.kept(buyer) == credit("18.00") and three.kept(three.seller.party) == credit("0.00")

    assert three.seller.crash_everywhere(lambda: three.desk.recover(), check, three.keeper) > 2


def test_what_a_provider_bought_itself_is_no_sale(trio, buyer, seller, net, tmp_path):
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    shop = seller(failing(RuntimeError("The line broke"), "action"), "shop", rails=[three.rail])
    desk = Buyer(net, "desk")
    desk.party = three.seller.party
    three.accounts.pay_in(desk.id, credit("5.00"), name="own money")
    quote = desk.quote(shop.desk)
    acceptance = desk.accept(quote)
    evidence = desk.evidence(shop.party, three.keeper.party)
    receipt = desk.submit(three.keeper.desk, acceptance, quote, evidence=evidence)[0]
    desk.hand_in(shop.desk, acceptance, receipt, evidence=evidence)
    buyer.quote(three.desk)
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    assert three.seller.store.restart.pending(SELLING)
    result = three.desk.recover()
    [listed] = three.desk._list_of(three.keeper.party.id)
    assert (listed["caller"], listed["provider"]) == (desk.id, shop.party.id)
    assert (result.found, result.complete) == (0, True) and three.desk.sales() == []


def test_records_of_somebody_else_belong_to_no_operation_here(trio, buyer, net):
    three = trio(checks())
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    refused("BINDING_MISMATCH", buyer.submit, three.desk, receipt, evidence=three.evidence())  # Not accepted yet
    buyer.hand_in(three.desk, acceptance, evidence=three.evidence())
    other = Party("other-keeper")
    refused("BINDING_MISMATCH", buyer.submit, three.desk, changed(other, receipt, issuer=other.id),
            evidence=buyer.evidence(other))


def test_a_provider_gets_its_sales_back_from_the_record_keeper(trio, buyer, net, tmp_path):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=86_400), recover=True)
    _, before, _ = three.buy()
    three.desk.deliver(buyer.id, before["operation_key"], "Done")
    three.seller.store.copy_to(tmp_path / "copy")
    quote, acceptance, _ = three.buy()
    net.advance(10)
    restored(three.seller, tmp_path / "copy")
    refused("BUSY", buyer.lookup, three.desk, acceptance)
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    result = three.desk.recover()
    assert (result.found, result.silent, result.complete) == (1, (), True)
    assert unb64(buyer.lookup(three.desk, before)["content"]) == b"Done"  # What the copy knows stays as it is
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "unknown" and amounts(found["receipt"]) == (0, 0, 200)
    assert any(acceptance["operation_key"] in text for text in three.desk.problems())
    sale = three.desk.fail(buyer.id, acceptance["operation_key"])
    assert sale.state == "failed" and three.kept(buyer) == credit("18.00")


def test_a_provider_reads_every_page_of_its_record_keeper(trio, buyer, net, tmp_path, monkeypatch):
    three = trio(failing(RuntimeError("The line broke"), "action"), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    bought = {three.buy()[1]["operation_key"] for _ in range(3)}
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    monkeypatch.setattr(exchange, "MAX_OPEN_OPERATIONS", 1)
    three.desk.MAX_PAGES = 2  # A list without an end does not keep the provider busy for ever
    result = three.desk.recover()
    assert (result.silent, result.complete) == ((three.keeper.party.id,), False)
    three.desk.MAX_PAGES = 3
    assert three.desk.recover().complete
    assert {sale.operation_key for sale in three.desk.sales("unknown")} == bought


def test_a_record_keeper_that_is_silent_keeps_the_provider_waiting(trio, buyer, net, tmp_path):
    three = trio(checks(), recover=True)
    three.seller.store.copy_to(tmp_path / "copy")
    three.buy()
    restored(three.seller, tmp_path / "copy")
    three.seller.keys.worker_of = {"recover": "desk-recovery"}
    net.stop("keeper")
    result = three.desk.recover()
    assert result.silent == (three.keeper.party.id,) and not result.complete
    assert three.seller.store.restart.pending(SELLING)


def test_a_record_keeper_of_real_money_needs_another_disk(net, tmp_path):
    with pytest.raises(StoreError, match="note"):
        Place(net, tmp_path, "keeper", lambda **details: RecordKeeper(**details, terms=TERMS, assets={"fiat:EUR": 6}))


# With the agents and the keys of this package

@pytest.fixture
def quick_keys(monkeypatch):
    """A hash in the place of each signature, for keys of every suite."""
    def mark(suite, public, message):
        return shake_256(b"only for tests" + public + message).digest(suites.SUITES[suite].signature_bytes)
    monkeypatch.setattr(suites, "sign", lambda suite, secret, message:
                        mark(suite, secret[-suites.SUITES[suite].public_bytes:], message))
    monkeypatch.setattr(suites, "verify", lambda suite, public, message, signature:
                        signature == mark(suite, public, message))


def test_agents_buy_through_a_record_keeper(quick_keys):
    """The wallet, the signer with its limits and this module agree about every record."""
    with LocalNetwork(clock=FakeClock("2026-12-22T10:00:00Z")) as net:
        me, desk, bank = net.agent("me", limit=credit("5.00")), net.agent("desk"), net.agent("bank")
        keeper = RecordKeeper(name="bank", store=bank.store, signer=bank.signer, terms=TERMS,
                              assets={"test:credit": 2}, endpoints=bank.endpoints, transport=net.transport("bank"))
        net.attach("bank", keeper)
        desk.desk.add_rail(Clearing(keeper.identity, net.locator("bank"), ["test:credit"]))
        notes = Source("Notes of ann", raw_digest(b"ann"), Party("ann").id, credit("0.50"))
        calls = []

        @desk.service("check", price=credit("2.00"), sources=[notes])
        def check(question: str, context: Context) -> str:
            calls.append(question)
            if "roof" in question:
                raise CouldNotComplete("The drawings show no roof")
            if "north" in question:
                context.source(notes)
            return "Section 4 names the north wall."
        until = net.clock.now() + timedelta(days=60)
        keeper.accounts.pay_in(me.identity, credit("3.00"), name="cash")
        keeper.accounts.pay_in(me.identity, credit("7.00"), name="debit", reversible_until=until)
        me.add_account(net.locator("bank"))
        first = me.ask(desk, "check", QUESTION)
        assert (first.text, first.paid, first.reversible_until) == (
            "Section 4 names the north wall.", credit("1.50"), None)
        net.drop_reply(sender="desk", to="bank", operation="submit")
        second = me.ask(desk, "check", "Is the north wall dry?")
        assert (second.paid, second.reversible_until, len(calls)) == (credit("2.00"), until, 2)
        with pytest.raises(WWAPError):
            me.ask(desk, "check", "Is the roof dry?")
        assert keeper.accounts.balance(me.identity, "test:credit").free == credit("6.50")
        assert keeper.accounts.balance(desk.identity, "test:credit").free == credit("3.00")
        for operation in me.history():
            assert operation.settled
        key = me.history()[0].operation_key
        assert key and me.store.faults() == [] == desk.store.faults() and keeper.problems() == []
