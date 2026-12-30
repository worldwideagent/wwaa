"""A charge that begins too late, and a larger refund that is forgotten beside a smaller one.

Both faults are in `wwaa.service`. The tests look at what the owner and the buyer are told and at
the money, and leave open how the service comes to the right end. No test makes a pause at the
record keeper, so no date moves there (WIR-057).
"""
import itertools
import threading
from contextlib import contextmanager, suppress

import pytest
from test_service import Card, amounts, buyer, checks, credit, failing, net, seller, trio  # noqa: F401
from test_store import quick_signatures  # noqa: F401

from wwaa.standard.encoding import unb64
from wwaa.standard.errors import Refused
from wwaa.store import StoreError

# A charge after the delivery time (WIR-034)
#
# The provider has 60 seconds from its first `accepted` record. The record keeper counts the same 60 seconds from the
# end of the acceptance, which is 300 seconds later. So it would still charge, and only the provider can know better.


def time_passes(net, seconds):
    """Everybody stays reachable meanwhile, as with a server that is always there."""
    for _ in range(seconds // 15):
        net.advance(15)
    net.advance(seconds % 15)


def slow_action(net, seconds):
    def set_up(desk):
        @desk.service("check", price=credit("2.00"), kind="action", deliver_within=60)
        def check(question: str) -> str:
            net.clock.advance(seconds)
            return "It took place"
    return set_up


def costs_nothing(three, acceptance):
    """Nothing is charged now or later, and in the end the buyer has all of its money."""
    buyer, keeper = three.buyer, three.keeper.desk
    charged, _, _ = amounts(buyer.lookup(keeper, acceptance)["receipt"])
    assert charged == 0, "The record keeper has charged for an answer that was stored too late"
    time_passes(three.net, 420)  # Now the time is over at the record keeper as well
    closed = buyer.close(keeper, acceptance, audience=three.desk)
    assert amounts(closed["receipt"]) == (0, 0, 0)
    assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("20.00"), credit("0"))
    [sale] = three.desk.sales()
    assert sale.charged == credit("0")


def test_an_answer_that_its_owner_delivers_too_late_costs_nothing_at_a_separate_record_keeper(trio, buyer, net):
    """WIR-034: an answer that is not stored when the delivery time has passed MUST NOT be charged.

    The service sent the answer of a late `deliver` to the record keeper, which still charged for it.
    """
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "unknown" and amounts(reply["receipt"]) == (0, 0, 200)
    time_passes(net, 61)
    with suppress(StoreError, Refused):  # The service may also refuse to take the answer now
        three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")
    costs_nothing(three, acceptance)


@pytest.mark.parametrize("by", ["owner", "handler"])
def test_the_buyer_gets_a_late_answer_of_an_action_for_nothing(trio, buyer, net, by):
    """The action took place, so the buyer has to learn that. It is delivered without a charge, and the state is `ready`."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60) if by == "owner"
                 else slow_action(net, 61))
    _, acceptance, _ = three.buy()
    if by == "owner":
        time_passes(net, 61)
        three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place")
    time_passes(net, 60)
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "ready" and unb64(found["content"]) == b"It took place"
    assert amounts(found["receipt"]) == (0, 0, 0) and three.kept(buyer) == credit("20.00")


def test_an_action_that_takes_longer_than_its_delivery_time_costs_nothing_at_a_separate_record_keeper(trio, net):
    """WIR-034: the same without the owner. The handler of the action itself came back too late.

    An action is `unknown` while it runs, and the end of the delivery time was looked at only in state `accepted`.
    """
    three = trio(slow_action(net, 61))
    _, acceptance, _ = three.buy()
    costs_nothing(three, acceptance)


def test_an_answer_that_is_signed_too_slowly_costs_nothing_at_a_separate_record_keeper(trio, net):
    """WIR-034 counts when the answer was stored, and it is signed before that.

    The service read the clock before it asked for the signature, so a slow signer made a late answer look early.
    """
    three = trio(checks(deliver_within=60))
    sign = three.seller.keys.sign

    def slowly(record, purpose, beside=()):
        if record["type"] == "wwap.answer":
            net.clock.advance(61)  # Somebody has to touch the key
        return sign(record, purpose, beside)
    three.seller.keys.sign = slowly
    _, acceptance, _ = three.buy()
    costs_nothing(three, acceptance)


@pytest.mark.parametrize("by", ["owner", "handler"])
def test_an_answer_that_was_stored_in_time_is_charged_also_when_it_is_sent_late(trio, buyer, net, by):
    """WIR-034 asks when the answer was stored and not when it leaves, also after a restart of the provider.

    This was right before. It is here so that nobody repairs the late charge with the time of sending.
    """
    three = trio(slow_action(net, 59) if by == "handler" else
                 failing(RuntimeError("The line broke"), "action", deliver_within=60))
    quote, acceptance = three.order()
    receipt = three.set_aside(quote, acceptance)
    net.partition([three.seller.name], [three.keeper.name])
    buyer.hand_in(three.desk, acceptance, receipt, evidence=three.evidence())
    if by == "owner":
        time_passes(net, 59)
        three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place")
    three.seller.restart()
    time_passes(net, 31)
    assert amounts(buyer.lookup(three.keeper.desk, acceptance)["receipt"]) == (0, 0, 200)
    net.heal()
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "ready" and unb64(found["content"]) == b"It took place"
    assert amounts(found["receipt"]) == (200, 0, 0)
    time_passes(net, 60)
    assert (three.kept(buyer), three.kept(three.seller.party)) == (credit("18.00"), credit("2.00"))


# A larger refund while a smaller one is on its way (WIR-035, WIR-036)

PATIENCE = 1
"""How many seconds the first thread waits for the second one. Only a service in which the second call waits for the
first one ever needs them: then the first one goes on, and the end has to be the same."""


class Meanwhile:
    """Something that a second thread does once, from its beginning to its end, while the first thread waits for it."""

    def __init__(self, act):
        self._act, self._thread, self._result, self._error = act, None, None, None

    @property
    def began(self):
        return self._thread is not None

    def __call__(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            self._thread.join(PATIENCE)

    def _run(self):
        try:
            self._result = self._act()
        except BaseException as error:  # `Crashed` is no Exception
            self._error = error

    def end(self):
        """Wait until the second thread is done. Returns what its call returned and the error that it raised."""
        assert self.began, "The first refund never came to the place where it waits"
        self._thread.join(10)
        assert not self._thread.is_alive(), "The second call never ends"
        return self._result, self._error

    def result(self):
        """What the second call returned. None when it was refused, so that whoever asked knows to ask again."""
        result, error = self.end()
        if error is not None and not isinstance(error, (StoreError, Refused)):
            raise error
        return result


class SlowCard(Card):
    """A card processor. Something else happens between a return and its confirmation."""

    def __init__(self):
        super().__init__()
        self.meanwhile, self.totals = lambda: None, []

    def give_back(self, payment, total):
        super().give_back(payment, total)
        self.totals.append(total.amount)
        self.meanwhile()


class SlowLine:
    """The `Transport` of a provider. Something else happens before the reply to a payment arrives."""

    def __init__(self, line, meanwhile):
        self._line, self._meanwhile = line, meanwhile

    def send(self, locator, operation, body, **options):
        reply = self._line.send(locator, operation, body, **options)
        if operation == "submit" and body["record"]["type"] == "wwap.payment":
            self._meanwhile()
        return reply


class ByCard:
    """A sale for 2.00 whose money goes back through a payment service outside."""

    def __init__(self, seller, trio, buyer):
        self.card = SlowCard()
        self.place = seller(checks(), rails=[self.card])
        _, self.acceptance, _ = buyer.buy(self.place.desk)

    def during_a_return(self, act):
        self.card.meanwhile = act

    def returned(self):
        assert self.card.totals == sorted(self.card.totals), "A total below an earlier one takes money away again"
        return sum(total.amount for total in self.card.returned.values())


class ByKeeper:
    """A sale for 2.00 whose money goes back with a signed payment at a separate record keeper."""

    def __init__(self, seller, trio, buyer):
        self.three = trio(checks())
        self.place = self.three.seller
        # With money of its own the provider could also pay too much.
        self.three.accounts.pay_in(self.place.party.id, credit("5.00"), name="savings")
        _, self.acceptance, _ = self.three.buy()

    def during_a_return(self, act):
        self.place.desk.transport = SlowLine(self.place.desk.transport, act)

    def returned(self):
        assert self.three.accounts.problems() == []
        back = self.three.kept(self.three.buyer).amount - 1_800
        assert self.three.kept(self.place.party).amount == 700 - back
        return back


def everything_is_back(sold, buyer):
    """The buyer has the whole price again, once, and nobody says anything else."""
    assert sold.returned() == 200, "The larger refund was forgotten"
    [sale] = sold.place.desk.sales()
    assert (sale.returned, sale.to_return) == (credit("2.00"), credit("0"))
    assert sold.place.desk.problems() == []
    receipt = buyer.lookup(sold.place.desk, sold.acceptance)["receipt"]
    assert amounts(receipt) == (200, 200, 0) and receipt["status"] == "reversed"


both_ways = pytest.mark.parametrize("way", [ByCard, ByKeeper], ids=["card", "record-keeper"])
both_orders = pytest.mark.parametrize("first", ["tick", "again"])


@both_ways
@both_orders
def test_a_larger_refund_during_a_smaller_one_brings_everything_back(seller, trio, buyer, net, way, first):
    """`refund` promises that `tick` tries again what does not get through now, and that asking twice is safe.

    When the smaller refund had come back, the service crossed the sale off its list without a second look at the total.
    """
    sold = way(seller, trio, buyer)
    desk, name = sold.place.desk, sold.acceptance["operation_key"]
    second = Meanwhile(lambda: desk.refund(buyer.id, name))
    sold.during_a_return(second)
    desk.refund(buyer.id, name, credit("0.50"))
    told = second.result()
    assert told is None or told.returned.amount + told.to_return.amount == 200
    steps = [lambda: net.advance(60), lambda: desk.refund(buyer.id, name)]
    for step in steps if first == "tick" and told else reversed(steps):
        step()  # One of them is enough, and the other one changes nothing
        everything_is_back(sold, buyer)


@both_ways
@both_orders
def test_a_lost_answer_is_paid_back_in_full_during_a_smaller_refund(seller, trio, buyer, net, way, first):
    """WIR-035: when the content cannot be returned any more, everything charged MUST go back.

    A lookup that found this out during a smaller refund was forgotten, and so was each later one.
    """
    sold = way(seller, trio, buyer)
    desk = sold.place.desk
    with sold.place.store.transaction() as tx:  # The disk has lost it
        tx.execute("DELETE FROM sales_contents")
    second = Meanwhile(lambda: buyer.lookup(desk, sold.acceptance))
    sold.during_a_return(second)
    desk.refund(buyer.id, sold.acceptance["operation_key"], credit("0.50"))
    found = second.result()
    assert found is None or found["content"] is None
    steps = [lambda: net.advance(60), lambda: buyer.lookup(desk, sold.acceptance)]
    for step in steps if first == "tick" and found else reversed(steps):
        step()
        everything_is_back(sold, buyer)


def test_a_larger_refund_during_a_smaller_one_survives_a_crash(seller, trio, buyer, net):
    """A refund that the owner was told about is durable, wherever the process ends after that.

    The booking of the smaller refund alone already took the sale off the list, before the last step of the work.
    """
    sold = ByCard(seller, trio, buyer)
    place, card, name = sold.place, sold.card, sold.acceptance["operation_key"]
    calls = []

    def both_refunds():
        calls.append(Meanwhile(lambda: place.desk.refund(buyer.id, name)))
        sold.during_a_return(calls[-1])
        try:
            place.desk.refund(buyer.id, name, credit("0.50"))
        finally:
            if calls[-1].began:
                calls[-1].end()

    def check(point):
        sold.during_a_return(lambda: None)
        told = calls[-1].end()[0] if calls[-1].began else None
        net.advance(60)
        if told is not None:
            assert sold.returned() == 200, f"The larger refund was forgotten after a crash at point {point}"
        place.desk.refund(buyer.id, name)
        everything_is_back(sold, buyer)
        card.returned.clear()  # The next round begins again with the same purchase
        card.totals.clear()
    assert place.crash_everywhere(both_refunds, check) > 4


@contextmanager
def before_transaction(store, number, act):
    """Do `act` just before this thread begins its transaction with this number, where it holds no lock."""
    this, begin, numbers = threading.get_ident(), store.transaction, itertools.count()

    def transaction():
        if threading.get_ident() == this and next(numbers) == number:
            act()
        return begin()
    store.transaction = transaction
    try:
        yield
    finally:
        del store.transaction


def test_two_refunds_at_once_bring_a_whole_balance_back_in_every_order(seller, buyer, net):
    """With a balance here nothing waits for the outside, but the second refund can come between any two transactions.

    Between the look at the total and the last transaction of the smaller refund, the larger one was forgotten.
    """
    place = seller(checks())
    accounts = place.desk.accounts

    def refund_twice_at(number):
        _, acceptance, _ = buyer.buy(place.desk)
        name = acceptance["operation_key"]
        second = Meanwhile(lambda: place.desk.refund(buyer.id, name))
        with before_transaction(place.store, number, second):
            place.desk.refund(buyer.id, name, credit("0.50"))
        if not second.began:
            return False
        told = second.result()
        net.advance(60)
        if told is None:
            place.desk.refund(buyer.id, name)
        for _ in range(2):  # After `tick`, and again after the same call
            free = accounts.balance(buyer.id, "test:credit").free
            assert free == credit("100.00"), f"The larger refund was forgotten when it came before transaction {number}"
            assert amounts(buyer.lookup(place.desk, acceptance)["receipt"]) == (200, 200, 0)
            place.desk.refund(buyer.id, name)
        assert place.desk.problems() == []
        return True
    assert sum(itertools.takewhile(bool, map(refund_twice_at, itertools.count()))) > 1
