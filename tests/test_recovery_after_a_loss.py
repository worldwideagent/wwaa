"""What a buyer gets back after a loss of records, a crash, or a party that signs two stories.

Each test plays an order that can happen with calls of a user, messages and crashes only. The other
parties do what the standard says, except where the text of a test names the false record.
"""
import pytest

from test_agent import (EXPORT, QUESTION, UNIT, Bank, Shop, ask, credit, desk, far, make, me, move,  # noqa: F401
                        net, nothing_twice, quick_signatures, refusal, sums, templates)  # noqa: F401
from test_store import at
from wwaa.errors import NotDelivered, OutcomeUnknown, PaidNotAnswered, StillWorking, Unreachable
from wwaa.net.local import Crashed
from wwaa.standard import identity
from wwaa.standard.encoding import digest, parse_time
from wwaa.store import FileOwnerLog


# A purchase at a record keeper, after the computer of the buyer is lost

class CompleteBank(Bank):
    """The record keeper of test_agent, whose reply to a lookup has the quote and the acceptance (WIR-038)."""

    def __init__(self, net, name="bank"):
        super().__init__(net, name)
        self.papers = {}

    def on_submit(self, acceptance, body):
        reply = super().on_submit(acceptance, body)
        self.papers[digest(acceptance)] = body["with"][0], acceptance
        return reply

    def handle(self, operation, body):
        reply = super().handle(operation, body)
        papers = self.papers.get(body["record"]["acceptance_digest"]) if operation == "lookup" else None
        return {**reply, "with": list(papers), "evidence": self.evidence_for(*papers)} if papers else reply

    def evidence_for(self, quote, acceptance):
        """What a reader needs to check these two records and those of the bank (WIR-024)."""
        names, own = (quote["issuer"], acceptance["caller"]), self.party.evidence()
        return identity.Evidence(
            (*own.identity_records, *(record for name in names for record in self.known.state(name).records)),
            (*own.delegations, *(item for item in self.known.delegations if item["identity"] in names)),
            (*own.revocations, *(item for item in self.known.revocations if item["identity"] in names))).body()


@pytest.fixture
def bank(net):  # noqa: F811
    return CompleteBank(net)


def buyer_with_a_log(net, make, bank, tmp_path):  # noqa: F811
    """A buyer with money at the bank, an owner's log and an export of the identity."""
    log = FileOwnerLog(tmp_path / "log")
    buyer = make(owner_log=log)
    bank.book.paid_in[buyer.identity, *UNIT] = 1000
    buyer.add_account(bank)
    buyer.keys.export(tmp_path / EXPORT)
    return buyer, log


@pytest.mark.parametrize("ask_for_it", [lambda agent, operation: agent.close_operation(operation),
                                        lambda agent, operation: agent.recover()], ids=["close", "recover"])
def test_money_at_a_record_keeper_comes_back_when_one_of_two_acceptances_never_arrived(
        net, make, bank, far, tmp_path, ask_for_it):  # noqa: F811
    """WIR-054: a caller that has lost its records closes at the record keeper, and needs no paper and no date for it.

    The agent knows no end date while the papers of one acceptance are missing, and then never sends that close.
    """
    buyer, log = buyer_with_a_log(net, make, bank, tmp_path)
    # The bank is away, so the first acceptance never arrives there, and its time runs out.
    net.stop("bank")
    refusal(Unreachable, ask, buyer, far)
    net.advance(hours=2)
    net.attach("bank", bank)
    # The same question goes on with a second acceptance. The bank sets it aside, and the provider dies for good.
    net.crash("desk", operation="accept")
    refusal(OutcomeUnknown, ask, buyer, far)
    buyer.close()

    with move(net, tmp_path, owner_log=log) as agent:
        agent.recover(give_up_on=[far.id])  # The owner accepts that the provider will never answer
        operation, = agent.history()
        assert len(operation.earlier_acceptances) == 1 and agent.missing() == []
        assert agent.wallet.papers(operation)["quote"] is not None  # The bank has returned what it has (WIR-038)
        ask_for_it(agent, operation)
        assert sums(agent) == (0, 200) and bank.book.available(agent.identity, *UNIT) == 800  # It is too early
        net.advance(hours=3)
        ask_for_it(agent, operation)
        assert sums(agent) == (0, 0) and agent.open_operations() == [] and not far.jobs
        assert bank.book.available(agent.identity, *UNIT) == 1000


def test_recover_frees_the_money_of_an_acceptance_that_never_arrived(net, make, bank, far, tmp_path):  # noqa: F811
    """WIR-054: a record keeper that knows nothing of a purchase bars it, so the caller gets its amount back.

    explain() promises that recover() asks for this. Without papers there is no end date, and it never does.
    """
    buyer, log = buyer_with_a_log(net, make, bank, tmp_path)
    net.stop("bank")
    refusal(Unreachable, ask, buyer, far)
    buyer.close()
    net.attach("bank", bank)

    with move(net, tmp_path, owner_log=log) as agent:
        operation, = agent.history()
        assert agent.missing() == [] and sums(agent) == (0, 200)
        net.advance(hours=3)
        agent.recover()
        assert sums(agent) == (0, 0) and agent.open_operations() == [] and not far.jobs
        assert bank.book.available(agent.identity, *UNIT) == 1000


# Two acceptances with one operation key, of which the first one took effect

class CarefulShop(Shop):
    """The provider of test_agent. Beside a quote it always sends the documents of that quote (WIR-038)."""

    def __init__(self, *arguments, **options):
        self.files = {}
        super().__init__(*arguments, **options)

    def on_quote(self, request, body):
        reply = super().on_quote(request, body)
        self.files.setdefault(digest(reply["record"]), reply["objects"])
        return reply

    def outcome(self, entry, asker=None, papers=False):
        reply = super().outcome(entry, asker, papers)
        return {**reply, "objects": self.files[digest(reply["with"][0])]} if reply["with"] else reply


def another_offer(net, agent, shop, question=QUESTION, arrived=True, **changes):  # noqa: F811
    """The owner accepts an offer, nobody hears what became of it, and the owner asks for another offer.

    The provider decides the first acceptance and goes down before it replies. The agent asks what became of it, and
    there its process ends. With `arrived=False` the process ends before the acceptance leaves. When both are back,
    the provider has changed what it offers.
    """
    first = agent.quote(shop, "survey-check", question)
    if arrived:
        net.crash("desk", operation="accept", when="after")
    net.crash_sender("me", operation="lookup" if arrived else "accept")
    with pytest.raises(Crashed):
        agent.accept(first)
    net.attach("desk", shop)
    agent = net.restart("me")
    for name, value in changes.items():
        setattr(shop, name, value)
    return agent, first, agent.quote(shop, "survey-check", question, new=True)


def test_the_provider_owes_a_charge_for_the_acceptance_that_took_effect(net, me):  # noqa: F811
    """WIR-035 with WIR-041: whichever acceptance took effect, its charge goes back when the content does not come.

    owed() compares the charge with the newest acceptance only, and says that nothing is owed.
    """
    shop = CarefulShop(net)
    agent, _, second = another_offer(net, me, shop)
    shop.change = lambda operation, reply: {**reply, "content": None}  # It has lost the bytes of the answer
    error = refusal(NotDelivered, agent.accept, second)
    assert sums(agent) == (200, 0) and len(error.operation.earlier_acceptances) == 1
    assert agent.owed(error.operation) == credit(200)
    assert "return 2.00 test:credit" in error.what_happened


def test_an_answer_has_the_rights_and_documents_of_the_quote_that_took_effect(net, me):  # noqa: F811
    """WIR-035: the rights in the accepted quote apply to the answer.

    The result shows the rights and the documents of the newest quote, which the provider never accepted.
    """
    shop, agent = CarefulShop(net, rights=("read", "use-internally")), me
    for question, arrived in (("Which floor?", False), (QUESTION, True)):
        shop.rights, shop.documents = ("read",), [b"Only for reading."]
        agent, first, second = another_offer(net, agent, shop, question, arrived, rights=("read", "use-internally"),
                                             documents=[b"Your whole company may use it."])
        result = agent.accept(second)
        assert result.paid == credit(200) and len(result.operation.earlier_acceptances) == 1
        taken = first if arrived else second
        assert result.rights == taken.rights and first.rights != second.rights
        assert [document.text for document in result.documents] == [document.text for document in taken.documents]


def test_a_provider_whose_time_is_over_is_not_said_to_have_time(net, me):  # noqa: F811
    """WIR-034: when the delivery time has passed after a charge, the provider owes the answer or the money.

    With a newer acceptance beside the one that took effect, explain() says "It has time until" and names a past date.
    """
    shop = CarefulShop(net)
    shop.works = False
    agent, _, second = another_offer(net, me, shop)
    refusal(StillWorking, agent.accept, second, wait=1)
    # The provider charges and stops before it records the state ready, so it still says accepted.
    shop.work(*shop.book.entries.values())
    accepted = shop.kept[second.operation_key]["operations"][1]
    shop.change = lambda operation, reply: {**reply, "operation": accepted, "answer": None, "content": None}
    operation = refusal(PaidNotAnswered, ask, agent, shop, wait=1).operation
    net.advance(minutes=5)  # The delivery time is one minute
    told = agent.explain(operation)
    assert "has time until" not in str(told)
    assert "return 2.00 test:credit" in told.what_happened and agent.owed(operation) == credit(200)


# A record keeper that signs two receipts with one revision

UNTIL = at(days=30)


def signed_again(shop, record, **changes):
    """The same record with other members, with a good signature by the same party."""
    members = {name: value for name, value in {**record, **changes}.items()
               if name not in ("type", "version", "signatures")}
    return shop.party.sign(record["type"], **members)


def corrected(shop, receipt, returned):
    """The next revision of a receipt, after so much was returned (WIR-036)."""
    return signed_again(shop, receipt, revision=str(int(receipt["revision"]) + 1), previous=digest(receipt),
                        returned={**receipt["charged"], "amount": returned},
                        status="reversed" if returned == receipt["charged"]["amount"] else "booked")


def refunded(shop, receipt):
    """The other story: the same charge, and all of it was returned."""
    return signed_again(shop, receipt, returned=receipt["charged"], status="reversed")


def with_receipt(shop, reply, receipt):
    """The reply with this receipt, and with an operation that names it."""
    return {**reply, "operation": signed_again(shop, reply["operation"], receipt_digest=digest(receipt)),
            "receipt": receipt}


def without_answer(reply):
    """The operation without its answer (WIR-033, WIR-040). The agent then asks for the rest with a lookup."""
    return {**reply, "answer": None, "content": None}


def ask_at_once(agent, shop, question):  # noqa: F811
    return ask(agent, shop, question)


def close_and_look(agent, shop, question):  # noqa: F811
    """The answer takes a while, the owner tries to close the purchase, and then asks for the result (WIR-040)."""
    shop.works = False
    operation = refusal(StillWorking, ask, agent, shop, question, wait=1).operation
    shop.work(shop.book.find(shop.id, agent.identity, operation.operation_key))
    agent.close_operation(operation)
    return agent.result(operation)


@pytest.mark.parametrize("first_reply, buy", [("accept", ask_at_once), ("close", close_and_look)])
def test_the_receipt_of_a_result_is_the_one_that_frees_less(net, me, desk, first_reply, buy):  # noqa: F811
    """WIR-041: of two different receipts with one revision, the one that frees less counts.

    Result.paid does that. Result.receipt is the one that came first, so it can show a refund that does not count.
    """
    desk.receipt_extensions = {"reversible-until/1": UNTIL}
    for question, first, later in ((QUESTION, refunded, None), ("Which floor?", None, refunded)):
        def two_stories(operation, reply):
            if operation not in (first_reply, "lookup") or reply["operation"]["state"] != "ready":
                return reply
            story = first if operation == first_reply else later
            told = with_receipt(desk, reply, story(desk, reply["receipt"])) if story else reply
            return without_answer(told) if operation == first_reply else told
        desk.change = two_stories
        result = buy(me, desk, question)
        assert result.paid == credit(200) and me.faults()  # Both receipts are here, and the owner is told
        assert result.receipt["charged"]["amount"] == "200" and result.receipt["returned"]["amount"] == "0"
        assert result.reversible_until == parse_time(UNTIL)


def test_a_later_receipt_on_the_line_that_frees_more_does_not_count(net, me, desk):  # noqa: F811
    """WIR-041: the newest receipt of each line counts, and of these the one that frees less.

    Result.receipt is the one with the highest revision, also when it belongs to the other line.
    """
    said = []

    def change(operation, reply):
        """At first nothing is charged. Then 1.00 went back, then nothing, then 0.50, and at the end everything did."""
        if operation not in ("accept", "lookup"):
            return reply
        said.append(operation)
        charged, entry = reply["receipt"], desk.kept[reply["receipt"]["operation_key"]]
        other = signed_again(desk, charged, returned={**charged["charged"], "amount": "100"})
        told = [entry["receipts"][0], other, charged, corrected(desk, charged, "50")]
        if len(said) > len(told):
            return with_receipt(desk, reply, corrected(desk, corrected(desk, other, "150"), "200"))
        return without_answer({**reply, "operation": entry["operations"][1], "receipt": told[len(said) - 1]})
    desk.change = change
    result = ask(me, desk)
    receipts = me.wallet.replies(result.operation, "wwap.receipt")
    assert [receipt["revision"] for receipt in receipts] == ["1", "2", "2", "3", "4"]
    assert result.paid == credit(150) and me.faults()
    assert result.receipt["charged"]["amount"] == "200" and result.receipt["returned"]["amount"] == "50"


def test_a_payment_that_can_be_taken_back_stays_listed_beside_a_false_refund(net, me, desk):  # noqa: F811
    """WIR-036 with WIR-041: the receipt that counts says until when the payment can be taken back.

    The agent reads that date in the receipt that came first. When that one shows a refund, the owner sees no date.
    """
    desk.receipt_extensions = {"reversible-until/1": UNTIL}
    desk.change = lambda operation, reply: without_answer(with_receipt(desk, reply, refunded(desk, reply["receipt"]))) \
        if operation == "accept" else reply
    assert ask(me, desk).paid == credit(200)
    part, = me.reversible()
    assert (part.amount, part.until) == (credit(200), parse_time(UNTIL))
    balance, = me.balances()
    assert balance.spent == credit(200) and balance.reversible == (part,)
