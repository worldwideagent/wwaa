"""Rows of the decision that the present file does not check.

The present file checks the money of a late answer and not the state. A late action has to end
`ready`, with `charge/1` all zeros, and the buyer has to be able to fetch the booking. A late
answer that was still `accepted` has to end `failed`, with no content. When the record keeper's
own time has passed as well, that late action ends `failed` and the content is not shown.

"""
from contextlib import suppress

from test_late_charge_and_refund import costs_nothing, slow_action, time_passes
from test_service import amounts, buyer, checks, credit, failing, net, seller, trio  # noqa: F401
from test_store import quick_signatures  # noqa: F401

from wwaa.standard.encoding import unb64
from wwaa.standard.errors import Refused
from wwaa.store import StoreError


def test_a_late_action_is_delivered_for_nothing(trio, buyer, net):
    """Late and `unknown`: the booking is delivered, and every payee is charged zero."""
    three = trio(slow_action(net, 61))
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "ready"
    assert unb64(reply["content"]) == b"It took place"
    answer = reply["answer"]
    assert "charge/1" in answer["critical_extensions"]
    assert answer["extensions"]["charge/1"] == ["0"]
    assert amounts(reply["receipt"]) == (0, 0, 0)
    costs_nothing(three, acceptance)


def test_a_late_answer_that_was_still_accepted_is_failed(trio, buyer, net):
    """Late and `accepted`: nothing is stored, the state is `failed`, and the buyer sees no content."""
    three = trio(checks(deliver_within=60))
    sign = three.seller.keys.sign

    def slowly(record, purpose, beside=()):
        if record["type"] == "wwap.answer":
            net.clock.advance(61)
        return sign(record, purpose, beside)

    three.seller.keys.sign = slowly
    _, acceptance, reply = three.buy()
    assert (reply["operation"]["state"], reply["operation"]["code"]) == ("failed", "NOT_DELIVERED_IN_TIME")
    assert reply["content"] is None and reply["answer"] is None
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "failed" and found["content"] is None and found["answer"] is None
    costs_nothing(three, acceptance)


def test_a_late_action_is_failed_without_content_when_the_record_keeper_also_refuses(trio, buyer, net):
    """The keeper's delivery time has passed too, so the late booking is not shown and nothing is charged.

    The 420 seconds are taken in steps of 15. One jump of that size would be a pause and would move
    the keeper's date (WIR-057). The steps do not.
    """
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, reply = three.buy()
    assert reply["operation"]["state"] == "unknown" and amounts(reply["receipt"]) == (0, 0, 200)
    time_passes(net, 420)
    with suppress(StoreError, Refused):
        three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "failed"
    # The answer was stored. The signed refusal from the separate keeper ends it.
    assert found["operation"]["code"] == "CHARGE_REFUSED"
    assert found["content"] is None and found["answer"] is None
    assert amounts(buyer.lookup(three.keeper.desk, acceptance)["receipt"]) == (0, 0, 0)
    costs_nothing(three, acceptance)


def test_a_late_action_frees_the_money_without_the_buyer(trio, buyer, net):
    """Nobody has to close the operation, and the owner sees how it ended."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, _ = three.buy()
    time_passes(net, 420)
    sale = three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")
    assert sale.state == "failed" and three.kept(buyer) == credit("20.00") and three.desk.problems() == []
    time_passes(net, 3_600)
    assert buyer.lookup(three.desk, acceptance)["operation"]["state"] == "failed"
    assert three.kept(buyer) == credit("20.00") and three.accounts.problems() == []


def test_a_late_action_is_not_thrown_away_while_the_record_keeper_can_still_take_it(trio, buyer, net, monkeypatch):
    """A refusal for another reason, here of a key that the keeper does not accept for a while, ends nothing."""
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, _ = three.buy()
    time_passes(net, 61)
    keeper, handle = three.keeper.desk, three.keeper.desk.handle

    def refuses(operation, body):
        if operation == "submit" and body["record"]["type"] == "wwap.answer":
            raise Refused("NOT_AUTHORIZED", "This key is not known yet")
        return handle(operation, body)
    with monkeypatch.context() as patch:
        patch.setattr(keeper, "handle", refuses)
        assert three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place").state == "unknown"
    time_passes(net, 60)
    found = buyer.lookup(three.desk, acceptance)
    assert found["operation"]["state"] == "ready" and unb64(found["content"]) == b"It took place"
    assert amounts(found["receipt"]) == (0, 0, 0)


def test_a_late_action_ends_once_after_a_crash_at_every_step(trio, buyer, net):
    three = trio(failing(RuntimeError("The line broke"), "action", deliver_within=60))
    _, acceptance, _ = three.buy()
    time_passes(net, 420)

    def deliver():
        with suppress(StoreError):
            three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")

    def check(point):
        with suppress(StoreError):  # The owner tries again when nothing was kept
            three.desk.deliver(buyer.id, acceptance["operation_key"], "It took place after all")
        time_passes(net, 600)
        found = buyer.lookup(three.desk, acceptance)
        assert (found["operation"]["state"], found["content"]) == ("failed", None), point
        assert three.kept(buyer) == credit("20.00"), point
    assert three.seller.crash_everywhere(deliver, check, three.keeper) > 3
