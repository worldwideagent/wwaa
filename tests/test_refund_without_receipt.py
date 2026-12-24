"""A record keeper books a refund, and its reply has the result but not the new receipt (TRD-042)."""
import pytest
from test_service import Meanwhile, amounts, buyer, changed, checks, credit, net, seller, trio, wrong  # noqa: F401
from test_store import quick_signatures  # noqa: F401


def settle(net):
    """Longer than the pause between two attempts, several times: one attempt settles one payment."""
    for _ in range(4):
        net.advance(3600)


@pytest.mark.parametrize("found", ["no receipt", "old receipt"])
@pytest.mark.parametrize("waits", [30, 600])
def test_a_booked_refund_without_a_newer_receipt_is_not_paid_again(trio, buyer, net, found, waits):
    three = trio(checks())
    _, acceptance, reply = three.buy()
    old = reply["receipt"]
    cure = wrong(three, "wwap.payment", lambda records: records[:1] if found == "no receipt" else [records[0], old])
    three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    assert three.kept(buyer) == credit("18.50")
    net.advance(waits)  # the service tries again while the reply still lacks the receipt
    assert three.kept(buyer) == credit("18.50"), "paid more than once while the receipt is missing"
    cure()
    settle(net)
    [sale] = three.desk.sales()
    assert (sale.returned, sale.to_return, three.kept(buyer)) == (credit("0.50"), credit("0"), credit("18.50"))


def test_a_full_refund_without_a_newer_receipt_is_not_paid_again(trio, buyer, net):
    three = trio(checks())
    for _ in range(3):
        _, acceptance, reply = three.buy()
    before = three.kept(buyer)
    cure = wrong(three, "wwap.payment", lambda records: records[:1])
    three.desk.refund(buyer.id, acceptance["operation_key"])
    net.advance(600)
    cure()
    net.advance(600)
    assert three.kept(buyer).amount - before.amount == 200


def test_more_is_returned_after_a_refund_whose_receipt_came_late(trio, buyer, net):
    """The second part waits for the receipt of the first one. Each part goes back exactly once."""
    three = trio(checks())
    _, acceptance, _ = three.buy()
    cure = wrong(three, "wwap.payment", lambda records: records[:1])
    three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.75"))
    net.advance(600)
    assert three.kept(buyer) == credit("18.50")
    cure()
    settle(net)
    [sale] = three.desk.sales()
    assert (sale.returned, sale.to_return, three.kept(buyer)) == (credit("0.75"), credit("0"), credit("18.75"))


def test_a_lookup_can_bring_the_receipt_before_the_payment_is_sent_again(trio, buyer, net):
    """The receipt already counts the payment. The open message still gets its result, and nothing is paid twice."""
    three = trio(checks())
    _, acceptance, _ = three.buy()
    cure = wrong(three, "wwap.payment", lambda records: records[:1])
    three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.50"))
    three.desk._ask_keeper(three.desk._own(buyer.id, acceptance["operation_key"]))
    cure()
    three.desk.refund(buyer.id, acceptance["operation_key"], credit("0.75"))
    net.advance(3600)
    [sale] = three.desk.sales()
    assert (sale.returned, three.kept(buyer)) == (credit("0.75"), credit("18.75"))
