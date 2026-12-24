"""The uncovered NOTES.md case: a silent provider must not block a close at the record keeper."""
import pytest

from test_agent import (UNIT, ask, far, make, move, net, nothing_twice, quick_signatures,  # noqa: F401
                        refusal, sums, templates)  # noqa: F401
from test_recovery_after_a_loss import bank, buyer_with_a_log  # noqa: F401
from wwaa.errors import OutcomeUnknown


@pytest.mark.parametrize("give_up", [False, True], ids=["silent", "given-up"])
@pytest.mark.parametrize("way", ["close", "recover"])
def test_close_while_the_provider_is_silent(net, make, bank, far, tmp_path, way, give_up):  # noqa: F811
    buyer, log = buyer_with_a_log(net, make, bank, tmp_path)
    net.crash("desk", operation="accept")
    refusal(OutcomeUnknown, ask, buyer, far)
    buyer.close()
    with move(net, tmp_path, owner_log=log) as agent:
        if give_up:
            agent.recover(give_up_on=[far.id])
        operation, = agent.history()
        assert not operation.adopted and agent.wallet.charge_ends(operation) is not None
        net.advance(hours=3)
        agent.close_operation(operation) if way == "close" else agent.recover()
        assert sums(agent) == (0, 0) and bank.book.available(agent.identity, *UNIT) == 1000
