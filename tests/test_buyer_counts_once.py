import pytest
from test_agent import PASSPHRASE, ask, credit, desk, make, net, quick_signatures, templates  # noqa: F401

from wwaa.errors import KeyProblem
from wwaa.signing import SignerUnreachable, SpendingCount


def test_a_lost_acceptance_signature_counts_once(net, make, desk, tmp_path):
    me = make()
    with SpendingCount.open(tmp_path / "count", me.identity, net.clock_of("me"),
                            flush_disk=False) as count:
        signer = me.keys.signer(PASSPHRASE, count=count)
        honest = signer.sign
        lost = False

        def sign(record, purpose, beside=()):
            nonlocal lost
            signed = honest(record, purpose, beside)
            if record["type"] == "wwap.acceptance" and not lost:
                lost = True
                raise SignerUnreachable(
                    "The signer counted the acceptance and the reply was lost.",
                    "Ask again for the same record.")
            return signed

        def used():
            return sum(int(row["held"]) + int(row["spent"])
                       for row in count._purse._totals())

        signer.sign = sign
        me.signer = signer

        with pytest.raises(KeyProblem):
            ask(me, desk)
        assert me.history() == []
        assert used() == 200

        net.advance(seconds=1)
        assert ask(me, desk).paid == credit(200)
        assert used() == 200
