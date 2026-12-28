"""The observations that count for keeping a contact (MSH-032, MSH-036)."""

import pytest
from mesh_network import Network, _quick  # noqa: F401
from wwaa.mesh.base import question
from wwaa.standard.encoding import digest
from wwaa.standard.errors import Refused


@pytest.mark.parametrize("code", ["BUSY", "NOT_HELD", "NOT_WANTED"])
def test_a_problem_from_a_known_peer_is_an_answer_but_a_bad_reply_is_not(code):
    with Network(seed=131, exact=True) as net:
        node, peer = net.node("reader"), net.node("source")
        net.start(peer)
        net.run()
        core = node.make()
        assert net.do(core._try(peer.id, (peer.place,), "test"))
        meeting = core.meeting
        peer.refuses = True
        assert net.do(meeting.talk(peer.id, question(core.base, None))) is None
        assert meeting.contacts.get(peer.id).failures
        net.run(31)
        peer.refuses = False

        async def problem(operation, body, address):
            raise Refused(code, "Try another node", retry_after_seconds=20 if code == "BUSY" else None)

        peer.handle = problem
        before = net.now
        if code == "NOT_HELD":
            assert net.do(meeting.get(peer.id, digest(peer.core.owning.node_record))) is None
        else:
            assert net.do(meeting.talk(peer.id, question(core.base, None))) is None
        known = meeting.contacts.get(peer.id)
        assert not known.failures and known.answered >= before
        assert meeting.patience.waits(peer.id, net.now) == (code == "BUSY")

        async def malformed(operation, body, address):
            return {}

        peer.handle = malformed
        net.run(21)
        assert net.do(meeting.talk(peer.id, question(core.base, None))) is None
        known = meeting.contacts.get(peer.id)
        assert len(known.failures) == 1
        assert known.answered < net.now


def test_a_busy_named_node_keeps_its_place_and_can_be_reached_after_the_wait():
    with Network(seed=132, exact=True) as net:
        node, peer, other = net.node("reader"), net.node("busy"), net.node("available")
        net.start(peer)
        net.start(other)
        net.run()
        work = node.make().working
        known = work.meeting.candidates
        known.named({"first"}, [{"id": peer.id, "region": None, "at": [peer.place]}])
        usual = peer.handle

        async def busy(operation, body, address):
            raise Refused("BUSY", "Please try later", retry_after_seconds=120)

        peer.handle = busy
        net.do(work._candidate())
        assert peer.id in known
        assert len(net.attempts[node.name, peer.ip]) == 1
        known.named({"second"}, [{"id": other.id, "region": None, "at": [other.place]}])
        net.run(100)
        net.do(work._candidate())
        assert other.id in node.contacts
        assert peer.id in known
        assert len(net.attempts[node.name, peer.ip]) == 1
        peer.handle = usual
        net.run(20)
        net.do(work._candidate())
        assert peer.id in node.contacts and peer.id not in known


def test_former_contacts_keep_their_order_and_age_when_reopened(monkeypatch):
    from datetime import timedelta

    from wwaa.standard.mesh import rules
    from wwaa.standard.mesh.contacts import Contact

    monkeypatch.setattr(rules, "FORMER_CONTACTS", 4)
    with Network(seed=133) as net:
        node = net.node("reader")
        for i, days in enumerate((50, 40, 40, 1, 0, 0)):
            work = node.make().working
            old = Contact(str(i), "group", None, net.now - timedelta(days=days), net.now, at=(node.place,))
            work.meeting.contacts._remember(old)
            work._remember()
            node.stop()
            net.run(1)
        known = node.make().meeting.contacts
        assert [item.node for item in known.former] == ["0", "2", "4", "5"]
        assert known.former[0].address == node.place
        assert known.former[0].answered - known.former[0].since == timedelta(days=50)
