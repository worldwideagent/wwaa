"""The running node chooses the question and the next attempt of MSH-036."""
from datetime import timedelta

import pytest
from mesh_network import HOUR, Network, _quick  # noqa: F401
from wwaa.standard.mesh.contacts import Contact, Contacts, FormerContact
from wwaa.standard.mesh.names import Region
from wwaa.standard.mesh.upkeep import EXPLORE


def observe(node, ages, *, own=Region(2, 0), former=False):
    work = node.core.working
    work.coverage.own = own
    now, meeting = work.base.now(), work.meeting
    contacts = [Contact(f"n{i}", f"g{i}", region, now - timedelta(days=5), now - timedelta(seconds=age))
                for i, (region, age) in enumerate(ages)]
    old = [FormerContact("old", node.place, now - timedelta(days=25), now)] if former else []
    meeting.contacts = Contacts(own, contacts, old)
    events = []

    async def ask(peer, question):
        events.append(("question", peer.node, question["region"], question["types"], question["after"]))

    async def meet(choice):
        events.append(("attempt", choice.node))

    work.looking.ask = ask
    meeting.meet = meet
    return work, events


def test_no_extra_question_with_five_live_contacts_until_240_seconds():
    with Network(seed=301) as net:
        node = net.node("reader")
        node.make()
        work, events = observe(node, [(None, age) for age in (239, 300, 401, 500, 501)])
        assert EXPLORE not in work._work()
        net.do(work._explore())
        assert not events
        net.run(1)
        assert EXPLORE in work._work()
        net.do(work._explore())
        assert events == [("question", "n4", None, [], None)]


def test_failed_contact_is_first_but_only_after_its_retry_wait():
    with Network(seed=302) as net:
        node = net.node("reader")
        node.make()
        own = Region(2, 0)
        other = own.neighbour(0)
        work, events = observe(node, [(own, 10)] * 4 + [(other, 130), (own, 700)])
        work.meeting._failed("n4")
        net.do(work._explore())
        assert not events
        net.run(31)
        net.do(work._explore())
        assert events == [("question", "n4", str(other), ["wwap.node"], None)]


def test_one_overlapping_contact_gets_the_first_copy_question_with_its_cursor():
    with Network(seed=303) as net:
        node = net.node("reader")
        node.make()
        smaller = Region(3, 0)
        work, events = observe(node, [(smaller, 10), (Region(1, 0), 5)])
        work._copied["n0"] = {"region": str(smaller), "ordinary": {"after": ["previous", None, None]}}
        net.do(work._explore())
        assert events == [("question", "n0", str(smaller), ["wwap.identity", "wwap.revocation"], "previous")]


def test_without_a_live_contact_alternate_instead_of_doing_both():
    with Network(seed=304) as net:
        node = net.node("reader")
        node.make()
        work, events = observe(node, [(None, 4 * HOUR), (None, HOUR), (None, 2 * HOUR)])
        work.meeting.introduce("new", (node.place,), "card test")
        for i, unanswered in enumerate((4, 5, 4)):
            for when in range(unanswered):
                work.meeting.contacts.failed(f"n{i}", net.now - timedelta(seconds=60 - when))
        net.do(work._candidate())
        assert events == [("attempt", "new")]
        work.meeting.introduce("another", (node.place,), "card test2")
        net.do(work._explore())
        assert events[1:] == [("question", "n2", None, [], None)]
        work.meeting.patience.busy("n0", net.now, 30)
        work.meeting.patience.busy("n1", net.now, 30)
        work.meeting.patience.busy("n2", net.now, 30)
        net.do(work._explore())
        assert events[-1][0] == "attempt"


def test_a_candidate_turn_without_candidates_contacts_a_known_node():
    with Network(seed=305) as net:
        node = net.node("reader")
        node.make()
        work, events = observe(node, [(None, 4 * HOUR), (None, HOUR)])
        net.do(work._candidate())
        assert events == [("question", "n1", None, [], None)]


@pytest.mark.parametrize("restart", [True, False])
def test_an_hour_between_former_contacts_even_if_there_is_nobody_else_to_try(restart):
    with Network(seed=306) as net:
        node = net.node("reader")
        node.make()
        work, events = observe(node, [(None, 1)] * 6, former=True)
        net.do(work._explore())
        assert ("attempt", "old") in events
        net.run(HOUR - 1)
        if restart:
            node.stop()
            node.make()
            work, events = observe(node, [(None, 1)] * 6, former=True)
        for peer in work.meeting.contacts:
            work.meeting.contacts.answered(peer.node, net.now)
        events.clear()
        for _ in range(24):
            net.do(work._explore())
        assert ("attempt", "old") not in events
        net.run(1)
        work.meeting.introduce("new", (node.place,), "card test")
        net.do(work._explore())
        assert events[-1] == ("attempt", "old")
        net.do(work._explore())
        assert events[-1] == ("attempt", "new")


def test_a_former_contact_is_tried_after_failures_but_a_busy_answer_still_waits():
    with Network(seed=307, exact=True) as net:
        node, peer = net.node("reader"), net.node("former")
        net.start(peer)
        net.run()
        work = node.make().working
        meeting = work.meeting
        old = FormerContact(peer.id, peer.place, net.now - timedelta(days=5), net.now)
        meeting.contacts = Contacts(None, former=[old])
        meeting.patience.busy(peer.id, net.now, 30)
        net.do(work._candidate())
        assert not net.attempts[node.name, peer.ip]
        net.run(31)
        meeting.patience.failed(peer.id, net.now)
        assert meeting.patience.waits(peer.id, net.now)
        net.do(work._candidate())
        assert net.attempts[node.name, peer.ip]
        assert peer.id in node.contacts


def test_after_a_restart_try_a_remembered_silent_peer_before_discovery_once():
    with Network(seed=308, exact=True) as net:
        node, peer, fresh = net.node("reader"), net.node("source"), net.node("new")
        net.start(peer)
        net.start(fresh)
        net.run()
        core = node.make()
        assert net.do(core._try(peer.id, (peer.place,), "test"))
        core.working._remember()
        node.stop()
        peer.refuses = True
        net.run(HOUR)
        work = node.make().working
        work.meeting.introduce(fresh.id, (fresh.place,), "card test")
        before = len(net.attempts[node.name, peer.ip])
        net.do(work._candidate())
        assert len(net.attempts[node.name, peer.ip]) > before
        assert not net.attempts[node.name, fresh.ip]
        net.run(31)
        net.do(work._candidate())
        assert fresh.id in node.contacts
