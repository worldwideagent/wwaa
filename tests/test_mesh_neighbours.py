"""Drive the node's neighbour checks in virtual time (MSH-036, MSH-038)."""
from datetime import timedelta
from unittest.mock import patch

from mesh_network import HOUR, Network, _quick  # noqa: F401
from wwaa.standard.mesh.contacts import Contact, Contacts
from wwaa.standard.mesh.names import Region
from wwaa.standard.mesh.upkeep import CHECK


def probe(net, node, own, ages, *, outside=0):
    """Keep this region fixed and record every question sent by one turn."""
    work = node.core.working
    work.coverage.own = own
    there = own.neighbour(own.bits - 1)
    now = work.base.now()
    contacts = [Contact(f"n{i}", f"g{i}", there, now - timedelta(days=5), now - timedelta(seconds=age))
                for i, age in enumerate(ages)]
    contacts.extend(Contact(f"x{i}", f"h{i}", own, now - timedelta(days=5), now) for i in range(outside))
    asked = []

    async def ask(peer, question):
        asked.append((peer.node, question["region"]))

    with (patch.object(work.meeting, "contacts", Contacts(own, contacts)),
          patch.object(work.looking, "ask", ask),
          patch.object(work, "set_region", None)):
        if CHECK in work._work():
            net.do(work._check())
    return asked


def test_recent_contacts_count_without_being_asked_or_replaced_by_others():
    with Network(seed=41) as net:
        node = net.node("reader")
        node.make()
        own = Region(1, 0)
        ages = [8 * HOUR, 8 * HOUR - 1, 60, 30, 15, 5, 2, 1]
        assert probe(net, node, own, ages, outside=8) == [("n0", str(own.neighbour(0)))]


def test_one_hour_between_checks_even_when_thin_and_after_restart():
    with Network(seed=42) as net:
        node = net.node("reader")
        node.make()
        own = Region(1, 0)

        def ask():
            return probe(net, node, own, [9 * HOUR])

        assert ask()
        net.run(HOUR - 1)
        assert not ask()
        node.stop()
        node.make()
        assert not ask()
        net.run(1)
        assert ask()


def test_a_healthy_neighbour_waits_one_two_four_then_eight_hours():
    with Network(seed=43) as net:
        node = net.node("reader")
        node.make()

        def check():
            return probe(net, node, Region(1, 0), [9 * HOUR] * 12)

        assert len(check()) == 8
        for hours in (1, 2, 4, 8, 8):
            net.run(hours * HOUR - 1)
            assert not check()
            net.run(1)
            assert len(check()) == 8


def test_a_lost_place_ends_a_long_wait_but_keeps_the_one_hour_gap():
    with Network(seed=44) as net:
        node = net.node("reader")
        core = node.make()
        own = Region(1, 0)

        def check():
            return probe(net, node, own, [9 * HOUR] * 12)

        assert check()
        net.run(HOUR)
        assert check()
        net.run(HOUR - 1)
        now = core.base.now()
        lost = Contact("gone", "g", own.neighbour(0), now, now)
        core.meeting._stored[lost.node] = lost
        core.meeting.remember()
        assert not check()
        net.run(1)
        assert check()


def test_check_farther_regions_even_when_the_closest_is_due_again():
    with Network(seed=45) as net:
        node = net.node("reader")
        node.make()
        own = Region(3, 0)
        for i in (2, 1, 0):
            assert probe(net, node, own, [9 * HOUR]) == [("n0", str(own.neighbour(i)))]
            net.run(HOUR)
        assert probe(net, node, own, [9 * HOUR]) == [("n0", str(own.neighbour(2)))]
        # Changing the region does not remove the gap for a shared neighbour.
        wider = own.first(2)
        assert probe(net, node, wider, [9 * HOUR]) == [("n0", str(wider.neighbour(1)))]
        assert probe(net, node, own, [9 * HOUR]) == [("n0", str(own.neighbour(0)))]
        assert not probe(net, node, own, [9 * HOUR])


def test_recent_contact_in_the_region_still_leaves_seven_places():
    with Network(seed=46) as net:
        node = net.node("reader")
        node.make()
        asked = probe(net, node, Region(1, 0), [HOUR], outside=12)
        assert len(asked) == 7 and all(who.startswith("x") for who, _ in asked)


def test_every_neighbour_gets_a_turn_across_restarts():
    with Network(seed=47) as net:
        node = net.node("reader")
        own = Region(3, 0)
        for i in (2, 1, 0):
            node.make()
            assert probe(net, node, own, [9 * HOUR]) == [("n0", str(own.neighbour(i)))]
            node.stop()
            net.run(HOUR)


def test_stopping_while_waiting_for_a_peer_preserves_the_minimum_gap():
    with Network(seed=48, exact=True) as net:
        node, peer = net.node("reader"), net.node("source")
        net.start(peer)
        net.run()
        core = node.make()
        net.do(core._set_region(Region(1, 0)))
        assert net.do(core._try(peer.id, (peer.place,), "test"))
        core.working._remember()
        assert peer.id in node.contacts
        peer.silent = True
        before = len(net.attempts[node.name, peer.ip])
        question = net.soon(core.working._check())
        net.run(1)
        assert len(net.attempts[node.name, peer.ip]) == before + 1
        assert not question.done()
        question.cancel()
        node.stop()
        net.run()
        core = node.make()
        assert peer.id in node.contacts
        assert CHECK not in core.working._work()
        net.run(HOUR)
        assert CHECK in core.working._work()


def test_elapsed_time_survives_a_wall_clock_jump_and_a_fractional_start():
    with Network(seed=49) as net:
        node = net.node("reader")
        node.make()

        def ask():
            return probe(net, node, Region(1, 0), [9 * HOUR])

        net.run(0.75)
        assert ask()
        node.clock.off += 2 * HOUR
        assert not ask()
        node.clock.off -= 2 * HOUR
        net.run(HOUR - 0.5)
        assert not ask()
        net.run(0.5)
        assert ask()
