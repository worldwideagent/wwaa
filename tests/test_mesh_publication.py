"""Publication history across restarts and responses of individual holders (MSH-035/036)."""
from datetime import timedelta
from types import SimpleNamespace

import mesh_network as mn
from mesh_network import _quick  # noqa: F401
from wwaa.standard.encoding import digest
from wwaa.standard.mesh import publishing, rules
from wwaa.standard.mesh.lookup import Named, choose_starts
from wwaa.standard.mesh.names import WHOLE_SPACE, Region, key_of


def _key(core):
    return publishing.OwnKey(core.owning.node_slot, "id", core.base.me)


def test_publication_respects_a_refusal_over_a_restart_and_lifts_it_for_an_objection():
    with mn.Network(seed=831) as net:
        publisher, peer = net.node("publisher"), net.node("peer")
        target = Named(peer.id, WHOLE_SPACE, "first")
        calls = []

        async def decline(node, batch):
            calls.append([digest(item) for item in batch])
            return [{"name": name, "status": "refused", "code": "NOT_WANTED", "known": None}
                    for name in calls[-1]]

        def offer(core):
            core.working._put = decline
            assert not net.do(core.working._offer(target, _key(core), core.owning.node_record))

        core = publisher.make()
        net.do(core._publish_node())
        name = digest(core.owning.node_record)
        offer(core)
        assert calls[0][0] == name
        publisher.stop()
        core = publisher.make()
        offer(core)
        net.run(rules.DAY - 1)
        offer(core)
        assert len(calls) == 1
        net.run(1)
        offer(core)
        assert len(calls) == 2
        core.working.objection_kept(peer.id, {"object": digest({"type": "wwap.node", "version": 1})})
        offer(core)
        assert len(calls) == 2
        core.working.objection_kept(peer.id, {"object": name})
        publisher.stop()
        offer(publisher.make())
        assert len(calls) == 3


def test_a_promised_but_missing_copy_counts_only_when_the_holder_actually_shows_it():
    node = Named("n1", WHOLE_SPACE, "g1")
    others = [Named(str(i), WHOLE_SPACE, f"group-{i}") for i in range(4)]
    now = mn.START
    log = publishing.Offers()
    log.received(node.node, True, now)
    work = log.publication([node, *others], WHOLE_SPACE, 0, others, [], now)
    assert work.take() is None and work.copies == 4
    work = log.publication([node], WHOLE_SPACE, 0, [], [], now)
    assert work.take() == node
    work.kept(node)
    log.received(node.node, True, now)
    assert work.copies == 0
    restored = publishing.Offers(log.rows())
    assert restored.passed(node.node)
    work = restored.publication([node], WHOLE_SPACE, 0, [node], [], now)
    assert work.take() is None and work.copies == 1
    assert not restored.passed(node.node)


def test_the_wait_for_reading_back_each_key_survives_a_restart():
    with mn.Network(seed=832) as net:
        publisher = net.node("publisher")
        core = publisher.make()
        net.do(core._publish_node())
        key = _key(core)
        book = core.owning.keys
        for own in book.every(key.slot):
            book.shown(own, ["first"])
            book.done(own, at=net.now, contacts=["first"])
        core.owning.remember_publication(key.slot)
        core.base.flush()
        publisher.stop()
        again = publisher.make()
        book = again.owning.keys
        assert book.copies(key) == 1
        assert book.next(at=net.now, contacts=["first"]) is None
        assert book.next(at=net.now + timedelta(seconds=599), contacts=["first", "other"]) is None
        assert book.next(at=net.now + timedelta(seconds=600), contacts=["first", "other"]) is not None
        assert book.next(at=net.now + timedelta(seconds=899), contacts=["first"]) is None
        assert book.next(at=net.now + timedelta(seconds=900), contacts=["first"]) is not None


def test_only_the_tenth_busy_copy_turn_fetches_notices_even_across_a_restart():
    with mn.Network(seed=833) as net:
        publisher = net.node("publisher")
        queries = []
        region = Region.of("ab" * 64, 1)
        peers = [SimpleNamespace(node=str(i), region=region, live=lambda at: True) for i in range(12)]

        async def ask(named, body):
            queries.append(body)
            return SimpleNamespace(found={"items": [], "next": f"after-{len(queries)}", "more": False, "covers": False})

        def start():
            core = publisher.make()
            core.coverage.own = WHOLE_SPACE
            core.working._sources_of_copies = lambda: peers
            core.meeting.named = lambda c: Named(c.node, c.region, "group")
            core.looking.ask = ask
            return core

        core = start()
        for _ in range(9):
            net.do(core.working._copy())
        core.base.flush()
        assert all(q["region"] == str(region) for q in queries)
        assert len(queries) == 27
        assert all(q["types"] and "wwap.notice" not in q["types"] for q in queries)
        # A peer with incomplete coverage can still supply lower-priority records.
        assert "wwap.listing" in queries[2]["types"]
        publisher.stop()
        core = start()
        net.do(core.working._copy())
        assert len(queries) == 28 and queries[-1]["types"] == ["wwap.notice"]
        assert queries[-1]["after"] is None
        peers[:] = peers[:1]
        assert not core.working._ready_copies()
        net.run(3599)
        assert not core.working._ready_copies()
        net.run(1)
        net.do(core.working._copy())
        assert [q["after"] for q in queries[-3:]] == ["after-1", "after-2", "after-3"]
        net.do(core.working._copy())
        assert queries[-1]["types"] == ["wwap.notice"] and queries[-1]["after"] == "after-28"
        net.run(3600)
        assert not core.working._ready_copies()


def test_a_renewal_is_drawn_from_the_lifetime_of_the_working_key():
    with mn.Network(seed=834) as net:
        node = net.node("publisher")
        core = node.make()
        net.do(core._publish_node())
        # The working delegation runs for 80 days and the record for 90.
        core.base.draw.random = lambda: 1.0
        slot = core.owning.node_slot
        core.owning._hold(slot, core.owning.node_record, None)
        assert core.owning._again[slot] == net.now + timedelta(days=40)


def test_find_uses_the_remaining_contacts_when_no_starting_peer_answers():
    """Each contact knows just the reader. No answers can introduce a peer."""
    with mn.Network(seed=52, exact=True) as net:
        reader = net.node("reader", reader=True)
        peers = [net.node(f"peer-{i}") for i in range(14)]
        net.split(*[[reader, peer] for peer in peers])
        for node in [reader, *peers]:
            net.start(node)
        net.run(1)
        for peer in peers:
            assert net.do(reader.core.join(net.card(peer))).reached
        topic = "/demo/last"
        meeting = reader.core.meeting
        starts = choose_starts(meeting.contacts, Region.of(key_of("topic", topic)), meeting.reference)
        first = {item.node for item in starts[:8]}
        remaining = [peer for peer in peers if peer.id not in first]
        assert len(meeting.contacts) == 14 and len(remaining) == 6
        net.split(*[[reader, peer] for peer in remaining])
        seller = remaining[-1]
        offer = net.do(seller.core.offer(**mn.listing(topic)))
        result = net.do(reader.core.find(topic, wanted=1))
        assert result.asked == 14
        assert result.report.answers == 6
        assert list(map(digest, result.records)) == [digest(offer)]
