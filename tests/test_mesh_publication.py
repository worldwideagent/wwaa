"""Publication history across restarts and responses of individual holders (MSH-035/036)."""
from datetime import timedelta
from types import SimpleNamespace

import mesh_network as mn
import pytest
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


def _copy_from(core, names, ask):
    core.coverage.own = WHOLE_SPACE
    peers = [SimpleNamespace(node=name, region=WHOLE_SPACE, live=lambda at: True) for name in names]
    core.working._sources_of_copies = lambda: peers
    core.meeting.named = lambda c: Named(c.node, c.region, "group")
    core.looking.ask = ask


def test_a_busy_contact_leaves_the_copy_turn_to_someone_else():
    with mn.Network(seed=850) as net:
        core = net.node("directory").make()
        queries = []

        async def ask(named, body):
            queries.append((named.node, body["types"]))
            return SimpleNamespace(found={"items": [], "next": None, "more": False, "covers": True})

        _copy_from(core, ["a", "b"], ask)
        core.meeting.patience.busy("a", net.now, 40)
        net.do(core.working._copy())
        assert len(queries) == 3 and all(node == "b" for node, _ in queries)
        net.do(core.working._copy())
        assert queries[3:] == [("b", ["wwap.notice"])]
        assert not core.working._ready_copies()
        net.run(40)
        net.do(core.working._copy())
        assert len(queries) == 7 and queries[4][0] == "a"


@pytest.mark.parametrize("moved", [False, True], ids=["same-address", "new-address"])
def test_a_contact_answer_does_not_move_the_saved_positions(moved):
    with mn.Network(seed=854) as net:
        holder = net.node("directory")
        position, queries = "before", []

        async def ask(named, body):
            queries.append((named.node, body["types"], body["after"]))
            if position is None:
                return None
            if moved and position == "changed":
                await core.network_returned()
            return SimpleNamespace(found={"items": [], "next": position, "more": False, "covers": True})

        def start():
            core = holder.make()
            _copy_from(core, ["a", "b"], ask)
            work = core.working
            work._contact = lambda: (work._sources_of_copies()[0], WHOLE_SPACE)
            return core, work

        core, work = start()
        for _ in range(4):
            net.do(work._copy())
        assert not work._ready_copies()
        # An unchanged reply or silence cannot count as another copy.
        for position in ("before", None):
            net.do(work._ask_contact())
            assert not work._ready_copies()
        position = "changed"
        queries.clear()
        net.do(work._ask_contact())
        assert queries == [("a", ["wwap.identity", "wwap.revocation"], "before")]
        core.base.flush()
        holder.stop()
        core, work = start()
        if moved:
            # A reply from the old network must not restore discarded positions (MSH-058).
            assert not work._copied
            return
        assert [(c.node, part) for c, _, part in work._ready_copies()] == [("a", "ordinary")]
        net.do(work._copy())
        # The question alone cannot move any of the three saved positions.
        assert [(name, after) for name, _, after in queries[1:]] == [("a", "before")] * 3
        assert not work._ready_copies()
        net.run(3599)
        net.do(work._ask_contact())
        assert not work._ready_copies()
        net.run(1)
        assert len(work._ready_copies()) == 4


def test_a_lost_page_retries_at_the_cursor_after_the_contact_wait():
    with mn.Network(seed=851) as net:
        holder = net.node("directory")
        core = holder.make()
        queries = []

        async def ask(named, body):
            queries.append(body["after"])
            if len(queries) == 2:
                core.meeting.patience.busy(named.node, net.now, 40)
                return None
            return SimpleNamespace(found={"items": [], "next": "first", "more": len(queries) == 1, "covers": True})

        _copy_from(core, ["a"], ask)
        net.do(core.working._copy())
        assert queries == [None, "first"]
        net.run(39)
        assert not core.working._ready_copies()
        net.run(1)
        assert any(part == "ordinary" for _, _, part in core.working._ready_copies())
        core.base.flush()
        holder.stop()
        core = holder.make()
        _copy_from(core, ["a"], ask)
        net.do(core.working._copy())
        assert queries[2:] == ["first", None, None]
        assert all(part == "notices" for _, _, part in core.working._ready_copies())


@pytest.mark.parametrize("stop_at", ["page", "get", "single"])
def test_a_busy_record_is_still_missing_on_retry(stop_at):
    with mn.Network(seed=852) as net:
        core = net.node("directory").make()
        seen = []
        item = {"name": "missing", "size": "5"}
        items = [item]
        if stop_at == "single":
            for name in ("old1", "old2", "old3"):
                core.working._refused[name] = net.now
                items.append({"name": name, "size": "2"})

        async def ask(named, body):
            if body["bytes"] and stop_at == "page":
                core.meeting.patience.busy(named.node, net.now, 40)
                return None
            seen.append(body["after"])
            return SimpleNamespace(found={"items": items, "next": "past", "more": False, "covers": True},
                                   records=[], shown=0)

        async def missing(named, name):
            assert name == "missing"
            core.meeting.patience.busy(named.node, net.now, 40)

        _copy_from(core, ["a"], ask)
        core.looking.record = missing
        for _ in range(2):
            net.do(core.working._copy())
            assert not core.working._ready_copies()
            assert core.working._is_missing(item)
            net.run(40)
        assert seen == [None] * (4 if stop_at == "get" else 2)


def test_a_retry_keeps_the_count_of_empty_copies():
    with mn.Network(seed=853) as net:
        core = net.node("directory").make()
        turns = 0

        async def ask(named, body):
            nonlocal turns
            if "wwap.identity" in body["types"]:
                turns += 1
                if turns == 3:
                    core.meeting.patience.busy(named.node, net.now, 40)
                    return None
            return SimpleNamespace(found={"items": [], "next": None, "more": False, "covers": True})

        _copy_from(core, ["a"], ask)
        for wait in (3600, 7200, 40, 14400):
            net.do(core.working._copy())
            net.run(wait - 1)
            assert not any(part == "ordinary" for _, _, part in core.working._ready_copies())
            net.run(1)
            assert any(part == "ordinary" for _, _, part in core.working._ready_copies())
        assert turns == 4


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
