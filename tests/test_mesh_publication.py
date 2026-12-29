"""Publication history across restarts and responses of individual holders (MSH-035/036)."""
from datetime import timedelta
from types import SimpleNamespace

import mesh_network as mn
import pytest
from mesh_network import _quick  # noqa: F401
from wwaa.mesh import looking, owning
from wwaa.mesh.looking import Sought
from wwaa.mesh.meeting import Answer
from wwaa.standard.encoding import digest
from wwaa.standard.mesh import publishing, rules
from wwaa.standard.mesh.finding import item_of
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


def _reader(net, monkeypatch, *pages):
    """Deliver checked pages at the boundary between Meeting and Looking."""
    reader = net.node("reader", reader=True)
    net.start(reader)
    replies = {}
    for i, (sent, omitted) in enumerate(pages):
        peer = net.node(f"holder-{i}")
        net.start(peer)
        assert net.do(reader.core.join(net.card(peer))).reached
        items = list(map(item_of, [*sent, *omitted]))
        replies[peer.id] = Answer(peer.id, {"items": items, "near": [], "covers": False}, tuple(sent), len(sent))

    async def ask(named, sought):
        return replies[named.node]

    monkeypatch.setattr(reader.core.looking, "_ask", ask)
    return reader.core


@pytest.mark.parametrize("change", ["withdraw", "move", "contradiction", "repeat"])
def test_only_current_offers_count_toward_the_goal(monkeypatch, change):
    with mn.Network(seed=64) as net:
        writer = net.node("writer")
        net.start(writer)
        topic = "/demo/start"
        old = net.do(writer.core.offer(**mn.listing(topic)))
        net.run(2)
        if change == "withdraw":
            newer = net.do(writer.core.withdraw(old["listing_id"]))
        elif change == "move":
            newer = net.do(writer.core.offer(**mn.listing("/demo/other")))
        elif change == "contradiction":
            newer = dict(old, title="A different offer")
        else:
            newer = old
        reader = _reader(net, monkeypatch, ([old], []), ([newer], []))
        asked = Sought(key_of("topic", topic), types=("wwap.listing",), wanted=2)
        lookup = net.do(reader.looking.look_up(asked))
        result = net.do(reader.find(topic, wanted=2))
        assert lookup.listings == len(result.records) == int(change == "repeat")
        assert len(result.contradictions) == int(change == "contradiction")
        assert len(result.withdrawals) == int(change == "withdraw")


@pytest.mark.parametrize("wanted", [1, 2])
def test_a_withdrawal_can_be_listed_only_by_name(monkeypatch, wanted):
    with mn.Network(seed=65) as net:
        writer = net.node("writer")
        net.start(writer)
        topic = "/demo/start"
        old = net.do(writer.core.offer(**mn.listing(topic)))
        net.run(2)
        gone = net.do(writer.core.withdraw(old["listing_id"]))
        reader = _reader(net, monkeypatch, ([old], [gone]), ([], [gone]))
        tried = []

        async def read(holder, name):
            assert name == digest(gone)
            tried.append(holder.node)
            return None if len(tried) == 1 else gone

        monkeypatch.setattr(reader.looking, "record", read)
        result = net.do(reader.find(topic, wanted=wanted))
        assert not result.records and result.withdrawals == (gone,)
        assert not result.incomplete
        assert len(set(tried)) == len(tried) == 2


@pytest.mark.parametrize("lost", [False, True])
def test_a_get_can_finish_a_names_only_answer(monkeypatch, lost):
    """Use the simulated link, including the wire encoding of both operations."""
    with mn.Network(seed=66, exact=True) as net:
        publisher = net.node("publisher")
        reader = net.node("reader", reader=True)
        net.start(publisher)
        net.start(reader)
        assert net.do(reader.core.join(net.card(publisher))).reached
        topic = "/demo/start"
        offer = net.do(publisher.core.offer(**mn.listing(topic)))
        looking = reader.core.looking
        gets = []
        read = looking.get

        async def get(holder, name):
            gets.append(name)
            return None if lost else await read(holder, name)

        monkeypatch.setattr(looking, "get", get)
        query = Sought(key_of("topic", topic), types=("wwap.listing",), wanted=1, room=0)
        result = net.do(looking.find(query))
        assert gets == [digest(offer)]
        assert result.incomplete == lost
        assert result.records == (() if lost else (offer,))
        assert result.withdrawals == ()


def test_an_inline_listing_cancels_the_get_at_another_holder(monkeypatch):
    with mn.Network(seed=67) as net:
        writer = net.node("writer")
        net.start(writer)
        topic = "/demo/start"
        offer = net.do(writer.core.offer(**mn.listing(topic)))
        reader = _reader(net, monkeypatch, ([], [offer]), ([offer], []))

        async def unnecessary(*args):
            pytest.fail("Got an inline copy already")

        monkeypatch.setattr(reader.looking, "get", unnecessary)
        result = net.do(reader.find(topic, wanted=2))
        assert result.records == (offer,) and not result.incomplete


@pytest.mark.parametrize("room", [0, rules.ACTION_BYTES])
def test_a_listing_ending_at_the_reader_is_left_out_on_its_own(monkeypatch, room):
    """The holder still has both copies. The reader's clock is ten seconds ahead (MSH-007)."""
    with mn.Network(seed=68, exact=True) as net:
        publisher = net.node("publisher")
        reader = net.node("reader", reader=True)
        net.start(publisher)
        net.start(reader)
        assert net.do(reader.core.join(net.card(publisher))).reached
        topic = "/demo/start"
        with monkeypatch.context() as patch:
            patch.setattr(owning, "_LIFE", timedelta(seconds=10))
            old = net.do(publisher.core.offer(**mn.listing(topic)))
        other = net.do(publisher.core.offer(**mn.listing(topic, 1)))
        query = Sought(key_of("topic", topic), types=("wwap.listing",), wanted=2, room=room)
        reader.clock.off = 10
        result = net.do(reader.core.looking.find(query))
        assert publisher.holds(old)
        assert result.records == (other,)


@pytest.mark.parametrize("where", ["named", "inline", "local"])
def test_reading_a_withdrawal_can_require_the_ninth_answer(monkeypatch, where):
    """Each of the first eight offers the same withdrawn listing."""
    with mn.Network(seed=69) as net:
        writer = net.node("writer")
        reader = net.node("reader", reader=True)
        net.start(writer)
        net.start(reader)
        topic = "/demo/start"
        old = net.do(writer.core.offer(**mn.listing(topic)))
        net.run(2)
        gone = net.do(writer.core.withdraw(old["listing_id"]))
        other = net.do(writer.core.offer(**mn.listing(topic, 1)))
        peers = [Named(f"holder-{i}", WHOLE_SPACE, f"group-{i}") for i in range(9)]
        monkeypatch.setattr(looking, "start_order", lambda *args: peers[:8])
        monkeypatch.setattr(reader.core.meeting, "read_near", lambda near: near)
        if where == "local":
            monkeypatch.setattr(reader.core.keeping.holder, "under", lambda *args: (gone,))

        async def ask(named, sought):
            sent = (other,) if named == peers[8] else (old,)
            items = [item_of(sent[0])]
            if named == peers[7] and where != "local":
                items.append(item_of(gone))
                if where == "inline":
                    sent += (gone,)
            page = {"region": str(WHOLE_SPACE), "items": items, "near": peers[8:], "covers": True}
            return Answer(named.node, page, sent, len(sent))

        async def read(holder, name):
            assert where == "named" and name == digest(gone)
            return gone

        monkeypatch.setattr(reader.core.looking, "_ask", ask)
        monkeypatch.setattr(reader.core.looking, "record", read)
        result = net.do(reader.core.find(topic, wanted=1))
        assert result.withdrawals == (gone,)
        assert result.records == (other,)
        assert result.asked == 9 and result.ended == "done" and not result.incomplete


def test_a_topic_limits_reads_by_name_and_reports_the_gap(monkeypatch):
    with mn.Network(seed=70) as net:
        writer = net.node("writer")
        net.start(writer)
        topic = "/demo/start"
        offer = net.do(writer.core.offer(**mn.listing(topic)))
        # Only names from a checked page reach the read loop. No bodies arrive.
        omitted = [dict(offer, listing_id=f"other-{i}") for i in range(65)]
        reader = _reader(net, monkeypatch, ([offer], omitted))
        tried = []

        async def miss(holder, name):
            tried.append(name)

        monkeypatch.setattr(reader.looking, "record", miss)
        result = net.do(reader.find(topic, wanted=1))
        assert result.records == (offer,) and result.incomplete
        assert len(tried) == len(set(tried)) == 64


def test_a_withdrawal_replaces_a_stored_listing_even_when_the_reader_restarts_offline():
    """Only one directory has the withdrawal. No background copy or contact with the issuer."""
    with mn.Network(seed=73) as net:
        seller = net.node("seller")
        net.start(seller)
        topic = "/demo/ride"
        old = net.do(seller.core.offer(**mn.listing(topic)))
        other = net.do(seller.core.offer(**mn.listing(topic, 1)))
        net.run(2)
        gone = net.do(seller.core.withdraw(old["listing_id"]))
        seller.stop()
        reader = net.node("reader", reader=True)
        stale, fresh = net.node("stale"), net.node("fresh")
        for node, records in ((reader, [old]), (stale, [old, other]), (fresh, [gone])):
            core = net.start(node)
            net.run()
            core.base.evidence.learn(seller.keys.evidence())
            for record in records:
                assert core.keeping.take(record).status == "kept"
            core.keeping.save()
        assert net.do(reader.core.find(topic)).records == (old,)
        assert net.do(reader.core.join(net.card(stale, fresh))).reached
        assert reader.holds(old) and not reader.holds(gone)
        online = net.do(reader.core.find(topic))
        assert not online.incomplete
        assert online.records == (other,) and online.withdrawals == (gone,)
        assert not reader.holds(other)
        for node in (stale, fresh, reader):
            node.stop()
        reader.make()
        offline = net.do(reader.core.find(topic))
        assert not offline.records and offline.withdrawals == (gone,)


@pytest.mark.parametrize("when", ["before", "evicted", "during"])
def test_a_move_out_of_the_topic_beats_a_stale_reply(monkeypatch, when):
    with mn.Network(seed=74) as net:
        seller = net.node("seller")
        net.start(seller)
        topic = "/demo/old"
        old = net.do(seller.core.offer(**mn.listing(topic)))
        net.run(2)
        moved = net.do(seller.core.offer(**mn.listing("/demo/new")))
        seller.stop()
        reader = _reader(net, monkeypatch, ([old], []))
        reader.base.evidence.learn(seller.keys.evidence())
        store = reader.keeping
        if when == "during":
            assert store.take(old).status == "kept"
            ask = reader.looking._ask

            async def delayed(*args, **kwargs):
                reply = await ask(*args, **kwargs)
                assert store.take(moved).status == "kept"
                return reply

            monkeypatch.setattr(reader.looking, "_ask", delayed)
        else:
            assert store.take(moved).status == "kept"
            if when == "evicted":
                store.holder.remove(digest(moved))
        result = net.do(reader.find(topic, wanted=1))
        assert not (result.records or result.withdrawals or result.contradictions)
        assert digest(old) not in store.holder


def test_a_conflict_found_in_search_stays_until_a_higher_revision_reopens_the_slot(monkeypatch):
    with mn.Network(seed=75) as net:
        seller = net.node("seller")
        net.start(seller)
        topic = "/demo/ride"
        first = net.do(seller.core.offer(**mn.listing(topic)))
        fields = {k: v for k, v in first.items() if k != "signatures"}
        second = seller.keys.sign(dict(fields, title="Another ride"), "offer")
        net.run(2)
        newer = net.do(seller.core.offer(**mn.listing(topic, title="Reopened")))
        seller.stop()
        reader = _reader(net, monkeypatch, ([second], []))
        reader.base.evidence.learn(seller.keys.evidence())
        assert reader.keeping.take(first).status == "kept"
        reader.keeping.save()
        online = net.do(reader.find(topic))
        assert not (online.records or online.incomplete)
        assert online.contradictions == ((first, second),)
        node = net.nodes["reader"]
        node.stop()
        reader = node.make()
        offline = net.do(reader.find(topic))
        assert not offline.records and offline.contradictions == online.contradictions
        assert reader.keeping.take(newer).status == "kept"
        result = net.do(reader.find(topic))
        assert result.records == (newer,) and not result.contradictions


def test_a_refused_update_still_leaves_its_new_mark_after_search(monkeypatch):
    with mn.Network(seed=76) as net:
        seller = net.node("seller")
        net.start(seller)
        topic = "/demo/ride"
        old = net.do(seller.core.offer(**mn.listing(topic)))
        net.run(2)
        gone = net.do(seller.core.withdraw(old["listing_id"]))
        seller.stop()
        reader = _reader(net, monkeypatch, ([gone], []))
        reader.base.evidence.learn(seller.keys.evidence())
        assert reader.keeping.take(old).status == "kept"
        reader.keeping.holder.choices.decide({"object": digest(gone)}, True, net.now)
        reader.keeping.save()
        result = net.do(reader.find(topic))
        assert not result.records and result.withdrawals == (gone,)
        assert not result.incomplete
        node = net.nodes["reader"]
        node.stop()
        reader = node.make()
        assert not node.holds(old) and not node.holds(gone)
        assert reader.keeping.take(old).code == "NOT_CURRENT"
