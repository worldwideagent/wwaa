"""What the node remembers after a restart, a clock correction or a restore."""
import asyncio
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta

import pytest
from mesh_network import NOTHING, Network, _quick  # noqa: F401
from wwaa.mesh.base import question
from wwaa.mesh.joining import Choice
from wwaa.mesh.memory import COPIED, STATE, StoreMemory
from wwaa.standard.encoding import format_time
from wwaa.standard.mesh.names import WHOLE_SPACE, Region
from wwaa.store import Store

LEFT, RIGHT = Region(1, 0), Region(1, 1)


def _start(net, region, name="one"):
    node = net.node(name)
    core = node.make()
    net.do(core._set_region(region))
    core.coverage.contact(core.base.now())
    return node


def _live(node, hours):
    for _ in range(4 * hours):
        node.net.run(seconds=900)
        node.core.coverage.contact(node.core.base.now())


def _covers(node, region=WHOLE_SPACE):
    body = {"record": question(node.core.base, region), "evidence": NOTHING}
    reply = node.net.do(node.core.keeping.handle("find", body, "198.51.100.1"))
    return reply["record"]["covers"]


def _restart(node):
    node.net.do(node.core.stop())
    node.stop()
    node.make()


@pytest.mark.parametrize("restart_at", [0, 900])
def test_an_answer_ahead_of_a_correction_ages_from_confirmation_even_after_restart(restart_at):
    with Network(seed=915) as net:
        desk, reader = net.node("desk"), net.node("reader", reader=True)
        net.start(desk)
        net.start(reader, card=net.card(desk))
        net.run(180)
        assert reader.live == 1
        desk.stop()
        reader.clock.off -= 3600
        reader.core.confirm_clock()
        confirmed = reader.clock.now()
        if restart_at:
            net.run(restart_at)
        net.again(reader)
        net.run(1799 - restart_at)
        assert reader.live == 1 and reader.core.status().state == "linked"
        net.run(1)
        assert reader.live == 0 and reader.core.status().state == "seeking"
        contact = reader.core.meeting.contacts.get(desk.id)
        assert contact.since <= contact.answered == confirmed


def test_clock_correction_preserves_a_card_and_the_wait_for_its_next_attempt():
    with Network() as net:
        node, desk = net.node("reader", reader=True), net.node("desk")
        core = node.make()
        now = node.clock.now()
        node.clock.off = 7200
        core.meeting.introduce(desk.id, [desk.place], "card")
        core.meeting.patience.failed(desk.id, node.clock.now())
        node.clock.off = 0
        core.confirm_clock()
        assert core.meeting.patience.waits(desk.id, now)
        node.stop()
        card = node.make().meeting.people[desk.id]
        assert card.at == (desk.place,) and card.source == "card"
        assert card.fresh(now + timedelta(seconds=86399))
        assert not card.fresh(now + timedelta(days=1))


def test_agreement_with_a_contact_corrects_a_return_observed_while_in_doubt():
    with Network() as net:
        desk = net.node("desk")
        net.start(desk)
        node = net.node("publisher")
        core = node.make()
        first = node.clock.now()
        core.owning.returned("east")
        node.clock.off = 7200
        core.status()
        assert not core.may_sign
        core.owning.returned("west")
        node.clock.off = 0
        net.run(1)
        core.status()
        assert not core.may_sign
        assert core.owning.read_back["west"] == first + timedelta(hours=2)
        assert net.do(core.meeting.meet(Choice(desk.id, (desk.place,), frozenset({"card"}))))
        core.status()
        assert core.may_sign
        confirmed = node.clock.now()
        assert core.owning.read_back == {"east": first, "west": confirmed}
        node.stop()
        assert node.make().owning.read_back == {"east": first, "west": confirmed.replace(microsecond=0)}


def test_clock_confirmation_preserves_earlier_read_backs_and_does_not_create_an_answer():
    with Network() as net:
        node = net.node("publisher")
        core = node.make()
        first = node.clock.now()
        core.owning.returned("east")
        node.clock.off += 7200
        core.owning.returned("west")
        node.clock.off -= 3600
        core.confirm_clock()
        node.stop()
        reopened = node.make()
        assert reopened.owning.read_back == {"east": first, "west": first + timedelta(hours=1)}
        assert not reopened.meeting.live()


@pytest.mark.parametrize("boot", [True, False], ids=["machine", "network"])
def test_a_new_offer_does_not_end_the_first_wait(monkeypatch, boot):
    with Network() as net:
        desk, node = net.node("desk"), net.node("publisher")
        net.start(desk)
        net.start(node, card=net.card(desk))
        net.run(180)
        assert node.core.meeting.live() == 1
        monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", lambda _: 30.0)
        if boot:
            net.again(node, with_machine=True)
        else:
            net.do(node.core.network_returned())
        node.asked.clear()
        net.run(1)
        net.do(node.core.offer("work", topics=["/office/hours"], title="Today"))
        net.run(28)
        assert not node.asked
        net.run(2)
        assert node.asked


@pytest.mark.parametrize("work", [8, 35])
def test_signing_and_the_machine_wait_can_run_together(monkeypatch, work):
    with Network() as net:
        desk, node = net.node("desk"), net.node("publisher")
        net.start(desk)
        net.start(node, card=net.card(desk))
        net.run(180)
        monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", lambda _: 30.0)
        core = net.again(node, with_machine=True)
        refresh = core._refresh_own

        async def slow(*, publish=False):
            await asyncio.sleep(work)
            await refresh(publish=publish)

        monkeypatch.setattr(core, "_refresh_own", slow)
        node.asked.clear()
        net.run(max(30, work) - 1)
        assert not node.asked
        net.run(2)
        assert node.asked


def test_a_lookup_waits_for_the_machine_and_a_later_network_return(monkeypatch):
    with Network() as net:
        desk, node = net.node("desk"), net.node("reader")
        net.start(desk)
        net.start(node, card=net.card(desk))
        net.run(180)
        monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", lambda _: 30.0)
        net.again(node, with_machine=True)
        node.asked.clear()
        net.run(1)
        lookup = net.soon(node.core.find_node(desk.id))
        net.run(14)
        assert not node.asked
        net.do(node.core.network_returned())
        net.run(29)
        assert not node.asked
        net.run(2)
        assert node.asked and lookup.result()["issuer"] == desk.id


def test_an_ordinary_restart_preserves_both_waits():
    with Network() as net:
        node = _start(net, LEFT)
        _live(node, 12)
        net.do(node.core._set_region(WHOLE_SPACE))
        _live(node, 11)
        _restart(node)
        assert not _covers(node, LEFT)
        _live(node, 1)
        assert _covers(node, LEFT)
        assert not _covers(node, RIGHT)
        assert not _covers(node)
        _live(node, 12)
        assert _covers(node)


def test_the_first_write_of_a_wider_region_already_holds_back_the_new_part():
    with Network() as net:
        node = _start(net, LEFT)
        _live(node, 24)
        node.core.working._remember()
        assert _covers(node, LEFT)
        net.do(node.core._set_region(WHOLE_SPACE))
        node.stop()  # No further turn, no orderly shutdown.
        node.make()
        assert _covers(node, LEFT)
        assert not _covers(node, RIGHT)
        assert not _covers(node)


def test_the_time_room_returned_survives_reopening_the_sqlite_store(tmp_path):
    with Network() as net:
        node = net.node("one")
        with Store.create(tmp_path, clock=node.clock) as store:
            node.memory = StoreMemory(store, node.settings.mesh)
            core = node.make()
            net.do(core._set_region(WHOLE_SPACE))
            core.coverage.contact(core.base.now())
            _live(node, 24)
            assert _covers(node)
            core.coverage.store_full(core.base.now())
            _live(node, 1)
            net.run(seconds=0.75)
            core.coverage.store_has_room(core.base.now())
            _live(node, 23)
            net.do(core.stop())
            node.stop()
        with Store.open(tmp_path, clock=node.clock) as store:
            node.memory = StoreMemory(store, node.settings.mesh)
            core = node.make()
            for elapsed in (900, 900, 900, 899.75):
                net.run(seconds=elapsed)
                core.coverage.contact(core.base.now())
            assert not _covers(node)
            net.run(seconds=0.25)
            core.coverage.contact(core.base.now())
            assert _covers(node)


def test_a_full_node_stops_claiming_coverage_until_room_has_lasted_a_day():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        node.core._hold_own()
        _live(node, 24)
        assert _covers(node)
        original = node.settings
        node.settings = replace(original, shares=replace(original.shares, store_megabytes=0))
        _restart(node)
        assert node.core.keeping.full and not node.core.working._ready_copies()
        assert not _covers(node)
        _live(node, 25)
        assert not _covers(node)
        _restart(node)
        assert node.core.coverage.held_back == (WHOLE_SPACE,)
        node.settings = original
        _restart(node)
        assert not node.core.keeping.full
        _live(node, 23)
        assert not _covers(node)
        _restart(node)
        _live(node, 1)
        assert _covers(node)


def test_filling_the_store_replaces_the_waits_of_both_parts():
    with Network() as net:
        node = _start(net, LEFT)
        node.core._hold_own()
        node.core.coverage.copied(LEFT, "a source", more=True)
        net.do(node.core._set_region(WHOLE_SPACE))
        assert set(node.core.coverage.held_back) == {LEFT, RIGHT}
        original = node.settings
        node.settings = replace(original, shares=replace(original.shares, store_megabytes=0))
        _restart(node)
        assert node.core.keeping.full
        assert node.core.coverage.held_back == (WHOLE_SPACE,)
        node.settings = original
        _restart(node)
        _live(node, 24)
        assert _covers(node)


def test_silence_replaces_an_unfinished_copy_before_the_next_reply():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        node.core.coverage.copied(WHOLE_SPACE, "a source", more=True)
        net.run(hours=25)
        node.core.coverage.contact(node.core.base.now())
        _restart(node)
        assert node.core.coverage.held_back == (WHOLE_SPACE,)
        _live(node, 24)
        assert _covers(node)


def test_an_unfinished_copy_survives_and_one_finished_source_suffices():
    with Network() as net:
        node = _start(net, LEFT)
        net.do(node.core._set_region(WHOLE_SPACE))
        node.core.coverage.copied(LEFT, "one source", more=True)
        node.core.coverage.copied(RIGHT, "another source", more=True)
        node.core.coverage.copied(RIGHT, "a third source", more=False)
        _live(node, 23)
        _restart(node)
        _live(node, 1)
        assert _covers(node, RIGHT)
        assert not _covers(node, LEFT)
        _live(node, 24)
        assert not _covers(node)
        node.core.coverage.copied(LEFT, "one source", more=False, at=node.core.base.now())
        assert _covers(node)


def _interrupted(net, monkeypatch):
    source = _start(net, WHOLE_SPACE, "source")
    _live(source, 1)
    node = _start(net, WHOLE_SPACE)
    for _ in range(95):
        net.run(seconds=900)
        for peer in (source, node):
            peer.core.coverage.contact(peer.core.base.now())
    assert _covers(source) and not _covers(node)
    net.do(source.core.start())
    core = node.core
    assert net.do(core.meeting.meet(Choice(source.id, (source.place,), frozenset({"test"}))))
    net.run(seconds=900)
    # The first complete source answers at the very instant the wait can end.
    # It gives the first page, but the next question gets no reply.
    ask = core.looking.ask
    answers = []

    async def first_only(named, asked):
        if answers:
            return None
        answer = await ask(named, asked)
        answers.append(answer.found["covers"])
        return answer

    with monkeypatch.context() as patch:
        patch.setattr(core.looking, "ask", first_only)
        net.do(core.working._copy())
    assert answers == [True]
    assert not _covers(node)
    _restart(node)
    assert not _covers(node)
    return node, source


def test_one_page_at_the_end_of_the_wait_is_not_a_complete_copy(monkeypatch):
    with Network() as net:
        node, _ = _interrupted(net, monkeypatch)
        net.do(node.core.working._copy())
        assert not _covers(node)  # Notices are still missing.
        net.do(node.core.working._copy())
        assert _covers(node)


def test_only_a_live_source_can_keep_the_wait_open(monkeypatch):
    with Network() as net:
        node, source = _interrupted(net, monkeypatch)
        source.stop()
        other = net.node("other")
        net.start(other)
        meeting = node.core.meeting
        net.run(seconds=900)
        assert net.do(meeting.meet(Choice(other.id, (other.place,), frozenset({"test"}))))
        assert not _covers(node)
        net.run(seconds=900)
        named = meeting.named(meeting.contacts.get(other.id))
        assert net.do(node.core.looking.ask(named, question(node.core.base, None)))
        assert _covers(node)


def test_restoring_an_old_copy_starts_a_new_wait_even_after_another_restart():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        _live(node, 26)
        assert _covers(node)
        node.copies_made += 1
        _restart(node)
        assert not _covers(node)
        _live(node, 1)
        assert not _covers(node)
        _restart(node)
        _live(node, 22)
        assert not _covers(node)
        _live(node, 1)
        assert _covers(node)


@pytest.mark.parametrize("newest_first", [True, False])
def test_confirmation_keeps_the_greatest_seen_revision(newest_first):
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        old = node.core.owning.node_record
        _restart(node)
        saved = deepcopy(node.memory)
        net.run(seconds=2)
        net.do(node.core._set_region(LEFT))
        later = node.core.owning.node_record
        net.run(seconds=2)
        net.do(node.core._set_region(RIGHT))
        latest = node.core.owning.node_record
        assert int(old["revision"]) < int(later["revision"]) < int(latest["revision"])

        node.stop()
        node.memory = saved
        core = node.make()
        first = latest if newest_first else later
        core.keeping._look_at_own(first, core.base.verify)
        assert not core.may_sign
        _live(node, 12)
        _restart(node)
        core = node.core
        for record in (latest, later, old):
            core.keeping._look_at_own(record, core.base.verify)
            assert not core.may_sign
        _live(node, 12)
        assert _covers(node)
        core.confirm_only_copy()
        assert core.may_sign
        assert not core.owning.ahead(latest)
        _restart(node)
        node.core.keeping._look_at_own(latest, node.core.base.verify)
        assert node.core.may_sign and not node.core.owning.ahead(latest)


def test_only_a_new_wait_makes_both_copy_turns_due_even_for_the_same_region():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        state = {"region": str(WHOLE_SPACE),
                 "ordinary": {"wait": 3600, "covered": True}, "notices": {"wait": 7200, "covered": True}}
        node.memory.change({(COPIED, "peer"): state})
        _restart(node)
        assert node.core.working._copied["peer"] == state
        node.copies_made += 1
        _restart(node)
        for kind in ("ordinary", "notices"):
            assert node.core.working._copied["peer"][kind] == {"wait": 0, "covered": False}


def test_widening_ends_the_copy_delay_but_keeps_the_offer_for_the_existing_part():
    with Network() as net:
        node = _start(net, LEFT)
        state = {"region": str(LEFT), "notices": {"wait": 3600, "covered": True, "after": ["last page"]}}
        node.core.working._copied["peer"] = state
        net.do(node.core._set_region(WHOLE_SPACE))
        _restart(node)
        assert node.core.working._copied["peer"]["notices"] == {
            "wait": 0, "covered": True, "after": ["last page"]}


def test_after_silence_the_old_notice_copy_cannot_finish_a_new_copy():
    with Network() as net:
        source = _start(net, WHOLE_SPACE, "source")
        node = _start(net, WHOLE_SPACE)
        core = node.core
        then = format_time(core.base.now())
        core.working._copied[source.id] = {"region": str(WHOLE_SPACE), "notices": {
            "at": then, "wait": 3600, "covered": True, "after": [None]}}
        _live(source, 25)
        net.do(source.core.start())
        assert net.do(core.meeting.meet(Choice(source.id, (source.place,), frozenset({"test"}))))
        net.do(core.working._copy())
        assert core.working._copied[source.id]["ordinary"]["covered"]
        _restart(node)
        for _ in range(96):
            net.run(seconds=900)
            source.core.coverage.contact(source.core.base.now())
            node.core.meeting.contacts.answered(source.id, node.core.base.now())
            node.core._contact_answered(source.id, None, None)
        assert not _covers(node)
        node.core.base.set_state("since_notices", 9)
        net.do(node.core.working._copy())
        assert _covers(node)


def test_a_long_absence_counts_even_if_the_last_contact_is_no_longer_in_the_table():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        _live(node, 24)
        node.core.working._remember()
        node.stop()
        net.run(days=1)
        node.make()
        assert _covers(node)
        net.run(seconds=1)
        assert not _covers(node)
        _restart(node)
        assert not _covers(node)


def test_the_first_reply_after_a_long_silence_can_also_offer_a_copy():
    with Network() as net:
        node = _start(net, WHOLE_SPACE)
        _live(node, 24)
        assert _covers(node)
        source = _start(net, WHOLE_SPACE, "source")
        net.do(source.core.start())
        core = node.core
        assert net.do(core.meeting.meet(Choice(source.id, (source.place,), frozenset({"test"}))))
        source.stop()
        net.run(hours=25)
        # No local question has yet made the node notice the gap.
        core.meeting.contacts.answered(source.id, core.base.now())
        core._contact_answered(source.id, question(core.base, WHOLE_SPACE), {"covers": True})
        for _ in range(96):
            net.run(seconds=900)
            core.meeting.contacts.answered(source.id, core.base.now())
            core._contact_answered(source.id, None, None)
        assert not _covers(node)
        core.coverage.copied(WHOLE_SPACE, source.id, more=False, at=core.base.now())
        assert _covers(node)


def test_a_store_with_only_the_old_list_keeps_the_old_gaps():
    with Network() as net:
        node = net.node("old")
        node.memory.change({(STATE, "region"): str(WHOLE_SPACE), (STATE, "held_back"): [str(RIGHT)]})
        node.make()
        assert _covers(node, LEFT)
        assert not _covers(node, RIGHT)
        node.core.coverage.contact(node.core.base.now())
        _live(node, 23)
        _restart(node)
        _live(node, 1)
        assert _covers(node)
