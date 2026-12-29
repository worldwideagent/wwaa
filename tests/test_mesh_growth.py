"""How a network grows from one node, and what is left when that node stops (MSH-025, MSH-028, MSH-035, MSH-036).

Real nodes showed these faults first. Each test here fails without the rule that it names.
"""
from collections import Counter
from dataclasses import replace
from unittest.mock import patch

import pytest

from mesh_network import DAY, HOUR, Liar, Network, Settings, _quick, digest, listing  # noqa: F401
from wwaa.mesh import asking, joining
from wwaa.mesh.memory import STATE
from wwaa.standard.mesh import rules
from wwaa.standard.mesh.upkeep import CANDIDATE


def grow(net, count, *, gap=60.0, offers=True, group=None):
    """One node, and then newcomers that all have the card of the first one and know nobody else."""
    first = net.node("0", group=group)
    net.start(first)
    net.run(gap)
    nodes = [first]
    for number in range(1, count):
        node = net.node(str(number), group=group)
        net.start(node, card=net.card(first))
        nodes.append(node)
        if offers:
            net.do(node.core.offer(**listing(f"/ops/subject-{number}", number)))
        net.run(gap)
    return nodes


def of_others(nodes):
    """The node records and listings of these nodes, without the evidence."""
    return [record for node in nodes for record in node.core.owning.records]


def numbers(net, nodes, records):
    """The fraction of successful lookups and the fewest contacts that answered lately."""
    return net.found(records, nodes), min(node.live for node in nodes)


# MSH-062. A search, another card or a forced wake could hide a missed retry.

def _wait_for_contacts(net, nodes):
    for _ in range(60):
        net.run(60)
        if all(node.live for node in nodes):
            return
    pytest.fail(f"No contact within an hour for {[node.name for node in nodes if not node.live]}")


@pytest.mark.parametrize("restart", [False, True])
def test_the_only_card_names_a_node_that_is_off_for_half_an_hour(restart):
    with Network(seed=43) as net:
        first, newcomer = net.node("first"), net.node("newcomer")
        net.start(newcomer, card=net.card(first))
        net.run(15 * 60)
        assert newcomer.core.status().waiting == 1 and not newcomer.live
        if restart:
            net.again(newcomer)
        net.run(15 * 60)
        assert newcomer.core.status().waiting == 1 and not newcomer.live
        net.start(first)
        for reopen in (False, True):
            if reopen:
                net.again(newcomer)
            _wait_for_contacts(net, [newcomer])
            status = newcomer.core.status()
            assert newcomer.contacts == {first.id}
            assert status.state == "linked" and status.single_source


@pytest.mark.parametrize("sleep", [False, True], ids=["all-disconnected", "one-asleep"])
def test_contacts_return_after_forty_minutes_without_a_search(sleep):
    with Network(seed=62) as net:
        nodes = [net.node(str(i)) for i in range(4)]
        for i, node in enumerate(nodes):
            net.start(node, card=net.card(nodes[i - 1]))
        _wait_for_contacts(net, nodes)
        if sleep:
            nodes[0].stop()
        else:
            net.split(*[[node] for node in nodes])
        net.run(40 * 60)
        if sleep:
            net.start(nodes[0])
        else:
            assert all(not node.live and node.core.status().state == "seeking" for node in nodes)
            net.heal()
        _wait_for_contacts(net, nodes)


@pytest.mark.parametrize("count", [6, pytest.param(22, marks=pytest.mark.slow)])
def test_the_first_node_leaves_a_minute_after_the_last_start(count):
    with Network(seed=58) as net:
        first, *others = grow(net, count, gap=0.5)
        net.run(59.5)  # grow already ran half a second after the last start.
        first.stop()
        net.run(5 * 60)
        records = of_others(others)
        assert len(records) == 2 * len(others)  # One node record and one listing per survivor.
        # Look for another copy before any search can introduce contacts.
        for record in records:
            assert any(node.holds(record) for node in others if node.id != record["issuer"])
        assert net.found(records, others) == 1.0


# Point 58: a node that offers its record becomes a candidate (MSH-025)

def _after_the_first_stops(count, gap, before, after):
    with Network(seed=58) as net:
        first, *others = grow(net, count, gap=gap)
        net.run(before)
        first.stop()
        net.run(after)
        found, contacts = numbers(net, others, of_others(others))
        print(f"\n{count} nodes, the first stops after {before / HOUR:.1f} h: {found:.0%} of key lookups succeed, "
              f"every node has at least {contacts} live contacts")
        return found, contacts


def test_a_small_network_grown_from_one_node_survives_when_the_first_node_stops():
    found, contacts = _after_the_first_stops(12, 30.0, 0.5 * HOUR, 0.75 * HOUR)
    assert found == 1.0 and contacts >= 3


def test_without_offered_records_as_candidates_every_newcomer_knows_only_the_first_node(monkeypatch):
    """The text before the repair. The network is a star, and falls apart with its middle."""
    monkeypatch.delitem(joining.WAYS, joining.OFFERED)
    found, contacts = _after_the_first_stops(12, 30.0, 0.5 * HOUR, 0.75 * HOUR)
    assert found < 0.2 and contacts == 0


@pytest.mark.slow
def test_network_grown_from_one_node_survives_when_the_first_node_stops():
    """60 nodes. Each newcomer knows only the first one, and that one stops after 26 hours (MSH-025, point 58)."""
    found, contacts = _after_the_first_stops(60, 60.0, 26 * HOUR, 2 * HOUR)
    assert found == 1.0 and contacts >= 3


@pytest.mark.slow
def test_by_the_letter_of_the_first_edition_the_60_nodes_lose_each_other(monkeypatch):
    monkeypatch.delitem(joining.WAYS, joining.OFFERED)
    found, contacts = _after_the_first_stops(60, 60.0, 26 * HOUR, 2 * HOUR)
    assert found < 0.05 and contacts == 0


# Point 77: a new node acts fast, and publishes first

def _six_nodes(seed):
    """All start within three seconds, and the first one stops ten seconds after the last start."""
    with Network(seed=seed) as net:
        first, *others = grow(net, 6, gap=0.5)
        net.run(9.5)
        first.stop()
        net.run(600)
        return numbers(net, others, of_others(others))


def test_records_of_six_nodes_are_found_when_the_first_stops_ten_seconds_after_the_last_start():
    for seed in range(5):
        found, contacts = _six_nodes(seed)
        assert found == 1.0 and contacts >= 3


def test_with_the_usual_waits_from_the_beginning_the_same_six_nodes_lose_records(monkeypatch):
    """Without the fast actions of a new node (MSH-036), its first copies come too late."""
    monkeypatch.setattr(rules, "NEW_NODE_ACTIONS", 0)
    monkeypatch.setattr(rules, "NEW_NODE_WAIT", rules.WAIT_FEW_CONTACTS)
    results = [_six_nodes(seed) for seed in range(5)]
    assert min(found for found, _ in results) < 1.0 or min(contacts for _, contacts in results) < 3


# Point 82: reading back asks the nearest nodes and offers the record to those that did not show it

def _surrounded(net):
    """An honest network, and a newcomer that got a card with eight liars and one with a single honest node."""
    honest = grow(net, 6, gap=5.0, offers=False)
    net.run(300)
    friends = []
    liars = [Liar(net, f"liar {number}", friends) for number in range(8)]
    newcomer = net.node("newcomer")
    net.start(newcomer, card=net.card(*[liar.node for liar in liars]))
    net.do(newcomer.core.join(net.card(honest[3])))
    record = net.do(newcomer.core.offer(**listing("/ops/rescue", 1)))
    net.run(hours=1)
    return honest, liars, record


def test_eight_nodes_that_only_claim_copies_do_not_hide_a_record_from_the_others():
    with Network(seed=82) as net:
        honest, liars, record = _surrounded(net)
        assert any(digest(record) in held for liar in liars for held in liar.held.values()), "They never got it"
        assert net.found([record], honest) == 1.0
        assert sum(node.holds(record) for node in honest) >= 4


# Point 78b: a program that is started again and again does not repeat its fast actions

def _actions_of_a_program_that_starts_every_15_seconds(forget=False):
    with Network(seed=78) as net:
        *_, node = grow(net, 8, gap=5.0)
        starts, done = [], []
        for _ in range(80):
            if forget:
                node.memory.entries.pop((STATE, "hurried"), None)
            work = net.again(node).working
            work.actions = done
            # An idle turn need not send a question. Count timer turns independently.
            with patch.object(work.timer, "next", wraps=work.timer.next) as timer:
                net.run(15)
                starts.append(timer.call_count)
        assert 0 < len(done) <= sum(starts)
        return starts


def test_a_program_that_starts_every_15_seconds_does_not_repeat_its_fast_actions():
    # Each start does its first action. The fast ones of a new node come only once in an hour.
    starts = _actions_of_a_program_that_starts_every_15_seconds()
    assert all(starts) and sum(starts) <= 80 + rules.NEW_NODE_ACTIONS


def test_alone_restarts_do_not_repeat_fast_actions_even_without_memory():
    assert _actions_of_a_program_that_starts_every_15_seconds(forget=True) == [1] * 80


# Point 59: nodes that start together and refuse each other once (MSH-028)

def test_a_neighbourhood_that_starts_together_finds_itself_although_all_refused_each_other_once():
    """Eight nodes have the cards of all others. Each tries them before the others listen."""
    with Network(seed=59) as net:
        nodes = [net.node(str(number)) for number in range(8)]
        for node in nodes:
            node.make()
            node.refuses = True
            for other in nodes:
                if other is not node:
                    net.soon(node.core.join(net.card(other)))
        net.run(1)
        assert all(node.live == 0 for node in nodes) and all(sum(node.asked.values()) for node in nodes)
        for node in nodes:
            node.refuses = False
        net.run(120)
        assert all(node.live >= 3 for node in nodes)


def test_an_address_from_a_person_that_counts_like_a_stranger_s_leaves_them_alone(monkeypatch):
    """The text before the repair: the next attempt to the same host follows after 600 seconds."""
    monkeypatch.setattr(rules, "PERSON_ADDRESS_FOR", 0)
    with Network(seed=59) as net:
        nodes = [net.node(str(number)) for number in range(8)]
        for node in nodes:
            node.make()
            node.refuses = True
            for other in nodes:
                if other is not node:
                    net.soon(node.core.join(net.card(other)))
        net.run(1)
        for node in nodes:
            node.refuses = False
        net.run(120)
        assert all(node.live == 0 for node in nodes)


# Point 60: silent nodes take the places of all others (MSH-028)

def _wait_for_an_answer(net, nodes):
    """How long the nodes that are left wait for the answer of a node that is there, at the 95th percentile."""
    readers, times = [node for node in nodes if not node.silent], []

    async def ask(reader, other):
        begun = net.loop.time()
        if await reader.core.meeting.get(other.id, digest(other.core.owning.node_record)) is not None:
            times.append(net.loop.time() - begun)

    async def everybody(reader):
        # A person looks something up. At the same moment, eight addresses that are silent have all places.
        for node in nodes:
            if node.silent:
                net.soon(reader.core.meeting.get(node.id, digest(node.core.owning.node_record)))
        await asking.asyncio.sleep(0.01)
        for other in readers:
            if other is not reader and other.id in reader.contacts:
                await ask(reader, other)

    for reader in readers[:4]:
        net.do(everybody(reader))
    times.sort()
    print(f"\n{len(times)} answers, the slowest after {times[-1]:.1f} s")
    return times[int(0.95 * (len(times) - 1))]


def test_silent_nodes_do_not_hold_up_the_questions_to_the_others():
    with Network(seed=60) as net:
        nodes = grow(net, 36, gap=2.0, offers=False)
        net.run(1200)
        for node in nodes[1::3]:
            node.silent = True
        assert _wait_for_an_answer(net, nodes) < 2.0


def test_every_turn_of_a_node_without_contacts_only_tries_candidates():
    """Before the first contact there is nothing to publish to, and nothing is counted (point 100a)."""
    with Network(seed=100) as net:
        gone, node = net.node("gone"), net.node("node")
        core = net.start(node, card=net.card(gone))
        core.working.actions = done = []
        net.run(300)
        assert {task for task, _ in done} == {CANDIDATE} and not core.working.timer.hurried
        # The person's address is tried again soon, and not only after 600 seconds.
        assert 3 <= len(net.attempts["node", gone.ip]) <= 20
        net.start(gone)
        net.run(600)
        assert node.live == 1 and node.core.status().linked


def test_the_first_node_of_a_network_does_nothing_until_somebody_comes():
    with Network(seed=101) as net:
        first = net.node("first")
        core = net.start(first)
        core.working.actions = done = []
        net.run(DAY / 24)
        assert not done and not first.asked and core.status().state == "seeking"


def test_a_reader_has_no_address_and_nobody_learns_of_it():
    """The profile wwap:mesh-reader/1: it asks, and publishes nothing about itself."""
    with Network(seed=102) as net:
        nodes = grow(net, 5, gap=5.0)
        reader = net.node("reader", settings=Settings())
        net.start(reader, card=net.card(nodes[2]))
        net.run(600)
        assert reader.live >= 3 and reader.core.owning.node_record is None
        assert all(reader.id not in node.contacts for node in nodes)
        assert net.found(of_others(nodes), [reader]) == 1.0
        # Several address groups can all come from one card (MSH-062).
        for reopen in (False, True):
            if reopen:
                net.again(reader)
                net.run(600)
            status = reader.core.status()
            assert reader.live >= 4
            assert status.state == "linked" and status.reasons == ("SINGLE_SOURCE",)


def count_results(rows):
    """One record counts once, even when it can be found by several keys."""
    return {
        "records": len(rows),
        "found_by_every_key": sum(bool(row) and all(row.values()) for row in rows),
        "found_by_any_key": sum(any(row.values()) for row in rows),
        "lookups": sum(map(len, rows)),
        "successful_lookups": sum(sum(row.values()) for row in rows),
    }


def test_a_name_without_the_record_is_not_a_hit(monkeypatch):
    with Network(seed=43) as net:
        writer, reader = grow(net, 2, gap=5)
        record = writer.core.owning.node_record
        assert net.found([record], [reader]) == 1
        names = set()
        look_up = reader.core.looking.look_up

        async def ask_for_names(sought, heard):
            def take(peer, answer):
                assert not answer.records
                names.update(answer.names)
                heard(peer, answer)
            return await look_up(replace(sought, room=0), take)

        monkeypatch.setattr(reader.core.looking, "look_up", ask_for_names)
        hits = net.found([record], [reader])
        assert digest(record) in names
        assert hits == 0


def test_a_hit_on_one_key_is_only_a_partial_result():
    rows = [{("id", "a"): True}, {("id", "a"): True, ("topic", "/ops/cryo"): False}]
    assert count_results(rows) == dict(records=2, found_by_every_key=1, found_by_any_key=2,
                                       lookups=3, successful_lookups=2)


def measure_startup(count, seed, *, one_group=False):
    """Two MSH-062 measurements. The five-minute wait is our choice for comparison."""
    with Network(seed=seed) as net:
        gap = 60 / count
        first, *others = grow(net, count, gap=gap, group="23.1" if one_group else None)
        assert net.loop.time() == pytest.approx(60)
        if one_group:
            net.do(first.core.offer(**listing("/ops/subject-0", 0)))
            others.insert(0, first)
        net.run(60 - gap)
        if not one_group:
            first.stop()
        net.run(300)
        records = of_others(others)
        assert len(records) == 2 * len(others)
        # A lookup may teach nodes about one another. Count existing copies first.
        copied = sum(any(n.id != r["issuer"] and n.holds(r) for n in others) for r in records)
        regions = Counter()
        for node in others:
            region = node.core.coverage.own
            regions["0" if region is None else f"1/{2 ** region.bits}"] += 1
        results = net.found_by_key(records, others)
        return dict(started=count, seed=seed, one_group=one_group, running=len(others),
                    nodes_by_share_of_keys=dict(regions), copied_before_search=copied,
                    **count_results(results))


@pytest.mark.parametrize("one_group", [False, True])
def test_small_startup_measurement(one_group):
    report = measure_startup(6, 70, one_group=one_group)
    running = 6 if one_group else 5
    assert report["nodes_by_share_of_keys"] == {"1/1": running}
    assert report["copied_before_search"] == 2 * running
    assert report["records"] == report["found_by_every_key"] == report["found_by_any_key"] == 2 * running
    assert report["successful_lookups"] == report["lookups"] == 3 * running


if __name__ == "__main__":
    import argparse
    import json

    from mesh_network import quick_signatures

    parser = argparse.ArgumentParser(description="Measure queries after a simulated startup (MSH-062)")
    parser.add_argument("nodes", type=int)
    parser.add_argument("--one-group", action="store_true", help="Use one address group and keep the first node")
    parser.add_argument("--seed", default=70, type=int)
    args = parser.parse_args()
    if args.nodes < 3:
        parser.error("need at least two readers after the first node stops")
    with quick_signatures():
        print(json.dumps(measure_startup(args.nodes, args.seed, one_group=args.one_group), sort_keys=True))
