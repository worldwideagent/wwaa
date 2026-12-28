"""The first publication after meeting a contact, on the node's one timer (MSH-036)."""
from datetime import timedelta

import pytest
from mesh_network import START, Network, _quick, digest  # noqa: F401
from wwaa.standard.mesh.upkeep import CANDIDATE, PUBLISH, Timer


@pytest.mark.parametrize("previous", [0, 11])
def test_the_first_contact_publishes_even_with_other_candidates(previous):
    timer = Timer(START, [START - timedelta(minutes=1)] * previous)
    assert timer.next([], 0, START, 0, met=False) == CANDIDATE
    assert timer.wait(0, 1, 3) == (0, 0)
    assert timer.next([], 1, START, 3) == PUBLISH
    assert timer.hurried[-1] == START and len(timer.hurried) == previous + 1
    assert timer.wait(0, 1, 3) == (1, 3)


def test_first_publication_replaces_only_one_candidate_turn():
    timer = Timer(START)
    assert [timer.next([], 1, START, 0) for _ in range(4)] == [PUBLISH, PUBLISH, CANDIDATE, PUBLISH]
    timer.next([], 0, START, 0)
    assert timer.wait(0, 1, 0) != (0, 0)  # Reconnection is not a new start.


@pytest.mark.parametrize("previous, copies", [(0, None), (0, 4), (12, 0)])
def test_the_first_contact_does_not_always_interrupt_the_timer(previous, copies):
    timer = Timer(START, [START] * previous)
    assert timer.wait(0, 1, copies)[0] > 0
    assert timer.next([], 1, START, copies) == CANDIDATE


@pytest.mark.parametrize("idle", [False, True])
def test_first_proof_starts_an_offer_before_the_next_lookup(idle):
    with Network(seed=36, delay=0.01, logs=True) as net:
        host, new = net.node("host"), net.node("new")
        net.start(host)
        work = net.start(new, card=None if idle else net.card(host)).working
        offered, instants = [], []
        put = work._put

        async def observe(peer, batch):
            instants.append(net.loop.time())
            offered.append(digest(batch[0]))
            return await put(peer, batch)

        work._put = observe
        if idle:
            net.run(30)
            assert not instants
            assert net.do(new.core.join(net.card(host))).reached
        net.run(0.5)
        assert new.live == 1
        assert instants[0] == pytest.approx((30 if idle else 0) + net.delay)
        assert host.holds(new.core.owning.node_record)
        operations = [op for sender, _, op, _ in net.log if sender == new.name]
        # Choosing the first region can produce another revision during the lookup.
        assert operations[0] == "find"
        assert "find" in operations[operations.index("put") + 1:]
        assert len(set(offered)) == len(offered)
        assert len(work.timer.hurried) == 1


def test_live_turns_with_enough_copies_still_count_after_a_restart():
    timer = Timer(START)
    for _ in range(12):
        timer.next([], 4, START, 4)
        assert not timer.new
    again = Timer(START + timedelta(seconds=1), timer.hurried)
    again.next([], 1, START, 0)
    assert not again.new


def test_a_card_starts_a_fresh_count_without_repeating_the_first_turn():
    timer = Timer(START)
    for _ in range(12):
        timer.next([], 1, START, 0)
    timer.card()
    assert timer.wait(0, 1, 0) != (0, 0)
    for _ in range(12):
        timer.next([], 1, START, 0)
        assert timer.new
    timer.next([], 1, START, 0)
    assert not timer.new


def test_only_a_new_card_from_a_person_resets_the_stored_count():
    with Network(seed=38) as net:
        host, node = net.node("host"), net.node("node")
        net.start(host)
        net.start(node, card=net.card(host))
        net.run(90)
        assert len(node.core.working.timer.hurried) == 12
        net.again(node)
        net.run(2)
        assert len(node.core.working.timer.hurried) == 12
        assert net.do(node.core.join(net.card(host))).reached
        assert not node.core.working.timer.hurried
        assert not node.core.base.state("hurried")
        assert len(net.again(node).working.timer.hurried) == 0


def test_a_stale_saved_contact_does_not_hide_the_first_proof_while_waiting():
    with Network(seed=43, delay=0.01) as net:
        old, node, fresh = net.node("old"), net.node("node"), net.node("fresh")
        net.start(old)
        net.start(node, card=net.card(old))
        net.run(30)
        node.stop()
        old.stop()
        net.run(31 * 60)
        net.start(fresh)
        net.start(node)
        net.run(1)
        assert node.contacts == {old.id} and node.live == 0
        assert net.do(node.core.join(net.card(fresh))).reached
        net.run(0.5)
        assert fresh.holds(node.core.owning.node_record)
        assert len(node.core.working.timer.hurried) == 1
