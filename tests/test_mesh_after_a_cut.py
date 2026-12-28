"""A node whose contacts were all silent for longer than a contact stays live comes back by itself (MSH-036).

Everybody here is a contact already, so there is no candidate that could help.
"""
import pytest
from mesh_network import HOUR, Network, _quick  # noqa: F401
from test_mesh_growth import grow, numbers, of_others
from wwaa.mesh.working import Working
from wwaa.standard.mesh.upkeep import CANDIDATE, Timer


@pytest.mark.parametrize("hours", [2 / 3, 8])
@pytest.mark.parametrize("count", [2, 6])
def test_everybody_finds_the_others_again_after_all_connections_were_cut(count, hours):
    with Network(seed=136) as net:
        nodes = grow(net, count, gap=30.0)
        net.run(3 * HOUR)
        net.split(*[[node] for node in nodes])
        net.run(hours * HOUR)
        assert max(node.live for node in nodes) == 0
        net.heal()
        minutes = 0
        while min(node.live for node in nodes) == 0 and minutes < 24 * 60:
            net.run(60)
            minutes += 1
        print(f"\n{count} nodes, cut for {hours:.1f} h: the last one has a live contact after {minutes} minutes")
        assert minutes <= 60
        net.run(HOUR)
        assert numbers(net, nodes, of_others(nodes))[0] == 1.0


@pytest.mark.parametrize("hours", [2 / 3, 8])
def test_one_node_that_slept_finds_the_others_again(hours):
    with Network(seed=136) as net:
        nodes = grow(net, 6, gap=30.0)
        net.run(3 * HOUR)
        net.split(nodes[-1:], nodes[:-1])
        net.run(hours * HOUR)
        assert nodes[-1].live == 0
        net.heal()
        net.run(HOUR)
        assert nodes[-1].live


@pytest.mark.parametrize("count", [2, 6])
def test_when_every_action_tries_a_candidate_nobody_comes_back(monkeypatch, count):
    """MSH-036 before the repair: without a live contact every action tries a candidate, and there is none."""
    ask, turn = Working._ask_contact, Timer.next

    async def no_fallback(work):
        return await ask(work) if work.meeting.live() else False

    monkeypatch.setattr(Working, "_ask_contact", no_fallback)
    monkeypatch.setattr(Timer, "next", lambda self, work, live, *others, **more:
                        turn(self, work, live, *others, **more) if live else CANDIDATE)
    with Network(seed=136) as net:
        nodes = grow(net, count, gap=30.0)
        net.run(3 * HOUR)
        net.split(*[[node] for node in nodes])
        net.run(2 / 3 * HOUR)
        net.heal()
        net.run(12 * HOUR)
        assert max(node.live for node in nodes) == 0
