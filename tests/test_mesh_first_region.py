"""The first region follows the first answered lookup of the own `id` key (MSH-035 to MSH-038)."""
from types import SimpleNamespace

from mesh_network import _quick  # noqa: F401
import mesh_network as mn
from wwaa.mesh.base import question
from wwaa.mesh.joining import Choice
from wwaa.mesh.looking import Sought
from wwaa.mesh.meeting import Answer
from wwaa.mesh.memory import STATE
from wwaa.standard.mesh import publishing, upkeep
from wwaa.standard.mesh.contacts import Contact
from wwaa.standard.mesh.names import Region, key_of


def _region(bits):
    return Region.of("ab" * 64, bits)


def _own_id(core):
    return publishing.OwnKey(core.owning.node_slot, "id", core.base.me)


def _meet(net, node, other):
    return net.do(node.core.meeting.meet(Choice(other.id, (other.place,), frozenset({"test"}))))


def test_no_region_before_the_choice_but_the_node_stores_and_answers():
    with mn.Network(seed=201) as net:
        first, node = net.node("first"), net.node("node")
        net.start(first)
        net.run()
        core = node.make()

        assert core.first_region_pending
        assert core.coverage.own is None
        assert core._node_members()["region"] is None

        record = first.core.owning.node_record
        core.base.evidence.learn(first.keys.evidence())
        assert core.keeping.take(record).status == "kept"
        net.do(core.start())
        asked = question(core.base, Region.of(key_of("id", first.id)), ("wwap.node",), room=65536)
        reply = net.do(core.handle("find", {"record": asked, "evidence": mn.NOTHING}, "198.51.100.1"))
        assert record in reply["with"]
        assert not reply["record"]["covers"]


def test_first_answer_chooses_with_the_lower_median_of_all_known_nodes(monkeypatch):
    drawn = key_of("id", "first-region-test")
    assert upkeep.first_region(31, [_region(12)], drawn) == _region(0)
    assert upkeep.first_region(32, [_region(3), _region(8), _region(9), None], drawn) == Region.of(drawn, 8)

    with mn.Network(seed=202) as net:
        node = net.node("node")
        core = node.make()
        meeting = core.meeting
        meeting.contacts.offer(Contact("answerer", "g0", _region(8), mn.START, mn.START,
                                      frozenset({"card"}), True))
        meeting.candidates.introduced("candidate", "card", region=_region(8))
        near = []
        for number in range(30):
            region = None if number == 1 else _region(4 if number < 15 else 8)
            near.append({"id": f"n{number}", "region": None if region is None else str(region),
                         "at": [{"binding": "https", "address": f"https://198.51.100.{number + 1}:8443"}]})
        near.append({"id": node.id, "region": "/0",
                     "at": [{"binding": "https", "address": "https://198.51.100.31:8443"}]})
        meeting.records["n2"] = {"region": str(_region(8))}  # its own record counts before what others say

        async def silence(*args, **kwargs):
            return None

        meeting.talk = silence
        sought = Sought(key_of("id", node.id), types=("wwap.node",))
        net.do(core.looking.look_up(sought))
        assert core.first_region_pending and core.owning.node_record is None

        seen = {}
        choose = upkeep.first_region

        def chosen(known, regions, random_key):
            regions = list(regions)
            seen.update(known=known, regions=regions, drawn=random_key)
            return choose(known, regions, random_key)

        async def answered(node, *args, **kwargs):
            if node == "n2":
                return None
            named = near[:16] if node == "answerer" else near[16:] if node == "n0" else []
            return Answer(node, {"covers": False, "items": [], "near": named}, ())

        monkeypatch.setattr(upkeep, "first_region", chosen)
        meeting.talk = answered
        net.do(core.looking.look_up(sought))

        assert seen["known"] == 32
        assert seen["regions"].count(None) == 1
        assert sum(region is not None and region.bits == 4 for region in seen["regions"]) == 13
        assert sum(region is not None and region.bits == 8 for region in seen["regions"]) == 18
        assert core.coverage.own == Region.of(seen["drawn"], 8)
        assert core.owning.node_record["region"] == str(core.coverage.own)


def test_the_choice_makes_a_revision_and_the_same_publish_offers_it():
    with mn.Network(seed=203) as net:
        first, node = net.node("first"), net.node("node")
        net.start(first)
        net.run()
        core = node.make()
        net.do(core._publish_node())
        initial = core.owning.node_record
        assert initial["region"] is None
        assert _meet(net, node, first)
        offered = []
        offer = core.working._offer

        async def offering(named, key, record):
            if key.slot == core.owning.node_slot:
                offered.append(record)
            return await offer(named, key, record)

        core.working._offer = offering
        net.do(core.working.publish_key(_own_id(core), True))

        final = core.owning.node_record
        assert int(final["revision"]) > int(initial["revision"])
        assert final["region"] == str(core.coverage.own) == "/0"
        assert offered[0] is initial and offered[-1] is final
        assert first.holds(final)
        assert net.loop.time() < 600


def test_restart_keeps_an_open_choice_open_and_a_chosen_region_forever():
    with mn.Network(seed=204) as net:
        node = net.node("node")
        core = node.make()
        assert core.first_region_pending and core.base.state("region") is None
        node.stop()
        core = node.make()
        assert core.first_region_pending and core.coverage.own is None

        region = _region(5)
        net.do(core._set_region(region))
        assert not core.first_region_pending
        node.stop()
        core = node.make()
        assert not core.first_region_pending and core.coverage.own == region
        net.do(core._region_answered(SimpleNamespace(answers=[object()])))
        assert core.base.state("region") == str(region)

        old = net.node("old")
        old.memory.change({(STATE, "region"): str(region)})
        old_core = old.make()
        assert not old_core.first_region_pending and old_core.coverage.own == region


def test_a_reader_has_no_region_to_choose_and_asks_nobody_about_itself():
    with mn.Network(seed=205) as net:
        first = net.node("first")
        reader = net.node("reader", settings=mn.Settings())
        net.start(first)
        net.run()
        core = reader.make()
        assert _meet(net, reader, first)
        asked = reader.asked["find"]

        assert not core.first_region_pending and upkeep.PUBLISH not in core.working._work()
        net.do(core.working._publish())

        assert reader.asked["find"] == asked and reader.asked["put"] == 0
        assert core.base.state("region") is None and core.coverage.own is None


def test_the_first_offer_precedes_lookup_and_is_not_repeated_after_it():
    with mn.Network(seed=206, logs=True) as net:
        first, node = net.node("first"), net.node("node")
        node.memory.change({(STATE, "region"): "/0"})
        net.start(first)
        net.run()
        core = node.make()
        net.do(core._publish_node())
        assert _meet(net, node, first)
        net.log.clear()

        net.do(core.working.publish_key(_own_id(core), True))

        operations = [operation for source, target, operation, _ in net.log
                      if source == "node" and target == "first"]
        assert operations[:2] == ["put", "find"]
        assert operations.count("put") == 1
