"""An inline public frame crosses one mailbox while the reader is offline (MSH-046 and MSH-062)."""
from datetime import timedelta

import mesh_network as mn
import pytest
from mesh_network import _quick  # noqa: F401
from test_mesh_mailbox import peers, put
from test_mesh_parcels import public_frame

from wwaa.mesh import MeshError
from wwaa.mesh.memory import MAILBOX, PARCEL
from wwaa.standard.encoding import digest


def leave(net, office, sender, reader):
    sending = sender.core.parcels
    frame = public_frame(sender)
    end = sender.clock.now() + timedelta(hours=2)
    name = sending.send(reader.id, frame, ends=end, via=office.id, readable=True)
    net.do(sending.hand_over())
    assert sending.taken(name) is None
    receipt = sending.taken(name, carrier=True)
    assert receipt["issuer"] == office.id and receipt["state"] == "held"
    sender.core.base.verify(receipt)
    assert not sending.waiting
    return name, frame


def test_one_hop_and_no_disclosure_by_default():
    with mn.Network(seed=291, exact=True) as net:
        office, sender, reader = peers(net)
        sending, frame = sender.core.parcels, public_frame(sender)
        with pytest.raises(ValueError):
            sending.send(reader.id, frame, via=office.id)
        with pytest.raises(ValueError):
            sending.send(reader.id, frame, via=reader.id, readable=True)
        assert not sending.waiting
        assert not office.memory.read(MAILBOX)
        name, frame = leave(net, office, sender, reader)
        assert not reader.up
        again = net.again(sender).parcels
        net.again(office)
        net.start(reader, net.card(office))
        net.run(60)
        assert again.taken(name) is None
        assert again.taken(name, carrier=True)["issuer"] == office.id
        assert net.do(reader.core.collect_parcel(office.id, wait=10)) == name
        assert reader.core.parcels.arrived() == {name: frame}
        assert net.do(reader.core.collect_parcel(office.id)) is None
        assert not dict(office.memory.read(MAILBOX))[reader.id]["parcels"]
        reader.core.parcels.done(name)
        assert not net.again(reader).parcels.arrived()
        assert name in dict(sender.memory.read(PARCEL))
        assert again.taken(name) is None


def test_interrupted_confirmation_after_processing_does_not_deliver_a_second_frame(monkeypatch):
    with mn.Network(seed=292) as net:
        office, sender, reader = peers(net)
        name, frame = leave(net, office, sender, reader)
        net.start(reader, net.card(office))
        net.run(45)
        real = reader.core.meeting.put
        seen = []

        async def interrupted(node, body, *, private=False):
            if any(r.get("state") == "delivered" for r in body["records"]):
                assert private and node == office.id
                assert name in dict(reader.memory.read(PARCEL))
                seen.append(body["records"][0])
                return None
            return await real(node, body, private=private)

        monkeypatch.setattr(reader.core.meeting, "put", interrupted)
        assert net.do(reader.core.collect_parcel(office.id)) == name
        assert len(seen) == 1 and reader.core.parcels.arrived() == {name: frame}
        reader.core.parcels.done(name)
        net.again(reader)
        net.run(30)
        assert dict(office.memory.read(MAILBOX))[reader.id]["parcels"]
        assert net.do(reader.core.collect_parcel(office.id)) is None
        assert not reader.core.parcels.arrived()
        assert not dict(office.memory.read(MAILBOX))[reader.id]["parcels"]


def test_a_known_copy_does_not_turn_into_a_signed_carrier_receipt():
    with mn.Network(seed=293) as net:
        office, sender, reader = peers(net)
        sending = sender.core.parcels
        name = sending.send(reader.id, public_frame(sender), via=office.id, readable=True)
        parcel = dict(sender.memory.read(PARCEL))[name]["record"]
        assert put(net, sender, office, parcel)["results"][0]["status"] == "kept"
        net.do(sending.hand_over())
        assert not sending.waiting and sending.taken(name) is None
        assert sending.taken(name, carrier=True) is None
        assert dict(sender.memory.read(PARCEL))[name]["record"] == parcel
        with pytest.raises(MeshError):
            net.do(sender.core.collect_parcel(reader.id))
        with pytest.raises(ValueError):
            net.do(sender.core.collect_parcel(office.id, wait=51))


def test_three_nodes_publish_change_withdraw_and_deliver_without_other_nodes():
    with mn.Network(seed=294) as net:
        office, sender, reader = peers(net)
        old = net.do(sender.core.offer(**mn.listing()))
        kept = net.do(sender.core.offer(**mn.listing(number=1)))
        name, frame = leave(net, office, sender, reader)
        net.run(600)
        changed = net.do(sender.core.offer(**mn.listing(title="Revised")))
        changed_too = net.do(sender.core.offer(**mn.listing(number=1, title="Newest")))
        net.start(reader, net.card(office))
        net.run(60)
        assert net.do(reader.core.collect_parcel(office.id)) == name
        assert reader.core.parcels.arrived() == {name: frame}
        reader.core.parcels.done(name)
        net.run(540)
        gone = net.do(sender.core.withdraw(old["listing_id"]))
        net.run(2400)
        assert gone["withdrawn"]
        for node in (office, sender, reader):
            assert node.holds(gone) and node.holds(changed_too), node.name
            assert not any(node.holds(stale) for stale in (old, changed, kept))
            assert not node.core.parcels.arrived()
        assert digest(gone) != digest(changed)
