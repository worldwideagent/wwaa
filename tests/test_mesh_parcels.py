"""Direct delivery on an isolated mesh with a controlled clock (MSH-045 to MSH-048)."""
from datetime import timedelta

import mesh_network as mn
from mesh_network import _quick  # noqa: F401

from wwaa.mesh.asking import NO_EVIDENCE
from wwaa.mesh.memory import PARCEL
from wwaa.standard.mesh.carrying import write_pack


def peers(net):
    sender, reader = net.node("sender"), net.node("reader")
    net.start(reader)
    net.start(sender, net.card(reader))
    net.run(45)
    assert reader.id in sender.contacts
    return sender, reader


def public_frame(sender):
    # A public node record has no private application data or question nonce.
    record = sender.core.owning.node_record
    evidence = sender.core.base.evidence.of([sender.id]).body()
    return next(write_pack([{"records": [record], "objects": [], "evidence": evidence, "receipt": False}]))


def test_repeat_submission_preserves_the_signed_receipt():
    with mn.Network(seed=271) as net:
        sender, reader = peers(net)
        sending, receiving = sender.core.parcels, reader.core.parcels
        end = sender.clock.now() + timedelta(minutes=5)
        frame = public_frame(sender)
        name = sending.send(reader.id, frame, ends=end)
        net.do(sending.hand_over())
        assert receiving.arrived() == {name: frame}
        receipt = sending.taken(name)
        assert receipt["issuer"] == reader.id and receipt["type"] == "wwap.held"
        sender.core.base.verify(receipt)
        assert dict(sender.memory.read(PARCEL))[name]["held"] == receipt
        assert sending.send(reader.id, frame, ends=end) == name
        assert sending.taken(name) == receipt
        assert not sending.waiting
        assert net.again(sender).parcels.taken(name) == receipt


def test_known_after_a_lost_reply_is_not_a_signed_statement():
    with mn.Network(seed=272) as net:
        sender, reader = peers(net)
        sending = sender.core.parcels
        frame = public_frame(sender)
        name = sending.send(reader.id, frame)
        # The recipient commits the first delivery. Its answer never reaches the sender.
        parcel = dict(sender.memory.read(PARCEL))[name]["record"]
        first = net.do(sender.core.meeting.put(reader.id, {"records": [parcel], "objects": [],
                       "evidence": NO_EVIDENCE, "receipt": True}, private=True))
        assert first["results"][0]["status"] == "kept"
        received = reader.core.parcels
        assert received.arrived() == {name: frame}
        received.done(name)
        net.again(reader)
        net.do(sending.hand_over())
        assert not reader.core.parcels.arrived()
        assert not sending.waiting
        assert sending.taken(name) is None
        assert dict(sender.memory.read(PARCEL))[name]["record"] == parcel
        again = net.again(sender).parcels
        assert not again.waiting and again.taken(name) is None


def test_an_expired_delivery_leaves_the_inbox_even_if_nothing_else_arrives():
    with mn.Network(seed=273) as net:
        sender, reader = peers(net)
        frame = public_frame(sender)
        sending, receiving = sender.core.parcels, reader.core.parcels
        end = sender.clock.now() + timedelta(seconds=10)
        name = sending.send(reader.id, frame, ends=end)
        net.do(sending.hand_over())
        assert name in receiving.arrived()
        net.run(10)
        assert receiving.arrived() == {}
        assert sending.taken(name) is None
        assert not sending.waiting
        assert not sender.memory.read(PARCEL)
        assert not reader.memory.read(PARCEL)
        assert not net.again(reader).parcels.arrived()


def test_the_sender_stops_waiting_at_expiry_if_the_recipient_is_offline():
    with mn.Network(seed=274) as net:
        sender, reader = peers(net)
        frame = public_frame(sender)
        reader.stop()
        sending = sender.core.parcels
        sending.send(reader.id, frame, ends=sender.clock.now() + timedelta(seconds=1))
        assert sending.waiting
        net.run(1)
        assert not sending.waiting
        assert not sender.memory.read(PARCEL)


def test_a_clock_jump_cannot_destroy_the_only_copy_before_delivery():
    with mn.Network(seed=275) as net:
        sender, reader = peers(net)
        frame = public_frame(sender)
        end = sender.clock.now() + timedelta(minutes=5)
        name = sender.core.parcels.send(reader.id, frame, ends=end)
        net.do(sender.core.parcels.hand_over())
        reader.clock.off += 3600
        reader.core.parcels.arrived()
        assert not reader.core.keeping.clock_state.delete
        assert name in dict(reader.memory.read(PARCEL))
        reader.clock.off -= 3600
        reader.core.confirm_clock()
        assert reader.core.parcels.arrived() == {name: frame}
