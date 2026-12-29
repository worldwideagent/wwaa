"""An HTTPS mailbox reopens before the recipient connects. All content is public test data."""
import secrets

from test_mesh_segment import free_port, participant

from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, parse_time
from wwaa.standard.mesh.carrying import write_pack


def frame_of(node, listing):
    body = {"records": [listing], "objects": [], "receipt": False, "evidence": node.agent.signer.evidence().body()}
    return next(write_pack([body]))


def test_receive_after_the_sender_and_the_mailbox_stop(tmp_path):
    host = "127.0.0.1"
    mesh = b64(secrets.token_bytes(16))
    desk, client, writer = [(tmp_path / role, secrets.token_urlsafe(), mesh) for role in ("office", "reader", "owner")]
    with participant(*client) as reader:
        recipient = reader.agent.identity
    port = free_port(host)
    with participant(*desk) as office:
        office.take_part(host, listen=host, port=port, agreed=MeshNode.ABOUT_TAKING_PART,
                         keep_records=True, mailboxes={recipient: 4_000_000})
        via, card = office.agent.identity, office.card()
        with participant(*writer, host, free_port(host)) as sender:
            assert sender.join(card).reached
            offer = sender.offer("sample", topics=["/demo/sample"], title="One public sample")
            frame = frame_of(sender, offer)
            name = sender.send_parcel(recipient, frame, via=via, readable=True, ends=parse_time(offer["expires_at"]))
            receipt = sender.parcel_receipt(name, carrier=True)
            assert receipt["issuer"] == via and receipt["state"] == "held"
            assert sender.parcel_receipt(name) is None
            assert not office.arrived()
    # Both original processes are gone. The reader knows only the office's first card.
    with participant(*desk) as office, participant(*client) as reader:
        assert office.agent.identity == via and reader.join(card).reached
        assert reader.collect_parcel(via, wait=2) == name
        assert reader.arrived() == {name: frame}
        checked = reader.read_pack(reader.arrived()[name])
        assert checked.frames == 1 and checked.kept + checked.known == 1 and not checked.refused
        reader.parcel_done(name)
    with participant(*desk) as office, participant(*client) as reader:
        assert office.agent.identity == via
        assert reader.collect_parcel(via) is None
        assert not reader.arrived()
    with participant(*writer) as sender:
        assert sender.parcel_receipt(name, carrier=True) == receipt
        assert sender.parcel_receipt(name) is None
