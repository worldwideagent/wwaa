"""One opt-in mailbox. The frames contain only published test records (MSH-045 to MSH-048)."""
from dataclasses import replace
from datetime import timedelta

import mesh_network as mn
import pytest
from mesh_network import _quick  # noqa: F401

from wwaa.mesh.asking import NO_EVIDENCE
from wwaa.mesh.base import question
from wwaa.mesh.memory import MAILBOX
from wwaa.standard.encoding import canonical, digest
from wwaa.standard.errors import Refused
from wwaa.standard.mesh.carrying import held_set, write_pack
from wwaa.standard.mesh.finding import check_found
from wwaa.standard.mesh.mailbox import new_parcel
from wwaa.standard.mesh.names import Region, key_of


def peers(net, *, space=4_000_000, both=False):
    office, sender, reader = net.node("office"), net.node("sender"), net.node("reader")
    limits = [(reader.id, space)]
    if both:
        limits.append((sender.id, space))
    office.settings = replace(office.settings, mailboxes=tuple(limits))
    net.start(office)
    net.start(sender, net.card(office))
    net.run(45)
    assert office.id in sender.contacts
    return office, sender, reader


def letter(sender, reader, seconds=3600):
    now = sender.clock.now()
    public = sender.core.owning.node_record
    proof = sender.core.base.evidence.of([sender.id]).body()
    frame = next(write_pack([{"records": [public], "objects": [], "evidence": proof, "receipt": False}]))
    return new_parcel(reader.id, now, frame=frame, inside_ends=now + timedelta(seconds=seconds))


def put(net, sender, office, *records):
    proof = sender.core.base.evidence.of([sender.id]).body() if "signatures" in records[0] else NO_EVIDENCE
    body = {"records": list(records), "objects": [], "evidence": proof, "receipt": True}
    reply = net.do(sender.core.meeting.put(office.id, body, private=True))
    assert reply is not None
    return reply


def ask(net, reader, office, *, to=None, anonymous=False, public=False, room=1_048_576, wait=0, after=None):
    region = Region.parse("/0") if public else Region.of(key_of("to", to or reader.id))
    q = question(reader.core.base, region, ("wwap.parcel",), limit=1, room=room, wait=wait,
                 after=after, sign=not anonymous)
    body = {"record": q, "evidence": NO_EVIDENCE}
    if not anonymous:
        q.update(issuer=reader.id, audience=office.id)
        body["record"] = net.do(reader.core._sign(q, "ask"))
        body["evidence"] = reader.core.base.evidence.of([reader.id]).body()
    return body


def find(net, reader, office, **kwargs):
    body = ask(net, reader, office, **kwargs)
    answer = net.do(office.core.handle("find", body, reader.ip))
    check_found(body["record"], office.id, answer, reader.clock.now())
    if body["record"]["sign"]:
        reader.core.base.verify(answer["record"])
    return answer


def delivered(net, reader, name):
    statement = held_set(reader.id, [name], reader.clock.now(), state="delivered")
    return net.do(reader.core._sign(statement, "mesh"))


def test_mail_for_an_offline_recipient_survives_restarts_and_repeated_confirmations():
    with mn.Network(seed=281, exact=True) as net:
        office, sender, reader = peers(net)
        node = office.core.owning.node_record
        assert "mailbox" in node["roles"] and "wwap:mailbox/1" not in node["profiles"]
        assert "mailbox" not in sender.core.owning.node_record["roles"]
        message = letter(sender, reader)
        name = digest(message)
        reply = put(net, sender, office, message)
        assert reply["results"][0]["status"] == "kept"
        assert reply["held"]["issuer"] == office.id and reply["held"]["state"] == "held"
        sender.core.base.verify(reply["held"])
        assert put(net, sender, office, message)["results"][0]["status"] == "known"
        assert not office.core.parcels.arrived()
        assert not reader.up
        net.again(office)
        net.start(reader, net.card(office))
        net.run(45)
        small = find(net, reader, office, room=0)
        assert small["record"]["items"][0]["name"] == name and small["with"] == []
        assert find(net, reader, office)["with"] == [message]
        receipt = delivered(net, reader, name)
        for _ in range(2):
            assert put(net, reader, office, receipt)["results"][0]["status"] == "kept"
            assert find(net, reader, office)["record"]["items"] == []
            net.again(office)
            net.run(15)
        assert put(net, sender, office, message)["results"][0]["status"] == "known"
        assert find(net, reader, office)["with"] == []
        queue = dict(office.memory.read(MAILBOX))[reader.id]
        assert not queue["parcels"] and queue["delivered"][0][1] == name
        assert message["frame"].encode() not in canonical(queue)
        for key in (name, digest(receipt)):
            with pytest.raises(Refused) as error:
                net.do(office.core.handle("get", {"name": key}, reader.ip))
            assert error.value.code == "NOT_HELD"


def test_only_the_signed_recipient_can_read_its_queue():
    with mn.Network(seed=282) as net:
        office, sender, reader = peers(net, both=True)
        before = find(net, sender, office)["record"]["next"]
        message = letter(sender, reader)
        assert put(net, sender, office, message)["results"][0]["status"] == "kept"
        assert find(net, sender, office)["record"]["next"] == before
        for anonymous in (True, False):
            with pytest.raises(Refused) as error:
                find(net, sender, office, to=reader.id, anonymous=anonymous)
            assert error.value.code == "NOT_AUTHORIZED"
            public = find(net, sender, office, public=True, anonymous=anonymous)
            assert not public["record"]["items"] and not public["with"]
        assert put(net, sender, office, delivered(net, sender, digest(message)))["results"][0]["status"] == "kept"
        net.start(reader, net.card(office))
        net.run(45)
        assert find(net, reader, office)["with"] == [message]


def test_empty_inboxes_wait_separately():
    with mn.Network(seed=283) as net:
        office, sender, reader = peers(net, both=True)
        net.start(reader, net.card(office))
        net.run(45)
        looking = ask(net, reader, office, wait=20)
        other = ask(net, sender, office, wait=20)
        pending = net.soon(office.core.handle("find", looking, reader.ip))
        separate = net.soon(office.core.handle("find", other, sender.ip))
        net.run(2)
        assert not pending.done() and not separate.done()
        message = letter(sender, reader)
        put(net, sender, office, message)
        net.run(2)
        assert pending.done() and not separate.done()
        reply = pending.result()
        assert check_found(looking["record"], office.id, reply, reader.clock.now()) == [digest(message)]
        assert reply["with"] == [message]
        net.run(20)
        assert separate.result()["record"]["items"] == []


def test_ask_again_with_a_fresh_question_after_the_office_restarts():
    with mn.Network(seed=284) as net:
        office, sender, reader = peers(net)
        message = letter(sender, reader)
        put(net, sender, office, message)
        net.start(reader, net.card(office))
        net.run(45)
        body = ask(net, reader, office)
        first = net.do(office.core.handle("find", body, reader.ip))
        assert first["with"] == [message]
        net.again(office)
        net.run(15)
        with pytest.raises(Refused) as error:
            net.do(office.core.handle("find", body, reader.ip))
        assert error.value.code == "NOT_CURRENT"
        assert find(net, reader, office)["with"] == [message]


def test_a_jump_does_not_expire_mail_while_the_clock_is_in_doubt():
    with mn.Network(seed=285) as net:
        office, sender, reader = peers(net)
        net.start(reader, net.card(office))
        net.run(45)
        a, b = letter(sender, reader, 120), letter(sender, reader, 180)
        put(net, sender, office, a, b)
        reply = delivered(net, reader, digest(a))
        office.clock.off += 3600
        with pytest.raises(Refused) as error:
            find(net, reader, office)
        assert error.value.code == "BUSY"
        office.core.keeping.tidy()
        assert not office.core.keeping.clock_state.delete
        assert len(dict(office.memory.read(MAILBOX))[reader.id]["parcels"]) == 2
        # Explicit confirmation and expiry have different causes (MSH-031).
        assert put(net, reader, office, reply)["results"][0]["status"] == "kept"
        office.clock.off -= 3600
        office.core.confirm_clock()
        assert find(net, reader, office)["with"] == [b]
        assert put(net, sender, office, a)["results"][0]["status"] == "known"
        net.run(181)
        assert find(net, reader, office)["record"]["items"] == []
        queue = dict(office.memory.read(MAILBOX))[reader.id]
        assert not queue["parcels"] and not queue["delivered"]
        assert put(net, sender, office, a)["results"][0]["code"] == "NOT_CURRENT"


def test_reopen_a_page_without_new_positions_and_release_space_on_expiry():
    with mn.Network(seed=286) as net:
        office, sender, reader = peers(net, space=4_000_000)
        first, second = letter(sender, reader, 300), letter(sender, reader, 600)
        assert [r["status"] for r in put(net, sender, office, first, second)["results"]] == ["kept", "kept"]
        net.start(reader, net.card(office))
        net.run(45)
        page = find(net, reader, office)
        assert page["with"] == [first] and page["record"]["more"]
        after = page["record"]["next"]
        put(net, reader, office, delivered(net, reader, digest(first)))
        # An operator can lower the limit while the node is offline. Preserve the existing queue.
        limit = 4 * (len(canonical(second)) + 200)
        office.settings = replace(office.settings, mailboxes=((reader.id, limit),))
        net.again(office)
        net.run(30)
        assert find(net, reader, office, after=after)["with"] == [second]
        third = letter(sender, reader, 900)
        assert put(net, sender, office, third)["results"][0]["code"] == "BUSY"
        assert put(net, sender, office, first)["results"][0]["status"] == "known"
        assert find(net, reader, office)["with"] == [second]
        net.run(530)
        assert put(net, sender, office, third)["results"][0]["status"] == "kept"
        assert find(net, reader, office, after=after)["with"] == [third]


def test_explicit_recipients_and_positive_byte_limits():
    with mn.Network(seed=287) as net:
        office, sender, reader = peers(net)
        assert reader.id.encode() not in canonical(office.core.owning.node_record)
        assert put(net, sender, office, letter(sender, sender))["results"][0]["code"] == "NOT_WANTED"
        for limits in [((reader.id, 1), (reader.id, 2)), ((office.id, 50),), ((reader.id, 0),), ((reader.id, True),)]:
            with pytest.raises(ValueError):
                office.settings = replace(office.settings, mailboxes=limits)
                office.make()
        with pytest.raises(ValueError):
            replace(office.settings, at=())


def test_the_nonce_is_retained_through_its_last_valid_second_only():
    with mn.Network(seed=288) as net:
        office, _, reader = peers(net)
        net.start(reader, net.card(office))
        net.run(45)
        body = ask(net, reader, office)
        net.do(office.core.handle("find", body, reader.ip))
        instant = reader.clock.now()
        holder = office.core.keeping.holder
        holder.drop_old(instant + timedelta(seconds=300))
        assert any(row[1] == body["record"]["nonce"] for row in holder.questions())
        holder.drop_old(instant + timedelta(seconds=301))
        assert not holder.questions()
