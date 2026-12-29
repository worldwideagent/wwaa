"""Three real HTTPS nodes, a public parcel, a revision and a withdrawal (MSH-062)."""
import argparse
import json
import secrets
import sys
import tempfile
import time
from contextlib import ExitStack, closing
from pathlib import Path

from test_mesh_delivery import frame_of
from test_mesh_segment import TOPIC, free_port, participant

from wwaa.mesh import MeshNode
from wwaa.mesh.memory import MAILBOX, PARCEL, RECORD
from wwaa.standard.encoding import b64, digest, parse_time, raw_digest, unb64
from wwaa.standard.mesh import key_of

ROLES = ("reader", "office", "publisher")


def local(core):
    # A fresh lookup could fetch the records we are trying to measure.
    now = core.base.now()
    under = core.keeping.holder.under
    listings = under(key_of("topic", TOPIC), ("wwap.listing",), now)
    disk = [name for name, row in core.base.memory.read(RECORD) if row["record"]["type"] == "wwap.listing"]
    ids = {c.node for c in core.meeting.contacts} | {core.base.me}
    nodes = [digest(r) for i in ids for r in under(key_of("id", i), ("wwap.node",), now) if r["issuer"] == i]
    own = core.owning.node_record
    boxes = [row for _, row in core.base.memory.read(MAILBOX)]
    return dict(own=digest(own), nodes=sorted(nodes), listings=sorted(map(digest, listings)), disk=sorted(disk),
                mailbox="mailbox" in own["roles"], queued=sum(len(b["parcels"]) for b in boxes),
                delivered=sum(len(b["delivered"]) for b in boxes), inbox=len(core.parcels.arrived()))


def collect(node, invite):
    via = invite["via"]
    name = node.collect_parcel(via, wait=10)
    assert name == invite["name"] and list(node.arrived()) == [name]
    frame = node.arrived()[name]
    assert raw_digest(frame) == invite["frame"]
    report = node.read_pack(frame)
    assert report.frames == 1 and report.kept + report.known == 1 and not report.refused
    node.parcel_done(name)
    assert node.collect_parcel(via) is None and not node.arrived()
    return dict(received=name, size=len(frame))


def publish_and_withdraw(node, invite):
    def publish(title):
        return [node.offer(slot, topics=[TOPIC], title=title) for slot in ("change", "withdraw")]

    recipient, via = invite["recipient"], invite["via"]
    first, other = publish("Available")
    frame = frame_of(node, first)
    name = node.send_parcel(recipient, frame, ends=parse_time(first["expires_at"]), via=via, readable=True)
    receipt = node.parcel_receipt(name, carrier=True)
    assert receipt["issuer"] == via and receipt["state"] == "held"
    yield dict(**invite, name=name, frame=raw_digest(frame))
    changed, second = publish("Revised")
    assert int(changed["revision"]) > int(first["revision"])
    assert int(second["revision"]) > int(other["revision"])
    yield dict(changed=digest(changed))
    gone = node.withdraw("withdraw")
    assert gone["withdrawn"] and int(gone["revision"]) > int(second["revision"])
    yield dict(withdrawn=digest(gone))
    return name, receipt


def role(which, folder, address, port):
    phrase = secrets.token_urlsafe()
    invite = yield
    if which == "reader":
        mesh = b64(secrets.token_bytes(16))
        with participant(folder, phrase, mesh) as reader:
            recipient = reader.agent.identity
        invite = yield dict(mesh=mesh, recipient=recipient)  # stay offline until the office has the parcel
    else:
        mesh, recipient = invite["mesh"], invite["recipient"]
    with participant(folder, phrase, mesh) as node:
        options = {"mailboxes": {recipient: 4_000_000}} if which == "office" else {}
        node.take_part(address, listen=address, port=port or free_port(address), agreed=MeshNode.ABOUT_TAKING_PART,
                       keep_records=True, **options)
        if which == "office":
            yield dict(**invite, via=node.agent.identity, card=b64(node.card()))
        else:
            assert node.join(unb64(invite["card"])).reached
            if which == "reader":
                yield collect(node, invite)
            else:
                name, receipt = yield from publish_and_withdraw(node, invite)
        for _ in range(2):
            if which == "publisher":
                assert node.parcel_receipt(name, carrier=True) == receipt and node.parcel_receipt(name) is None
                copy = node._look(lambda core: dict(core.base.memory.read(PARCEL))[name])
                assert digest(copy["record"]) == name
            yield node._look(local)


def emit(record):
    print(json.dumps(record), flush=True)


def wait(until):
    time.sleep(max(0, until - time.monotonic()))


def measure(call, seconds, until=wait):
    recipient = call("reader")
    invite = call("office", recipient)
    parcel = call("publisher", invite)
    read = call("reader", parcel)
    assert read["received"] == parcel["name"]
    start = time.monotonic()
    emit(dict(seconds=seconds, received=read["received"], size=read["size"]))
    until(start + seconds / 6)
    change = call("publisher")
    until(start + seconds / 3)
    withdrawal = call("publisher")
    last = time.monotonic()
    expected = sorted([change["changed"], withdrawal["withdrawn"]])
    emit(dict(latest=expected, after=last - start))
    passed = []
    for beginning in (start, last):
        until(beginning + seconds)
        age = time.monotonic() - start
        rows = {who: call(who) for who in ROLES}
        own = sorted(row["own"] for row in rows.values())
        assert len(set(own)) == 3
        for who, row in rows.items():
            assert row["mailbox"] == (who == "office") and row["delivered"] == int(who == "office")
            assert not row["queued"] and not row["inbox"]
        current = all(r["listings"] == r["disk"] == expected and r["nodes"] == own for r in rows.values())
        passed.append(current)
        emit(dict(after=age, since_withdrawal=start + age - last, current=current, holders=rows))
    if seconds == 3600:
        assert all(passed), "Not all three nodes held the newest listings and node records"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=3600, help="Shorter trials only report observations")
    parser.add_argument("--role", choices=ROLES, help="Run just this role and use JSON lines for handoffs")
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    options = parser.parse_args()
    if not __debug__ or not 1 <= options.seconds <= 3600:
        parser.error("Use Python without -O and from 1 to 3600 seconds")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        if options.role:
            instance = stack.enter_context(closing(role(options.role, Path(tmp) / options.role,
                                                       options.address, options.port)))
            next(instance)
            for line in sys.stdin:
                try:
                    emit(instance.send(json.loads(line)))
                except StopIteration:
                    break
        else:
            address = "127.0.0.1"
            participants = {}
            for who in ROLES:
                instance = stack.enter_context(closing(role(who, Path(tmp) / who, address, None)))
                next(instance)
                participants[who] = instance
            measure(lambda who, data=None: participants[who].send(data), options.seconds)


if __name__ == "__main__":
    main()
