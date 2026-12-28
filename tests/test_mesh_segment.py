"""A private three-party mesh over real HTTPS, with fresh readers and real signatures.

Pytest runs the roles on loopback. Run this file with --role to put each
role on its own isolated test host. See wwaa/README.md for the handoffs.
"""
import argparse
import json
import secrets
import socket
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from wwaa.agent import Agent
from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, digest, unb64
from wwaa.standard.mesh import key_of

TOPIC = "/demo/sample"
SLOT = "sample"
TITLE = "One item available"
PURPOSES = ("ask", "mesh", "offer", "serve")


@contextmanager
def participant(folder, phrase, mesh, address=None, port=None):
    """Each restart reopens both the agent's store and its HTTPS listener."""
    new = not folder.exists()
    agent = (Agent.create(folder, folder.name, purposes=PURPOSES, passphrase=phrase, quick=True)
             if new else Agent.open(folder, passphrase=phrase, quick=True))
    with agent, MeshNode(agent, mesh=mesh) as node:
        if new and address:
            node.take_part(address, listen=address, port=port, agreed=MeshNode.ABOUT_TAKING_PART,
                           keep_records=True, directory=True)
        yield node


def wait_for_copy(node, name):
    def local(core):
        # A lookup here might just read the publisher. Inspect the holder's own store.
        rows = core.keeping.holder.under(key_of("topic", TOPIC), ("wwap.listing",), core.base.now())
        return [digest(item) for item in rows]

    until = time.monotonic() + 90
    while node._look(local) != [name]:
        if time.monotonic() >= until:
            raise AssertionError("The holder did not store this revision")
        time.sleep(0.25)


def holder(folder, address, port):
    phrase, mesh = secrets.token_urlsafe(), b64(secrets.token_bytes(16))
    previous = None
    for phase in range(3):
        with participant(folder, phrase, mesh, address, port) as node:
            if phase == 0:
                offer = yield {"mesh": mesh, "card": b64(node.card())}
                assert node.join(unb64(offer["card"])).reached
            else:
                wait_for_copy(node, previous)
                offer = yield {"reopened": previous}
            if phase < 2:
                previous = offer["name"]
                wait_for_copy(node, previous)
                yield {"stored": previous}  # wait until the publisher has stopped


def publisher(folder, address, port, invite):
    phrase, mesh = secrets.token_urlsafe(), invite["mesh"]
    for withdrawn in (False, True):
        with participant(folder, phrase, mesh, address, port) as node:
            assert node.join(unb64(invite["card"])).reached
            if not withdrawn:
                record = node.offer(SLOT, topics=[TOPIC], title=TITLE, summary="For the test only")
                yield {"name": digest(record), "card": b64(node.card())}
            else:
                record = node.withdraw(SLOT)
                assert record and record["withdrawn"] and record == node.withdraw(SLOT)
                yield {"name": digest(record)}
        yield {"offline": digest(record)}  # the reader must finish before the next revision


def reader(folder, invite):
    """Only the holder's original introduction is shared with a reader."""
    previous = None
    for withdrawn in (False, True):
        with participant(folder / str(withdrawn), secrets.token_urlsafe(), invite["mesh"]) as node:
            assert node.join(unb64(invite["card"])).reached
            missing = node.find("/demo/unrelated")
            assert missing.report.answers and not (missing or missing.withdrawals or missing.contradictions)
            assert str(missing).startswith("Not found by ")
            result = node.find(TOPIC)
            assert result.report.answers and not result.contradictions
            assert bool(result) is not withdrawn
            assert str(result).startswith("Not found by " if withdrawn else TITLE)
            if withdrawn:
                item, = result.withdrawals
                assert item["issuer"] == previous["issuer"] and int(item["revision"]) > int(previous["revision"])
                assert item["title"] != TITLE and not item["summary"]
            else:
                item, = result.records
                assert not result.withdrawals and item["title"] == TITLE
                previous = item
            assert item["withdrawn"] is withdrawn and item["listing_id"] == SLOT and item["topics"] == [TOPIC]
            answer = {"read": digest(item), "withdrawn": withdrawn, "revision": item["revision"],
                      "answers": result.report.answers, "groups": result.report.groups}
        yield answer


def test_no_answer_is_different_from_an_answer_without_the_offer(tmp_path):
    with participant(tmp_path / "alone", secrets.token_urlsafe(), b64(secrets.token_bytes(16))) as node:
        found = node.find(TOPIC)
        assert not found and not found.withdrawals
        assert not found.report.answers and str(found) == "No answer."


def free_port(host):
    with socket.socket() as listener:
        listener.bind((host, 0))
        return listener.getsockname()[1]


def test_read_after_the_publisher_stops(tmp_path):
    host = "127.0.0.1"
    desk = holder(tmp_path / "holder", host, free_port(host))
    invite = next(desk)
    owner = publisher(tmp_path / "publisher", host, free_port(host), invite)
    client = reader(tmp_path / "reader", invite)
    try:
        for withdrawn in (False, True):
            record = next(owner)
            name = record["name"]
            assert desk.send(record) == {"stored": name}
            assert next(owner) == {"offline": name}
            assert next(desk) == {"reopened": name}
            seen = next(client)
            assert seen["read"] == name and seen["withdrawn"] is withdrawn
    finally:
        for role in (client, owner, desk):
            role.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=["holder", "publisher", "reader"], required=True)
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    options = parser.parse_args()
    if not __debug__:
        parser.error("Checks require Python without -O")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / options.role
        if options.role == "holder":
            role = holder(folder, options.address, options.port)
        elif options.role == "publisher":
            role = publisher(folder, options.address, options.port, json.loads(input()))
        else:
            role = reader(folder, json.loads(input()))
        command = None
        while True:
            try:
                event = role.send(command)
            except StopIteration:
                break
            print(json.dumps(event), flush=True)
            command = json.loads(input())  # a handoff from another role, or null to continue


if __name__ == "__main__":
    main()
