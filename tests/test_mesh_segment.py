"""A private three-party mesh over real HTTPS, with fresh readers and real signatures.

Pytest runs the roles on loopback. Run this file with --role to put each
role on its own isolated test host. See wwaa/README.md for the handoffs.
"""
import argparse
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from wwaa.agent import Agent
from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, digest, unb64
from wwaa.standard.mesh import key_of
from wwaa.standard.mesh.carrying import PackReader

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
                # The periodic first lookup can still be pending when the publisher
                # stops. A directory covers listings, but needs a fitting region
                # to count in the reader's report.
                own = node.look_up("id", node.agent.identity, types=("wwap.node",))
                assert own.report.answers and node.status().region is not None
            else:
                wait_for_copy(node, previous)
                offer = yield {"reopened": previous}
            if phase < 2:
                previous = offer["name"]
                wait_for_copy(node, previous)
                yield {"stored": previous}  # wait until the publisher has stopped


def go_holder(folder, address, port, binary):
    """Same handoffs as holder(), using the public wwaa-node commands."""
    mesh = b64(secrets.token_bytes(16))
    at = f"{address}:{port}"
    card, pack = folder.parent / "peer.card", folder.parent / "held.wwap"

    def command(action, *args):
        return subprocess.check_output([binary, action, "-data", folder, *args],
                                       stdin=subprocess.DEVNULL, timeout=120)

    def wait_for_local(name):
        # A Find might reach the publisher. The pack comes from the local store.
        # It is only a diagnostic. The fresh reader checks the signed record.
        deadline = time.monotonic() + 180
        while True:
            command("pack", "-out", pack)
            frames = PackReader(pack.read_bytes())
            held = [digest(r) for body in frames for r in body["records"]
                    if r["type"] == "wwap.listing" and TOPIC in r["topics"]]
            assert frames.frames and not frames.code
            if held == [name]:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError("Go holder did not keep the expected revision")
            time.sleep(1)

    @contextmanager
    def running():
        proc = subprocess.Popen([binary, "run", "-data", folder], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 90
            while not (folder / "control.sock").exists():
                if proc.poll() is not None:
                    raise RuntimeError("Go holder exited during startup")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Go holder did not start")
                time.sleep(0.1)
            status = json.loads(command("status", "-json"))
            # A new ordinary holder has not completed MSH-037 yet.
            assert status["state"] != "off" and not status["covers"]
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                status = proc.wait(timeout=60)
                assert status == 0
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise

    command("init", "-mesh", mesh, "-listen", at, "-address", "https://" + at,
            "-name", "test-holder", "-yes")
    invite = {"mesh": mesh, "card": b64(command("card").strip())}
    previous = None
    for phase in range(3):
        with running():
            if phase == 0:
                offer = yield invite
                card.write_bytes(unb64(offer["card"]))
                command("join", card)
            else:
                wait_for_local(previous)
                offer = yield {"reopened": previous}
            if phase < 2:
                previous = offer["name"]
                wait_for_local(previous)
                yield {"stored": previous}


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
                      "answers": result.report.answers, "covering": result.report.covering,
                      "groups": result.report.groups}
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
    _exchange(tmp_path)


def test_restarted_go_holder():
    binary = os.environ.get("WWAA_MESH_NODE")
    if not binary:
        import pytest
        pytest.skip("Set WWAA_MESH_NODE to the wwaa-node executable")
    with tempfile.TemporaryDirectory() as folder:
        _exchange(Path(folder), binary)


def _exchange(tmp_path, binary=None):
    host = "127.0.0.1"
    args = tmp_path / "holder", host, free_port(host)
    desk = go_holder(*args, binary) if binary else holder(*args)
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
            assert seen["answers"] == 1
            assert seen["covering"] == seen["groups"] == (0 if binary else 1)
    finally:
        for role in (client, owner, desk):
            role.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=["holder", "publisher", "reader"], required=True)
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--go-holder", type=Path, help="use the wwaa-node executable as holder")
    options = parser.parse_args()
    if options.go_holder and options.role != "holder":
        parser.error("--go-holder applies only to the holder")
    if not __debug__:
        parser.error("Checks require Python without -O")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / options.role
        if options.role == "holder":
            args = folder, options.address, options.port
            role = go_holder(*args, options.go_holder.resolve()) if options.go_holder else holder(*args)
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
