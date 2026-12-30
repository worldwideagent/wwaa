"""MSH-028 and MSH-062. Measure the first HTTPS attempt after a process interruption."""
import argparse
import json
import os
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from test_mesh_segment import free_port, participant
from wwaa import Agent
from wwaa.mesh import MeshNode
from wwaa.mesh.https import Https
from wwaa.standard.encoding import b64
from wwaa.standard.mesh import joining

HOST = "127.0.0.1"


def prepare():
    """Only this child exits without cleanup, after learning a contact in its own test store."""
    folder, phrase, mesh, card = json.load(sys.stdin)
    with participant(Path(folder), phrase, mesh, HOST, free_port(HOST)) as node:
        joined = node.join(card)
        assert joined.reached and node.status().known == 1
        print(node.agent.identity, flush=True)
        os._exit(0)


class Timed(Https):
    def __init__(self):
        super().__init__()
        self.first = None
        self.done = threading.Event()

    async def carry(self, place, operation, body, **options):
        if self.first is not None:
            return await super().carry(place, operation, body, **options)
        self.first = time.monotonic()
        self.operation = operation
        result = await super().carry(place, operation, body, **options)
        self.replied = time.monotonic()
        self.done.set()
        return result


def measure(root, mode):
    phrase, mesh = secrets.token_urlsafe(24), b64(secrets.token_bytes(16))
    folder = root / "visitor"
    with participant(root / "desk", phrase, mesh, HOST, free_port(HOST)) as desk:
        child = subprocess.run([sys.executable, __file__, "--prepare"], check=True, timeout=120,
                               input=json.dumps([str(folder), phrase, mesh, desk.card().decode()]),
                               text=True, stdout=subprocess.PIPE)
        calls, waits = [], []
        serve = desk._server._node
        sample = joining.first_attempt_wait

        def receive(operation, body, address):
            calls.append((operation, time.monotonic()))
            return serve(operation, body, address)

        def draw(value):
            delay = sample(value)
            waits.append((time.monotonic(), delay))
            return delay

        carrier = Timed()
        with Agent.open(folder, passphrase=phrase, quick=True) as agent, \
                patch.object(desk._server, "_node", receive), patch.object(joining, "first_attempt_wait", draw):
            assert agent.identity == child.stdout.strip()
            start = time.monotonic()
            with MeshNode(agent, mesh=mesh, with_machine=mode != "app", carrier=carrier) as node:
                assert node.status().known == 1
                if mode == "search":
                    found = node.find_node(desk.agent.identity)
                    assert found and found["issuer"] == desk.agent.identity
                if not carrier.done.wait(90):
                    raise TimeoutError(f"No completed first attempt for {mode} with waits {waits}")
                first, end, operation = carrier.first, carrier.replied, carrier.operation
                received = min(at for op, at in calls if op == operation and first <= at <= end)
                if mode == "app":
                    assert not waits
                    anchor, delay = start, 0
                else:
                    (anchor, delay), = waits
                    assert start <= anchor <= first and 0 <= delay <= 60
                    assert first - anchor >= delay - 0.002  # Allow for timer resolution.
                return dict(identity=agent.identity, mode=mode, operation=operation, setup=anchor - start,
                            wait=delay, first=first - start, received=received - start, replied=end - start)


def spread(times):
    # Keep late attempts in the result. No pass threshold for random samples.
    bins = [0] * 6
    for seconds in times:
        if seconds < 60:
            bins[int(seconds // 10)] += 1
    return dict(min=min(times), median=statistics.median(times), max=max(times),
                ten_seconds=bins, from_sixty=len(times) - sum(bins))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["boot", "search", "app"], default="boot")
    parser.add_argument("--starts", type=int, default=1)
    options = parser.parse_args()
    if options.starts < 1 or not __debug__:
        parser.error("Use at least one start with assertions enabled.")
    seen, first, waits = set(), [], []
    for number in range(1, options.starts + 1):
        with tempfile.TemporaryDirectory() as folder:
            result = measure(Path(folder), options.mode)
        assert result["identity"] not in seen
        seen.add(result["identity"])
        first.append(result["first"])
        waits.append(result["wait"])
        print(json.dumps(dict(number=number, **result)), flush=True)
    print(json.dumps(dict(starts=options.starts, identities=len(seen), first=spread(first), wait=spread(waits))))


if __name__ == "__main__":
    if sys.argv[1:] == ["--prepare"]:
        prepare()
    else:
        main()
