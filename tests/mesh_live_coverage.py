"""Compare the half-stop simulation with six HTTPS listeners on loopback (MSH-062)."""
import argparse
import asyncio
import json
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from mesh_coverage import ask, by_issuer, census, counts, declaration, keys, listings
from mesh_live_startup import found_by_key
from mesh_network import copied, listing
from test_mesh_segment import participant

from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64
from wwaa.standard.mesh.names import Region


def observe(nodes):
    return census(node._look(declaration) for node in nodes)


def assign(item):
    number, node = item
    node._do(lambda core: core._set_region(Region(1, number % 2)))


def probe(item):
    index, node = item

    async def pair(core):
        return await asyncio.gather(*(ask(core, key) for key in keys(index, 1)))

    return node._do(pair)


def measure(seconds, progress=lambda step: None, *, offers=False):
    """Keep the clock, signatures and transport real. The initial regions are controlled."""
    mesh = b64(secrets.token_bytes(16))
    host = "127.0.0.1"
    with TemporaryDirectory() as directory, ExitStack() as stack, ThreadPoolExecutor(6) as pool:
        nodes = [stack.enter_context(participant(Path(directory) / f"peer{i}", secrets.token_urlsafe(), mesh))
                 for i in range(6)]
        began = time.monotonic()
        joins = []
        for i, node in enumerate(nodes):
            time.sleep(max(0, began + 10 * i - time.monotonic()))
            node.take_part(host, listen=host, port=0, keep_records=True, agreed=MeshNode.ABOUT_TAKING_PART)
            if not i:
                card = node.card()
            else:
                joins.append(pool.submit(node.join, card))
                if offers:
                    node.offer(**listing(f"/ops/subject-{i}", i))
        startup = time.monotonic() - began
        time.sleep(60)
        reached = sum(bool(job.result().reached) for job in joins)
        assert reached == 5
        list(pool.map(assign, enumerate(nodes)))
        before = observe(nodes)
        assert before["minimum"] == 3
        records = listings(nodes, MeshNode._look) if offers else []

        # Stop without publishing a withdrawal. Include the time it takes the listeners to close.
        lost, kept = nodes[::2], nodes[1::2]
        closing = time.monotonic()
        list(pool.map(MeshNode.close, lost))
        start = time.monotonic()
        stopped = observe(kept)
        assert stopped["uncovered"] == "1/2"
        at_stop = copied(kept, records, MeshNode._look)
        report = {"started": 6, "survivors": 3, "initial_bits": 1, "loopback": True, "reached_first": reached,
                  "startup_seconds": round(startup, 3), "shutdown_seconds": round(start - closing, 3),
                  "before": before, "stopped": stopped}
        progress(report)
        samples = []
        for target in [*range(3600, seconds, 3600), seconds]:
            time.sleep(max(0, start + target - time.monotonic()))
            sample = dict(target=target, **observe(kept), elapsed=round(time.monotonic() - start, 3))
            samples.append(sample)
            progress(sample)
        final = copied(kept, records, MeshNode._look)
        result = dict(**report, samples=samples, **counts(pool.map(probe, enumerate(kept))))
        if offers:
            result["listings"] = by_issuer(found_by_key(kept, records), at_stop, final)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=43200, help="Time after the last stop, up to twelve hours")
    parser.add_argument("--listings", action="store_true", help="Also publish and look for one listing per newcomer")
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.seconds <= 43200:
        parser.error("Run without -O for 1 to 43200 seconds")
    data = measure(args.seconds, offers=args.listings,
                   progress=lambda step: print(json.dumps(step), file=sys.stderr, flush=True))
    print(json.dumps(data, sort_keys=True))
