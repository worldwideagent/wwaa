"""Compare MSH-062 startup with the same observations over HTTPS on loopback."""
import argparse
import json
import secrets
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from mesh_network import listing, returned
from test_mesh_growth import count_results
from test_mesh_segment import participant

from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, digest
from wwaa.standard.mesh.names import keys_of


def sample(nodes):
    """Take both measurements before asking any node for a record."""
    records = []
    shares = Counter()
    for node in nodes:
        own, region = node._look(lambda core: (core.owning.records, core.coverage.own))
        pair = [r for r in own if r["type"] in ("wwap.node", "wwap.listing")]
        assert sorted(r["type"] for r in pair) == ["wwap.listing", "wwap.node"]
        assert all(r["issuer"] == node.agent.identity for r in pair)
        records.extend(pair)
        shares["0" if region is None else f"1/{2 ** region.bits}"] += 1

    def held(core):
        now = core.base.now()
        return {digest(r) for r in records if r["issuer"] != core.base.me
                and core.keeping.holder.get(digest(r), now) is not None}

    copied = set().union(*(node._look(held) for node in nodes))
    return records, {"nodes_by_share_of_keys": dict(shares), "copied_before_search": len(copied)}


def search(nodes, records, *, every_reader=False):
    """Rotate readers like the simulation or check every other reader for every key."""
    def lookup(reader, record, kind, value):
        return reader._do(lambda core: returned(core, record, kind, value))

    rows = []
    with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
        for i, record in enumerate(records):
            others = [node for node in nodes if node.agent.identity != record["issuer"]]
            row = {}
            for j, (kind, value) in enumerate(keys_of(record)):
                readers = others if every_reader else [others[(i + j) % len(others)]]
                for reader in readers:
                    row[kind, value, reader] = pool.submit(lookup, reader, record, kind, value)
            rows.append(row)
        return count_results([{key: job.result() for key, job in row.items()} for row in rows])


def measure(count, *, keep_first=False, every_reader=False, spread=60, delay=60, quiet=300):
    """Separate stores and ports on one host. Use the system clock and real signatures."""
    host = "127.0.0.1"
    mesh = b64(secrets.token_bytes(16))
    with TemporaryDirectory() as directory, ExitStack() as rest, ThreadPoolExecutor(count) as pool:
        first = rest.enter_context(ExitStack())
        nodes = [(first if i == 0 else rest).enter_context(participant(
            Path(directory) / f"node-{i}", secrets.token_urlsafe(), mesh)) for i in range(count)]
        began = time.monotonic()
        joins = []
        for i, node in enumerate(nodes):
            time.sleep(max(0, began + spread * i / count - time.monotonic()))
            node.take_part(host, listen=host, port=0, agreed=MeshNode.ABOUT_TAKING_PART, keep_records=True)
            last = time.monotonic()
            if i == 0:
                card = node.card()
            else:
                joins.append(pool.submit(node.join, card))
            if i or keep_first:
                node.offer(**listing(f"/ops/subject-{i}", i))
        time.sleep(max(0, last + delay - time.monotonic()))
        stop = time.monotonic()
        if not keep_first:
            first.close()
            nodes = nodes[1:]
        reached = sum(bool(job.result().reached) for job in joins)
        time.sleep(max(0, stop + quiet - time.monotonic()))
        measured = time.monotonic()
        records, held = sample(nodes)
        found = search(nodes, records, every_reader=every_reader)
        return dict(started=count, running=len(nodes), loopback=True, every_reader=every_reader,
                    reached_first=reached,
                    startup_seconds=round(last - began, 3),
                    first_stopped_after=None if keep_first else round(stop - last, 3),
                    quiet_seconds=round(measured - stop, 3), **held, **found)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nodes", type=int, choices=(6, 22))
    parser.add_argument("--keep-first", action="store_true", help="Keep the first node as in the one-group simulation")
    parser.add_argument("--every-reader", action="store_true", help="Ask every other node to find each record")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Checks require Python without -O")
    print(json.dumps(measure(args.nodes, keep_first=args.keep_first, every_reader=args.every_reader), sort_keys=True))
