"""Measure recovery when half the nodes stop at once (MSH-062)."""
import argparse
import asyncio
import json
import sys
from collections import Counter
from fractions import Fraction

from mesh_network import Network, copied, quick_signatures
from test_mesh_growth import count_results, grow

from wwaa.mesh.looking import Sought
from wwaa.standard.mesh.names import Region, region_or_none
from wwaa.standard.mesh.rules import MAX_BITS


def extent(regions):
    """Measure all keys exactly, including any gaps between the declared prefixes."""
    end = 1 << MAX_BITS
    events = Counter({0: 0, end: 0})
    for region in regions:
        if region is not None:
            size = end >> region.bits
            events[region.lead * size] += 1
            events[(region.lead + 1) * size] -= 1
    at = depth = missing = 0
    minimum = None
    for boundary, change in sorted(events.items()):
        if at < boundary:
            minimum = depth if minimum is None else min(minimum, depth)
            if not depth:
                missing += boundary - at
        depth += change
        at = boundary
    return {"uncovered": str(Fraction(missing, end)), "minimum": minimum}


def declaration(core):
    """Use the node record, without making any requests."""
    record = core.owning.node_record
    assert record["issuer"] == core.base.me
    region = region_or_none(record["region"])
    assert region == core.coverage.own
    return region, bool(core.coverage.held_back)


def census(rows):
    regions, waiting = zip(*rows, strict=True)
    shares = Counter("0" if r is None else f"1/{2 ** r.bits}" for r in regions)
    return dict(**extent(regions), shares=dict(shares), holding_back=sum(waiting))


def observe(nodes):
    return census(declaration(n.core) for n in nodes)


async def ask(core, value):
    """Count only the declared regions in replies that passed the reader's checks."""
    key = f"{value:0{MAX_BITS // 4}x}"
    regions = []
    complete = False

    def heard(named, answer):
        nonlocal complete
        assert named.node != core.base.me
        regions.append(region_or_none(answer.found.get("region")))
        complete |= answer.found["covers"]

    await core.looking.look_up(Sought(key), heard)
    return (any(r is not None and r.contains(Region.of(key)) for r in regions),
            complete, regions)


def keys(index, bits):
    """Rotate through both ends of each prefix, once on either side of the gap."""
    width = 1 << (MAX_BITS - bits)
    turn, prefix = divmod(index, 1 << (bits - 1))
    left = prefix * width + (width - 1 if turn % 2 else 0)
    return left, left + (1 << (MAX_BITS - 1))


def counts(pairs):
    totals = Counter()
    for a, b in pairs:
        totals["lookups"] += 2
        totals["found_declared"] += a[0] + b[0]
        totals["found_covers_true"] += a[1] + b[1]
        totals["readers_reaching_all_prefixes"] += extent(a[2] + b[2])["minimum"] > 0
    return dict(totals)


async def probes(nodes, bits):
    totals = Counter()
    for start in range(0, len(nodes), 16):
        batch = nodes[start:start + 16]
        results = await asyncio.gather(*(ask(n.core, key) for i, n in enumerate(batch, start) for key in keys(i, bits)))
        totals.update(counts(zip(results[::2], results[1::2], strict=True)))
    return dict(totals)


def listings(nodes, read):
    """One listing per newcomer, in start order. The starter offers nothing."""
    def own(core):
        record, = [r for r in core.owning.records if r["type"] == "wwap.listing"]
        assert record["issuer"] == core.base.me
        return record

    return [read(n, own) for n in nodes[1:]]


def by_issuer(rows, at_stop, before_search):
    """Keep all targets, even those with no observed surviving copy at the cut."""
    groups = {}
    # Node 0 stops. Row 0 belongs to node 1, which keeps running.
    for parity, name in enumerate(("running", "stopped")):
        indices = range(parity, len(rows), 2)
        groups[name] = dict(copied_at_stop=len(at_stop.intersection(indices)),
                            copied_before_search=len(before_search.intersection(indices)),
                            **count_results(rows[parity::2]))
    return groups


def measure(count, seed, *, bits, hours=12, offers=False, progress=lambda step: None):
    """Set the starting regions once, then let the ordinary timers do all the work."""
    with Network(seed=seed) as net:
        nodes = grow(net, count, gap=60 / count, offers=offers)
        net.run(60)
        lost, kept = nodes[::2], nodes[1::2]

        async def assign():
            for side, peers in enumerate((lost, kept)):
                for i, node in enumerate(peers):
                    prefix = (side << (bits - 1)) + i % (1 << (bits - 1))
                    await node.core._set_region(Region(bits, prefix))

        net.do(assign())
        start = observe(nodes)
        assert start["minimum"] > 0

        def read(node, local):
            return local(node.core)

        records = listings(nodes, read) if offers else []
        when = net.loop.time()
        for node in lost:
            node.stop()
        assert net.loop.time() == when
        assert net.real == kept
        stopped = observe(kept)
        assert stopped["uncovered"] == "1/2"
        at_stop = copied(kept, records, read)
        progress({"before": start, "stopped": stopped})
        steps = []
        for hour in range(1, hours + 1):
            net.run(hours=1)
            steps.append(dict(hour=hour, **observe(kept)))
            progress(steps[-1])
        final = copied(kept, records, read)
        result = dict(started=count, survivors=len(kept), seed=seed, initial_bits=bits, before=start,
                      stopped=stopped, hours=steps, **net.do(probes(kept, bits)))
        if offers:
            result["listings"] = by_issuer(net.found_by_key(records, kept), at_stop, final)
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, default=1000)
    parser.add_argument("--bits", type=int, default=5)
    parser.add_argument("--seed", type=int, default=72)
    parser.add_argument("--hours", type=int, default=12)
    parser.add_argument("--listings", action="store_true", help="Also publish and look for one listing per newcomer")
    args = parser.parse_args()
    if args.nodes % 2 or args.nodes < 6 or not 1 <= args.bits <= MAX_BITS or 2 ** args.bits > args.nodes:
        parser.error("Use an even number of nodes and at least one for each initial prefix")
    if args.hours < 1:
        parser.error("Run for at least an hour")
    with quick_signatures():
        result = measure(args.nodes, args.seed, bits=args.bits, hours=args.hours, offers=args.listings,
                         progress=lambda step: print(json.dumps(step), file=sys.stderr, flush=True))
    print(json.dumps(result, sort_keys=True))
