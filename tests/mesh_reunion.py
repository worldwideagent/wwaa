"""Do both sides find a replacement and a withdrawal after a long split (MSH-062)?"""
import argparse
import json
import sys
from collections import Counter

from mesh_network import Network, digest, listing, quick_signatures
from test_mesh_growth import grow


def shares(nodes):
    return dict(Counter("0" if (r := n.core.coverage.own) is None else f"1/{2 ** r.bits}" for n in nodes))


def latest(node, topic):
    record, = (r for r in node.core.owning.records if r["type"] == "wwap.listing" and topic in r["topics"])
    return record


def measure(seed, *, each=5, hours_apart=40 * 24, hours_after=24, progress=lambda step: None):
    """Keep the issuer on the first side. No searches, new cards or wake signals during recovery."""
    with Network(seed=seed) as net:
        nodes = grow(net, 2 * each, gap=10, offers=False)
        left, right = nodes[::2], nodes[1::2]
        owner = left[0]
        change, cancel = "/example/changed", "/example/cancelled"
        old = [net.do(owner.core.offer(**listing(topic, i))) for i, topic in enumerate((change, cancel))]
        net.run(hours=2)
        before = [sum(peer.holds(r) for peer in right) for r in old]
        if not all(before):
            raise RuntimeError("The other side did not yet have both original offers")
        progress({"split": True, "copies_across": before})
        net.split(left, right)
        for hour in range(0, hours_apart, 24):
            if hour + 24 >= hours_apart:
                net.do(owner.core.offer(**listing(change, title="Revised")))
                net.do(owner.core.withdraw(old[1]["listing_id"]))
            step = min(24, hours_apart - hour)
            net.run(hours=step)
            progress({"hours_apart": hour + step, "minimum_live": min(n.live for n in nodes)})
        changed = [latest(owner, topic) for topic in (change, cancel)]
        assert changed[0]["title"] == "Revised" and changed[1]["withdrawn"]
        assert all(int(r["revision"]) > int(p["revision"]) for p, r in zip(old, changed, strict=True))
        assert not any(peer.holds(r) for peer in right for r in changed)
        at_join = [sum(peer.holds(r) for peer in right) for r in old]
        net.heal()
        net.run(hours=hours_after)
        # Save the state before the first search can teach nodes about one another.
        newest = [latest(owner, topic) for topic in (change, cancel)]
        copies = [[sum(peer.holds(r) for peer in side if peer is not owner) for r in newest]
                  for side in (left, right)]
        regions = shares(nodes)
        sides = []
        for side in (left[1:], right):
            answers = Counter()
            for peer in side:
                for topic, expected in zip((change, cancel), newest, strict=True):
                    result = net.do(peer.core.find(topic, wanted=1))
                    found = (*result.records, *result.withdrawals)
                    if result.incomplete or result.contradictions:
                        answers["unresolved"] += 1
                    elif not found:
                        answers["missing"] += 1
                    elif len(found) == 1 and digest(found[0]) == digest(expected):
                        answers["withdrawal" if expected["withdrawn"] else "replacement"] += 1
                    else:
                        answers["different"] += 1
            sides.append(dict(answers))
        return {
            "nodes": len(nodes), "hours_apart": hours_apart, "hours_after": hours_after, "seed": seed,
            "nodes_by_share_of_keys": regions,
            "old_copies_across_before_split": before, "old_copies_across_at_reunion": at_join,
            "copies_before_search": copies, "results": sides,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=71)
    parser.add_argument("--each", type=int, default=5)
    parser.add_argument("--days", type=int, default=40)
    args = parser.parse_args()
    if args.each < 2 or args.days < 1:
        parser.error("Use at least two nodes on a side and one day apart")
    with quick_signatures():
        result = measure(args.seed, each=args.each, hours_apart=args.days * 24,
                         progress=lambda step: print(json.dumps(step), file=sys.stderr, flush=True))
    print(json.dumps(result, sort_keys=True))
