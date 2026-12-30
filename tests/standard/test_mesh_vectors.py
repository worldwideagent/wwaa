"""Every published test vector of WWAP Mesh, by the names of the vector files.

Run this file directly to answer a conformance export on standard input.
Under pytest, read the local vectors and compare each case with its expected result.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import cache
from itertools import count as serial
from pathlib import Path

from wwaa.standard.encoding import b64, canonical, digest, parse_time, raw_digest
from wwaa.standard.errors import Refused
from wwaa.standard.identity import Evidence, gather
from wwaa.standard.mesh import (addresses, books, carrying, contacts, finding, forms, holding, joining, lookup,
                                mailbox, names, publishing, reports, rules, signing, slots, tree, upkeep)
from wwaa.standard.mesh.bundled import require
from wwaa.standard.mesh.names import Region, region_or_none

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "mesh"
if __name__ != "__main__":
    import pytest

    GROUPS = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted(VECTORS.glob("*.json"))}
START = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
BASE = {"type": "wwap.find", "version": 1, "issuer": None, "audience": None, "mesh": "public", "region": None,
        "types": [], "after": None, "limit": 256, "bytes": 1_048_576, "wait": 0, "sign": False, "nonce": "n1",
        "issued_at": "2026-12-23T12:00:00Z"}


def after(seconds):
    return START + timedelta(seconds=seconds)


def of(group, value):
    """A record of the group by its name, or the value itself."""
    return GROUPS[group]["records"][value] if isinstance(value, str) else value


def outcome(run, *arguments, **options):
    try:
        return run(*arguments, **options)
    except Refused as refusal:
        return {"error": refusal.code}


def content(value):
    if isinstance(value, dict):
        return bytes.fromhex(value["repeat"]) * value["times"]
    return bytes.fromhex(value)


@cache
def numbered(count):
    """The list of the group `roots`: the names of the texts 0, 1, 2 and so on."""
    return [raw_digest(str(number).encode()) for number in range(count)]


@cache
def tree_of(count):
    return tree.Tree(numbered(count))


# Names, keys, trees and addresses

def object_kind(record):
    return {"object": "bytes" if record is None else "record"}


def run_names(case):
    return object_kind(names.read_object(case["name"], content(case["bytes"])))


def run_keys(case):
    if "topic" in case:
        return {"listed_under": names.listed_under(case["topic"])}
    if "record" in case:
        if "earlier" in case:
            return {"old_keys": [list(key) for key in names.old_keys(case["earlier"], case["record"])]}
        return {"keys": [list(key) for key in names.keys_of(case["record"], case.get("book"))]}
    return {"key": names.key_of(case["kind"], case["value"])}


def run_regions(case):
    if "text" in case:
        region = Region.parse(case["text"])
        assert str(region) == case["text"]
        return {"bits": region.bits}
    if "key" in case:
        return {"region": str(Region.of(case["key"], case["bits"]))}
    if "neighbour" in case:
        return {"region": str(Region.parse(case["own"]).neighbour(case["neighbour"]))}
    one, other = Region.parse(case["a"]), Region.parse(case["b"])
    return {"shared_bits": one.shared(other), "a_inside_b": other.contains(one)}


def run_roots(case):
    running = tree.RunningRoot()
    for name in numbered(case["count"]):
        running.add(name)
    assert (running.root, running.count) == (tree_of(case["count"]).root, case["count"])
    return {"root": running.root}


def path_to_last(shorter, longer):
    return tree_of(longer).path(shorter - 1) if 0 < shorter <= longer else b""


def run_earlier_roots(case):
    shorter, longer = case["shorter"], case["longer"]
    root = tree.earlier_root(shorter, longer, path_to_last(shorter, longer), tree_of(longer).root)
    return {"continues": root == case["root"]}


def run_paths(case):
    if "tiles" not in case:
        return {"tiles": tree_of(case["count"]).path(case["index"]).hex()}
    tree.check_path(case["name"], case["index"], case["count"], content(case["tiles"]), case["root"])
    return {"accepted": True}


def run_files(case):
    summary, _ = tree.summarize(content(case["bytes"]))
    return summary.members()


def run_feeds(case):
    head, seen = case["head"], case["seen"]
    path = path_to_last(int(seen["count"]), case["names"])
    kept = [(other, path_to_last(int(other["count"]), case["names"])) for other in case.get("kept", ())]
    step = tree.feed_step(int(seen["count"]), seen["root"], head, path, case["missing"], parse_time(case["at"]), kept)
    return {"continues": step.continues, "missing": list(step.missing), "warn": step.warn}


def run_addresses(case):
    return {"group": addresses.address_group(case["binding"], case["address"]),
            "allowed": case["address"] is None or addresses.allowed(
                case["address"], came_from=case.get("came_from"), opened=case.get("opened", False))}


# Records and bodies

def run_forms(case):
    forms.check(case["record"], case["expected_type"])
    return {"accepted": True}


def run_bodies(case):
    body = dict(case["body"])
    for place, size in enumerate(case.get("fill", ())):
        body["objects"] = [*body["objects"], b64(bytes([place]) * size)]
    forms.check_question(case["operation"], body)
    if case["operation"] == "report":
        if "reply" in case:
            forms.check_report_reply(body, case["reply"])
        return {"accepted": True}
    if "reply" not in case:
        return {"names": forms.object_names(body)}
    if case["operation"] == "put":
        forms.check_put_reply(body, case["reply"])
        return {"accepted": True}
    return object_kind(names.read_object(body["name"], forms.check_get_reply(body["name"], case["reply"])))


def run_copies(case):
    evidence = [of("copies", name) for name in case["evidence"]]
    known = gather(Evidence([record for record in evidence if record["type"] == "wwap.identity"],
                            [record for record in evidence if record["type"] == "wwap.delegation"]))
    record = signing.clean([of("copies", name) for name in case["copies"]], known)
    signing.check_signed(record, known, parse_time(case["at"]))
    return {"key_ids": [item["key_id"] for item in record["signatures"]]}


# A holder

def new_holder():
    return holding.Holder(secret=bytes(16), order="o1")


def signed_by(step, evidence=None):
    """The check of signatures in groups where they count as good."""
    def verify(record):
        signer = record.get("issuer") or record.get("identity")
        require(evidence is None or signer in evidence, "EVIDENCE_MISSING", "The evidence of the signer is missing")
        return [step["by"]] if "by" in step else []
    return verify


def run_slots(case):
    holder, evidence = new_holder(), set(case["signers"]) if "signers" in case else None
    choices, report_ids = holder.choices, serial()
    inbox = reports.Inbox(choices, room=case.get("room", rules.REPORT_ROOM), acts_on=case.get("acts_on", ()))

    def step(item):
        action = item["do"]
        if action == "evidence-arrives":
            evidence.update(item["signers"])
            return {"accepted": True}
        if action == "dropped":
            holder.remove(digest(item["record"]))
            return {"accepted": True}
        if action == "agrees-to-keep":
            choices.agree(item["file"], item["pieces"])
            return {"accepted": True}
        now = parse_time(item["at"])
        if action == "offered":
            result = holder.offer(item["record"], now, signed_by(item, evidence), book=item.get("book")).members()
            return {name: result[name] for name in ("status", "code", "known")}
        if action == "asked":
            question = item["question"]
            page = holder.find(question, now)
            if question["issuer"]:
                inbox.signed(question["issuer"], question["nonce"], now)
            answer = {"items": [entry["name"] for entry in page.items], "with": len(page.records), "more": page.more,
                      "covers": question["region"] is not None}
            if page.left_out:
                answer["left-out/1"] = page.left_out
            return answer
        if action == "offered-object":
            held = choices.accept_object(item["name"], now)
            return {"status": "kept" if held else "refused", "code": None if held else "NOT_WANTED", "known": None}
        if action == "get-object":
            error = holder.get_error(item["name"], now)
            if error:
                return {"error": error}
        elif action == "offered-many":
            for i in range(item["count"]):
                record = dict(item["record"], listing_id=f"offer-{i}")
                assert holder.offer(record, now, signed_by(item, evidence)).status == "kept"
        elif action in ("refuse", "keep-by-choice"):
            choices.decide(item["about"], action == "refuse", now, reason=item.get("reason"),
                           until=parse_time(item["until"]) if item.get("until") else None)
        elif action == "refusal-ends":
            choices.end(item["about"], now)
        elif action == "new-revision":
            raw = b"".join(sorted(canonical(entry) + b"\n" for entry in item["entries"]))
            count, ask = choices.follow(item["listing"], raw, now, agreed=item.get("agreed", False),
                                        classes=item.get("classes"))
            return {"would_refuse": count, "asks_the_operator": ask}
        elif action == "leave-list":
            choices.leave(item["issuer"], item["listing_id"], now)
        elif action == "operator-decides":
            inbox.decide(item["about"], item["refuse"], now, reason=item.get("reason"), text=item.get("text"))
        elif action == "reported":
            reply = inbox.receive(item["report"], item["group"], now)
            forms.check_report_reply(item["report"], reply)
            return {k: reply[k] for k in ("state", "at", "text")}
        elif action == "reported-many":
            counts = Counter()
            for _ in range(item["count"]):
                report = dict(item["report"], report_id=f"many-{next(report_ids):020d}")
                answer = outcome(inbox.receive, report, item["group"], now)
                counts[answer.get("state") or answer["error"]] += 1
            return dict(counts)
        else:
            raise AssertionError(action)
        return {"accepted": True}
    return step


run_refusals = run_followed_lists = run_slots


def run_reports(case):
    if "steps" in case:
        return run_slots(case)
    return {"sends_to": reports.destinations(case["class"], case["returned"], case["answers"])}


def run_places(case):
    offered = [slots.Place(item["slot"], item["issuer"], item["drawn"], (item["group"],), item.get("known", True),
                           item.get("by_the_issuer", False))
               for item in case["offered"]]
    kept = slots.places_kept(offered, topic=case.get("topic", False), own_key=case["own_key"], places=case["places"])
    return {"kept": [place.slot for place in kept]}


def coverage_of(node):
    own = region_or_none(node["own"])
    return upkeep.Coverage(own, held_back=map(Region.parse, node.get("held_back", ())))


def run_finds(case):
    question = case["question"]
    if "part" in case:
        return {"last_part": finding.last_part(question)}
    if "after" in case:
        return {"from": finding.start_of({**question, "after": case["after"]}, case["order"])}
    holder, now, node = new_holder(), parse_time(case["at"]), case["node"]
    identity = node.get("id", raw_digest(b"node"))
    finding.check_destination(question, holder.mesh, identity)
    for name in case["received"]:
        assert holder.offer(of("finds", name), now, signed_by({})).status == "kept"

    def evidence(record):
        signer = record["issuer"]
        sizes = node.get("evidence", {})
        return {signer: sizes[signer]} if signer in sizes and finding.counts_evidence(question, identity, signer) else {}

    page = holder.find(question, now, evidence)
    if "pages" in case:
        pages = [[item["name"] for item in page.items]]
        while page.more:
            page = holder.find({**question, "after": page.following}, now, evidence)
            pages.append([item["name"] for item in page.items])
        return {"pages": pages}
    region = region_or_none(question["region"])
    covers = upkeep.covers(coverage_of(node), question, now, directory=node.get("directory", False))
    answer = finding.found(question, identity, case["at"], items=page.items,
                           following=page.following, more=page.more, covers=covers, near=[], region=region_or_none(node["own"]))
    assert region is not None or not answer["covers"]
    return {"items": answer["items"], "with": [digest(record) for record in page.records],
            "next": answer["next"].rpartition(".")[2], "more": answer["more"], "region": answer["region"],
            "covers": answer["covers"]}


def run_founds(case):
    used = finding.check_found(case["question"], case["asked"], case["body"], parse_time(case["at"]))
    return {"used": used}


def run_filters(case):
    return {"matches": finding.matches(case["filter"], of("filters", case["listing"]))}


# Contacts and lookups

def run_sources(case):
    known = joining.Candidates()
    origins: dict[str, frozenset[str]] = {}

    def sources_of(nodes):
        return {node: sorted(known.sources(node)) for node in nodes if node in known}

    def step(item):
        kind = item["do"]
        if kind == "introduced":
            for node in item["nodes"]:
                known.introduced(node, item["source"], pack=item.get("pack", False))
                if node in known:
                    origins[node] = known.sources(node)
            return {"sources": sources_of(item["nodes"])}
        if kind == "named-by":
            by = item["by"]
            known.lose(by, origins.get(by, ()))
            near = [{"id": node, "at": [], "region": None} for node in item["nodes"]]
            added = known.named(origins.get(by, ()), near)
            origins.update({node: known.sources(node) for node in added})
            return {"sources": sources_of(item["nodes"])}
        if kind == "named-many":
            by = item["by"]
            known.lose(by, origins.get(by, ()))
            near = ({"id": f"{by}-{number}", "at": [], "region": None}
                    for number in range(item["count"]))
            added = known.named(origins.get(by, ()), near)
            origins.update({node: known.sources(node) for node in added})
            return {"places": len(known)}
        if kind == "records-from":
            by = item.get("by")
            if by:
                known.lose(by, origins.get(by, ()))
            for node in item["nodes"]:
                known.record_from(node, origins.get(by, ()) if by else (), group=item.get("group", ""))
                if node in known:
                    origins[node] = known.sources(node)
            return {"sources": sources_of(item["nodes"])}
        if kind == "records-of-strangers":
            for number in range(item["count"]):
                node = f"stranger-{number}"
                group = f"g{number % item['groups']}"
                known.record_from(node, (), group=group)
                origins[node] = frozenset()
            return {"places": len(known)}
        if kind == "next-candidate":
            return {"tried": known.turn(item["drawn"], item.get("proves", ()), item.get("waits", ()),
                                        item.get("no_place", ()), item.get("busy", ()))}
        if kind == "loses-its-place":
            known.lose(item["node"], origins.get(item["node"], ()))
            return {"accepted": True}
        assert kind == "addresses"
        return {"tried": known.named_at(item["node"], item["at"], item["person"])}
    return step


def seconds(value):
    """Report whole seconds as JSON integers without rounding fractional measurements."""
    return int(value) if isinstance(value, float) and value.is_integer() else value


def run_attempts(case):
    if "drawn_wait" in case:
        return {"tried": joining.retry_over(case["drawn_wait"], case["passed"], case["it_connects"],
                                            network_returned=case.get("network_returned", False),
                                            live=case.get("live", 1))}
    if "attempts" in case:
        return {"begins": list(map(seconds, joining.attempt_begins(case["attempts"])))}
    if "failures" in case:
        return {"longest_wait": joining.retry_limit(case["failures"])}
    if "heard" in case:
        return {"ends": seconds(joining.attempt_ends(case["heard"], case.get("wait", 0), case.get("error")))}
    hosts, open_now, busy, answered = joining.HostAttempts(), {}, Counter(), {}

    def begin(address, at, place, node, given=False):
        key = address, place, node
        open_now.setdefault(key, []).append(hosts.begin(address, at, place=place, node=node, given=given))
        hosts.running = 0                           # These cases are about one host, and not about the eight places.

    def many(item, node):
        opened = 0
        for number in range(int(item["count"])):
            place = f"https://example.net/{node}{number}"
            try:
                attempt = hosts.begin(item["address"], parse_time(item["at"]), place=place, node=f"{node}{number}")
            except Refused:
                continue
            opened += 1
            hosts.end(attempt)
            if node == "good":
                hosts.proved(item["address"], place, f"{node}{number}", parse_time(item["at"]))
        return {"opened": opened}

    def step(item):
        place, node = item.get("name", ""), item.get("node", "")
        if item["do"] in ("many-fail", "many-prove"):
            return many(item, "good" if item["do"] == "many-prove" else "bad")
        if item["do"] == "try-host":
            at = parse_time(item["at"])
            begin(item["address"], at, place, node,
                  "given" in item and at - parse_time(item["given"]) < timedelta(days=1))
            answered[place, node] = item["address"]
            return {"accepted": True}
        if item["do"] == "asks-signed":
            goes_on = addresses.same_host(answered[place, node], item["address"])
            if goes_on:
                hosts.end(hosts.begin(item["address"], parse_time(item["at"]), place=place, node=node, given=True))
            else:
                begin(item["address"], parse_time(item["at"]), place, node)
            return {"accepted": True}
        there = open_now.get((item["address"], place, node), [])
        last = there.pop() if there else None
        hosts.end(last)
        if item["do"] == "proved" and not node:
            hosts.not_failed(item["address"], place, node)      # The case does not say who, so nobody is free afterwards.
            busy.clear()
        elif item["do"] == "proved":
            hosts.proved(item["address"], place, node, parse_time(item["at"]) if "at" in item else last and last.at)
            busy.clear()
        if item["do"] == "answers-busy":
            hosts.not_failed(item["address"], place, node)
            busy[place] += 1
            again = item.get("retry_after_seconds")
            return {"wait": [seconds(joining.busy_wait(busy[place], draw, again)) for draw in (0, 1)]}
        return {"accepted": True}
    return step


def contact(item, *, answered=0):
    return contacts.Contact(item["id"], item["group"], region_or_none(item.get("region")), after(item.get("since", 0)),
                            after(-item.get("answered", answered)), frozenset(item.get("sources", ())),
                            item.get("pin", False))


def run_contacts(case):
    if "former_seconds" in case:
        prior = [contacts.FormerContact(str(i), None, after(-seconds), START)
                 for i, seconds in enumerate(case["former_seconds"])]
        kept = {item.node for item in contacts.Contacts(None, former=prior).former}
        return {"forgotten": [i for i, item in enumerate(prior) if item.node not in kept]}
    if "at" in case:
        address, pins = contacts.expected(case["at"], case["address"], case.get("local", False))
        proof = contacts.prove(pins, case["tls_key"], records_verified=True, address_in_record=address,
                               signed_fresh_nonce=case["signed_fresh_nonce"], answered=True)
        return {"contact": proof.contact, "private": proof.private}
    if "pins" in case:
        proof = contacts.prove(case["pins"], case["tls_key"], records_verified=case["records_verified"],
                               address_in_record=case["address_in_record"], answered=case["answered"],
                               signed_fresh_nonce=case["signed_fresh_nonce"])
        return {"contact": proof.contact, "private": proof.private}
    if "questions" in case:
        questions = [(after(second), reply) for second, reply in case["questions"]]
        others = [after(second) for second in case["another_answers"]]
        return {"loses_place": contacts.loses_place(questions, others)}
    if "failed" in case:
        return {"loses_place": contacts.loses_place([after(second) for second in case["failed"]],
                                                    case["another_answers"])}
    known = contacts.Contacts(region_or_none(case["own"]), map(contact, case["contacts"]))
    kept, dropped = known.offer(contact(case["new"]))
    return {"kept": kept, "dropped": [item.node for item in dropped]}


def run_states(case):
    if "returned" in case:
        returned = {node: after(-age if age >= 0 else -case["confirmed"]) for node, age in case["returned"].items()}
        read_back = contacts.read_back_from(returned, START)
    else:
        read_back = case["read_back"]
    state = contacts.node_state(case["on"], map(contact, case["contacts"]), case["own_record"], read_back, START,
                                case.get("confirmed", 0))
    return {"state": state.state, "reasons": list(state.reasons)}


def run_levels(case):
    if "regions" in case:
        return {"reference_bits": lookup.reference_bits(region_or_none(case["own"]),
                                                        map(region_or_none, case["regions"]))}
    target, reference = region_or_none(case["region"]), case["reference_bits"]
    if "contacts" in case:
        known = [contact({**item, "since": place}) for place, item in enumerate(case["contacts"])]
        return {"near": [item.node for item in lookup.near(known, target, reference, case["drawn"], START)]}
    by_level = {}
    for text in case["nodes"]:
        by_level.setdefault(lookup.level(region_or_none(text), target, reference), []).append(text)
    return {"order": [by_level[level] for level in sorted(by_level, reverse=True)],
            "fitting": [text for text in case["nodes"] if lookup.fits(region_or_none(text), target, reference)]}


def run_lookups(case):
    network, key = case["network"], Region.parse(case["region"])

    def named(value):
        node, _, address = value.partition("@")
        return lookup.Named(node, region_or_none(network[node]["region"]), network[node]["group"], address=address)

    search = lookup.Lookup(key, case["reference_bits"], map(named, case["starts"]),
                           wanted=case.get("listings_wanted"))
    while (asked := search.take()) is not None:
        node = network[asked.node]
        address = case.get("proven", {}).get(asked.node, asked.address) if search.asked.count(asked.node) == 1 else asked.address
        if node.get("answers", True) in (True, address):
            stated = region_or_none(node["states"]) if "states" in node else asked.region
            reached = node.get("reached", asked.group)
            search.answered(asked.node, map(named, node.get("near", ())), revision=node.get("revision"),
                            covers=node.get("covers", stated is not None and stated.contains(key)),
                            listings=node.get("listings", 0), region=stated, group=reached,
                            leaves_out=node.get("leaves_out", False))
        else:
            search.silent(asked.node)
    own = case.get("own_revision")
    revision = max((value for value in (search.found, own) if value is not None), default=None)
    return {"asked": search.asked, "end": search.end, "covering": search.report.covering,
            "groups": search.report.groups, "others": len(search.answers) - search.report.covering,
            "revision": revision, **({"leave_out": search.report.leave_out} if search.report.leave_out else {})}


# What a node does by itself

def run_restarts(case):
    coverage = coverage_of(case)
    awaiting_confirmation = False

    def step(item):
        nonlocal awaiting_confirmation
        kind, result = item["do"], {"accepted": True}
        if kind in ("started-new", "started-from-old-copy"):
            coverage.hold_back_all(after(item["at"]))
        elif kind == "store-full":
            coverage.store_full(after(item["at"]))
        elif kind == "store-has-room":
            coverage.store_has_room(after(item["at"]))
        elif kind == "contact-until":
            for second in range(item["begin"], item["end"] + 1, 900):
                coverage.contact(after(second))
        elif kind == "copied-from":
            coverage.copied(Region.parse(item["region"]), item["node"], item.get("covers", True),
                            item["more"], after(item["at"]))
        elif kind == "contact-is-gone":
            coverage.contact_is_gone(item["node"])
        elif kind == "widened":
            coverage.region_changed(Region.parse(item["region"]), after(item["at"]))
        elif kind == "own-record-seen":
            seen = upkeep.own_record_seen(int(item["revision"]), int(item["remembered"]),
                                          awaiting_confirmation=awaiting_confirmation)
            if seen.tell and not awaiting_confirmation:
                coverage.hold_back_all(after(item["at"]))
            awaiting_confirmation = not seen.sign
            result = {"tell": seen.tell, "sign": seen.sign}
        else:
            assert kind == "covers"
            result = {"covers": [coverage.covers(Region.parse(text), after(item["at"])) for text in item["regions"]]}
        return result
    return step


def first_publication(case):
    key = Region.parse(case["key"])

    def named(item):
        return lookup.Named(item["id"], region_or_none(item["region"]), item["id"])

    before = [item for item in case["met"]
              if publishing.first_offer(case["first_turn"], named(item).region, key)]
    found = case["found_by_lookup"]
    known = [named(item) for item in before if item["status"] in ("kept", "known")]
    known.extend(named(item) for item in found if item["returned"])
    # Choosing a region gives a different revision. No previous copy counts.
    publication = publishing.Publication(map(named, found), key, 0, () if case.get("chooses") else known)
    after = []
    while (chosen := publication.take()) is not None:
        after.append(chosen.node)
        if next(item for item in found if item["id"] == chosen.node)["status"] in ("kept", "known"):
            publication.kept(chosen)
    return {"before_the_lookup": [item["id"] for item in before], "after_the_lookup": after}


def run_timers(case):
    if "first_turn" in case:
        return first_publication(case)
    if "others_wait" in case:
        return {"asks_for_notices": upkeep.asks_for_notices(case["since"], case["others_wait"])}
    if "first_contact" in case:
        new = upkeep.is_new(case["actions"], case["before_the_start"], case["live"], case["copies"])
        return {"at_once": upkeep.at_once(new, case["actions"], case["copies"])}
    if "copies" in case:
        return {"new": upkeep.is_new(case["actions"], case["before_the_start"], case["live"], case["copies"],
                                     case.get("before_the_card"))}
    if "copies_and_refusals" in case:
        return {"publishes": upkeep.fewest_key(case["copies_and_refusals"])}
    if "contacts_then" in case:
        return {"due": publishing.looks_again(case["known_copies"], case["contacts_then"], case["contacts_now"],
                                              case["last_time"])}
    for member, function in (("returned", publishing.reads_back_after), ("brought", upkeep.copies_after),
                             ("checks", upkeep.checks_after)):
        if member in case:
            return {"waits": [function(case[member][:number]) for number in range(len(case[member]) + 1)]}
    if "asks_one_of" in case:
        known = [{**item, "region": region_or_none(item["region"])} for item in case["asks_one_of"]]
        node, region = upkeep.ask_contact(region_or_none(case["own"]), known, case.get("alone", False))
        return {"asked": node, "region": None if region is None else str(region)}
    if "former_contacts" in case:
        return {"tried": upkeep.tries_background(case["candidates"], case["former_contacts"], case["last_one"])}
    if "ran_last" in case:
        return {"only_by_timer": upkeep.only_by_timer(case["ran_last"])}
    if "moved" in case:
        limits = upkeep.wait_after(case["moved"], case["live"], new=case["new"],
                                   leaves=case.get("leaves", False), first=case.get("first", False))
        return {"wait": list(map(seconds, limits))}
    if "life" in case:
        return {"signs_next": publishing.signs_next(case["life"], case["withdrawn"], case.get("delegation"))}
    if "passed" in case:
        return {"after": publishing.publish_after(case["passed"], case["withdrawn"])}
    if "readings" in case:
        return {"waits": [publishing.reads_back_after([rules.COPIES] * number)
                          for number in range(case["readings"])]}
    if "due" in case:
        out, waiting, due = [], list(case["waiting"]), dict(case["due"])
        for now in case["turns_at"]:
            name = publishing.next_key(waiting, due, now)
            waiting = waiting[1:]
            due.pop(name, None)
            out.append(name)
        return {"keys": out}
    last, out, few = case["last"], [], case.get("done", 0)
    for turn in range(case["turns"]):
        new = case["new"] and turn < case.get("new_for", case["turns"])
        task = upkeep.next_task(last, case["work"], case["live"], few, new,
                                case.get("first", False) and turn == 0)
        few += case["live"] < rules.FEW_CONTACTS
        last = task if type(task) is int else last
        out.append(task)
    return {"tasks": out}


def run_clocks(case):
    stored = None if case["stored"] is None else after(case["stored"])
    watch = upkeep.ClockWatch(stored, after(case["wall"]), case["forward"])

    def step(item):
        kind = item["do"]
        if kind == "confirm-time":
            watch.confirm()
            return {"accepted": True}
        if kind == "starts-again":
            watch.starts_again(after(item["wall"]), item["forward"])
            return {"accepted": True}
        if kind == "heard-from":
            watch.heard_from(item["name"], after(item["as_of"]), after(item["wall"]), item["forward"])
            return {"accepted": True}
        if kind == "question":
            return {"as_of": int(watch.answer_at(item["sign"]).timestamp()) - int(START.timestamp())}
        assert kind == "clocks"
        state = watch.look(after(item["wall"]), item["forward"], [after(other) for other in item.get("contacts", ())],
                           [after(other) for other in item.get("others", ())])
        return {"tell": state.tell, "sign": state.sign, "delete": state.delete}
    return step


def _store(items, own):
    """A store with records of which only the size and the keys matter."""
    store, whose = holding.Holder(secret=bytes(32), order="o1"), {}
    for number, item in enumerate(items):
        slot, record = (item["id"],), {"type": "wwap.listing", "id": item["id"]}
        shelf = holding._Shelf(slot, "", holding.Place(slot, ""), held=number)
        shelf.records.append(holding.Kept(item["id"], record, number, frozenset(), item["size"]))
        shelf.listed.update(text.partition("/")[0].ljust(128, "0") for text in item["keys"])
        whose[item["id"]] = item.get("mine", False)
        store._shelves[slot] = shelf
        store.bytes += item["size"]
    store._leave = lambda shelf, kind, text: _gone(store, shelf)
    store.set_guests(lambda record, keys: not whose[record["id"]]
                     and not any(own.contains(Region.of(key)) for key in keys))
    return store


def _offered(case, own):
    new = case["offered_record"]
    store = _store([*case["store"], {**new, "size": 0}], own)       # The rule for the first to go knows the new one too.
    slot, guest = (new.get("replaces", new["id"]),), (new["id"],) in store._guests
    _gone(store, store._shelves[new["id"],])
    store._most_bytes, answer = case["room"], "kept"
    try:
        store._drop_guests(store._over(new["size"] + new.get("evidence", 0), slot, guest), slot)
    except Refused as refusal:
        answer = refusal.code
    return {"answer": answer, "leave": [item["id"] for item in case["store"] if (item["id"],) not in store._shelves]}


def _gone(store, shelf):
    if store._shelves.pop(shelf.slot, None) is not None:
        store._no_guest(shelf)
        store.bytes -= shelf.records[0].size


def run_repairs(case):
    if "own_records" in case:
        receiver = region_or_none(case["receiver"])
        wanted = Region.parse(case["key"]) if "key" in case else None
        return publishing.offer_together(case["own_records"], receiver, case["refuses"], case["left"],
                                         case.get("passed_over", ()), wanted)
    if "answered" in case:
        return publishing.publication_plan(Region.parse(case["key"]), case["reference_bits"], case["answered"])
    if "last" in case:
        known = [{"id": item["id"], "region": region_or_none(item["region"]), "wait": item.get("wait", 0)}
                 for item in case["contacts"]]
        node, region = upkeep.copy_source(Region.parse(case["own"]), known, case["last"])
        return {"from": node, "region": None if region is None else str(region)}
    if "drawn" in case:
        return {"region": str(upkeep.first_region(case["known"], map(region_or_none, case["regions"]), case["drawn"]))}
    if "passed" in case:
        passed = {Region.parse(text): seconds for text, seconds in case["passed"].items()}
        waits = {Region.parse(text): seconds for text, seconds in case.get("waits", {}).items()}
        soon = map(Region.parse, case.get("soon", ()))
        region = upkeep.next_neighbour(Region.parse(case["own"]), passed=passed, waits=waits, soon=soon)
        return {"next": None if region is None else str(region)}
    if "turns" in case:
        checked = []
        for own in case["turns"]:
            checked.append(upkeep.next_neighbour(Region.parse(own), checked))
        return {"checked": [None if region is None else str(region) for region in checked]}
    own = Region.parse(case["own"])
    if "offered_record" in case:
        return _offered(case, own)
    if "store" in case:
        store = _store(case["store"], own)
        store._drop_guests(store.bytes - case["room"])
        return {"leave": [item["id"] for item in case["store"] if (item["id"],) not in store._shelves],
                "stops_copying": store.bytes - store.guest_bytes > case["room"]}
    known = [contact({"id": f"c{place}", **item}) for place, item in enumerate(case["contacts"])]
    records, room = case.get("records", 1), case.get("room", 0)       # Without a store, there is not enough room.
    stored = records if isinstance(records, int) else _store(records, own).region_bytes(own)
    if "neighbour" not in case:
        return {"region": str(upkeep.narrow(own, known, stored, room, case.get("drawn_half", 0)))}
    result = upkeep.check_neighbour(own, case["neighbour"], known, case["candidates"], case["low"], stored, room)
    return {"count": result.count, "low": result.low, "region": str(result.region)}


# Books

def run_books(case):
    listed = [of("books", name) for name in case["listed"]]
    listed += [{"type": "wwap.book", "version": 1, "term": f"another {number}"}
               for number in range(case.get("other_terms", 0))]
    book = digest(of("books", case.get("of", "book")))
    record = of("books", case["record"])
    books.check_book_record(record, book, listed, case.get("consents", ()), case.get("given", ()),
                            statements=case.get("statements", ()))
    return {"accepted": True}


def run_heads(case):
    heads = books.Heads()

    def step(item):
        tiles = [content(tile) for tile in item.get("tiles", ())]
        kind = item["do"]
        if kind == "report":
            at = parse_time(item["at"]) if "at" in item else START
            return {"status": heads.report(of("heads", item["checkpoint"]), item["group"], tiles, at)}
        if kind == "fetched":
            heads.fetched(tiles)
            return {"accepted": True}
        if kind == "offer-record":
            heads.other()
            return {"accepted": True}
        if kind == "rescue-begins":
            heads.rescue(of("heads", item["record"]), item["start"])
            return {"accepted": True}
        if kind == "term-begins":
            heads.begins(item["term"])
            return {"accepted": True}
        if kind == "look":
            return {"tell": heads.hides(parse_time(item["at"]))}
        if kind == "reporter-looks":
            own = of("heads", item["checkpoint"])
            return {"tell": books.unconnected(own, parse_time(item["since"]),
                                              [head.checkpoint for head in heads.heads],
                                              {raw_digest(tile): tile for tile in heads.tiles}, parse_time(item["at"]))}
        assert kind == "list-heads"
        return {"listed": list(map(digest, heads.listed)), "proof": heads.proof is not None}
    return step


# Parcels, packs and bundles

def run_parcels(case):
    box = mailbox.Mailbox(case["space"], order="o1")
    following = None

    def step(item):
        nonlocal following
        now = parse_time(item["at"]) if "at" in item else START
        if item["do"] == "deliver":
            return {"status": box.deliver(of("parcels", item["parcel"]), item["sender"], now)}
        if item["do"] == "deliver-object":
            return {"status": box.deliver_object(content(item["object"]), now)}
        if item["do"] == "get-object":
            box.get_object(item["name"], now)
            return {"accepted": True}
        if item["do"] == "get-by-name":
            box.get_object(digest(of("parcels", item["parcel"])), now)
            return {"accepted": True}
        if item["do"] == "received":
            box.received(item["record"], now, item.get("names"))
            return {"status": "kept"}
        assert item["do"] == "ask-mailbox"
        question = {**BASE, "region": item["region"], "issuer": item["asker"], "types": ["wwap.parcel"]}
        if "limit" in item:
            question.update(limit=item["limit"], bytes=item["bytes"], after=following if item["resume"] else None)
        page = box.find(question, now)
        if "limit" not in item:
            return {"items": [] if page is None else [entry["name"] for entry in page.items]}
        assert page is not None
        following = page.following
        return {"items": [entry["name"] for entry in page.items], "with": [digest(r) for r in page.records],
                "more": page.more}
    return step


def run_packs(case):
    reader = carrying.PackReader(content(case["bytes"]))
    there = [name for body in reader for name in forms.object_names(body)]
    return {"frames": reader.frames, "names": there, "state": reader.state, "code": reader.code}


def run_bundles(case):
    if "again" in case:
        return {"second_copy": carrying.copy_name(content(case["bytes"])) == carrying.copy_name(content(case["again"]))}
    if "bundle" in case:
        members = dict(case["bundle"])
        return {"bytes": carrying.write_bundle(members.pop("to"), members.pop("sender"),
                                               content(members.pop("payload")), **members).hex()}
    at = parse_time(case["at"]) if "at" in case else None
    if "fragments" in case:
        bundle = carrying.read_fragments([content(raw) for raw in case["fragments"]], case["me"], at)
    else:
        bundle = carrying.read_bundle(content(case["bytes"]), case["me"], at)
    return {"names": [name for body in carrying.read_payload(bundle.payload) for name in forms.object_names(body)]}


def run_refusal_lists(case):
    return {"entries": len(forms.read_list(case["listing"], case["file"].encode()))}


def run_advisories(case):
    from wwaa.standard.mesh import advisories
    from wwaa.standard.encoding import format_time

    if "notice" in case:
        return {"fits": advisories.fits(case["notice"])}
    policy = advisories.Advisories(case.get("suites", ("ml-dsa-65", "slh-dsa-shake-128s")))
    shown = []

    def step(item):
        action, at = item["do"], parse_time(item["at"])
        if action == "follow" or action == "leave":
            policy.follow(item["issuer"], item.get("feed"), at)
        elif action == "keep":
            policy.keep(item["target"], item["name"], at)
        elif action == "choose":
            policy.choose(item["number"], at)
        elif action == "delegation-ends":
            policy.end(item["issuer"], item["delegation"], parse_time(item["effective_at"]), at)
        elif action == "advisory-arrives":
            visible = policy.receive(item["notice"], at, feed=item.get("feed"), by=item.get("by"))
            if visible is not None:
                shown.append(visible)
        elif action == "many-arrive":
            for i in range(item["count"]):
                now = at + timedelta(seconds=i)
                value = dict(item["notice"]["extensions"]["advisory/1"], name=f"w{i:04d}")
                record = dict(item["notice"], issued_at=format_time(now), subject=raw_digest(canonical(value)),
                              extensions={"advisory/1": value})
                policy.receive(record, now, feed=item["feed"])
        elif action == "kept-of":
            state = policy.state(at)
            names = {row["name"] for row in state["kept"] if row["issuer"] == item["issuer"]}
            return {"kept": len(names), "of_these": sorted(names.intersection(item["names"])),
                    "effects": state["effects"], "told": state["told"]}
        else:
            assert action == "state"
            return {**policy.state(at), "shown": list(shown)}
        return {"accepted": True}

    return step


RUN = {name.removeprefix("run_").replace("_", "-"): function for name, function in list(globals().items())
       if name.startswith("run_")}


def answer(group, case):
    if "steps" not in case:
        return outcome(RUN[group], case)
    run = RUN[group](case)
    return [outcome(run, step) for step in case["steps"]]


if __name__ == "__main__":
    # Use only the shared records and inputs supplied by the caller.
    inputs = json.load(sys.stdin)
    if not inputs or not all(name.startswith("mesh/") for name in inputs):
        raise SystemExit("Supply an export of mesh or a group such as mesh/timers")
    GROUPS = {name.removeprefix("mesh/"): data for name, data in inputs.items()}
    replies = {"mesh/" + group: {case["id"]: answer(group, case) for case in data["cases"]}
               for group, data in GROUPS.items() if group in RUN}
    print(json.dumps(replies, allow_nan=False))
    raise SystemExit


# Local comparisons

FREE_ORDER = {"copies": "key_ids", "heads": "listed", "timers": "before_the_lookup"}


def exact(group, result):
    """The standalone scorer distinguishes true, 1 and 1.0, also inside a list."""
    field = FREE_ORDER.get(group)
    if field in result:
        result = {**result, field: sorted(result[field])}
    return json.dumps(result, sort_keys=True, allow_nan=False)


@pytest.mark.parametrize("case", [c for c in GROUPS["timers"]["cases"] if "before_the_start" in c],
                         ids=lambda case: case["id"])
def test_startup_on_the_running_timer(case):
    """Exercise the same examples as the rule functions with a real sequence of turns."""
    timer = upkeep.Timer(START, (after(-age) for age in case["before_the_start"]))
    for turn in range(case["actions"] + 1):
        if turn == case.get("before_the_card"):
            timer.card()
        if turn < case["actions"]:
            timer.next([], 4, START, 4)  # Even a well connected turn counts.
    live, copies = case["live"], min(case["copies"].values(), default=None)
    immediate = timer.wait(0, live, copies) == (0, 0)
    action = timer.next([], live, START, copies)
    if "first_contact" in case:
        assert immediate == case["expect"]["at_once"]
    if immediate:
        assert action == upkeep.PUBLISH
    if "new" in case["expect"]:
        assert timer.new == case["expect"]["new"]


def test_every_group_has_a_function_and_every_case_its_own_name():
    index = json.loads((VECTORS.parent / "index.json").read_bytes())
    expected = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("mesh/")}
    assert expected and {f"mesh/{key}.json": len(doc["cases"]) for key, doc in GROUPS.items()} == expected
    assert set(RUN) == set(GROUPS)
    for name, group in GROUPS.items():
        assert group["document"] == "WWAP-MESH" and group["group"] == name and group["cases"]
        assert len({case["id"] for case in group["cases"]}) == len(group["cases"])


@pytest.mark.parametrize(("group", "case"),
                         [pytest.param(name, case, id=f"{name}-{case['id']}")
                          for name, data in GROUPS.items() for case in data["cases"]])
def test_case(group, case):
    result = answer(group, case)
    if "steps" not in case:
        assert exact(group, result) == exact(group, case["expect"])
        return
    assert case["steps"]
    for i, (row, step) in enumerate(zip(result, case["steps"], strict=True)):
        assert exact(group, row) == exact(group, step["expect"]), i


def test_the_size_of_a_record_counts_its_signatures():
    record = of("finds", "pumps")
    assert finding.item_of(record)["size"] == str(len(canonical(record)))
    assert rules.MAX_OBJECT_BYTES >= len(canonical(record))
