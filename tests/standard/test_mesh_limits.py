"""Nobody outside can make a list, a store or a number of connections grow beyond its limit.

Each test lets strangers do whatever they like, in many random orders with fixed seeds, and
looks at the limit after every step. The numbers of `rules` are made smaller where the real
ones would take too long. Three tests fill the real ones and carry the marker `slow`.
"""
import random
from collections import Counter

import pytest

from test_mesh_carrying import HEADS
from test_mesh_support import (NOW, digest, good, holder, later, listing, node, question, refused, shown, signed,
                               under, who, witness)
from wwaa.standard import records
from wwaa.standard.encoding import canonical, format_time, raw_digest
from wwaa.standard.errors import Refused
from wwaa.standard.mesh import (books, bundled, carrying, contacts, finding, forms, joining, limits, lookup, mailbox,
                                names, rules, tree, upkeep)
from wwaa.standard.mesh.names import WHOLE_SPACE, Region

SEEDS = range(6)


def near(*nodes, region=None):
    return [{"id": name, "at": [], "region": region} for name in nodes]


def tried(run, *arguments, **options):
    """Run it, and return the code when it is refused. Every other exception is a fault."""
    try:
        run(*arguments, **options)
    except Refused as refusal:
        return refusal.code
    return None


def given(run, *arguments, **options):
    """What it returns, or the code when it is refused."""
    try:
        return run(*arguments, **options)
    except Refused as refusal:
        return refusal.code


# Joining

@pytest.mark.parametrize("seed", SEEDS)
def test_candidates_and_the_places_of_each_source(seed, monkeypatch):
    monkeypatch.setattr(rules, "CANDIDATES", 64)
    monkeypatch.setattr(rules, "CANDIDATES_OF_ONE_SOURCE", 16)
    draw, known, record = random.Random(seed), joining.Candidates(), node()
    for step in range(3000):
        sources = draw.sample("abcdefgh", draw.randint(0, 3))
        name, kind = f"n{draw.randrange(4000)}", draw.randrange(7)
        if kind < 3:
            known.named(sources, near(*(f"{name}-{number}" for number in range(draw.choice((1, 16, 300))))))
        elif kind == 3:
            known.introduced(name, draw.choice("abcdefgh"))
        elif kind > 4:
            for number in range(draw.choice((1, 40))):
                known.offered({**record, "issuer": f"{name}-{number}"}, f"g{draw.randrange(5)}")
        else:
            choice = known.choose(lambda item: True)
            if choice is not None:
                draw.choice((known.failed, known.remove))(choice.node)
        counted = Counter(known.get(node).counted for node in known._nodes)
        assert len(known) <= 64 and max(counted.values(), default=0) <= 16
        assert all(known.places_of(source) == counted[source] for source in (*"abcdefgh", rules.NO_SOURCE))
        assert len(known._last_turn) <= 9


def test_a_new_card_always_gets_in():
    known = joining.Candidates()
    for source in "abcdefgh":
        known.named({source}, near(*(f"{source}{number}" for number in range(2000))))
    assert len(known) == rules.CANDIDATES
    assert known.introduced("friend", "a new card") and "friend" in known and len(known) == rules.CANDIDATES
    assert known.places_of("a new card") == 1


@pytest.mark.parametrize("seed", SEEDS)
def test_no_host_gets_more_attempts_whatever_the_records_say(seed):
    draw, hosts, at, running = random.Random(seed), joining.HostAttempts(), 0, []
    begun = {}
    for _ in range(3000):
        at += draw.choice((0, 1, 60, 600))
        victim = draw.randrange(1, 9)
        address = draw.choice((f"198.51.100.{victim}", f"::ffff:198.51.100.{victim}", f"64:ff9b::c633:64{victim:02x}"))
        place = f"https://{victim}.example:{draw.randrange(1, 5)}/"
        if running and draw.random() < 0.6:
            hosts.end(running.pop(draw.randrange(len(running))))
        elif not isinstance(attempt := given(hosts.begin, address, later(at), place=place, node="n"), str):
            running.append(attempt)
            begun.setdefault(victim, {}).setdefault(place, []).append(at)
        assert hosts.running == len(running) <= rules.ATTEMPTS_AT_ONCE and len(hosts) <= 8
    for places in begun.values():
        for times in places.values():
            assert all(second - first >= 600 for first, second in zip(times, times[1:]))
            assert all(fourth - first >= 86_400 for first, fourth in zip(times, times[3:]))
        together = sorted(time for times in places.values() for time in times)
        assert all(sixth - first >= 86_400 for first, sixth in zip(together, together[5:]))
    assert sum(len(times) for places in begun.values() for times in places.values()) > 40


def test_the_table_of_hosts_has_an_end_and_is_free_again_after_a_day(monkeypatch):
    monkeypatch.setattr(rules, "HOSTS_REMEMBERED", 50)
    hosts, results = joining.HostAttempts(), []
    for number in range(80):
        attempt = given(hosts.begin, f"198.51.100.{number}", later(number))
        results.append(attempt if isinstance(attempt, str) else None)
        hosts.end(None if isinstance(attempt, str) else attempt)
    assert results == [None] * 50 + ["BUSY"] * 30 and len(hosts) == 50
    assert not isinstance(given(hosts.begin, "203.0.113.1", later(86_400 + 100)), str)


# Contacts

@pytest.mark.parametrize("own", [None, "/0", "a/4", "ab/8"])
@pytest.mark.parametrize("seed", SEEDS)
def test_the_lists_of_contacts(seed, own, monkeypatch):
    monkeypatch.setattr(rules, "FORMER_CONTACTS", 40)
    draw = random.Random(seed)
    own = None if own is None else Region.parse(own)
    known = contacts.Contacts(own)
    for step in range(1500):
        region = draw.choice((None, Region.of(f"{draw.getrandbits(512):0128x}", draw.randrange(12))))
        known.offer(contacts.Contact(f"n{draw.randrange(900)}", f"g{draw.randrange(400)}", region,
                                     later(draw.randrange(5000)), later(step)))
        if draw.random() < 0.2:
            for second in (step, step + 300, step + 700):
                known.failed(f"n{draw.randrange(900)}", later(second))
        for number in known._lists:
            assert len(known.in_list(number)) <= contacts.places_in(own, number)
            assert all(contacts.list_of(own, item.region) == number for item in known.in_list(number))
        assert len(known) <= (32 if own is None else 48 + 16 * own.bits) and len(known.former) <= 40
        assert not {item.node for item in known} & {item.node for item in known.former}
    assert len(known) >= 30


def test_newcomers_never_push_out_a_contact_that_answers():
    old = [contacts.Contact(f"old{number}", f"g{number}", None, later(-number), NOW) for number in range(32)]
    known = contacts.Contacts(None, old)
    for number in range(500):
        kept, dropped = known.offer(contacts.Contact(f"new{number}", f"n{number}", None, later(number + 1), NOW))
        assert not kept and not dropped
    assert {item.node for item in known} == {item.node for item in old}


def test_one_address_group_gets_two_places_in_each_list():
    known = contacts.Contacts(None, [contacts.Contact(f"c{number}", f"g{number}", None, NOW, NOW)
                                     for number in range(8)])
    for number in range(30):
        known.offer(contacts.Contact(f"m{number}", "one group", None, later(-number), NOW))
    assert Counter(item.group for item in known)["one group"] == 2


# Lookups

@pytest.mark.parametrize("seed", SEEDS)
def test_a_lookup_ends_after_64_nodes_whatever_they_answer(seed):
    draw = random.Random(seed)
    key = Region.of(f"{draw.getrandbits(512):0128x}")

    def invented(number):
        region = draw.choice((None, WHOLE_SPACE, key.first(draw.randrange(20)), Region.of("f" * 128, 3)))
        return [lookup.Named(f"n{draw.randrange(10**6)}", region, f"g{draw.randrange(30)}") for _ in range(number)]

    search, waiting = lookup.Lookup(key, draw.choice((0, 4)), invented(12), wanted=draw.choice((None, 10**6))), []
    while True:
        asked = search.take()
        if asked is not None:
            waiting.append(asked.node)
            assert len(waiting) <= rules.LOOKUP_PATHS
        elif not waiting:
            break
        else:
            node_ = waiting.pop(draw.randrange(len(waiting)))
            if draw.random() < 0.2:
                search.silent(node_)
            else:
                search.answered(node_, invented(draw.choice((0, 16, 200))), covers=draw.random() < 0.5,
                                revision=draw.choice((None, draw.randrange(10**9))), listings=draw.randrange(3))
        assert len(search.asked) == len(set(search.asked)) <= rules.LOOKUP_NODES
        assert all(len(answer) <= rules.NEAR_PLACES for path in search._paths for answer in path.answers)
    assert search.end is not None


@pytest.mark.parametrize("seed", SEEDS)
def test_an_answer_names_at_most_16_nodes_and_two_of_each_group(seed):
    draw = random.Random(seed)
    known = [contacts.Contact(f"n{number}", f"g{draw.randrange(12)}", Region.of(f"{draw.getrandbits(512):0128x}", 2),
                              later(-number), NOW) for number in range(300)]
    drawn = draw.sample([item.node for item in known], 300)
    for target in (None, WHOLE_SPACE, Region.of("0" * 128, 6)):
        chosen = lookup.near(known, target, 2, drawn, NOW)
        assert len(chosen) == 16 and max(Counter(item.group for item in chosen).values()) <= rules.GROUP_LIMIT
        assert len({item.node for item in chosen}) == 16


def test_what_a_listed_region_says_cannot_move_a_node_out_of_the_neighbour_check():
    # Contacts claim every region they like. The own region changes by one check at a time and stays above it.
    draw, own = random.Random(1), Region.of("5" * 128, 6)
    for _ in range(300):
        crowd = [contacts.Contact(f"n{number}", f"g{number}", Region.of(f"{draw.getrandbits(512):0128x}",
                                  draw.randrange(9)), NOW, NOW) for number in range(draw.randrange(60))]
        result = upkeep.check_neighbour(own, draw.randrange(6), crowd, draw.randrange(3), draw.randrange(4), 0, 1)
        assert result.region.contains(own)
        assert own.contains(upkeep.narrow(own, crowd, 2, 1)) and upkeep.narrow(own, crowd, 2, 1).bits <= 7
        assert upkeep.narrow(own, crowd, 1, 1) == own


# The store

def offers(draw, count, people=30):
    """Records of all kinds from few and many issuers, new ones and old ones, right and wrong."""
    for number in range(count):
        at, name = later(draw.randrange(-200, 200)), f"i{draw.randrange(people)}"
        topics = sorted({f"/ops/t{draw.randrange(3)}" for _ in range(2)})
        yield draw.choice((
            lambda: listing(name, draw.randrange(40), at, topics=topics, withdrawn=draw.random() < 0.2),
            lambda: node(name, at), lambda: witness(number, name, (f"s{draw.randrange(5)}",)),
            lambda: signed(records.build(
                "wwap.revocation", identity=who(name), identity_sequence="0", delegation_ids=[f"d{number}"],
                effective_at=format_time(at), reason="Lost"))))()


@pytest.mark.parametrize("seed", SEEDS)
def test_what_a_holder_keeps(seed, monkeypatch):
    monkeypatch.setattr(rules, "PLACES_FOR_ONE_ISSUER", 4)
    monkeypatch.setattr(rules, "PLACES_FOR_ONE_GROUP", 5)
    draw, place = random.Random(seed), holder(most=200, most_bytes=90_000, places=12)
    codes = Counter()
    for step, record in enumerate(offers(draw, 700)):
        groups = [f"g{draw.randrange(12)}"]
        codes[place.offer(record, later(step), lambda record: draw.choice(([], ["d1"])), groups=groups,
                          known=draw.random() < 0.7).code] += 1
        if draw.random() < 0.05:
            place.remove(draw.choice(shown(place, WHOLE_SPACE, later(step)) or [digest(record)]))
        assert len(place) <= 200 and len(place.marks) <= 200 and place.bytes <= 90_000
        assert sum(map(len, place._lost.values())) <= step + 1
    assert codes[None] > 100 and codes["BUSY"] > 0
    held = {shelf.slot: shelf for shelf in place._shelves.values()}
    assert place.bytes == sum(len(canonical(kept.record)) for shelf in held.values() for kept in shelf.records)
    assert len(place._names) == len(place._at) == sum(map(len, place._order.values()))
    for text, types in place._under.items():
        for slots in types.values():
            there = [held[slot] for slot in slots]
            assert len(there) <= 12
            own = all(text == names.key_of("id", shelf.issuer) for shelf in there)
            assert own or max(Counter(shelf.issuer for shelf in there).values()) <= 4
    for topic in ("/ops/t0", "/ops/t1", "/ops/t2"):
        shelves = [held[slot] for slot in place._under.get(names.key_of("topic", topic), {}).get("wwap.listing", ())]
        assert max(Counter(group for shelf in shelves for group in shelf.place.groups).values(), default=0) <= 12
    for shelf in list(held.values()):
        place.remove(shelf.records[0].name)
    assert not (len(place) or place.bytes or place._under or place._keys or place._names or place._at)
    assert sum(map(len, place._lost.values())) <= 700


def test_a_slot_holds_two_contradicting_records_and_never_a_third():
    place = holder()
    for number in range(30):
        place.offer(listing(revision=5, title=f"Title {number}"), NOW, good)
    assert len(shown(place, WHOLE_SPACE)) == 2 and len(place.marks) == 1


@pytest.mark.parametrize("seed", SEEDS)
def test_a_page_stays_within_what_was_asked_for(seed):
    draw, place = random.Random(seed), holder()
    for number in range(60):
        place.offer(listing(f"i{number}", summary="x" * draw.randrange(500)), NOW, good)
    for _ in range(100):
        limit, room = draw.randint(1, 80), draw.choice((0, 2000, 9000, 1_048_576))
        ask = question("/0", limit=limit, bytes=room)
        page = place.find(ask, NOW, lambda record: {record["issuer"]: 700})
        assert len(page.items) == min(limit, 60) and page.more == (limit < 60)
        size = sum(len(canonical(record)) for record in page.records) + 700 * len(page.records)
        assert size <= room
        assert [digest(record) for record in page.records] == [item["name"] for item in page.items][:len(page.records)]
        assert finding.start_of({**ask, "after": page.following}, "o1") == (limit if page.more else 60)


# Books

def test_strangers_cannot_fill_the_heads_of_a_book(monkeypatch):
    monkeypatch.setattr(rules, "TILES_OF_ONE_BOOK", 20)
    draw, heads = random.Random(1), books.Heads()
    first = HEADS["true-17"]
    heads.report(first, "g0")
    for number in range(400):
        # Whoever knows no real tiles can only invent roots of longer histories.
        invented = {**first, "size": str(100 + number), "root": raw_digest(b"%d" % number)}
        tiles = [draw.randbytes(64 * 16) for _ in range(16)]
        assert tried(heads.report, invented, f"g{draw.randrange(60)}", tiles) in (None, "BUSY")
        heads.fetched(tiles)
        assert len(heads.listed) <= 1 + rules.UNCONNECTED_OF_ONE_BOOK and len(heads.tiles) <= 20
        assert max(Counter(head.group for head in heads.heads[1:]).values(), default=0) <= 1
        assert len(heads.missing()) <= 17 * 16 // 2
    assert heads.heads[0].checkpoint == first and heads.proof is None and len(heads.listed) == 17


def test_only_the_newest_statements_and_the_proofs_stay():
    def cosign(number):
        return {"type": "wwap.cosign", "version": 1, "issuer": f"m{number % 4}", "statement": "commit", "term": "0",
                "epoch": "0", "size": str(number), "issued_at": format_time(later(number))}
    assert len(books.newest_of_each(map(cosign, range(1000)))) == 4


# Mailboxes and carriers

def small_parcel(number, to="bob"):
    inside = {"records": [witness(number)], "objects": [], "receipt": False,
              "evidence": {"identity_records": [], "delegations": [], "revocations": []}}
    return mailbox.new_parcel(who(to), NOW, frame=bundled.frame("put", inside), inside_ends=later(days=1 + number % 9))


@pytest.mark.parametrize("seed", SEEDS)
def test_a_mailbox_stays_within_its_space_and_a_quarter_for_each_group(seed, monkeypatch):
    # Leave room for over 40 admissions. A delivered name now stays for its whole lifetime.
    monkeypatch.setattr(rules, "PARCELS_REMEMBERED", 50)
    draw, codes = random.Random(seed), Counter()
    box = mailbox.Mailbox({who("bob"): 20_000, who("carol"): 10_000}, order="o1")
    mine = box._boxes[who("bob")]
    for number in range(400):
        codes[tried(box.deliver, small_parcel(number), f"g{draw.randrange(6)}", later(number))] += 1
        assert mine.used() <= 20_000
        assert all(mine.used(f"g{group}") <= 5_000 for group in range(6))
        if draw.random() < 0.1 and mine.parcels:
            arrived = draw.sample(list(mine.parcels), 1)
            box.received(carrying.held_set(who("bob"), arrived, later(number), state="delivered"), later(number),
                         arrived)
        assert len(mine.parcels) + sum(map(len, mine.delivered.values())) <= rules.PARCELS_REMEMBERED
    assert codes[None] > 40 and codes["BUSY"] > 0
    assert tried(box.deliver, small_parcel(0, "carol"), "g0", NOW) is None


def test_reserve_a_delivered_name_before_accepting_a_parcel(monkeypatch):
    monkeypatch.setattr(rules, "PARCELS_REMEMBERED", 2)
    box = mailbox.Mailbox({who("bob"): 100_000, who("carol"): 100_000}, order="o1")
    first, second, later_one = map(small_parcel, range(3))
    assert box.deliver(first, "a", NOW) == box.deliver(second, "b", NOW) == "kept"
    for item in (first, second):
        name = [digest(item)]
        assert box.received(carrying.held_set(who("bob"), name, NOW, state="delivered"), NOW) == name
        assert box.deliver(item, "c", NOW) == "known"
        assert tried(box.deliver, later_one, "c", NOW) == "BUSY"
    assert box.deliver(small_parcel(4, "carol"), "a", NOW) == "kept"
    assert box.deliver(later_one, "a", later(days=1)) == "kept"
    assert box.deliver(second, "c", later(days=1)) == "known"


def test_one_sender_cannot_make_a_mailbox_forget_what_others_sent(monkeypatch):
    monkeypatch.setattr(rules, "PARCELS_REMEMBERED", 10)
    box = mailbox.Mailbox({who("bob"): 100_000}, order="o1")
    honest = small_parcel(0)
    for number, sender in [(0, "honest"), *((number, "loud") for number in range(1, 60))]:
        if number >= rules.PARCELS_REMEMBERED:
            assert tried(box.deliver, small_parcel(number), sender, NOW) == "BUSY"
            continue
        assert box.deliver(small_parcel(number), sender, NOW) == "kept"
        name = [digest(small_parcel(number))]
        assert box.received(carrying.held_set(who("bob"), name, NOW, state="delivered"), NOW) == name
    assert box.deliver(honest, "honest", NOW) == "known"
    assert box.deliver(small_parcel(1), "loud", NOW) == "known"


def test_a_list_of_a_recipient_costs_a_mailbox_little(monkeypatch):
    monkeypatch.setattr(rules, "NAMES_TO_COMPARE", 100)
    hashed, real = [], mailbox.Tree
    monkeypatch.setattr(mailbox, "Tree", lambda some: hashed.append(len(some)) or real(some))
    assert mailbox._run([raw_digest(b"%d" % number) for number in range(400)], 30, "no such root") == []
    assert sum(hashed) <= 100
    assert mailbox._run(["a"], 0, tree.EMPTY_ROOT) == []


@pytest.mark.parametrize("seed", SEEDS)
def test_readers_of_strange_bytes_only_ever_refuse(seed):
    draw = random.Random(seed)
    inside = {"records": [witness()], "objects": [], "receipt": False,
              "evidence": {"identity_records": [], "delegations": [], "revocations": []}}
    pack = b"".join(carrying.write_pack([inside, inside]))
    bundle = carrying.write_bundle(who("bob"), who("a"), pack, created=1, number=1, lifetime=1000)
    for _ in range(300):
        raw = bytearray(draw.choice((pack, bundle, draw.randbytes(draw.randrange(200)))))
        for _ in range(draw.randrange(1, 6)):
            if raw:
                raw[draw.randrange(len(raw))] = draw.randrange(256)
        reader = carrying.PackReader(bytes(raw))
        assert len(list(reader)) <= 2 and reader.state in ("unknown", "incomplete", "complete")
        tried(carrying.read_bundle, bytes(raw), who("bob"))
        tried(joining.read_card, bytes(raw))


def test_nested_or_endless_cbor_is_refused():
    for raw in (b"\x9f" * 100_000, b"\x9f\x9b" + b"\xff" * 8, b"\x81" * 50_000, b"\x9f\x5b" + b"\x7f" * 8):
        assert tried(carrying.read_bundle, raw, who("bob")) == "MALFORMED"


# Messages

def test_a_put_has_at_most_16_objects_and_1_mib():
    body = {"records": [], "objects": ["AAAA"] * 17, "receipt": False,
            "evidence": {"identity_records": [], "delegations": [], "revocations": []}}
    refused("MALFORMED", forms.check_question, "put", body)
    many = {**body, "objects": ["AAAA"] * 9, "records": [witness(number) for number in range(8)]}
    assert tried(forms.check_question, "put", many) in ("MALFORMED", "TOO_LARGE")


# What strangers may ask for

@pytest.mark.parametrize("seed", SEEDS)
def test_the_table_of_an_allowance_and_what_a_group_gets(seed):
    draw, allowance = random.Random(seed), limits.Allowance(5, 60, remembered=100)
    spent, at = Counter(), 0
    for _ in range(4000):
        at += draw.choice((0, 0, 0.01))
        group = f"g{draw.randrange(4)}"
        if tried(allowance.spend, f"{group}-{draw.randrange(10**6)}", group, later(at)) is None:
            spent[group] += 1
        assert len(allowance) <= 100 + 1
    for count in spent.values():
        assert count <= 5 * rules.SHARE_OF_ONE_GROUP * (1 + at / 60) + 1


def test_a_full_table_gives_new_addresses_one_common_count_and_ends():
    allowance = limits.Allowance(5, 60, remembered=50)
    passed = sum(tried(allowance.spend, f"a{number}", f"g{number}", NOW) is None for number in range(1000))
    assert passed <= 25 + 2 * 5 * rules.SHARE_OF_ONE_GROUP and len(allowance) <= 51
    assert tried(allowance.spend, "a0", "g0", NOW) is None                 # Whoever has a count keeps it.
    assert tried(allowance.spend, "new", "new", later(61)) is None and len(allowance) < 10


@pytest.mark.parametrize("seed", SEEDS)
def test_what_is_open_never_goes_beyond_a_limit(seed):
    draw, waits, open_ = random.Random(seed), limits.AtOnce(20, 6, 2), []
    for _ in range(2000):
        one = f"a{draw.randrange(12)}", f"g{draw.randrange(5)}"
        if open_ and draw.random() < 0.45:
            waits.end(*open_.pop(draw.randrange(len(open_))))
        elif tried(waits.begin, *one) is None:
            open_.append(one)
        assert len(waits) == len(open_) <= 20
        assert max(Counter(group for _, group in open_).values(), default=0) <= 6
        assert max(Counter(address for address, _ in open_).values(), default=0) <= 2
    while open_:
        waits.end(*open_.pop())
    assert not waits._open


# Trees

def test_the_running_root_is_that_of_the_whole_tree():
    listed = [raw_digest(b"%d" % number) for number in range(600)]
    running = tree.RunningRoot()
    for count in range(len(listed) + 1):
        if count in range(0, 40) or count % 16 in (0, 1, 15):
            assert (running.root, running.count) == (tree.Tree(listed[:count]).root, count)
        if count < len(listed):
            running.add(listed[count])
        assert sum(len(level) for level in running._open) <= 16 * 4


@pytest.mark.parametrize("seed", SEEDS)
def test_no_wrong_name_position_or_count_has_a_path(seed):
    draw = random.Random(seed)
    listed = [raw_digest(b"%d" % number) for number in range(draw.choice((1, 16, 17, 256, 257, 300)))]
    whole, count = tree.Tree(listed), len(listed)
    for _ in range(40):
        index = draw.randrange(count)
        path = whole.path(index)
        tree.check_path(listed[index], index, count, path, whole.root)
        other = draw.randrange(count)
        if other != index:
            assert tried(tree.check_path, listed[other], index, count, path, whole.root) is not None
            assert tried(tree.check_path, listed[index], other, count, path, whole.root) is not None
        damaged = bytearray(path)
        damaged[draw.randrange(len(damaged))] ^= 1
        assert tried(tree.check_path, listed[index], index, count, bytes(damaged), whole.root) is not None
        old = draw.randint(1, count)
        assert tree.earlier_root(old, count, whole.path(old - 1), whole.root) == tree.Tree(listed[:old]).root


# The real sizes

@pytest.mark.slow
def test_a_full_topic_of_the_real_size():
    place = holder()
    for number in range(3000):
        place.offer(listing(f"i{number}"), NOW, good, groups=[f"g{number}"])
    there = shown(place, under("topic", "/ops/cryo"), limit=256)
    slots = place._under[names.key_of("topic", "/ops/cryo")]["wwap.listing"]
    assert len(slots) == rules.PLACES_FOR_ONE_KEY and len(there) == 256
    assert there == [digest(listing(f"i{number}")) for number in range(256)]


@pytest.mark.slow
def test_many_attempts_at_new_hosts_of_the_real_size():
    hosts = joining.HostAttempts()
    for number in range(69_120):                           # 8 at once that each last 10 seconds, for one day
        hosts.end(hosts.begin(f"20.{number >> 16}.{number >> 8 & 255}.{number & 255}", later(number // 8 * 10)))
    assert len(hosts) == 69_120 < rules.HOSTS_REMEMBERED


@pytest.mark.slow
def test_a_large_file_has_the_same_tree_from_parts_of_any_length():
    draw, raw = random.Random(1), bytes(range(256)) * 4096 * 9 + b"end"
    summary, whole = tree.summarize(raw)
    parts, at = [], 0
    while at < len(raw):
        size = draw.randrange(1, 900_000)
        parts.append(raw[at:at + size])
        at += size
    assert tree.summarize(parts)[0] == summary and summary.count == tree.pieces_in(len(raw)) == whole.count
