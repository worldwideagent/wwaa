"""What a running node does to one host, and what it does when its store is full (MSH-026, MSH-028, MSH-037, MSH-038).

The records of strangers can name any address. So a node counts what it opens to one host,
whatever they say, and a node that lives there frees only itself.
"""
import asyncio
from dataclasses import replace
from hashlib import shake_256

import pytest

from mesh_network import HOUR, START, Keys, Network, Settings, _quick, listing  # noqa: F401
from standard.test_mesh_support import NOW, good, holder, later, under
from standard.test_mesh_support import listing as offered
from wwaa.errors import NoReply, Unreachable
from wwaa.mesh.asking import Attempts, NotNow
from wwaa.mesh.joining import Choice
from wwaa.standard import identity, suites
from wwaa.standard.encoding import b64, canonical, digest
from wwaa.standard.errors import Refused
from wwaa.standard.identity import Evidence
from wwaa.standard.mesh import addresses, contacts, joining, rules, signing, upkeep
from wwaa.standard.mesh.bundled import refusal
from wwaa.standard.mesh.names import Region, key_of, keys_of

VICTIM = "203.0.113.9"


def place(port, ip=VICTIM):
    return {"binding": "https", "address": f"https://{ip}:{port}", "pins": []}


def invented(net, count, first=9000):
    """Candidates that nobody has ever heard of, each at a port of its own of the same host."""
    return [Choice(Keys(f"invented {number}").identity, (place(first + number),), frozenset({"a stranger"}))
            for number in range(count)]


def try_for(net, node, choices, hours):
    """Try all of them again and again, as fast as the node lets itself."""
    for _ in range(int(hours * 6)):
        for choice in choices:
            net.do(node.core.meeting.meet(choice))
        net.run(601)


# One host, MSH-028

def test_two_hundred_ports_of_a_host_bring_it_five_attempts_a_day():
    with Network(seed=122) as net:
        node = net.node("node")
        net.start(node)
        try_for(net, node, invented(net, 200), 23)
        assert net.attempts["node", VICTIM] == rules.HOST_ATTEMPTS == 5


def test_a_node_that_lives_at_the_host_frees_only_itself():
    with Network(seed=122) as net:
        node, there = net.node("node"), net.node("there", ip=VICTIM)
        net.start(there)
        net.start(node, card=net.card(there))
        net.run(60)
        assert there.id in node.contacts
        try_for(net, node, invented(net, 200), 23)
        failed = node.core.meeting.attempts.hosts._tried[VICTIM]
        assert len(failed) == rules.HOST_ATTEMPTS + rules.HOST_ATTEMPTS_FOR_A_PROOF == 8
        # The real one was asked all the time, and nobody waited for the others.
        assert there.id in node.contacts and net.attempts["node", VICTIM] > 100


def test_ten_nodes_behind_one_address_are_all_reached():
    with Network(seed=122) as net:
        node = net.node("node")
        ten = [net.node(f"ten {number}", ip=VICTIM, port=str(8000 + number)) for number in range(10)]
        for other in ten:
            net.start(other)
        net.start(node)
        for other in ten:
            assert net.do(node.core.meeting.meet(Choice(other.id, (other.place,), frozenset({"a stranger"}))))


def test_an_invented_name_at_the_address_of_a_real_node_does_not_become_that_node():
    with Network(seed=122) as net:
        node, there = net.node("node"), net.node("there", ip=VICTIM)
        net.start(there)
        net.start(node)
        names = [Choice(Keys(f"invented {number}").identity, (there.place,), frozenset({"a stranger"}))
                 for number in range(50)]
        try_for(net, node, names, 23)
        assert net.attempts["node", VICTIM] == rules.ADDRESS_ATTEMPTS == 3
        assert not node.contacts


def test_a_person_frees_the_address_that_they_gave_and_no_other():
    with Network(seed=122) as net:
        node, there = net.node("node"), net.node("there")
        net.start(node, card=net.card(there))
        net.run(HOUR)
        meeting = node.core.meeting
        assert meeting._given(there.id, there.place) and not meeting._given(there.id, place(9000))
        assert net.attempts["node", there.ip] > rules.ADDRESS_ATTEMPTS
        net.run(24 * HOUR)
        assert not meeting._given(there.id, there.place)
        # From now on it counts like any other address, but the node does not forget it.
        before = net.attempts["node", there.ip]
        net.run(48 * HOUR)
        assert 1 <= net.attempts["node", there.ip] - before <= 2 * rules.ADDRESS_ATTEMPTS
        net.start(there)
        net.run(24 * HOUR)
        assert there.id in node.contacts


@pytest.mark.parametrize("card", [True, False])
def test_a_node_without_a_pin_signs_within_the_same_attempt(card):
    with Network(seed=122) as net:
        node, there = net.node("node"), net.node("there", ip=VICTIM)
        there.settings = replace(there.settings, at=({**there.place, "pins": []},))
        net.start(there)
        net.start(node, card=net.card(there) if card else None)
        net.run(5)
        if not card:
            assert net.do(node.core.meeting.meet(Choice(there.id, (there.place,), frozenset({"a stranger"}))))
        assert there.id in node.contacts
        assert not node.core.meeting.attempts.hosts._tried


@pytest.mark.parametrize("honest", [True, False])
def test_a_known_node_without_a_pin_signs_again_at_a_new_address(honest):
    """Its record names a new address. Whoever answers there has not said that it is this node."""
    with Network(seed=122) as net:
        node, there = net.node("node"), net.node("there")
        there.settings = replace(there.settings, at=({**there.place, "pins": []},))
        net.start(there)
        net.start(node, card=net.card(there))
        net.run(60)
        meeting, asked = node.core.meeting, []
        assert there.id in meeting._proven
        there.place = {"binding": "https", "address": f"https://{VICTIM}:8443", "pins": []}
        net.at[VICTIM, "8443"] = net.at[there.ip, there.port]
        moved = there.keys.sign({**{name: value for name, value in there.core.owning.node_record.items()
                                    if name != "signatures"}, "at": [there.place],
                                 "revision": str(int(there.core.owning.node_record["revision"]) + 1)}, "mesh")
        meeting.learned(moved)
        signs = meeting._signs

        async def signing(*what):
            asked.append(what[0])
            if not honest:
                raise refusal("SIGNATURE_INVALID", "Somebody else")
            return await signs(*what)

        meeting._signs = signing
        net.do(meeting.get(there.id, digest(there.core.owning.node_record)))
        assert asked == [there.id]
        assert meeting.attempts.hosts.is_proved(VICTIM, there.place["address"], there.id) is honest


def test_only_an_answer_to_a_question_proves_a_node():
    """MSH-026, point 4. Whoever only takes records has not said who it is."""
    with Network(seed=122, logs=True) as net:
        node, there = net.node("node"), net.node("there")
        net.start(there)
        net.start(node)
        net.run(5)
        meeting = node.core.meeting
        meeting.learned(there.core.owning.node_record)
        nothing = {"identity_records": [], "delegations": [], "revocations": []}
        body = {"evidence": nothing, "records": [], "objects": []}
        net.do(meeting.put(there.id, body))
        assert [operation for name, _, operation, _ in net.log if name == "node"][:2] == ["find", "put"]
        assert there.id in meeting._proven


class Carries:
    """A name with several addresses. `ends` says how each one answers."""

    bindings = frozenset({"https"})

    def __init__(self, *ends):
        self.ends = ends

    async def carry(self, where, operation, body, *, pins, seconds, check):
        for number, end in enumerate(self.ends):
            check(f"198.51.100.{number + 1}")
            if not isinstance(end, Unreachable):
                raise end
        raise self.ends[-1]


def _attempts(*ends):
    return Attempts(Carries(*ends), lambda: NOW, rules.PUBLIC_MESH)


def test_cancelling_one_request_does_not_release_the_first_wait():
    attempts = _attempts(Unreachable("no"))

    async def two():
        attempts.first_after(60)
        first, second = [asyncio.create_task(attempts.send(name, place(8443), "find", {}))
                         for name in ("one", "two")]
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert not second.done()
        assert not attempts.hosts.running
        attempts.first_after(0)
        with pytest.raises(Unreachable):
            await second
        attempts.stop()

    asyncio.run(two())
    assert not attempts.running and not attempts.waiting


def test_every_address_of_a_name_gives_its_place_back():
    attempts = _attempts(Unreachable("no"), Unreachable("no"))

    async def many():
        for number in range(20):
            attempts.hosts._tried.clear()
            with pytest.raises(Unreachable):
                await attempts.send(f"node {number}", place(8443), "find", {})

    asyncio.run(many())
    assert attempts.hosts.running == 0 and not attempts.running


@pytest.mark.parametrize("end, counted", [(NoReply("silent"), 1), (refusal("BUSY", "later"), 0),
                                          (refusal("NOT_HELD", "no"), 1)])
def test_only_busy_is_no_failed_attempt(end, counted):
    attempts = _attempts(end)

    async def once():
        with pytest.raises(type(end)):
            await attempts.send("node", place(8443), "find", {})

    asyncio.run(once())
    assert sum(map(len, attempts.hosts._tried.values())) == counted


def test_what_one_attempt_goes_on_with_may_not_lead_to_another_host():
    attempts = _attempts(Unreachable("no"))
    asyncio.run(_expect(NotNow, attempts, times=2, after=None))
    attempts = _attempts(Unreachable("no"))
    asyncio.run(_expect(Unreachable, attempts, times=2, after="198.51.100.1"))
    attempts = _attempts(Unreachable("no"))
    asyncio.run(_expect(NotNow, attempts, times=2, after="203.0.113.77"))


async def _expect(error, attempts, *, times, after):
    for number in range(times):
        with pytest.raises(error if number == times - 1 else Exception):
            await attempts.send("node", place(8443), "find", {}, after=after)


@pytest.mark.parametrize("other, same", [("2001:db8:1:2::9", True), ("2001:db8:1:3::1", False),
                                         ("198.51.100.1", False)])
def test_in_ipv6_the_first_64_bits_are_one_host_for_the_signed_question_too(other, same):
    assert addresses.same_host("2001:db8:1:2::1", other) is same and not addresses.same_host(None, other)


def test_proofs_have_an_end(monkeypatch):
    monkeypatch.setattr(rules, "PROOFS_REMEMBERED", 3)
    hosts = joining.HostAttempts()
    for number in range(5):
        hosts.proved(VICTIM, "https://a.example", f"n{number}", NOW)
    known = [hosts.is_proved(VICTIM, "https://a.example", f"n{number}") for number in range(5)]
    assert known == [False] * 2 + [True] * 3


def test_a_node_finds_what_only_it_holds_and_does_not_count_it_as_a_copy_of_others():
    """A regionless contact stays in the own list. The issuer's own copy is no answer of another node."""
    with Network(seed=122) as net:
        desk, guest = net.node("desk"), net.node("guest")
        guest.settings = replace(guest.settings, keeps_records=False)
        net.start(desk)
        net.start(guest, card=net.card(desk))
        net.do(guest.core.offer(**listing("/ops/beams", 1)))
        net.run(60)
        assert guest.id in desk.contacts
        found = net.do(desk.core.find("/ops/beams"))
        assert [record["issuer"] for record in found.records] == [guest.id] and found.asked == 1
        assert found.report.answers == 1
        net.do(guest.core.withdraw("listing-1"))
        net.run(60)
        assert not net.do(desk.core.find("/ops/beams"))


# The store, MSH-037 and MSH-038

OWN = under("id", "own").first(4)


def _outside(count):
    """Records of others without a key in the region, and as many with one."""
    inside, outside, number = [], [], 0
    while min(len(inside), len(outside)) < count:
        record = offered(issuer=f"issuer {number}", number=number)
        keys = [Region.of(key) for key in _keys_of(record)]
        (inside if any(OWN.contains(key) for key in keys) else outside).append(record)
        number += 1
    return inside[:count], outside[:count]


def _keys_of(record):
    return [key_of(*key) for key in keys_of(record)]


def _gives_way(record, keys):
    return not any(OWN.contains(Region.of(key)) for key in keys)


def _full_of(records, room):
    store = holder(most_bytes=room)
    store.set_guests(_gives_way)
    for record in records:
        assert store.offer(record, NOW, good).status == "kept"
    return store


def test_records_without_a_key_in_the_region_go_first_the_oldest_before_the_others():
    inside, outside = _outside(4)
    store = _full_of(outside, 10 ** 9)
    store._most_bytes = int(store.bytes / (1 - 1 / rules.RESERVE)) + 1
    assert store.guest_bytes == store.bytes and store.region_bytes(OWN) == 0
    assert store.offer(inside[0], NOW, good).status == "kept"
    assert digest(inside[0]) in store and digest(outside[0]) not in store and digest(outside[-1]) in store
    assert store.bytes == store.guest_bytes + store.region_bytes(OWN)


def test_a_record_that_goes_first_itself_pushes_no_other_out():
    """Otherwise somebody who offers one record after the other would empty the store of all before."""
    outside = _outside(5)[1]
    store = _full_of(outside[:4], 10 ** 9)
    store._most_bytes = int(store.bytes / (1 - 1 / rules.RESERVE)) + 1
    assert store.offer(outside[4], NOW, good).code == "BUSY"
    assert all(digest(record) in store for record in outside[:4])


def _changed(record, at, **members):
    """The next revision of one of the records of `_outside`."""
    number = next(n for n in range(10_000) if digest(offered(issuer=f"issuer {n}", number=n)) == digest(record))
    return offered(issuer=f"issuer {number}", number=number, at=at, **members)


def _full(records, over=0):
    """A store that these records fill, or more than fill by `over` bytes."""
    store = _full_of(records, 10 ** 9)
    store._most_bytes = int((store.bytes - over) / (1 - 1 / rules.RESERVE)) + 1
    return store


def test_a_longer_revision_finds_room_and_a_withdrawal_too():
    outside = _outside(4)[1]
    store, longer = _full(outside), _changed(outside[1], later(1), summary="x" * 100)
    full = store.bytes
    assert store.offer(longer, later(1), good).status == "kept"
    # The oldest of the others made room, and not the record that was replaced.
    assert digest(longer) in store and digest(outside[0]) not in store and store.bytes <= full
    assert all(digest(record) in store for record in outside[2:])
    gone = _changed(outside[1], later(2), withdrawn=True)
    assert store.offer(gone, later(2), good).status == "kept" and digest(longer) not in store


def test_a_longer_revision_of_the_oldest_record_does_not_count_that_one_as_room():
    outside = _outside(4)[1]
    store, longer = _full(outside), _changed(outside[0], later(1), summary="x" * 100)
    full = store.bytes
    assert store.offer(longer, later(1), good).status == "kept"
    assert digest(longer) in store and digest(outside[1]) not in store and store.bytes <= full


def test_a_longer_revision_takes_only_the_room_for_what_it_is_longer():
    """A withdrawal may use the last part of the store. Whoever comes next does not have to give all of it back."""
    outside = _outside(6)[1]
    store = _full(outside, over=3000)
    assert store.offer(_changed(outside[5], later(1), summary="x" * 100), later(1), good).status == "kept"
    assert [digest(record) in store for record in outside[:5]] == [False] + [True] * 4


def test_a_record_that_does_not_verify_pushes_nothing_out():
    inside, outside = _outside(4)
    store = _full_of(outside, 10 ** 9)
    store._most_bytes = int(store.bytes / (1 - 1 / rules.RESERVE)) + 1

    def refuse(record):
        raise refusal("SIGNATURE_INVALID", "no")

    assert store.offer(inside[0], NOW, refuse).status == "refused"
    assert all(digest(record) in store for record in outside)


def test_a_full_store_takes_no_more_of_the_records_that_go_first_and_never_drops_the_others():
    inside, outside = _outside(4)
    store = _full_of(inside[:3], 10 ** 9)
    store._most_bytes = int(store.bytes / (1 - 1 / rules.RESERVE)) + 1
    for record in (outside[0], inside[3]):
        assert store.offer(record, NOW, good).code == "BUSY"
    assert all(digest(record) in store for record in inside[:3]) and store.guest_bytes == 0


def test_after_a_restart_the_same_records_go_first():
    inside, outside = _outside(2)
    store = _full_of(inside + outside, 10 ** 9)
    rows, marks = store.rows()
    again = holder(most_bytes=10 ** 9)
    again.restore([row for row in rows.values() if row], {slot: mark for slot, mark in marks.items() if mark},
                  store.following)
    again.set_guests(_gives_way)
    assert (again.guest_bytes, again.region_bytes(OWN)) == (store.guest_bytes, store.region_bytes(OWN))
    assert again.guest_bytes and again.region_bytes(OWN)


def test_what_others_offer_makes_no_node_narrower(monkeypatch):
    """The node asks for the bytes of its region, and not for those of its store."""
    with Network(seed=122) as net:
        node = net.node("node")
        net.start(node)
        keeping, given = node.core.keeping, []
        keeping.coverage.own = OWN
        for record in _outside(6)[1]:
            assert keeping.take({**record, "issued_at": record["issued_at"]}, good).status in ("kept", "refused")
        monkeypatch.setattr(type(keeping), "room", property(lambda self: 1))
        monkeypatch.setattr(upkeep, "narrow", lambda own, contacts, stored, room: given.append((stored, room)) or own)
        net.do(node.core.working._check())
        assert given == [(keeping.holder.region_bytes(OWN), 1)]
        assert not keeping.full or keeping.holder.bytes - keeping.holder.guest_bytes > 1


def _crowd(own, count):
    return [contacts.Contact(f"n{number}", f"g{number}", own, NOW, NOW) for number in range(count)]


def test_a_region_is_widened_only_when_its_records_fit():
    thin = _crowd(OWN, 3)
    for stored, room, bits in ((1000, 2000, 3), (1001, 2000, 4), (0, 0, 3)):
        assert upkeep.check_neighbour(OWN, 3, thin, 0, 0, stored, room).region.bits == bits
    assert upkeep.check_neighbour(OWN, 0, thin, 0, 0, 1000, 15_999).region == OWN
    assert upkeep.check_neighbour(OWN, 0, thin, 0, 0, 1000, 16_000).region.bits == 0


def test_a_region_is_narrowed_only_when_it_needs_more_than_is_allowed():
    crowd = _crowd(OWN, 60)
    assert upkeep.narrow(OWN, crowd, 1001, 1000).bits == 5 and upkeep.narrow(OWN, crowd, 1000, 1000) == OWN


@pytest.mark.parametrize("directory", [True, False])
def test_a_directory_keeps_the_listings_of_the_whole_space(directory):
    with Network(seed=122) as net:
        node, other = net.node("node"), net.node("other")
        node.settings = replace(node.settings, directory=directory)
        net.start(other)
        net.start(node, card=net.card(other))
        net.do(other.core.offer(**listing("/ops/other", 1)))
        net.run(120)
        keeping = node.core.keeping
        keeping.coverage.own = Region.of("f" * 128, 60)
        keeping._sort_guests()
        kinds = {keeping.holder._shelves[slot].records[0].record["type"] for slot in keeping.holder._guests}
        assert "wwap.node" in kinds and ("wwap.listing" in kinds) is not directory


class Renewed(Keys):
    """A signer whose identity keys are replaced by the ones that it promised."""

    def __init__(self, name):
        super().__init__(name)
        seeds = [shake_256(f"{part} of {name}".encode()).digest(32) for part in ("second root", "second work")]
        self._next, self._later = (suites.KeyPair(self._root.suite, seed, seed) for seed in seeds)
        promised = {"keys_digest": identity.key_set_digest([identity.key_object(self._next)], 1), "threshold": 1}
        self.record = self._attach({**self.record, "next": promised}, self._root)
        self.identity = digest(self.record)
        self.delegation = self._attach({**self.delegation, "identity": self.identity}, self._root)

    def listing(self, number, by_root=False):
        record = {**offered(number=number, at=START), "issuer": self.identity}
        return self._attach(record, self._root) if by_root else self.sign(record, "offer")

    def renew(self, keep=False):
        """The evidence with the new keys. An earlier working key goes on only when the new record names it."""
        extra = {"extensions": {"keep-delegations/1": [digest(self.delegation)]},
                 "critical_extensions": ["keep-delegations/1"]} if keep else {}
        record = {**self.record, "identity": self.identity, "sequence": "1", "previous": digest(self.record),
                  "keys": [identity.key_object(self._next)], "next": None, **extra}
        second = {**record, "signatures": [self._attach(record, pair)["signatures"][0]
                                           for pair in (self._root, self._next)]}
        working = self._attach({**self.delegation, "identity_sequence": "1", "key": identity.key_object(self._later),
                                "delegation_id": b64(shake_256(b"another delegation").digest(16))}, self._next)
        self.first, self._work = self.evidence(), self._later
        return Evidence((self.record, second), (*self.first.delegations, working), ())


def _filled(net, room_left):
    """A node whose store has this much room left when the records that go first have gone."""
    node = net.node("node")
    net.start(node)
    keeping = node.core.keeping
    keeping.coverage.own = Region.of("f" * 128, 0)
    for record in _outside(3)[1]:
        assert keeping.take(record, good).status == "kept"
    keeping.coverage.own = Region.of("f" * 128, 60)
    keeping._sort_guests()
    store = keeping.holder
    assert store.guest_bytes > 0
    store._most_bytes = -(-(store.bytes - store.guest_bytes + room_left) * rules.RESERVE // (rules.RESERVE - 1))
    return node, keeping, store


def test_a_record_and_the_evidence_that_comes_with_it_need_room_together(monkeypatch):
    with Network(seed=122) as net:
        owner = Renewed("owner")
        record, evidence, second = owner.listing(1), owner.evidence().body(), owner.listing(2)
        parts = [item for part in evidence.values() for item in part]
        node, keeping, store = _filled(net, sum(len(canonical(item)) for item in (record, *parts)) - 1)
        monkeypatch.setattr(store, "_gives_way", lambda record, keys: False)
        before = set(store._names)
        assert keeping.take(record, keeping.offered(evidence).verify).code == "BUSY"
        assert set(store._names) == before  # Nothing left for a record that is not kept.
        store._most_bytes += 2
        assert keeping.take(record, keeping.offered(evidence).verify).status == "kept"
        assert parts and all(digest(item) in store for item in parts)
        assert store.bytes <= store._most_bytes * (1 - 1 / rules.RESERVE)
        # The next record of the same signer needs no room for evidence.
        room = store.bytes - store.guest_bytes + len(canonical(second))
        store._most_bytes = -(-room * rules.RESERVE // (rules.RESERVE - 1))
        assert keeping.take(second, keeping.offered(evidence).verify).status == "kept"


# The keys of others, MSH-007

@pytest.mark.parametrize("by_root", [False, True])
@pytest.mark.parametrize("keep", [False, True])
def test_records_of_ended_keys_go_when_the_new_keys_are_heard_of(keep, by_root):
    with Network(seed=7) as net:
        node, owner, other = net.node("node"), Renewed("owner"), Renewed("somebody else")
        net.start(node)
        keeping, evidence = node.core.keeping, node.core.base.evidence
        for signer in (owner, other):
            verify = keeping.offered(signer.evidence().body()).verify
            assert keeping.take(signer.listing(1, by_root), verify).status == "kept"
        earlier, beside = owner.listing(1), other.listing(1)
        renewed = owner.renew(keep)
        assert not evidence.learn(renewed)
        assert (digest(earlier) in keeping.holder) is (keep and not by_root) and digest(beside) in keeping.holder
        verify = keeping.offered(renewed.body()).verify
        assert keeping.take(owner.listing(2), verify).status == "kept"
        assert {digest(record) for record in renewed.identity_records} <= set(keeping.holder._names)


def test_the_question_for_the_right_to_sign_gives_the_same_answer_as_the_whole_check():
    with Network(seed=7) as net:
        node, owner = net.node("node"), Renewed("owner")
        net.start(node)
        records = [owner.listing(1), owner.listing(2, by_root=True)]
        renewed = owner.renew()
        records.append(owner.listing(3))
        known = signing.gather_each(owner.first)[0], signing.gather_each(renewed)[0]
        for state, right in zip(known, ([True, True, False], [False, False, True])):
            still, verify = signing.rights(state), signing.verifier(state, node.core.base.now())
            assert [still(record) for record in records] == right
            for record, good_one in zip(records, right):
                if good_one:
                    verify(record)
                else:
                    with pytest.raises(Refused):
                        verify(record)


def test_the_right_to_sign_needs_the_purpose_and_a_whole_history():
    with Network(seed=7) as net:
        node, owner = net.node("node"), Renewed("owner")
        net.start(node)
        record, by_root = owner.listing(1), owner.listing(2, by_root=True)
        known = signing.gather_each(owner.evidence())[0]
        state, delegation = known.states[owner.identity], known.delegations[0]
        other = identity.Known(known.states, ({**delegation, "purposes": ["serve"]},))
        assert not signing.rights(other)(record) and signing.rights(other)(by_root)
        for broken in (replace(state, fork=(owner.record, owner.record)), replace(state, ended_by=owner.record)):
            assert not signing.rights(identity.Known({owner.identity: broken}, known.delegations))(by_root)
        assert signing.rights(identity.Known())(owner.record) and not signing.rights(identity.Known())(record)


def test_the_change_of_keys_may_come_with_a_second_record_of_the_same_revision():
    """The check of its signature takes the first one away. The second is refused, and nothing is left half done."""
    with Network(seed=7) as net:
        node, owner = net.node("node"), Renewed("owner")
        net.start(node)
        keeping = node.core.keeping
        first = owner.listing(1)
        assert keeping.take(first, keeping.offered(owner.evidence().body()).verify).status == "kept"
        size, renewed = keeping.holder.bytes, owner.renew()
        second = owner.sign({**first, "title": "Another title"}, "offer")
        assert keeping.take(second, keeping.offered(renewed.body()).verify).code == "NOT_CURRENT"
        assert digest(first) not in keeping.holder and digest(second) not in keeping.holder
        assert keeping.holder.bytes < size and all(shelf.records for shelf, _ in keeping.holder._at.values())


def test_a_contradicting_record_keeps_its_evidence_too():
    with Network(seed=7) as net:
        node, owner = net.node("node"), Renewed("owner")
        net.start(node)
        keeping = node.core.keeping
        first, renewed = owner.listing(1), owner.renew(keep=True)
        second = owner.sign({**first, "title": "Another title"}, "offer")
        assert keeping.take(first, keeping.offered(owner.first.body()).verify).status == "kept"
        assert keeping.take(second, keeping.offered(renewed.body()).verify).code == "NOT_CURRENT"
        assert digest(second) in keeping.holder
        assert all(digest(record) in keeping.holder for record in (*renewed.identity_records, *renewed.delegations))


def test_strangers_never_push_out_the_identities_that_a_node_needs(monkeypatch):
    with Network(seed=7) as net:
        node = net.node("node")
        net.start(node)
        evidence, needed = node.core.base.evidence, Renewed("needed")
        verify = node.core.keeping.offered(needed.evidence().body()).verify
        assert node.core.keeping.take(needed.listing(1), verify).status == "kept"
        monkeypatch.setattr(type(evidence), "MOST", 4)
        strangers = [Keys(f"stranger {number}") for number in range(9)]
        for stranger in strangers:
            assert not evidence.learn(stranger.evidence())
        assert node.id in evidence and needed.identity in evidence and len(evidence) == 4
        assert any(stranger.identity in evidence for stranger in strangers[4:])
        evidence.needed = lambda name: name != strangers[-1].identity
        evidence.learn(Keys("one more").evidence())
        assert len(evidence) <= 4


def test_the_evidence_of_a_withdrawal_may_use_the_last_part_of_the_store_too():
    with Network(seed=122) as net:
        node, owner = net.node("node"), Renewed("owner")
        net.start(node)
        keeping, store = node.core.keeping, node.core.keeping.holder
        renewed = owner.renew()
        gone = owner.sign({**offered(number=1, at=START, withdrawn=True), "issuer": owner.identity}, "offer")
        needs = len(canonical(gone)) + sum(len(canonical(item)) for part in renewed.body().values() for item in part)
        store._most_bytes = store.bytes + needs  # Room for it only when the last part counts.
        assert keeping.take(gone, keeping.offered(renewed.body()).verify).status == "kept"
        assert all(digest(item) in store for part in renewed.body().values() for item in part)


def test_own_records_and_evidence_never_go_first():
    with Network(seed=122) as net:
        node, other = net.node("node"), net.node("other")
        net.start(other)
        net.start(node, card=net.card(other))
        net.run(120)
        net.do(node.core.offer(**listing("/ops/own", 1)))
        keeping = node.core.keeping
        keeping.coverage.own = Region.of("f" * 128, 60)
        keeping._sort_guests()
        kinds = {keeping.holder._shelves[slot].records[0].record["type"] for slot in keeping.holder._guests}
        issuers = {keeping.holder._shelves[slot].issuer for slot in keeping.holder._guests}
        assert "wwap.node" in kinds and not kinds & {"wwap.identity", "wwap.delegation", "wwap.revocation"}
        assert node.id not in issuers and keeping.holder.region_bytes(keeping.coverage.own) == 0
