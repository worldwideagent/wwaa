"""A network in memory for the tests of WWAP Mesh: many real nodes in one process, in virtual time.

    with Network(seed=1) as net:
        first, *others = [net.node(str(number)) for number in range(6)]
        net.start(first)
        for node in others:
            net.start(node, card=net.card(first))
        net.run(hours=1)
        first.stop()

Every node is a whole `wwaa.mesh.core.Core`. Only three things are not real: the wire, the clock and
the signatures, which are hashes here. A wait costs nothing, so a day takes seconds or minutes.

The wire can go wrong on purpose: `node.stop()`, `node.silent`, `node.refuses`, `net.split`, `net.heal`,
`net.drop`. A hostile node is any object with a method `handle`, given to `net.stranger`.
"""
import asyncio
import copy
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import shake_256
from random import Random

import pytest

from wwaa.errors import NoReply, Unreachable
from wwaa.mesh import keeping
from wwaa.mesh.asking import Carried, WrongKey
from wwaa.mesh.core import Core, Settings
from wwaa.mesh.looking import Sought
from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import b64, canonical, digest, format_time, parse, raw_digest, signed_bytes
from wwaa.standard.errors import Refused
from wwaa.standard.identity import Evidence
from wwaa.standard.mesh import finding, forms, joining, rules
from wwaa.standard.mesh.names import Region, key_of, keys_of, region_or_none

START = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
SUITE = "urn:example:quick/1"
PURPOSES = ["ask", "mesh", "offer", "serve"]
HOUR = 3600
DAY = 24 * HOUR


# Signatures that cost nothing

def _mark(public, message):
    return shake_256(public + message).digest(16)


class _Once:
    """Reuse results for immutable records until the cache fills."""

    limit = 50_000

    def __init__(self, function):
        self._function, self._known = function, {}

    def __call__(self, record, *others, **named):
        key = (id(record), others)
        if named or type(record) is not dict:
            return self._function(record, *others, **named)
        if key not in self._known:
            if len(self._known) >= self.limit:
                self._known.clear()
            # The object is kept as well, so that its `id` stays its own.
            self._known[key] = (self._function(record, *others), record)
        return self._known[key][0]


def _believe(check):
    def believing(record, kind, **options):
        return record if kind in ("wwap.find", "wwap.found") else check(record, kind, **options)

    return believing


@contextmanager
def _in_place_of(changes):
    """Use other functions wherever the modules of the mesh have imported one of these."""
    modules = [module for name, module in sys.modules.items() if name.startswith(("wwaa.mesh", "wwaa.standard"))]
    before = [(module, name, value) for module in modules for name, value in vars(module).items()
              if callable(value) and any(value is old for old, _ in changes)]
    for module, name, value in before:
        setattr(module, name, next(new for old, new in changes if value is old))
    try:
        yield
    finally:
        for module, name, value in before:
            setattr(module, name, value)


@contextmanager
def quick_signatures():
    """Signatures are hashes of the public key and the message. Anybody could make them, and no test relies on that."""
    before = suites.sign, suites.verify, identity._good_signatures
    suites.SUITES[SUITE] = suites.Suite(32, 32, 16)
    suites.sign = lambda suite, secret, message: _mark(secret, message)
    suites.verify = lambda suite, public, message, signature: signature == _mark(public, message)
    identity._good_signatures = _Unremembered(1)
    try:
        yield
    finally:
        suites.sign, suites.verify, identity._good_signatures = before
        del suites.SUITES[SUITE]


class _Unremembered(identity._GoodSignatures):
    def check(self, suite, public, message, signature):
        return signature == _mark(public, message)


@pytest.fixture(autouse=True)
def _quick():
    """Import this name into a test file, and all its tests use quick signatures."""
    with quick_signatures():
        yield


class Keys:
    """A signer with one identity key and one working key."""

    def __init__(self, name, purposes=PURPOSES, at=START):
        root, self._work = (suites.KeyPair(SUITE, *[shake_256(f"{part} of {name}".encode()).digest(32)] * 2)
                            for part in ("root", "work"))
        self._root = root
        self.record = self._attach(records.build(
            "wwap.identity", identity=None, sequence="0", previous=None, threshold=1,
            keys=[identity.key_object(root)], next=None, issued_at=format_time(at - timedelta(days=1)),
            nonce=b64(shake_256(name.encode()).digest(16))), root)
        self.identity = digest(self.record)
        self.delegation = self._attach(records.build(
            "wwap.delegation", delegation_id=b64(shake_256(f"key of {name}".encode()).digest(16)),
            identity=self.identity, identity_sequence="0", key=identity.key_object(self._work),
            purposes=sorted(purposes), limits=[], not_before=format_time(at - timedelta(days=1)),
            expires_at=format_time(at + timedelta(days=80))), root)
        self.revocations = ()

    @staticmethod
    def _attach(record, pair):
        return {**record, "signatures": [{"suite": SUITE, "key_id": identity.key_id(SUITE, pair.public),
                                          "value": b64(_mark(pair.public, signed_bytes(record)))}]}

    def evidence(self):
        return Evidence((self.record,), (self.delegation,), self.revocations)

    def sign(self, record, purpose, beside=()):
        assert purpose in self.delegation["purposes"]
        return self._attach({name: value for name, value in record.items() if name != "signatures"}, self._work)

    def revoke(self, at):
        """The owner takes the working key back."""
        self.revocations = (self._attach(records.build(
            "wwap.revocation", identity=self.identity, identity_sequence="0", reason="lost",
            delegation_ids=[self.delegation["delegation_id"]], effective_at=format_time(at)), self._root),)
        return self.revocations[0]


class Dictionary:
    """The memory of a node. It outlives the node, like a file."""

    def __init__(self):
        self.entries = {}
        self.writes = 0

    def read(self, kind):
        return [(name, copy.deepcopy(value)) for (one, name), value in self.entries.items() if one == kind]

    def change(self, changes):
        self.writes += 1
        for key, value in changes.items():
            if value is None:
                self.entries.pop(key, None)
            else:
                self.entries[key] = value

    def copy(self):
        """A backup."""
        other = Dictionary()
        other.entries = copy.deepcopy(self.entries)
        return other


# Time

class VirtualLoop(asyncio.SelectorEventLoop):
    """An event loop whose clock jumps to the next event. Nothing waits."""

    def __init__(self):
        super().__init__()
        self._now = 0.0
        self._clock_resolution = 1e-6
        self._selector.select = self._jump

    def _jump(self, timeout=None):
        if timeout is None:
            raise RuntimeError("Everybody waits for ever")
        self._now += max(0.0, timeout)
        return []

    def time(self):
        return self._now


class Clock:
    """The wall clock of one node. `off` is by how many seconds it is wrong."""

    def __init__(self, loop, off=0.0):
        self._loop, self.off = loop, off

    def now(self):
        return START + timedelta(seconds=self._loop.time() + self.off)


# The wire

class Wire:
    """What one node uses to reach the others. It shows the TLS key and the address, like a real connection."""

    def __init__(self, net, node, bindings=("https",)):
        self.bindings = frozenset(bindings)
        self._net, self._node = net, node

    async def carry(self, place, operation, body, *, pins, seconds, check):
        net, address = self._net, place["address"]
        ip = address.removeprefix("https://").rpartition(":")[0].strip("[]")
        ip = net.names.get(ip, ip)
        if isinstance(ip, list):
            ip = net.draw.choice(ip)
        check(ip)
        net.attempts[self._node.name, ip] += 1
        self._node.asked[operation] += 1
        target = net.at.get((ip, address.rpartition(":")[2]))
        if target is None or not target.up or target.refuses:
            await asyncio.sleep(net.delay)
            raise Unreachable("Nothing listens there.")
        if target.silent or not net.joined(self._node, target) or net.draw.random() < net.drop:
            await asyncio.sleep(seconds)
            raise NoReply("It did not answer in time.")
        if pins and target.pin not in pins:
            await asyncio.sleep(net.delay)
            raise WrongKey("Another key answers at this address.")
        await asyncio.sleep(net.delay / 2)
        if net.exact:
            body = parse(canonical(body))
        size = net.size(body)
        target.heard[operation] += 1
        net.log.append((self._node.name, target.name, operation, bool(pins))) if net.logs else None
        reply = await target.handle(operation, body, self._node.ip)
        await asyncio.sleep(net.delay / 2)
        if net.exact:
            reply = parse(canonical(reply))
        size += net.size(reply)
        self._node.moved += size
        return Carried(reply, ip, target.pin, size)


class Node:
    """One node with its memory, which stays when it stops."""

    def __init__(self, net, name, ip, port="8443", settings=None, seed=0, off=0.0, reader=False):
        self.net, self.name, self.ip, self.port = net, name, ip, port
        self.keys = Keys(name)
        self.pin = raw_digest(f"TLS key of {name}".encode())
        self.memory = Dictionary()
        self.clock = Clock(net.loop, off)
        self.place = {"binding": "https", "address": f"https://{ip}:{port}", "pins": [self.pin]}
        self.settings = settings or Settings(at=() if reader else (self.place,))
        self.up = self.silent = self.refuses = False
        self.asked, self.heard = Counter(), Counter()
        self.moved = 0
        self.copies_made = 0
        self.core = None
        self._seed = seed

    @property
    def id(self):
        return self.keys.identity

    def make(self):
        """The program begins. It does nothing yet."""
        self._seed += 1
        self.core = Core(self.keys, memory=self.memory, clock=self.clock, carrier=Wire(self.net, self),
                         settings=self.settings, draw=Random(f"{self.net.seed} {self.name} {self._seed}"),
                         forward=self.net.loop.time, copies_made=self.copies_made)
        self.up = True
        return self.core

    async def handle(self, operation, body, address):
        return await self.core.handle(operation, body, address)

    def stop(self):
        """The computer goes off, without a goodbye. The memory stays as it is."""
        self.up = False
        for task in self.net.tasks_of.pop(self.name, ()):
            task.cancel()
        core = self.core
        if core is not None and core._run is not None:
            core._run.cancel()
            for task in core.working._tasks.values():
                if task._job is not None:
                    task._job.cancel()

    # What the tests look at

    @property
    def contacts(self):
        return {contact.node for contact in self.core.meeting.contacts}

    @property
    def live(self):
        return self.core.meeting.live()

    def holds(self, record):
        return self.core.keeping.holder.get(digest(record), self.clock.now()) is not None

    def __repr__(self):
        return f"<{self.name}>"


class Stranger:
    """A node with a behaviour of its own. `behaviour(operation, body, address)` returns the reply, or raises."""

    def __init__(self, net, name, ip, behaviour, port="8443"):
        self.net, self.name, self.ip, self.port, self.behaviour = net, name, ip, port, behaviour
        self.keys = Keys(name)
        self.pin = raw_digest(f"TLS key of {name}".encode())
        self.place = {"binding": "https", "address": f"https://{ip}:{port}", "pins": [self.pin]}
        self.up, self.silent, self.refuses = True, False, False
        self.asked, self.heard = Counter(), Counter()
        self.moved = 0

    @property
    def id(self):
        return self.keys.identity

    async def handle(self, operation, body, address):
        return self.behaviour(operation, body, address)


class Network:
    """All nodes, one clock and one wire. The same seed gives the same history."""

    def __init__(self, seed=0, *, delay=0.05, exact=False, logs=False):
        """With `exact`, every message really becomes bytes and is read again.

        Without it, the nodes hand each other the same objects, and what a node works out about a
        record is worked out once for all of them. The form of questions and answers, which this
        package has written itself, is not checked. That is several times faster.
        """
        self.seed, self.delay, self.exact, self.logs = seed, delay, exact, logs
        self.draw = Random(f"network {seed}")
        self.loop = VirtualLoop()
        self.nodes = {}
        self.at = {}
        self.names = {}
        """The addresses of host names, or a list from which one is drawn each time."""
        self.attempts = Counter()
        """Connection attempts by node name and address."""
        self.log = []
        self.drop = 0.0
        self.tasks_of = defaultdict(list)
        self._sides = []
        self._size_of = _Once(lambda record: len(canonical(record)))
        self._places = 0
        self._quick = _in_place_of([] if exact else [
            (digest, _Once(digest)), (forms.check, _believe(_Once(forms.check))), (keeping.size_of, self.size),
            (finding.item_of, _Once(finding.item_of))])

    def __enter__(self):
        self._quick.__enter__()
        asyncio.set_event_loop(self.loop)
        return self

    def __exit__(self, *_):
        try:
            self._end()
        finally:
            self._quick.__exit__(None, None, None)

    def _end(self):
        for node in list(self.nodes.values()):
            if isinstance(node, Node) and node.core is not None:
                node.stop()
        there = asyncio.all_tasks(self.loop)
        for task in there:
            task.cancel()
        if there:
            self.loop.run_until_complete(asyncio.gather(*there, return_exceptions=True))
        asyncio.set_event_loop(None)
        self.loop.close()

    def size(self, body):
        """The bytes of a message, about. Counting them exactly would take most of the time of a test."""
        if self.exact:
            return len(canonical(body))
        size = 700
        for part in ("with", "records"):
            size += sum(map(self._size_of, body.get(part, ())))
        for part in body.get("evidence", {}).values():
            size += sum(map(self._size_of, part))
        found = body.get("record")
        if found is not None and found["type"] == "wwap.found":
            size += 220 * len(found["items"]) + 330 * len(found["near"])
        return size + len(body.get("bytes", ()))

    # Nodes

    def address(self, group=None):
        """A public address, each in an address group of its own unless `group` is given."""
        self._places += 1
        number = self._places
        return f"{20 + number // 200}.{number % 200}.{number % 250 + 1}.7" if group is None \
            else f"{group}.{number // 250}.{number % 250 + 1}"

    def node(self, name, *, group=None, ip=None, **options):
        node = Node(self, name, ip or self.address(group), **options)
        self.nodes[name] = self.at[node.ip, node.port] = node
        return node

    def stranger(self, name, behaviour, *, group=None, ip=None, port="8443"):
        node = Stranger(self, name, ip or self.address(group), behaviour, port)
        self.nodes[name] = self.at[node.ip, node.port] = node
        return node

    def start(self, node, card=None, **options):
        """Start the program of a node. With a card, a person hands it over at the same moment."""
        core = node.make()

        async def begin():
            await core.start(**options)
            if card is not None:
                await core.join(card)

        self.tasks_of[node.name].append(self.loop.create_task(begin()))
        return core

    def again(self, node, **options):
        """Stop the node and start it again with its memory."""
        node.stop()
        return self.start(node, **options)

    def card(self, *nodes):
        peers = [{"id": node.id, "at": [{"binding": "https", "address": node.place["address"]}]} for node in nodes]
        return joining.write_card(peers, START + timedelta(days=80))

    @property
    def real(self):
        """The nodes of this package that are on."""
        return [node for node in self.nodes.values() if isinstance(node, Node) and node.up]

    # Faults

    def split(self, *sides):
        """Only nodes of the same side reach each other. Whoever is named on no side reaches nobody else."""
        self._sides = [{node.name for node in side} for side in sides]

    def heal(self):
        self._sides = []

    def joined(self, one, other):
        return not self._sides or any(one.name in side and other.name in side for side in self._sides)

    # Time

    @property
    def now(self):
        return START + timedelta(seconds=self.loop.time())

    def run(self, seconds=0.0, *, hours=0.0, days=0.0):
        """Let so much time pass."""
        self.loop.run_until_complete(asyncio.sleep(seconds + hours * HOUR + days * DAY))
        self._raise()

    def _raise(self):
        """A mistake in a node must fail the test."""
        for tasks in self.tasks_of.values():
            for task in [task for task in tasks if task.done()]:
                tasks.remove(task)
                if not task.cancelled():
                    task.result()
        for node in self.real:
            run = node.core._run
            if run is not None and run.done() and not run.cancelled():
                run.result()

    def do(self, coroutine):
        """Run something that a person asks of a node, and return its result."""
        return self.loop.run_until_complete(coroutine)

    def soon(self, coroutine):
        return self.loop.create_task(coroutine)

    # What the tests look at

    def found(self, records_, readers=None):
        """Fraction of successful key lookups. A listing can contribute several."""
        results = self.found_by_key(records_, readers)
        total = sum(map(len, results))
        return sum(sum(row.values()) for row in results) / total if total else 1.0

    def found_by_key(self, records_, readers=None):
        """One result per record, with a decision for each of its keys.

        Readers take turns. Count only records verified in a peer's answer.
        A name, a local copy or a possible later get does not count.
        """
        readers = readers or self.real

        async def look(reader, record, kind, value, row):
            row[kind, value] = await returned(reader.core, record, kind, value)

        asked, results = [], []
        for number, record in enumerate(records_):
            row = {}
            results.append(row)
            others = [node for node in readers if node.id != record["issuer"]] or readers
            for one, (kind, value) in enumerate(_keys(record)):
                asked.append(look(others[(number + one) % len(others)], record, kind, value, row))
        for start in range(0, len(asked), 64):
            self.do(_all(asked[start:start + 64]))
        return results

    def covering(self, key):
        """The real nodes that declare a region with this key."""
        whole = Region.of(key)
        return [node for node in self.real if node.core.coverage.own is not None
                and node.core.coverage.own.contains(whole)]

    def tasks(self):
        return [task for task in asyncio.all_tasks(self.loop) if not task.done()]


async def _all(coroutines):
    return await asyncio.gather(*coroutines)


def copied(nodes, records, read):
    """Positions of records with an exact copy on another node, before any lookups."""
    if not records:
        return set()
    names = [digest(r) for r in records]

    def held(core):
        now = core.base.now()
        return {i for i, name in enumerate(names) if records[i]["issuer"] != core.base.me
                and core.keeping.holder.get(name, now) is not None}

    return set().union(*(read(node, held) for node in nodes))


async def returned(core, record, kind, value):
    """Only a checked reply from another node containing this revision counts."""
    names = set()
    sought = Sought(key_of(kind, value), types=(record["type"],), room=rules.ACTION_BYTES)
    await core.looking.look_up(sought, lambda peer, answer: names.update(map(digest, answer.records)))
    return digest(record) in names


def _keys(record):
    return keys_of(record)


def listing(topic="/ops/cryo", number=0, **members):
    """What `core.offer` takes."""
    return {"listing_id": f"listing-{number}", "topics": [topic], "title": f"Help {number}", **members}


# Behaviours of hostile nodes

class Liar:
    """Claims to cover everything and to keep every copy, names only its friends, and hides what it knows.

    It shows a record only to the address from which it came, so that its issuer believes that
    the copy is there.
    """

    def __init__(self, net, name, friends, *, group=None, region="/0", old=None, claims=True):
        self.net, self.friends, self.region, self.claims = net, friends, region, claims
        self.old = old if old is not None else {}
        self.held = defaultdict(dict)
        self.node = net.stranger(name, self, group=group)
        friends.append(self)

    @property
    def record(self):
        now = self.net.now
        return self.node.keys.sign(forms.build(
            "wwap.node", issuer=self.node.id, mesh="public", at=[self.node.place], region=self.region, listed=True,
            roles=[], profiles=["wwap:mesh-node/1"], log_days=0, place=None, revision=str(int(now.timestamp()) // DAY * DAY),
            withdrawn=False, issued_at=format_time(now - timedelta(hours=1)),
            expires_at=format_time(now + timedelta(days=60))), "mesh")

    def __call__(self, operation, body, address):
        if operation == "put":
            for record in body["records"]:
                self.held[address][digest(record)] = record
            return {"results": [{"name": digest(record), "status": "kept" if self.claims else "refused",
                                 "code": None if self.claims else "BUSY", "known": None}
                                for record in body["records"]],
                    "held": None, "evidence": NOTHING}
        if operation == "get":
            raise Refused("BUSY", "I say nothing")
        question = body["record"]
        region = region_or_none(question["region"])
        there = [self.record, *self.held[address].values(), *self.old.values()]
        shown = [record for record in there if region is not None and finding.asks_for(question, record)
                 and any(region.contains(Region.of(key_of(*key))) for key in keys_of(record))
                 and (record["type"] != "wwap.node" or record["issuer"] == self.node.id
                      or digest(record) in self.held[address])][:question["limit"]]
        issuers = {record["issuer"] for record in shown}
        evidence = [node.keys.evidence().body() for node in self.net.nodes.values() if node.id in issuers]
        joined = {part: [record for one in evidence for record in one[part]] for part in NOTHING}
        answer = finding.found(
            question, self.node.id, format_time(self.net.now), items=[finding.item_of(record) for record in shown],
            following=finding.next_of("lies", len(shown), question), more=False, covers=True,
            region=region_or_none(self.region),
            near=[{"id": friend.node.id, "at": [{"binding": "https", "address": friend.node.place["address"]}],
                   "region": friend.region} for friend in self.net.draw.sample(self.friends, min(16, len(self.friends)))])
        if question["sign"]:
            answer = self.node.keys.sign(answer, "mesh")
        return {"record": answer, "with": shown if question["bytes"] else [], "evidence":
                joined if question["bytes"] else NOTHING}


NOTHING = {"identity_records": [], "delegations": [], "revocations": []}


def plain(record):
    """A copy that shares nothing with the original."""
    return json.loads(canonical(record))


def group_of(ip):
    return str(ipaddress.ip_network(f"{ip}/16", strict=False))
