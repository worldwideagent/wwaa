"""Joining: attempts to connect, sources and candidates (MSH-025, MSH-028).

`HostAttempts` decides whether a connection may be opened now, and `Candidates` is the
list of nodes that were named and not yet proven. Both have a fixed size, whatever other
nodes send. Random numbers come from the caller, as `draw` from 0 up to 1.
"""
from collections import Counter, OrderedDict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from ..encoding import MAX_RECORD_BYTES, canonical, format_time, parse
from ..records import Record
from . import rules
from .addresses import allowed, one_host
from .bundled import refusal, require
from .forms import build, check
from .names import Region, region_or_none


# Waiting times, MSH-028

def retry_limit(failures: int) -> int:
    """The longest wait in seconds before a contact is tried again after this many failures in a row."""
    return min(rules.RETRY_FIRST << min(max(failures, 1) - 1, 16), rules.RETRY_LONGEST)


def retry_wait(failures: int, draw: float) -> float:
    return draw * retry_limit(failures)


def busy_wait(times: int, draw: float, retry_after: int | None = None) -> float:
    """The wait after a node answered `BUSY`, now `times` times in a row (MSH-028).

    This is an answer and no failed attempt. So call `HostAttempts.not_failed`, and not
    `Candidates.failed`. `retry_after` is `retry_after_seconds`.
    """
    return retry_wait(times, draw) if retry_after is None else float(retry_after)


def first_attempt_wait(draw: float) -> float:
    """The wait after the machine started or its network returned, so that not all nodes begin together."""
    return draw * rules.FIRST_ATTEMPT_WITHIN


def attempt_ends(heard: Iterable[float], wait: int = 0, error: float | None = None) -> float:
    """The second in which an attempt ends after bytes, a question wait, or an error."""
    if error is not None:
        return min(error, attempt_ends([second for second in heard if second < error], wait))
    last = 0.0
    for second in sorted(heard):
        if second < min(last + rules.ATTEMPT_SILENCE + wait, rules.ATTEMPT_LONGEST):
            last = second
    return min(last + rules.ATTEMPT_SILENCE + wait, rules.ATTEMPT_LONGEST)


def attempt_begins(attempts: Iterable[tuple[float | None, float]]) -> list[float]:
    """Starting seconds for attempts sharing eight places; a silent one frees its place after 1 s."""
    busy, out = [0.0] * rules.ATTEMPTS_AT_ONCE, []
    for first, end in attempts:
        place = busy.index(min(busy))
        out.append(busy[place])
        busy[place] += end if first is not None and first <= 1 else min(end, 1)
    return out


def retry_over(drawn_wait: float, passed: float, it_connects: bool, *, network_returned: bool = False,
               live: int = 1) -> bool:
    """Whether a contact retry wait is over (MSH-028)."""
    return it_connects or (network_returned and live == 0) or passed >= drawn_wait


@dataclass(eq=False)
class HostAttempt:
    """An attempt that counts for its host: the address in the record, and the identity that was named there."""
    place: str
    node: str
    at: datetime
    open: bool = True


class HostAttempts:
    """Which connections a node may open now (MSH-028).

    The host is the address to which the connection goes, after a name was resolved. `place`
    is the address in the record, with its name, port and path, and `node` the identity that
    was named. Every attempt counts until this node is proved there. One proof frees only that
    node at that address. So many records cannot lead many attempts to one victim, even when
    the victim runs a node itself.
    """

    def __init__(self, mesh: str = rules.PUBLIC_MESH):
        self._mesh = mesh
        self._tried: dict[str, list[HostAttempt]] = {}
        self._proofs: OrderedDict[tuple[str, str, str], datetime] = OrderedDict()
        self.running = 0

    def __len__(self) -> int:
        return len(self._tried)

    def _recent(self, host: str, at: datetime) -> list[HostAttempt]:
        window = timedelta(seconds=rules.HOST_ATTEMPTS_WINDOW)
        return [attempt for attempt in self._tried.get(host, ()) if at - attempt.at < window]

    def _most(self, host: str, at: datetime) -> int:
        """How many attempts at this host may be open or failed: more of them where more nodes live."""
        window = timedelta(seconds=rules.HOST_ATTEMPTS_WINDOW)
        nodes = {node for (there, _, node), proved in self._proofs.items() if there == host and at - proved < window}
        return min(rules.HOST_ATTEMPTS + rules.HOST_ATTEMPTS_FOR_A_PROOF * len(nodes), rules.HOST_ATTEMPTS_MOST)

    def is_proved(self, address: str, place: str, node: str) -> bool:
        return (one_host(address), place, node) in self._proofs

    def wait(self, address: str, at: datetime, *, place: str = "", node: str = "") -> float:
        """Seconds until this node may be tried at this address. 0 for a node that was proved there."""
        if self.is_proved(address, place, node):
            return 0.0
        host = one_host(address)
        recent, window, ends = self._recent(host, at), timedelta(seconds=rules.HOST_ATTEMPTS_WINDOW), [at]
        same = [attempt.at for attempt in recent if attempt.place == place]
        if same:
            ends.append(same[-1] + timedelta(seconds=rules.ADDRESS_ATTEMPTS_APART))
        if len(same) >= rules.ADDRESS_ATTEMPTS:
            ends.append(same[-rules.ADDRESS_ATTEMPTS] + window)
        longest = timedelta(seconds=rules.ATTEMPT_LONGEST)
        if sum(attempt.open and at - attempt.at < longest for attempt in recent) >= rules.HOST_ATTEMPTS_OPEN:
            ends.append(at + timedelta(seconds=rules.ATTEMPT_SILENCE))
        if len(recent) >= rules.HOST_ATTEMPTS and len(recent) >= (most := self._most(host, at)):
            ends.append(recent[-most].at + window)
        return (max(ends) - at).total_seconds()

    def begin(self, address: str, at: datetime, *, place: str = "", node: str = "",
              given: bool = False) -> HostAttempt | None:
        """Count an attempt that starts now, or refuse it with `NOT_WANTED` or `BUSY`. Call `end` with the result.

        `given` is true for 24 hours at an address that a person gave, and for a further question
        over the way on which the same attempt has already brought an answer. Such an attempt and
        one to a node that was proved at this address do not count for the host. The result is then None.
        """
        require(given or allowed(address, self._mesh), "NOT_WANTED", "No remote record may lead to this address")
        require(self.running < rules.ATTEMPTS_AT_ONCE, "BUSY", "Enough attempts are running")
        counted = None
        if not given and not self.is_proved(address, place, node):
            wait = self.wait(address, at, place=place, node=node)
            if wait > 0:
                raise refusal("BUSY", "This host was tried too often", retry_after_seconds=int(wait) + 1)
            counted = HostAttempt(place, node, at)
            self._count(one_host(address), counted)
        self.running += 1
        return counted

    def _count(self, host: str, attempt: HostAttempt) -> None:
        if len(self._tried) >= rules.HOSTS_REMEMBERED and host not in self._tried:
            self._tried = {name: recent for name in self._tried if (recent := self._recent(name, attempt.at))}
            # Without its count a host could be tried more often, so no new one is tried now.
            require(len(self._tried) < rules.HOSTS_REMEMBERED, "BUSY", "Too many hosts were tried today")
        self._tried[host] = [*self._recent(host, attempt.at), attempt]

    def end(self, attempt: HostAttempt | None = None) -> None:
        """An attempt ended. It counts as failed until `proved` or `not_failed` says something else."""
        self.running = max(0, self.running - 1)
        if attempt is not None:
            attempt.open = False

    def not_failed(self, address: str, place: str, node: str) -> None:
        """The last attempt for this node at this address does not count: the other side answered `BUSY`."""
        host = one_host(address)
        there = self._tried.get(host, [])
        last = next((item for item in reversed(there) if (item.place, item.node) == (place, node)), None)
        if last is not None:
            there.remove(last)
            if not there:
                del self._tried[host]

    def proved(self, address: str, place: str, node: str, at: datetime) -> None:
        """This node proved itself at this address (MSH-026). It is free there from now on, and nobody else is."""
        self.not_failed(address, place, node)
        key = one_host(address), place, node
        self._proofs[key] = at
        self._proofs.move_to_end(key)
        while len(self._proofs) > rules.PROOFS_REMEMBERED:
            self._proofs.popitem(last=False)


# Ways in, MSH-015 and MSH-025

def write_card(peers: Iterable[Mapping[str, Any]], expires_at: datetime, mesh: str = rules.PUBLIC_MESH) -> bytes:
    """A card with 1 to 8 nodes, as the bytes of a file or of a QR code in byte mode.

    Name more than one node if you can. While a network is young, a second address on the
    card is all that helps when the first node stops.
    """
    return canonical(build("wwap.card", mesh=mesh, expires_at=format_time(expires_at), peers=list(peers)))


def read_card(raw: bytes, mesh: str = rules.PUBLIC_MESH) -> Record:
    """Read a card. It is as trustworthy as the person who handed it over, so say that.

    An expired one may be tried. Give each peer to `Candidates.introduced` with a source
    for this card. Whoever answers there still has to prove that it is this identity.

    A newcomer with a single card sees only what the nodes on it choose to show. Tell people
    to get cards from two others who do not depend on each other.
    """
    card = check(parse(raw, max_bytes=MAX_RECORD_BYTES), "wwap.card")
    require(canonical(card) == bytes(raw), "MALFORMED", "A card consists of its canonical bytes and nothing else")
    require(card["mesh"] == mesh, "NOT_WANTED", "This card belongs to another mesh")
    return card


def outside_wait(alone_since: datetime | None, at: datetime) -> float | None:
    """Seconds until the ways 5 and 6 begin, when the operator switched them on. None while there is a contact."""
    return None if alone_since is None else max(0.0, rules.OUTSIDE_WAYS_AFTER - (at - alone_since).total_seconds())


# Sources and candidates

@dataclass(frozen=True)
class Candidate:
    """A node that was named and not yet proven. Nothing about it is verified."""
    node: str
    sources: frozenset[str]
    counted: str
    """The one of its sources whose places it takes, or `rules.NO_SOURCE`."""
    at: tuple[Mapping[str, Any], ...] = ()
    region: Region | None = None
    failures: int = 0
    group: str = ""
    """The address group from which a node offered itself."""
    kind: str = "near"
    """A person, a verified record, or a name in `near`."""


class Candidates:
    """The nodes that were named and not yet proven, with their sources (MSH-025, MSH-028).

    A source is one introduction: a card, a pack, an entry by hand, an outside carrier or
    the local link. Give each its own text. What a contact names has the sources of this
    contact, so that one card stays one source, however many nodes follow from it. A node
    that offered itself has no source.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, Candidate] = {}
        self._places: Counter[str] = Counter()
        self._turn = 0
        self._last_turn: dict[str, int] = {}
        self._last_kind = "near"
        self._former: dict[str, Candidate] = {}
        self._addresses: dict[str, list[str]] = {}
        self._tried: dict[str, Candidate] = {}

    def __len__(self) -> int:
        return len(self._nodes)

    def __iter__(self) -> Iterator[Candidate]:
        return iter(self._nodes.values())

    def __contains__(self, node: str) -> bool:
        return node in self._nodes

    def get(self, node: str) -> Candidate | None:
        return self._nodes.get(node)

    def sources(self, node: str) -> frozenset[str]:
        return self._nodes[node].sources

    def places_of(self, source: str) -> int:
        return self._places[source]

    def introduced(self, node: str, source: str, at: Iterable[Mapping[str, Any]] = (),
                   region: Region | None = None, *, pack: bool = False) -> bool:
        """Somebody introduced this node. Returns whether it is in the list now.

        A node that is known already gets a further source. A person outside a pack has
        priority and stays until proven or removed by that person (MSH-028).
        """
        if source == rules.NO_SOURCE:
            raise ValueError("Give each introduction a text of its own")
        present = self._nodes.get(node)
        if present is not None:
            self._nodes[node] = replace(present, sources=present.sources | {source}, at=tuple(at) or present.at,
                                        kind=present.kind if pack else "person")
            return True
        if self._places[source] >= rules.CANDIDATES_OF_ONE_SOURCE:
            return False
        if len(self._nodes) >= rules.CANDIDATES:
            most = max(self._places, key=lambda name: self._places[name])
            self.remove(next(name for name in reversed(self._nodes) if self._nodes[name].counted == most))
        former = self._former.get(node)
        sources = former.sources | {source} if former is not None else frozenset({source})
        counted = former.counted if former is not None else source
        self._add(Candidate(node, sources, counted, tuple(at), region,
                            kind="near" if pack else "person"))
        return True

    def named(self, sources: Iterable[str], near: Iterable[Mapping[str, Any]]) -> list[str]:
        """Take over what a contact with these sources named in `near`. Returns the new ones.

        The first naming counts. Being named again changes nothing. A node with several
        sources takes a place of the one that has the fewest.
        """
        given, added = frozenset(sources), []
        for item in near:
            present = self._nodes.get(item["id"])
            if present is not None and not present.sources:
                self._nodes[item["id"]] = replace(present, sources=given)       # Nobody had introduced it before.
            free = [name for name in given or {rules.NO_SOURCE}
                    if self._places[name] < rules.CANDIDATES_OF_ONE_SOURCE]
            if present is None and free and len(self._nodes) < rules.CANDIDATES:
                former = self._former.get(item["id"])
                origin = former.sources if former is not None else given
                counted = former.counted if former is not None else min(free, key=lambda name: (self._places[name], name))
                self._add(Candidate(item["id"], origin, counted, tuple(item["at"]), region_or_none(item["region"])))
                added.append(item["id"])
        return added

    def record_from(self, node: str, sources: Iterable[str], at: Iterable[Mapping[str, Any]] = (),
                    region: Region | None = None, group: str = "") -> bool:
        """Take a verified node record from a contact, or from a stranger without a source."""
        given = frozenset(sources)
        present = self._nodes.get(node)
        if present is not None:
            if present.kind == "near":
                self._nodes[node] = replace(present, kind="record")
            return True
        if given:
            free = [name for name in given if self._places[name] < rules.CANDIDATES_OF_ONE_SOURCE]
            if not free or len(self._nodes) >= rules.CANDIDATES:
                return False
            counted = min(free, key=lambda name: (self._places[name], name))
            self._add(Candidate(node, given, counted, tuple(at), region, group=group, kind="record"))
            return True
        record = {"issuer": node, "withdrawn": False, "region": None if region is None else str(region),
                  "at": list(at) or [{"binding": "https", "address": "https://192.0.2.1"}]}
        return self.offered(record, group)

    def offered(self, record: Mapping[str, Any], group: str) -> bool:
        """A node offered its own record with `put`. Returns whether it is in the list now (MSH-025).

        Without this rule the first node of a network never learns of another one, and the
        network ends with it. Call it for each verified `wwap.node` record of this mesh that is
        kept or known already, but not for that of a contact or of this node. `group` is the
        address group from which it came.

        All nodes that offer themselves share the places of one source, and none of them
        counts as an introduction for the state `joined`. When these places are full, the
        address group with the most of them gives one to a group that has fewer.
        """
        node = record["issuer"]
        if record["withdrawn"] or not record["at"] or not record.get("listed", True):
            return False
        if node in self._nodes:
            if self._nodes[node].kind == "near":
                self._nodes[node] = replace(self._nodes[node], kind="record")
            return True
        if sum(item.counted == rules.NO_SOURCE and item.group == group for item in self._nodes.values()) >= 2:
            return False
        mine = [item for item in self._nodes.values() if item.counted == rules.NO_SOURCE]
        if len(mine) >= rules.CANDIDATES_OF_ONE_SOURCE:
            places = Counter(item.group for item in mine)
            most = max(places, key=lambda name: places[name])
            if places[most] <= places[group] + 1:
                return False
            self.remove(next(item.node for item in reversed(mine) if item.group == most))
        if len(self._nodes) >= rules.CANDIDATES:
            return False
        at = tuple({"binding": place["binding"], "address": place["address"]} for place in record["at"])
        self._add(Candidate(node, frozenset(), rules.NO_SOURCE, at, region_or_none(record["region"]), group=group,
                            kind="record"))
        return True

    def _add(self, candidate: Candidate) -> None:
        self._nodes[candidate.node] = candidate
        self._places[candidate.counted] += 1

    def remove(self, node: str) -> Candidate | None:
        """Take a node out, because it was proven or the caller gives it up."""
        candidate = self._nodes.pop(node, None)
        if candidate is not None:
            self._places[candidate.counted] -= 1
            if self._places[candidate.counted] == 0:
                del self._places[candidate.counted]
                self._last_turn.pop(candidate.counted, None)
        return candidate

    def failed(self, node: str) -> bool:
        """An attempt failed. Returns whether the node left the list, which it does after three."""
        candidate = self._nodes.get(node)
        if candidate is None:
            return False
        if candidate.failures + 1 >= rules.ATTEMPTS_FOR_ONE_CANDIDATE:
            self.remove(node)
            return True
        self._nodes[node] = replace(candidate, failures=candidate.failures + 1)
        return False

    def inside(self, region: Region) -> list[Candidate]:
        """Those whose stated region lies in `region`."""
        return [item for item in self._nodes.values() if item.region is not None and region.contains(item.region)]

    def lose(self, node: str, sources: Iterable[str] = ()) -> None:
        """A contact loses its place; a later name keeps its original sources."""
        candidate = self._nodes.get(node)
        if candidate is None and sources:
            candidate = Candidate(node, frozenset(sources), min(sources))
        if candidate is not None:
            self._former[node] = candidate
            self.remove(node)

    def named_at(self, node: str, at: Iterable[str], person: bool) -> list[str]:
        """Addresses of a node in the order in which a person and records supplied them."""
        old = self._addresses.get(node, [])
        self._addresses[node] = list(dict.fromkeys([*at, *old] if person else [*old, *at]))
        return self._addresses[node]

    def turn(self, drawn: Sequence[str], proves: Collection[str] = (), waits: Collection[str] = (),
             no_place: Collection[str] = (), busy: Collection[str] = ()) -> str | None:
        """The candidate whose turn it is, and the list changes that this causes (MSH-028)."""
        for node, candidate in self._nodes.items():
            if candidate.kind == "person" and node not in waits and node not in no_place:
                if node in proves:
                    self.remove(node)
                return node
        while True:
            ready = {kind: [node for node, item in self._nodes.items()
                            if item.kind == kind and node not in waits] for kind in ("record", "near")}
            if not ready["record"] and not ready["near"]:
                return None
            kind = "record" if ready["record"] and (self._last_kind == "near" or not ready["near"]) else "near"
            node = min(ready[kind], key=drawn.index) if kind == "record" else ready[kind][0]
            self._last_kind = kind
            if node in busy and node not in no_place:
                return node
            candidate = self._nodes[node]
            self.remove(node)
            if node not in proves or node in no_place:
                self._former.pop(node, None)
            elif node in proves:
                self._former[node] = candidate
            if node not in no_place:
                return node

    def choose(self, may_try: Callable[[Candidate], bool], region: Region | None = None,
               drawn: Sequence[str] | None = None) -> Candidate | None:
        """The next candidate under MSH-028. A busy one can be put back with `stay`."""
        available = list(self._nodes.values() if region is None else self.inside(region))
        for choice in available:
            if choice.kind == "person" and may_try(choice):
                return choice
        while True:
            available = [item for item in (self._nodes.values() if region is None else self.inside(region))
                         if item.kind in ("record", "near")]
            if not available:
                return None
            records = [item for item in available if item.kind == "record"]
            near = [item for item in available if item.kind == "near"]
            kind = "record" if records and (self._last_kind == "near" or not near) else "near"
            choices = records if kind == "record" else near
            if kind == "record" and drawn is not None:
                order = {node: place for place, node in enumerate(drawn)}
                choices.sort(key=lambda item: order.get(item.node, len(order)))
            choice, self._last_kind = choices[0], kind
            if not may_try(choice):
                self.remove(choice.node)
                continue
            self._tried[choice.node] = choice
            self.remove(choice.node)
            return choice

    def stay(self, node: str) -> None:
        """Restore a candidate whose attempt answered `BUSY`."""
        choice = self._tried.pop(node, None)
        if choice is not None and node not in self._nodes:
            self._add(choice)
