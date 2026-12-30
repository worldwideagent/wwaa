"""Contacts: proof, places, former contacts and the state of a node (MSH-026, MSH-027, MSH-029, MSH-032)."""
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from itertools import islice
from typing import Any

from . import rules
from .addresses import limit_applies
from .names import Region

# Proof, MSH-026

@dataclass(frozen=True)
class Proof:
    """`contact`: the node is a proven contact. `private`: private records may use this connection."""
    contact: bool
    private: bool


def expected(at: Iterable[Mapping[str, Any]], address: str, local: bool = False) -> tuple[bool, list[str]]:
    """The matching address and TLS pins of a record, including local discovery (MSH-026, MSH-030)."""
    here = [locator for locator in at if locator["binding"] == "https"
            and (local or locator["address"] == address)]
    return local or bool(here), [pin for locator in here for pin in locator["pins"]]


def prove(pins: Collection[str], tls_key: str | None, *, records_verified: bool, address_in_record: bool,
          signed_fresh_nonce: bool, answered: bool) -> Proof:
    """Decide the four points of MSH-026.

    `pins` are those of the locator in the verified node record to which the connection
    went, and `tls_key` is the raw-bytes digest of the public key that TLS showed. A signature
    without a matching pin does not show who is at the other end.
    """
    pinned = bool(pins) and tls_key in pins
    contact = records_verified and address_in_record and answered and (pinned or (not pins and signed_fresh_nonce))
    return Proof(contact, contact and pinned)


# Contacts and their places

@dataclass(frozen=True)
class Contact:
    """A node that passed MSH-026. `since` is the instant of its first proof."""
    node: str
    group: str
    region: Region | None
    since: datetime
    answered: datetime
    sources: frozenset[str] = frozenset()
    pinned: bool = False
    at: tuple[Mapping[str, Any], ...] = ()
    """Its locators as in a card, with the one to which the proven connection went first."""
    failures: tuple[datetime, ...] = ()
    """The instants of the first and the last two failed questions in a row."""
    unanswered: int = 0
    """Their total number, also after the third question (MSH-036)."""

    def live(self, at: datetime) -> bool:
        return at - self.answered < timedelta(seconds=rules.CONTACT_LIVE)


@dataclass(frozen=True)
class FormerContact:
    """A node that lost its place, with its last proven address (MSH-029)."""
    node: str
    address: Mapping[str, Any] | None
    since: datetime
    answered: datetime
    sources: frozenset[str] = frozenset()


def _lost(failures: Sequence[datetime], others: Iterable[datetime]) -> bool:
    return (len(failures) >= rules.FAILURES_TO_LEAVE
            and failures[-1] - failures[0] >= timedelta(seconds=rules.FAILURES_OVER)
            and any(failures[-2] < other < failures[-1] for other in others))


def loses_place(failed: Sequence, another_answers) -> bool:
    """Whether failed questions in a row make a contact go (MSH-032).

    The detailed form has `(instant, reply)` pairs; reply is None for a failure, and an
    answer or error code begins the count again. `another_answers` then has their instants.
    """
    if failed and isinstance(failed[0], tuple):
        failures = []
        others = another_answers
        for at, reply in failed:
            failures = [*failures, at] if reply is None else []
            if _lost(failures, others):
                return True
        return False
    return (another_answers and len(failed) >= rules.FAILURES_TO_LEAVE
            and failed[-1] - failed[0] >= timedelta(seconds=rules.FAILURES_OVER))


def list_of(own: Region | None, region: Region | None) -> int | None:
    """The list in which a contact has its place: -1 for the own region, `i` for `N(i)`, None for no place.

    A node without a region has one list for all, which is -1 here.
    """
    if own is None:
        return -1
    if region is None:
        return -1
    shared = own.shared(region)
    return -1 if shared == min(own.bits, region.bits) else shared


def places_in(own: Region | None, number: int) -> int:
    """How many contacts a list takes (MSH-032)."""
    if own is None:
        return rules.PLACES_WITHOUT_REGION
    return rules.OWN_LIST_PLACES if number == -1 else rules.NEIGHBOUR_LIST_PLACES


class Contacts:
    """All contacts of a node in their lists, and the former ones.

    No other node can take away a place: a contact goes only for one that is known longer,
    or after its own failures.
    """

    def __init__(self, own: Region | None, contacts: Iterable[Contact] = (),
                 former: Iterable[FormerContact] = ()):
        self.own = own
        self._lists: dict[int, dict[str, Contact]] = {}
        self._former: dict[str, FormerContact] = {}
        for item in former:
            self._keep_former(item)
        for contact in sorted(contacts, key=lambda item: item.since):
            number = list_of(own, contact.region)
            if number is not None:
                places = self._lists.setdefault(number, {})
                if len(places) < places_in(own, number):
                    # A new group limit alone cannot displace an existing contact.
                    places[contact.node] = contact
                elif not self.offer(contact)[0]:
                    # Widening a region can combine several lists into one.
                    self._remember(contact)

    def __iter__(self) -> Iterator[Contact]:
        """All contacts, those known longest first. Store them, and try them in this order after a restart (MSH-029)."""
        return iter(sorted((item for part in self._lists.values() for item in part.values()),
                           key=lambda item: item.since))

    def __len__(self) -> int:
        return sum(len(part) for part in self._lists.values())

    def get(self, node: str) -> Contact | None:
        return next((part[node] for part in self._lists.values() if node in part), None)

    @property
    def former(self) -> tuple[FormerContact, ...]:
        return tuple(self._former.values())

    @property
    def limited(self) -> bool:
        """Whether the group limit applies to this node (section 2)."""
        return limit_applies(item.group for part in self._lists.values() for item in part.values())

    def in_list(self, number: int) -> list[Contact]:
        """The contacts of one list: -1 for the own region, `i` for `N(i)`."""
        return list(self._lists.get(number, {}).values())

    def offer(self, contact: Contact) -> tuple[bool, tuple[Contact, ...]]:
        """Give a proven contact a place. Returns whether it has one, and who lost a place for it.

        A former contact that answers again is known since its first proof, and has its old sources.
        """
        earlier = self._former.get(contact.node)
        present = self.get(contact.node)
        for known in (earlier, present):
            if known is not None:
                contact = replace(contact, since=min(contact.since, known.since),
                                  sources=contact.sources | known.sources)
        number = list_of(self.own, contact.region)
        if present is not None:
            if present.group == contact.group and list_of(self.own, present.region) == number:
                self._change(contact)
                return True, ()
            self._take_out(present)
        dropped = None if number is None else self._room(contact, number)
        if dropped is None:
            if present is not None:
                self._remember(contact)
            return False, ()
        for item in dropped:
            self._leave(item)
        self._lists.setdefault(number, {})[contact.node] = contact
        self._former.pop(contact.node, None)
        return True, dropped

    def _room(self, contact: Contact, number: int) -> tuple[Contact, ...] | None:
        """Who has to go for this contact, or None when it gets no place."""
        members = self._lists.get(number, {})
        limited = self.limited
        if limited and sum(item.group == contact.group for item in members.values()) >= rules.GROUP_LIMIT:
            return None
        if len(members) < places_in(self.own, number):
            return ()
        above = []
        if limited:
            seen: Counter[str] = Counter()
            for item in sorted(members.values(), key=lambda item: item.since):
                seen[item.group] += 1
                if seen[item.group] > rules.GROUP_LIMIT:
                    above.append(item)
        nowhere = [item for item in members.values() if item.region is None and contact.region is not None]
        younger = [item for item in members.values() if item.since > contact.since]
        choices = above or nowhere or younger
        return (max(choices, key=lambda item: item.since),) if choices else None

    def _take_out(self, contact: Contact) -> None:
        for number, part in list(self._lists.items()):
            if part.pop(contact.node, None) is not None and not part:
                del self._lists[number]

    def _leave(self, contact: Contact) -> None:
        self._take_out(contact)
        self._remember(contact)

    def _remember(self, contact: Contact) -> None:
        """Keep the newest half and the longest known of the earlier departures (MSH-029)."""
        self._keep_former(FormerContact(contact.node, next(iter(contact.at), None), contact.since,
                                        contact.answered, contact.sources))

    def _keep_former(self, contact: FormerContact) -> None:
        self._former.pop(contact.node, None)
        self._former[contact.node] = contact
        if len(self._former) > rules.FORMER_CONTACTS:
            earlier = islice(self._former.values(), len(self._former) - rules.FORMER_CONTACTS // 2)
            # On a tie the earliest departure goes first.
            shortest = min(earlier, key=lambda item: item.answered - item.since)
            del self._former[shortest.node]

    def answered(self, node: str, at: datetime) -> None:
        """A question to this contact got a well-formed answer."""
        contact = self.get(node)
        if contact is not None:
            self._change(replace(contact, answered=at, failures=(), unanswered=0))

    def failed(self, node: str, at: datetime) -> bool:
        """No well-formed answer came. Returns whether the contact lost its place now."""
        contact = self.get(node)
        if contact is None:
            return False
        failures = (*contact.failures, at)
        failures = failures[:1] + failures[1:][-2:]
        others = (item.answered for item in self if item.node != node)
        self._change(replace(contact, failures=failures, unanswered=contact.unanswered + 1))
        if not _lost(failures, others):
            return False
        self._leave(contact)
        return True

    def _change(self, contact: Contact) -> None:
        for part in self._lists.values():
            if contact.node in part:
                part[contact.node] = contact

    def confirm_clock(self, at: datetime) -> None:
        """Correct local observations ahead of the time confirmed by the operator (MSH-031)."""
        for peer in self:
            self._change(replace(peer, since=min(peer.since, at), answered=min(peer.answered, at),
                                 failures=tuple(min(when, at) for when in peer.failures)))
        for name, former in self._former.items():
            self._former[name] = replace(former, since=min(former.since, at), answered=min(former.answered, at))

    def forget_former(self, at: datetime) -> None:
        """Drop former contacts 400 days after their last answer (MSH-029)."""
        life = timedelta(seconds=rules.FORMER_CONTACT_LIFE)
        self._former = {name: item for name, item in self._former.items() if at - item.answered < life}

    def with_region(self, own: Region | None) -> "Contacts":
        """The same contacts for a node whose own region changed, in new lists."""
        return Contacts(own, self, self._former.values())

    def live(self, at: datetime) -> list[Contact]:
        return [item for item in self if item.live(at)]


# The state of a node, MSH-027

@dataclass(frozen=True)
class NodeState:
    """`off`, `seeking`, `linked` or `joined`, with the reasons why it is not `joined`."""
    state: str
    reasons: tuple[str, ...] = field(default=())


def read_back_from(returned: Mapping[str, datetime], at: datetime) -> int:
    """How many covering nodes returned the own record within 24 hours. `returned` has the last time of each."""
    within = timedelta(seconds=rules.JOINED_READ_BACK_WITHIN)
    return sum(at - last <= within for last in returned.values())


def node_state(on: bool, contacts: Iterable[Contact], own_record: bool, read_back: int, at: datetime,
               confirmed: float = 0) -> NodeState:
    """Show this to the operator. It brings no trust, right or vote.

    `read_back` comes from `read_back_from`. `own_record` says whether the node has a current
    record of its own. `confirmed` is the age of the last operator confirmation for answers
    whose clocks lie ahead (MSH-031).
    """
    if not on:
        return NodeState("off")
    contacts = list(contacts)
    elapsed = lambda item: confirmed if item.answered > at else (at - item.answered).total_seconds()
    live = [item for item in contacts if elapsed(item) < rules.CONTACT_LIVE]
    recent = [item for item in contacts if item.pinned and elapsed(item) < rules.JOINED_READ_BACK_WITHIN]
    pinned = [item for item in live if item.pinned]
    tests = (
        ("FEW_CONTACTS", len(pinned) >= rules.JOINED_CONTACTS),
        ("FEW_NETWORKS", len({item.group for item in recent}) >= rules.JOINED_GROUPS),
        ("SINGLE_SOURCE", len(frozenset().union(*(item.sources for item in recent))) >= rules.JOINED_SOURCES),
        ("NOT_FINDABLE", not own_record or read_back >= rules.JOINED_READ_BACK_FROM),
    )
    reasons = tuple(name for name, passed in tests if not passed)
    return NodeState("seeking" if not live else "linked" if reasons else "joined", reasons)
