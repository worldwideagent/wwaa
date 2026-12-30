"""How a node learns of others, and whom it tries next (MSH-025, MSH-028, MSH-029, MSH-036).

`WAYS` is THE list of the sources of candidates, and `next_candidate` THE place that decides
whom to try. A changed rule for either is a change here or in `wwaa.standard.mesh`.
"""
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from random import Random
from typing import Any

from ..standard.mesh import joining as rule
from ..standard.mesh import rules
from ..standard.mesh.contacts import Contact, FormerContact

__all__ = ["OFFERED", "INTRODUCED", "NAMED", "WAYS", "Choice", "Introduction", "Patience", "learn_of",
           "next_candidate"]

INTRODUCED, NAMED, OFFERED = "introduced", "named", "offered"


# The sources of candidates, MSH-025

def _introduced(known: rule.Candidates, *, node: str, source: str, at: Sequence[Mapping[str, Any]]) -> list[str]:
    """A person gave a card, a pack or an address. `source` is the name of this introduction."""
    return [node] if known.introduced(node, source, at, pack=source.startswith("pack ")) else []


def _named(known: rule.Candidates, *, sources: frozenset[str], near: Sequence[Mapping[str, Any]]) -> list[str]:
    """A contact named these nodes in `near`. They have the sources of the contact."""
    return known.named(sources, near)


def _offered(known: rule.Candidates, *, record: Mapping[str, Any], group: str) -> list[str]:
    """A node offered its own record with `put`. It has no source."""
    return [record["issuer"]] if known.offered(record, group) else []


WAYS: dict[str, Callable[..., list[str]]] = {INTRODUCED: _introduced, NAMED: _named, OFFERED: _offered}
"""Every way in which a node gets into the list of candidates. Without an entry, that way leads nowhere."""


def learn_of(way: str, known: rule.Candidates, **what: Any) -> list[str]:
    """Take over nodes that became known in this way. Returns the names of those that are in the list now."""
    take = WAYS.get(way)
    return take(known, **what) if take is not None else []


# Waiting after a failure, MSH-028

@dataclass(frozen=True)
class _Pause:
    times: int
    until: datetime
    busy: bool


class Patience:
    """When a node may be asked again after it failed or was busy (MSH-028, "retry of one contact")."""

    MOST = 16_384

    def __init__(self, draw: Random):
        self._draw = draw
        self._pauses: dict[str, _Pause] = {}

    def waits(self, node: str, at: datetime, *, busy_only: bool = False) -> bool:
        pause = self._pauses.get(node)
        return pause is not None and at < pause.until and (not busy_only or pause.busy)

    def _pause(self, node: str, at: datetime, wait: Callable[[int, float], float], *,
               busy: bool = False) -> None:
        earlier = self._pauses.pop(node, None)
        times = earlier.times + 1 if earlier else 1
        self._pauses[node] = _Pause(times, at + timedelta(seconds=wait(times, self._draw.random())), busy)
        while len(self._pauses) > self.MOST:
            del self._pauses[next(iter(self._pauses))]

    def failed(self, node: str, at: datetime) -> None:
        self._pause(node, at, rule.retry_wait)

    def busy(self, node: str, at: datetime, retry_after: int | None) -> None:
        """The node answered `BUSY`. That is an answer and no failure."""
        self._pause(node, at, lambda times, draw: rule.busy_wait(times, draw, retry_after), busy=True)

    def answered(self, node: str) -> None:
        self._pauses.pop(node, None)


# Addresses from a person, MSH-028

@dataclass(frozen=True)
class Introduction:
    """A node that a person introduced with a card, a pack or an address."""
    node: str
    at: tuple[Mapping[str, Any], ...]
    source: str
    accepted: datetime

    @property
    def stays(self) -> bool:
        """Whether the node stays a candidate until it is proven (MSH-028). A pack can name very many, so those do not."""
        return not self.source.startswith("pack ")

    def fresh(self, at: datetime) -> bool:
        """For 24 hours such an address is tried like that of a contact, and not like one that a record named."""
        return at - self.accepted < timedelta(seconds=rules.PERSON_ADDRESS_FOR)


# The next attempt

@dataclass(frozen=True)
class Choice:
    """Whom to try now: `node` at one of its addresses `at`. `former` says that it was a contact before."""
    node: str
    at: tuple[Mapping[str, Any], ...]
    sources: frozenset[str]
    former: bool = False
    candidate: rule.Candidate | None = None


def next_candidate(known: rule.Candidates, former: Sequence[FormerContact], draw: Random,
                   may_try: Callable[[str, Sequence[Mapping[str, Any]]], bool], *,
                   silent: Iterable[Contact] = (), former_first: bool = False,
                   waits: Collection[str] = ()) -> Choice | None:
    """The next candidate that MSH-028 allows, or a former contact when there is none (MSH-036).

    `may_try` says whether a node with these addresses may be tried now. `silent` has contacts
    that did not answer lately and may be asked again. After a start they come first (MSH-029).
    With `former_first` it is the turn of a former contact, however often that failed before.
    """
    def again() -> Choice | None:
        there = [item for item in former if item.address is not None]
        if not there:
            return None
        item = draw.choice(there)
        return Choice(item.node, (item.address,), item.sources, True)

    if former_first and (choice := again()) is not None:
        return choice
    for contact in silent:
        return Choice(contact.node, contact.at, contact.sources)
    drawn = [item.node for item in known]
    draw.shuffle(drawn)
    chosen = known.choose(lambda item: may_try(item.node, item.at), drawn=drawn, waits=waits)
    if chosen is not None:
        return Choice(chosen.node, chosen.at, chosen.sources, candidate=chosen)
    return None if former_first else again()
