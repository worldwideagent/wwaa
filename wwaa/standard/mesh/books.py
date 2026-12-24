"""Records of a book at a holder, and the comparison of its heads (MSH-044, MSH-065, LDG-020, LDG-024, LDG-047).

What a book itself decides is in WWAP Ledger. Here is only what a holder of its public
records needs. Signatures, and the cosigns that cover a checkpoint, are verified before.
"""
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from itertools import combinations
from typing import Any

from ..encoding import digest, raw_digest
from ..errors import Refused
from ..records import Record
from . import rules
from .bundled import refusal, require
from .tree import EMPTY_ROOT, earlier_root, path_from, tile_bytes


# Which records can be listed under the name of a book

def _people(record: Mapping[str, Any]) -> set[str]:
    return {*record["writers"], *record["members"]}


def _has_consents(record: Mapping[str, Any], previous: Mapping[str, Any],
                  consents: Iterable[Mapping[str, Any]]) -> bool:
    """Every writer and member of the new record, and `quorum` of the present members (LDG-020, point 2)."""
    name = digest(record)
    # The issuer consented by its signature on the record itself (LDG-001).
    agreed = {record["issuer"]} | {item["issuer"] for item in consents if item["book_record"] == name}
    return _people(record) <= agreed and len(agreed & set(previous["members"])) >= int(previous["quorum"])


def _check_term(record: Mapping[str, Any], book: str, listed: Mapping[str, Mapping[str, Any]],
                consents: Iterable[Mapping[str, Any]]) -> None:
    if record["book"] is None:
        require(digest(record) == book, "BINDING_MISMATCH", "This record begins another book")
        return
    require(record["book"] == book, "BINDING_MISMATCH", "This record belongs to another book")
    previous = listed.get(record["previous"])
    require(previous is not None, "EVIDENCE_MISSING", "The record of the term before is not listed here")
    require(int(record["term"]) == int(previous["term"]) + 1, "BINDING_MISMATCH", "The term does not follow")
    require(_has_consents(record, previous, consents), "EVIDENCE_MISSING", "Consents to this record are missing")


def check_book_record(record: Mapping[str, Any], book: str, listed: Iterable[Mapping[str, Any]],
                      consents: Iterable[Mapping[str, Any]] = (),
                      given: Iterable[Mapping[str, Any]] = ()) -> None:
    """Refuse a record that cannot be listed under the name `book` (MSH-044).

    `listed` has the `wwap.book` records that the holder lists for this book, and
    `consents` are the verified `wwap.book-consent` records that came with the record.
    `given` has consents already listed for this book.
    """
    kind, terms = record["type"], {digest(item): item for item in listed}
    if kind == "wwap.book":
        if record["term"] != "0":
            require(len(terms) < rules.BOOK_TERMS, "BUSY", "A holder lists at most 1,024 terms of one book")
        _check_term(record, book, terms, consents)
        return
    if kind == "wwap.book-consent":
        there = terms.get(record["book_record"])
        require(there is not None, "EVIDENCE_MISSING", "The record to which this consents is not listed here")
        allowed = _people(there) | set(terms.get(there["previous"], {}).get("members", ()))
        if there.get("carried"):
            allowed.add(there["carried"]["keeper"])
        signer = record["issuer"]
        pair = signer, record["book_record"]
        require(pair not in {(item["issuer"], item["book_record"]) for item in given},
                "BUSY", "This signer already has a consent to this book record")
    else:
        require(record["book"] == book, "BINDING_MISMATCH", "This record belongs to another book")
        there = next((item for item in terms.values() if item["term"] == record["term"]), None)
        require(there is not None, "EVIDENCE_MISSING", "The record of this term is not listed here")
        # MSH-044 says "a writer or member". LDG-047 is narrower, and both have to hold.
        statement = kind == "wwap.cosign"
        signer, allowed = record["issuer" if statement else "writer"], there["members" if statement else "writers"]
    require(signer in allowed, "NOT_AUTHORIZED", "The book does not name this signer")


def _when(record: Mapping[str, Any]) -> tuple[int, int, int, str]:
    """The order of LDG-047: term, epoch, size and `issued_at`."""
    size = record["start"]["size"] if record["type"] == "wwap.turn" else record["size"]
    return int(record["term"]), int(record["epoch"]), int(size), record["issued_at"]


def newest_of_each(records: Iterable[Record], needed: Collection[str] = ()) -> list[Record]:
    """Which turns, statements and uncovered checkpoints of one book a holder keeps (LDG-047).

    The newest of each signer and kind stays. So do those in `needed`, the names of the turn
    and the statements that prove the covered checkpoints, and two different turns for one
    term and epoch, because they can be the proof of a fault.
    """
    records = list(records)
    newest: dict[tuple[str, ...], Record] = {}
    turns: dict[tuple[str, str], set[str]] = {}
    for record in records:
        signer = record.get("issuer") or record["writer"]
        place = record["type"], signer, record.get("statement", "")
        if place not in newest or _when(record) > _when(newest[place]):
            newest[place] = record
        if record["type"] == "wwap.turn":
            turns.setdefault((record["term"], record["epoch"]), set()).add(digest(record))
    keep = {digest(record) for record in newest.values()} | set(needed)
    keep.update(name for names in turns.values() if len(names) > 1 for name in names)
    return [record for record in records if digest(record) in keep]


def head_wait(last: datetime | None, at: datetime, *, new_term_or_turn: bool = False) -> float:
    """Seconds until the writer may publish its next covered checkpoint (MSH-044)."""
    if last is None or new_term_or_turn:
        return 0.0
    return max(0.0, rules.HEAD_APART - (at - last).total_seconds())


def enough_holders(groups: Iterable[str]) -> bool:
    """Whether a reader asked enough holders for the checkpoints of a book. `groups` are their address groups."""
    return len(set(groups)) >= rules.READ_HEADS_FROM


# Heads, MSH-065

class Relation(Enum):
    """What the tiles show about two checkpoints of one book."""
    CONTINUES = "the longer history continues the shorter one"
    CONTRADICTS = "neither continues the other"
    UNKNOWN = "a tile is missing"


def compare(shorter: Mapping[str, Any], longer: Mapping[str, Any],
            tiles: Mapping[str, bytes]) -> tuple[Relation, str | None]:
    """Compare two checkpoints of a book with the tiles that are there.

    The second value is the name of the first tile that is missing, from the root down.
    """
    old, count = int(shorter["size"]), int(longer["size"])
    if old == count or old == 0:
        same = shorter["root"] == (longer["root"] if old else EMPTY_ROOT)
        return (Relation.CONTINUES if same else Relation.CONTRADICTS), None
    try:
        path, name = path_from(tiles, longer["root"], count, old - 1)
        if path is None:
            return Relation.UNKNOWN, name
        same = earlier_root(old, count, path, longer["root"]) == shorter["root"]
    except Refused:
        return Relation.CONTRADICTS, None
    return (Relation.CONTINUES if same else Relation.CONTRADICTS), None


@dataclass(frozen=True)
class Head:
    """A covered checkpoint at a holder, and the address group from which it came."""
    checkpoint: Record
    name: str
    group: str
    since: datetime | None = None


def _named(tiles: Iterable[bytes]) -> dict[str, bytes]:
    """Tiles by their names. Other objects are left out, because a book could name long ones as its entries."""
    return {raw_digest(tile): tile for tile in tiles if len(tile) <= tile_bytes(rules.TILE_NAMES, 0)}


def _by_size(one: Head, other: Head) -> tuple[Head, Head]:
    return (one, other) if int(one.checkpoint["size"]) <= int(other.checkpoint["size"]) else (other, one)


class Heads:
    """The covered checkpoints of one book that a holder lists (MSH-065)."""

    def __init__(self, heads: Iterable[Head] = (), tiles: Iterable[bytes] = (),
                 proof: tuple[Record, Record] | None = None):
        heads = list(heads)
        self._newest = heads[0] if heads else None
        self._open = heads[1:]
        self._tiles = _named(tiles)
        self._proof = proof
        self._late: list[Record] = []
        self._stopped = proof is not None
        self._term = 0

    @property
    def heads(self) -> tuple[Head, ...]:
        return tuple(([] if self._newest is None else [self._newest]) + self._open)

    @property
    def tiles(self) -> tuple[bytes, ...]:
        return tuple(self._tiles.values())

    @property
    def listed(self) -> tuple[Record, ...]:
        records = [*[head.checkpoint for head in self.heads], *self._late]
        proof = [record for record in self._proof or () if record in records]
        return (*proof, *(record for record in records if record not in proof))

    @property
    def proof(self) -> tuple[Record, Record] | None:
        return self._proof

    def report(self, checkpoint: Record, group: str, tiles: Iterable[bytes] = (),
               at: datetime | None = None) -> str:
        """Take a covered checkpoint, returning `kept` or `known`."""
        self.fetched(tiles)
        self.other()
        if digest(checkpoint) in {digest(record) for record in self.listed}:
            return "known"
        others = [head.group for head in self._open]
        new = Head(checkpoint, digest(checkpoint), group, at)
        if self._newest is None:
            self._newest = new
        else:
            self._open.append(new)
        self._connect()
        if self._stopped or self._newest is new or checkpoint in self._late:
            self._tidy()
            return "kept"
        require(new in self._open, "NOT_CURRENT", "A listed history continues this one")
        if len(self._open) > len(others) and (group in others or len(others) >= rules.UNCONNECTED_OF_ONE_BOOK):
            self._open.remove(new)
            raise refusal("BUSY", "Too many heads of this book are not connected")
        self._tidy()
        return "kept"

    def other(self) -> None:
        """Check another new record of the book after a proven contradiction (LDG-024)."""
        require(not self._stopped, "BOOK_CONFLICT", "This book has a proven fault")

    def begins(self, term: int) -> None:
        """The holder lists the book record of this term, so all earlier terms have ended."""
        self._term = max(self._term, int(term))

    def fetched(self, tiles: Iterable[bytes]) -> None:
        """Take tiles fetched by name and compare the open heads again."""
        self._tiles.update(_named(tiles))
        self._connect()
        self._tidy()

    def hides(self, at: datetime) -> bool:
        """Whether an unconnected checkpoint has waited for tiles for 24 hours."""
        return not self._stopped and any(head.since is not None and at - head.since >= timedelta(days=1)
                                        for head in self._open)

    def missing(self) -> list[str]:
        """Names of tiles to fetch as background work, those near roots first."""
        if self._stopped:
            return []
        names = (compare(shorter.checkpoint, longer.checkpoint, self._tiles)[1]
                 for one, other in combinations(self.heads, 2)
                 for shorter, longer in (_by_size(one, other),))
        return list(dict.fromkeys(name for name in names if name is not None))

    def _connect(self) -> None:
        pairs = () if self._stopped else combinations(self.heads, 2)
        for one, other in pairs:
            shorter, longer = _by_size(one, other)
            relation, _ = compare(shorter.checkpoint, longer.checkpoint, self._tiles)
            if relation is Relation.CONTRADICTS:
                if self._newest is not None:
                    self.begins(self._newest.checkpoint["term"])
                self._proof = self._proof or (one.checkpoint, other.checkpoint)
                late = [head for head in (one, other) if int(head.checkpoint["term"]) < self._term]
                self._late += [head.checkpoint for head in late]
                self._stopped = not late
                self._open = [head for head in self._open if head not in late]
                if self._newest in late:
                    self._newest = max(self._open, key=lambda head: (int(head.checkpoint["term"]),
                                                                      int(head.checkpoint["size"])), default=None)
                    self._open = [head for head in self._open if head is not self._newest]
                return self._connect()
            if relation is Relation.CONTINUES:
                winner = max((one, other), key=lambda head: (int(head.checkpoint["size"]),
                                                             _when(head.checkpoint)))
                if self._newest in (one, other):
                    self._newest = winner
                self._open = [head for head in self._open if head not in (one, other, self._newest)]
                if winner is not self._newest and winner not in self._open:
                    self._open.append(winner)
                return self._connect()

    def _tidy(self) -> None:
        """Keep the newest tiles up to the local bound."""
        kept = list(self._tiles.items())
        self._tiles = dict(kept[-rules.TILES_OF_ONE_BOOK:])


def unconnected(own: Record, since: datetime, shown: Iterable[Record], tiles: Mapping[str, bytes],
                at: datetime) -> bool:
    """Whether the reporter tells its user that a book hides its history (MSH-065)."""
    connected = False
    for other in shown:
        shorter, longer = sorted((own, other), key=lambda record: int(record["size"]))
        relation, _ = compare(shorter, longer, tiles)
        connected |= relation is Relation.CONTINUES
    return not connected and at - since >= timedelta(days=1)

