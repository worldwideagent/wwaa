"""What a holder keeps, for how long, and what it returns (mesh.md 4 to 6, 8.3).

`Holder` decides about records. It reads no file and no clock and checks no signature. The
caller gives the time and a function that verifies.
"""
from bisect import bisect_left, insort
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hashlib import shake_256
from heapq import merge
from itertools import islice
from typing import Any

from ..encoding import canonical, digest, format_time, parse_time
from ..errors import Refused
from ..records import Record, check_period, label
from . import rules
from .bundled import require
from .choices import Choices, Subject
from .finding import asks_for, item_of, next_of, start_of
from .forms import check
from .names import BOOK_RECORDS, Region, key_of, keys_of
from .slots import Mark, Place, Slot, mark_for, places_kept, slot_of

LISTED = frozenset({
    "wwap.identity", "wwap.delegation", "wwap.revocation", "wwap.node", "wwap.listing", "wwap.feed", "wwap.notice",
    "wwap.sealing-key", "wwap.held", "wwap.witness", *BOOK_RECORDS})
"""The record types that anybody can ask a holder for (MSH-002). Every other one is private (MSH-016)."""
# A region with fewer than one key in this many is read by its keys, and a wider one in the order of arrival.
_MANY_PARTS = 16
_NEVER_DROPPED = frozenset({"wwap.identity", "wwap.revocation", *BOOK_RECORDS})


# Results

@dataclass(frozen=True)
class Result:
    """The result for one object of a `put` (MSH-021)."""
    name: str
    status: str
    code: str | None = None
    known: str | None = None

    def members(self) -> dict[str, str | None]:
        return {"name": self.name, "status": self.status, "code": self.code, "known": self.known}


@dataclass(frozen=True)
class Kept:
    """One record at a holder. `signers` are the delegations that signed it, or nothing for an identity key."""
    name: str
    record: Record
    position: int
    signers: frozenset[str]
    size: int


@dataclass
class _Shelf:
    """What is held for one slot: one record, or two that contradict each other."""
    slot: Slot
    issuer: str
    place: Place
    records: list[Kept] = field(default_factory=list)
    listed: set[str] = field(default_factory=set)
    offered: datetime | None = None
    held: int = 0
    """The position of the first record of this slot. Those held longest have the lowest."""


@dataclass(frozen=True)
class Page:
    """The part of an answer that comes from the store. `more` says whether more exists now."""
    items: list[Record]
    records: list[Record]
    following: str
    more: bool
    left_out: Record | None = None


def _issuer(record: Mapping[str, Any], name: str) -> str:
    return record.get("issuer") or record.get("identity") or record.get("writer") or name


def _size(shelf: _Shelf) -> int:
    return sum(kept.size for kept in shelf.records)


class Holder:
    """The public records that one node keeps.

    `secret` makes the random choice of places that nobody else can predict. `order` names
    the order of the records. Take a new name when the positions were lost. `most` limits the slots and
    marks, and `most_bytes` the records.
    """

    def __init__(self, *, secret: bytes, order: str, mesh: str = rules.PUBLIC_MESH,
                 most: int = rules.SLOTS_REMEMBERED, most_bytes: int | None = None,
                 places: int = rules.PLACES_FOR_ONE_KEY):
        if len(secret) < 16:
            raise ValueError("The secret of a holder has 16 bytes or more")
        self.mesh, self.order = mesh, order
        self.marks: dict[Slot, Mark] = {}
        self.bytes = 0
        self._secret, self._most, self._most_bytes, self._places = secret, most, most_bytes, places
        self._shelves: dict[Slot, _Shelf] = {}
        self._names: dict[str, Slot] = {}
        self._next = 0
        self._order: dict[str, list[int]] = {}                         # positions of each type, ascending
        self._at: dict[int, tuple[_Shelf, Kept]] = {}
        self._under: dict[str, dict[str, dict[Slot, None]]] = {}       # slots by key and type, held longest first
        self._keys: list[int] = []                                     # keys in use, ascending
        self._lost: dict[tuple[str, str], dict[str, datetime]] = {}    # by identity and delegation: revocations
        self._delegations: dict[tuple[str, str], tuple[datetime, int]] = {}
        self._identities: dict[str, int] = {}
        self._nonces: dict[tuple[str, str], datetime] = {}
        self._changed: dict[str, None] = {}                            # names whose rows changed since `rows`
        self._changed_marks: dict[Slot, None] = {}
        self._gives_way: Callable[[Record, Iterable[str]], bool] = lambda record, keys: False
        self._guests: dict[Slot, None] = {}                            # records that go first, the oldest first
        self.guest_bytes = 0
        self.choices = Choices(self._subjects, self._remove_one)

    def _subjects(self) -> Iterable[Subject]:
        for shelf, kept in self._at.values():
            yield Subject.of(kept.name, kept.record, slot_of(kept.record), shelf.listed)

    def _remove_one(self, name: str) -> None:
        """An object decision does not discard another name in a disputed slot."""
        shelf = self._shelves[self._names[name]]
        if len(shelf.records) == 1:
            self.remove(name)
        else:
            self._no_guest(shelf)
            self._erase(shelf, next(row for row in shelf.records if row.name == name))
            self._sort(shelf)

    def __len__(self) -> int:
        return len(self._shelves)

    # Room, MSH-037 and MSH-038

    def set_guests(self, gives_way: Callable[[Record, Iterable[str]], bool]) -> None:
        """`gives_way` says of a record and its keys whether it goes when others need the room.

        These are records of others without a key in the own region. Call it again when the region changes.
        """
        self._gives_way, self._guests, self.guest_bytes = gives_way, {}, 0
        for shelf in sorted(self._shelves.values(), key=lambda shelf: shelf.held):
            self._sort(shelf)

    def _sort(self, shelf: _Shelf) -> None:
        if shelf.records and all(self._gives_way(kept.record, shelf.listed) for kept in shelf.records):
            self._guests[shelf.slot] = None
            self.guest_bytes += _size(shelf)

    def _no_guest(self, shelf: _Shelf) -> None:
        """Call it before the records of the shelf change."""
        if shelf.slot in self._guests:
            del self._guests[shelf.slot]
            self.guest_bytes -= _size(shelf)

    def region_bytes(self, region: Region) -> int:
        """The bytes of the records with a key in this region. Only these count for the limit of the operator."""
        return sum(_size(shelf) for shelf in self._shelves.values()
                   if any(region.contains(Region.of(key)) for key in shelf.listed))

    def _drop_guests(self, over: float, but: Slot | None = None) -> None:
        """Let the records that go first leave, until `over` bytes are free. That of the slot `but` stays."""
        for slot in list(self._guests):
            if over <= 0:
                return
            if slot == but:
                continue
            shelf = self._shelves[slot]
            over -= _size(shelf)
            for text in list(shelf.listed):
                self._leave(shelf, slot[0], text)

    # Taking records

    def offer(self, record: Record, at: datetime, verify: Callable[[Record], Iterable[str]], *,
              book: str | None = None, groups: Iterable[str] = (), known: bool = True,
              beside: Callable[[], int] = lambda: 0, evidence: bool = False) -> Result:
        """Decide about one offered record in the order of MSH-023.

        `verify` comes last. It raises `Refused` with `EVIDENCE_MISSING` or
        `SIGNATURE_INVALID`, and returns the names of the delegations on which the right to
        sign rests, or nothing when it is an identity key. Count the
        questions and signature checks of each address before you call this. `groups` and
        `known` are those of `Place`. `book` is the name of the book of a record that does
        not contain it. For records of a book, ask `books.check_book_record` first.

        `beside` is asked after `verify`, and gives the bytes of the evidence that this node will
        keep with the record and does not hold yet. `evidence` is true when the record itself
        is that evidence. It may use the last part of the store.
        """
        name = digest(record)
        try:
            return self._offer(name, record, at, verify, book, tuple(sorted(set(groups))), known, beside, evidence)
        except Refused as refusal:
            return Result(name, "refused", refusal.code)

    def _offer(self, name: str, record: Record, at: datetime, verify: Callable[[Record], Iterable[str]],
               book: str | None, groups: tuple[str, ...], known: bool, beside: Callable[[], int],
               evidence: bool) -> Result:
        kind = label(record)[0]
        require(kind in LISTED, "NOT_WANTED", f"Records of the type {kind[:80]} are never listed")
        require(record.get("listed", True) and record.get("state") != "delivered", "NOT_WANTED",
                "This record is not for listing")
        check(record, kind)
        check_period(_dated(record), at)
        self.choices.advance(at)
        slot = slot_of(record)
        subject = Subject.of(name, record, slot)
        if self.choices.refusal(subject, at):
            # Do not tell the sender which check failed. Only verified records
            # can advance the mark or contribute to the count.
            try:
                self._check_signers(record, at, verify)
                self._refused(subject, record, book, at)
            except Refused:
                pass
            return Result(name, "refused", "NOT_WANTED")
        shelf = self._shelves.get(self._names.get(name, ()))
        if shelf is not None and (len(shelf.records) > 1 or self._shown(shelf, shelf.records[0], at)):
            self._offered_again(shelf, at)
            return Result(name, "known")
        mark = None if slot is None else self.marks.get(slot)
        if mark is not None and at < mark.until:
            older = int(record["revision"]) < mark.revision
            second = int(record["revision"]) == mark.revision and name != mark.name
            if second:
                self._contradicts(slot, name, record, at, verify)
            if older or second:
                return Result(name, "refused", "NOT_CURRENT", mark.name)
        self._room(record, slot, book, 0, evidence)
        signers = self._check_signers(record, at, verify)
        # Only now: nothing leaves for a record that does not verify. And again, because the evidence needs
        # room too, and because the evidence of a change of keys has taken the records of the old ones away.
        self._drop_guests(self._room(record, slot, book, beside(), evidence), slot)
        self._keep(slot or (kind, name), name, record, at, signers, book, groups, known)
        self.choices.supersede(slot)
        if slot is not None and not (mark is not None and mark.name == name and at < mark.until):
            self.marks[slot] = mark_for(record, name, at)
            self._changed_marks[slot] = None
        return Result(name, "kept")

    def _check_signers(self, record: Record, at: datetime,
                       verify: Callable[[Record], Iterable[str]]) -> frozenset[str]:
        signers = frozenset(verify(record))
        for signer in signers:
            ended = self._lost.get((record.get("issuer"), signer), {})
            require(not ended or at < min(ended.values()), "NOT_AUTHORIZED", "The delegation has ended")
        return signers

    def _refused(self, item: Subject, record: Record, book: str | None, at: datetime) -> None:
        keys = tuple(key_of(*key) for key in keys_of(record, book))
        if item.slot:
            mark = self.marks.get(item.slot)
            if mark and at < mark.until and int(record["revision"]) < mark.revision:
                return
            if not mark or at >= mark.until or int(record["revision"]) > mark.revision:
                if not mark and len(self.marks) >= self._most:
                    return
                self.choices.supersede(item.slot)
                shelf = self._shelves.get(item.slot)
                if shelf:
                    self.remove(shelf.records[0].name)
                self.marks[item.slot] = mark_for(record, item.name, at)
                self._changed_marks[item.slot] = None
        self.choices.remember(replace(item, keys=keys))

    def _offered_again(self, shelf: _Shelf, at: datetime) -> None:
        # The day is enough for a rule about 90 days, and an offer that changes nothing need not be stored.
        if shelf.offered is None or at - shelf.offered >= timedelta(days=1):
            self._changed.update(dict.fromkeys(kept.name for kept in shelf.records))
            shelf.offered = at

    def _contradicts(self, slot: Slot, name: str, record: Record, at: datetime,
                     verify: Callable[[Record], Iterable[str]]) -> None:
        """Keep a second record with the same revision beside the first. A third adds nothing."""
        shelf = self._shelves.get(slot)
        if shelf is not None and len(shelf.records) == 1:
            signers = frozenset(verify(record))
            if not shelf.records:  # Its evidence says that the keys of the first one have ended.
                return
            self._no_guest(shelf)
            self._add(shelf, name, record, signers)
            self._sort(shelf)
            shelf.offered = at

    def _room(self, record: Record, slot: Slot | None, book: str | None, beside: int, evidence: bool) -> float:
        """Refuse what does not fit any more. Revocations and withdrawals have a part of their own (MSH-023).

        So has the evidence of a record that is kept. Returns how many bytes have to become free, by records
        that go first.
        """
        first = evidence or record["type"] == "wwap.revocation" or bool(record.get("withdrawn"))
        part = 1 if first else 1 - 1 / rules.RESERVE
        require(slot in self._shelves or max(len(self.marks), len(self._shelves)) < self._most * part, "BUSY",
                "The store of this node is full")
        guest = self._gives_way(record, [key_of(*key) for key in keys_of(record, book)])
        return self._over(len(canonical(record)) + beside, slot, guest, part)

    def _over(self, size: int, slot: Slot | None, guest: bool, part: float = 1) -> float:
        """How many bytes are missing for a record of this size, or `BUSY` when they cannot become free.

        A newer revision is never refused for this, and others make room only for what it is longer. Otherwise
        the node would go on showing the earlier one, also after a withdrawal. A new record that goes first
        itself pushes out no other.
        """
        if self._most_bytes is None:
            return 0
        before = self._shelves.get(slot)
        if before is not None:
            more = size - _size(before)
            return min(more, self.bytes + more - self._most_bytes * part)
        over = self.bytes + size - self._most_bytes * part
        require(over <= (0 if guest else self.guest_bytes), "BUSY", "The store of this node is full")
        return over

    def _keep(self, slot: Slot, name: str, record: Record, at: datetime, signers: frozenset[str],
              book: str | None, groups: tuple[str, ...], known: bool) -> None:
        kind, issuer = record["type"], _issuer(record, name)
        drawn = self._draw(slot)
        old = self._shelves.get(slot)
        shelf = _Shelf(slot, issuer, Place(slot, issuer, drawn, groups, known), offered=at, held=self._next)
        kept = {}
        for key in keys_of(record, book):
            text = key_of(*key)
            there = self._under.get(text, {}).get(kind, {})
            offered = [shelf.place if other == slot else self._shelves[other].place for other in there]
            if slot not in there:
                offered.append(shelf.place)
            if self._limited(kind, key[0], len(offered)):
                if kind == "wwap.notice" and key[0] == "object":
                    subject = self.get(record["subject"], at)
                    if subject:
                        author = _issuer(subject, record["subject"])
                        offered = [replace(place, by_the_issuer=place.issuer == author) for place in offered]
                offered = places_kept(offered, topic=key[0] == "topic", own_key=key[0] == "id", places=self._places)
            kept[text] = {place.slot for place in offered}
        require(any(slot in slots for slots in kept.values()), "BUSY", "No place is free for this record")
        if old is not None:
            self._clear(old)
            for text in old.listed - {text for text, slots in kept.items() if slot in slots}:
                self._unlist(old, kind, text)
            shelf.listed, shelf.held = old.listed, old.held
        self._shelves[slot] = shelf
        # Which of its keys have a place decides whether it goes first.
        for text, slots in kept.items():
            if slot in slots:
                self._list(shelf, kind, text)
                for other in [other for other in self._under[text][kind] if other not in slots]:
                    self._leave(self._shelves[other], kind, text)
        self._add(shelf, name, record, signers)
        self._sort(shelf)

    def _draw(self, slot: Slot) -> int:
        return int.from_bytes(shake_256(self._secret + canonical(list(slot))).digest(16), "big")

    def _limited(self, kind: str, kind_of_key: str, count: int) -> bool:
        """Whether a limit of MSH-039 can matter here. Records of books have the rules of MSH-044 instead."""
        few = self._places if kind_of_key == "id" else min(rules.PLACES_FOR_ONE_ISSUER, rules.PLACES_FOR_ONE_GROUP)
        return kind not in BOOK_RECORDS and count > min(few, self._places)

    # The indexes

    def _add(self, shelf: _Shelf, name: str, record: Record, signers: frozenset[str]) -> None:
        self._put(shelf, Kept(name, record, self._next, signers, len(canonical(record))))
        self._next += 1
        self._note_revocation(record)
        if record["type"] == "wwap.delegation":
            self._delegations[record["identity"], record["delegation_id"]] = (
                parse_time(record["expires_at"]), int(record["identity_sequence"]))
        if record["type"] == "wwap.identity":
            identity = record["identity"] or digest(record)
            self._identities[identity] = max(self._identities.get(identity, -1), int(record["sequence"]))

    def _put(self, shelf: _Shelf, kept: Kept) -> None:
        name, record = kept.name, kept.record
        shelf.records.append(kept)
        self._names[name] = shelf.slot
        self._at[kept.position] = shelf, kept
        insort(self._order.setdefault(record["type"], []), kept.position)
        self.bytes += kept.size
        self._changed[name] = None

    def _note_revocation(self, record: Record) -> None:
        if record["type"] == "wwap.revocation":
            for delegation in record["delegation_ids"]:
                begins = parse_time(record["effective_at"])
                self._lost.setdefault((record["identity"], delegation), {})[digest(record)] = begins

    def _clear(self, shelf: _Shelf) -> None:
        self._no_guest(shelf)
        for kept in list(shelf.records):
            self._erase(shelf, kept)

    def _erase(self, shelf: _Shelf, kept: Kept) -> None:
        shelf.records.remove(kept)
        del self._names[kept.name], self._at[kept.position]
        self._changed[kept.name] = None
        self.bytes -= kept.size
        positions = self._order[kept.record["type"]]
        del positions[bisect_left(positions, kept.position)]

    def _list(self, shelf: _Shelf, kind: str, text: str) -> None:
        if text not in self._under:
            insort(self._keys, int(text, 16))
        self._under.setdefault(text, {}).setdefault(kind, {}).setdefault(shelf.slot)
        shelf.listed.add(text)

    def _unlist(self, shelf: _Shelf, kind: str, text: str) -> None:
        shelf.listed.discard(text)
        types = self._under[text]
        del types[kind][shelf.slot]
        if not types[kind]:
            del types[kind]
        if not types:
            del self._under[text]
            del self._keys[bisect_left(self._keys, int(text, 16))]

    def _leave(self, shelf: _Shelf, kind: str, text: str) -> None:
        self._unlist(shelf, kind, text)
        if not shelf.listed:
            self._clear(shelf)
            del self._shelves[shelf.slot]

    def nodes_verified(self, name: str, groups: Iterable[str]) -> None:
        """The nodes of a listing were verified after it came. It no longer gives way first."""
        shelf = self._shelves.get(self._names.get(name, ()))
        if shelf is not None:
            shelf.place = replace(shelf.place, groups=tuple(sorted(set(groups))), known=True)
            self._changed.update(dict.fromkeys(kept.name for kept in shelf.records))

    def remove(self, name: str) -> None:
        """Drop a record. That is no withdrawal, and the mark stays (MSH-039)."""
        shelf = self._shelves.get(self._names.get(name, ()))
        if shelf is not None:
            for text in list(shelf.listed):
                self._leave(shelf, shelf.slot[0], text)

    def drop_old(self, at: datetime) -> None:
        """Forget what has expired, marks whose time is over, and undated records that nobody offers any more."""
        self._forget_questions(at)
        over = [slot for slot, mark in self.marks.items() if at >= mark.until]
        for slot in over:
            del self.marks[slot]
            self._changed_marks[slot] = None
        unasked = timedelta(seconds=rules.UNDATED_RECORD_LIFE)
        for shelf in list(self._shelves.values()):
            ends = [kept.record.get("expires_at") for kept in shelf.records]
            if None in ends:
                over = shelf.slot[0] not in _NEVER_DROPPED and at - shelf.offered >= unasked
            else:
                over = all(at >= parse_time(end) for end in ends)
            if over:
                self.remove(shelf.records[0].name)

    def check_again(self, identity: str, still: Callable[[Record], bool]) -> list[str]:
        """Drop the records of an identity whose signer lost the right to them, after its keys changed (MSH-007).

        `still` says whether a record may stay, as `signing.rights` does. Returns the names of the others. The
        effect of a revocation needs no call.
        """
        lost = []
        for shelf in [shelf for shelf in self._shelves.values() if shelf.issuer == identity]:
            ended = [kept.name for kept in shelf.records if not still(kept.record)]
            if ended:
                lost += ended
                self.remove(ended[0])
        return lost

    # Across restarts

    def __contains__(self, name: str) -> bool:
        """Whether a record with this name is held, also when it is not shown now."""
        return name in self._names

    def lists(self, key: str) -> bool:
        """Whether something is held under this key."""
        return key in self._under

    @property
    def counts(self) -> dict[str, int]:
        """How many records of each type are held."""
        return {kind: len(positions) for kind, positions in sorted(self._order.items()) if positions}

    @property
    def following(self) -> int:
        """The position of the next record. Store it with the rows."""
        return self._next

    def rows(self) -> tuple[dict[str, Record | None], dict[Slot, Record | None]]:
        """What to store: the records and the marks that changed since the last call. None for one that is gone."""
        records: dict[str, Record | None] = {}
        for name in self._changed:
            shelf = self._shelves.get(self._names.get(name, ()))
            records[name] = None if shelf is None else next(
                {"record": kept.record, "position": kept.position, "signers": sorted(kept.signers),
                 "slot": list(shelf.slot), "issuer": shelf.issuer, "groups": list(shelf.place.groups),
                 "known": shelf.place.known, "listed": sorted(shelf.listed), "held": shelf.held,
                 "offered": format_time(shelf.offered)}
                for kept in shelf.records if kept.name == name)
        marks = {slot: None if (mark := self.marks.get(slot)) is None else
                 {"revision": mark.revision, "name": mark.name, "until": format_time(mark.until)}
                 for slot in self._changed_marks}
        self._changed, self._changed_marks = {}, {}
        return records, marks

    def restore(self, rows: Iterable[Record], marks: Mapping[Slot, Record], following: int) -> None:
        """Take back into an empty holder what `rows` gave. Nothing is verified again.

        With the same `order` and `secret`, others go on where they were, and every place stays.
        """
        for row in sorted(rows, key=lambda row: (row["held"], row["position"])):
            slot, record = tuple(row["slot"]), row["record"]
            shelf = self._shelves.get(slot)
            if shelf is None:
                drawn = self._draw(slot)
                shelf = self._shelves[slot] = _Shelf(
                    slot, row["issuer"], Place(slot, row["issuer"], drawn, tuple(row["groups"]), row["known"]),
                    offered=parse_time(row["offered"]), held=row["held"])
                for text in row["listed"]:
                    self._list(shelf, record["type"], text)
            self._put(shelf, Kept(digest(record), record, row["position"], frozenset(row["signers"]),
                                  len(canonical(record))))
            self._note_revocation(record)
            if record["type"] == "wwap.delegation":
                self._delegations[record["identity"], record["delegation_id"]] = (
                    parse_time(record["expires_at"]), int(record["identity_sequence"]))
            if record["type"] == "wwap.identity":
                identity = record["identity"] or digest(record)
                self._identities[identity] = max(self._identities.get(identity, -1), int(record["sequence"]))
        self.marks = {slot: Mark(mark["revision"], mark["name"], parse_time(mark["until"]))
                      for slot, mark in marks.items()}
        self._next = max(following, *(position + 1 for position in self._at), 0)
        self._changed, self._changed_marks = {}, {}

    # Answering

    def _shown(self, shelf: _Shelf, kept: Kept, at: datetime) -> bool:
        ends = kept.record.get("expires_at")
        if ends is not None and at >= parse_time(ends):
            return False
        revoked = [self._lost.get((shelf.issuer, signer)) for signer in kept.signers]
        if revoked and not any(begins is None or at < min(begins.values()) for begins in revoked):
            return False
        record = kept.record
        if record["type"] == "wwap.delegation":
            return int(record["identity_sequence"]) >= self._identities.get(record["identity"], -1)
        if slot_of(record) is not None:
            for signer in kept.signers:
                grant = self._delegations.get((shelf.issuer, signer))
                if grant is not None:
                    ends, sequence = grant
                    if at >= ends or sequence < self._identities.get(shelf.issuer, -1):
                        return False
        return True

    def get(self, name: str, at: datetime) -> Record | None:
        """The record with this name, unless it is outside its period or its signer lost the right to it."""
        self.choices.advance(at)
        shelf = self._shelves.get(self._names.get(name, ()))
        for kept in shelf.records if shelf is not None else ():
            if kept.name == name and self._shown(shelf, kept, at):
                return kept.record
        return None

    def get_error(self, name: str, at: datetime) -> str | None:
        """The public error for a missing or refused name, or None if available."""
        return None if self.get(name, at) else self.choices.get_error(name, at)

    def under(self, key: str, types: Sequence[str], at: datetime) -> list[Record]:
        """Everything that is held under one key and may be shown, for a lookup by this node itself."""
        self.choices.advance(at)
        there = (self._at[position] for position in self._positions(Region.of(key), types, 0))
        return [kept.record for shelf, kept in there if key in shelf.listed and self._shown(shelf, kept, at)]

    def _positions(self, region: Region, types: Sequence[str], start: int) -> Iterable[int]:
        """Positions from `start` on, ascending. Those outside the region can be among them."""
        spare = rules.MAX_BITS - region.bits
        first = bisect_left(self._keys, region.lead << spare)
        end = bisect_left(self._keys, (region.lead + 1) << spare)
        if (end - first) * _MANY_PARTS < len(self._keys):
            chosen = set()
            for key in self._keys[first:end]:
                for kind, slots in self._under[f"{key:0{2 * rules.KEY_BYTES}x}"].items():
                    if not types or kind in types:
                        chosen.update(kept.position for slot in slots for kept in self._shelves[slot].records)
            return sorted(position for position in chosen if position >= start)
        lists = [self._order[kind] for kind in (types or self._order) if kind in self._order]
        return merge(*(islice(positions, bisect_left(positions, start), None) for positions in lists))

    def find(self, question: Record, at: datetime,
             evidence: Callable[[Record], Mapping[str, int]] = lambda record: {}) -> Page:
        """Answer a checked question from what is held, in the order of arrival (MSH-018, MSH-019, MSH-022).

        `evidence` gives the names and the canonical bytes of the evidence that a record
        needs. Each counts once. `items` can also have records outside the region for which
        this node answers.
        """
        self.check_find(question, at)
        return self.page(question, at, evidence)

    def _forget_questions(self, at: datetime) -> None:
        if self._nonces:
            self._nonces = {pair: end for pair, end in self._nonces.items() if end >= at}

    def questions(self) -> list[list[str]]:
        """Keep only the caller, nonce and last valid second, never the key the caller requested."""
        return [[who, nonce, format_time(end)] for (who, nonce), end in self._nonces.items()]

    def restore_questions(self, rows: Iterable[Sequence[str]]) -> None:
        self._nonces = {(who, nonce): parse_time(end) for who, nonce, end in rows}

    def check_find(self, question: Record, at: datetime, *, delete: bool = True) -> None:
        """Check the mesh and freshness once, whichever store answers this question."""
        require(question["mesh"] == self.mesh, "NOT_WANTED", "This node belongs to another mesh")
        if question["issuer"] is not None:
            if delete:
                self._forget_questions(at)
            issued = parse_time(question["issued_at"])
            nonce = question["issuer"], question["nonce"]
            require(abs((at - issued).total_seconds()) <= rules.CLOCK_JUMP and nonce not in self._nonces,
                    "NOT_CURRENT", "The time or nonce of a signed question is not fresh")
            self._nonces[nonce] = issued + timedelta(seconds=rules.CLOCK_JUMP)

    def page(self, question: Record, at: datetime,
             evidence: Callable[[Record], Mapping[str, int]] = lambda record: {}) -> Page:
        """Read a page of a question already accepted by find, including after waiting."""
        self.choices.advance(at)
        start = start_of(question, self.order)
        if question["region"] is None:
            return Page([], [], next_of(self.order, start, question), False)
        region, chosen, more = Region.parse(question["region"]), [], False
        for position in self._positions(region, question["types"], start):
            shelf, kept = self._at[position]
            if (asks_for(question, kept.record) and self._shown(shelf, kept, at)
                    and any(region.contains(Region.of(text)) for text in shelf.listed)):
                if len(chosen) == question["limit"]:
                    more = True
                    break
                chosen.append(kept)
        after = chosen[-1].position + 1 if more else max(start, self._next)
        return Page([item_of(kept.record) for kept in chosen], _that_fit(chosen, question["bytes"], evidence),
                    next_of(self.order, after, question), more,
                    self.choices.left_out(region, question["types"], at))


def _dated(record: Record) -> Record:
    """The period in which a holder takes a record. A delegation or revocation can come before it begins."""
    begins = record.get("issued_at") or _BEGINNING
    return {"issued_at": begins, "expires_at": record.get("expires_at")}


_BEGINNING = "1970-01-01T00:00:00Z"


def _that_fit(chosen: Iterable[Kept], room: int, evidence: Callable[[Record], Mapping[str, int]]) -> list[Record]:
    """The records from the first on that fit with their evidence. The first that does not ends it."""
    counted: set[str] = set()
    result = []
    for kept in chosen:
        new = {name: size for name, size in evidence(kept.record).items() if name not in counted}
        room -= kept.size + sum(new.values())
        if room < 0:
            break
        counted.update(new)
        result.append(kept.record)
    return result
