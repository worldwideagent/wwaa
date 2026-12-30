"""Local choices about what to keep (MSH-066 to MSH-070).

A subject describes an object without its contents. The only information returned
to a reader is an error or an optional count with the names of public lists.
"""
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from datetime import datetime

from ..encoding import format_time, parse_time
from ..records import Record
from . import rules
from .bundled import form, require
from .forms import check, read_list
from .names import Region
from .slots import Slot

Scope = tuple[str, ...]
ListName = tuple[str, str]
_BY_ISSUER = {"wwap.listing", "wwap.feed", "wwap.notice", "wwap.held"}


def scope(about: Record) -> Scope:
    if "object" in about:
        return "object", about["object"]
    if about["listing_id"] is not None:
        return "listing", about["issuer"], about["listing_id"]
    return "issuer", about["issuer"]


@dataclass(frozen=True)
class Subject:
    """Only the information needed for a choice, its end and the keys to count it under."""
    name: str
    kind: str = ""
    issuer: str = ""
    slot: Slot | None = None
    keys: tuple[str, ...] = ()
    end: datetime | None = None
    withdrawn: bool = False

    @classmethod
    def of(cls, name: str, record: Record, slot: Slot | None, keys: Iterable[str] = ()) -> "Subject":
        end = record.get("expires_at")
        return cls(name, record["type"], record.get("issuer", ""), slot,
                   tuple(keys), parse_time(end) if end else None, record.get("withdrawn", False))

    def scopes(self) -> Iterable[Scope]:
        yield "object", self.name
        if self.kind == "wwap.held":
            yield "object", self.slot[3]
        if self.kind == "wwap.listing":
            yield "listing", self.issuer, self.slot[2]
        if self.kind in _BY_ISSUER:
            yield "issuer", self.issuer


@dataclass(frozen=True)
class Decision:
    refuse: bool
    private: bool = False
    until: datetime | None = None
    lists: tuple[ListName, ...] = ()

    def current(self, at: datetime) -> bool:
        return self.until is None or at < self.until


@dataclass(frozen=True)
class Revision:
    number: int
    until: datetime
    entries: dict[Scope, datetime]
    classes: frozenset[str] | None

    def applies(self, scopes: tuple[Scope, ...], at: datetime) -> bool:
        return at < self.until and any(at < self.entries.get(key, at) for key in scopes)


class Choices:
    """The choices of one operator. The holder supplies the records and removes their contents."""

    def __init__(self, held: Callable[[], Iterable[Subject]], remove: Callable[[str], None]):
        self._held, self._remove = held, remove
        self._operator: dict[Scope, Decision] = {}
        self._lists: dict[ListName, Revision] = {}
        self._hidden: dict[str, Subject] = {}
        self._counts: Counter[str] = Counter()
        self._files: dict[str, set[str]] = {}
        self._objects: set[str] = set()
        self._next_end: datetime | None = None
        self.name_lists = True
        self.changed = False
        self._by_slot: dict[Slot, set[str]] = {}

    def subjects(self) -> Iterable[Subject]:
        yield from self._held()
        for name in self._objects:
            yield Subject(name)

    def _scopes(self, item: Subject) -> tuple[Scope, ...]:
        return (*item.scopes(), *(("object", name) for name in sorted(self._files.get(item.name, ()))))

    def _resolve(self, scopes: tuple[Scope, ...], at: datetime) -> Decision | None:
        for key in scopes:
            decision = self._operator.get(key)
            if decision and decision.current(at):
                return decision
        lists = sorted(name for name, rev in self._lists.items() if rev.applies(scopes, at))
        return Decision(True, lists=tuple(lists)) if lists else None

    def refusal(self, item: Subject, at: datetime) -> Decision | None:
        if not (self._operator or self._lists):
            return None
        decision = self._resolve(self._scopes(item), at)
        return decision if decision and decision.refuse else None

    def _forget(self, name: str) -> None:
        item = self._hidden.pop(name, None)
        if item:
            self.changed = True
            if item.slot:
                self._by_slot[item.slot].discard(name)
                if not self._by_slot[item.slot]:
                    del self._by_slot[item.slot]
            for key in item.keys:
                self._counts[key] -= 1
                if self._counts[key] == 0:
                    del self._counts[key]

    def supersede(self, slot: Slot | None) -> None:
        if slot:
            for name in tuple(self._by_slot.get(slot, ())):
                self._forget(name)

    def remember(self, item: Subject) -> None:
        """A verified refused record. Re-offering one name does not raise the count."""
        if item.withdrawn:
            return  # Only the slot mark survives a withdrawal (MSH-066).
        if item.name not in self._hidden and all(self._counts[k] < rules.OMISSIONS_PER_KEY for k in item.keys):
            self.changed = True
            if item.slot:
                self._by_slot.setdefault(item.slot, set()).add(item.name)
            self._hidden[item.name] = item
            self._counts.update(item.keys)

    def _apply(self, at: datetime) -> None:
        self.changed = True
        for item in list(self._hidden.values()):
            if (item.end and at >= item.end) or not self.refusal(item, at):
                self._forget(item.name)
        for item in list(self.subjects()):
            if self.refusal(item, at):
                if item.kind:
                    self.remember(item)
                    self._remove(item.name)
                else:
                    self._objects.remove(item.name)
        self._next_end = min((d.until for d in self._operator.values() if d.until and at < d.until), default=None)

    def advance(self, at: datetime) -> None:
        # The end of a narrower exception may put a broader refusal back in force.
        if self._next_end and at >= self._next_end:
            self._operator = {key: d for key, d in self._operator.items() if d.current(at)}
            self._apply(at)

    def decide(self, about: Record, refuse: bool, at: datetime, *, reason: str | None = None,
               until: datetime | None = None) -> None:
        form("mesh.about")(about, "The subject")
        self._operator[scope(about)] = Decision(refuse, reason == "child-abuse", until)
        self._apply(at)

    def end(self, about: Record, at: datetime) -> None:
        form("mesh.about")(about, "The subject")
        self._operator.pop(scope(about), None)
        self._apply(at)

    def load_private(self, raw: bytes, at: datetime) -> None:
        """Read the whole file before making any local decisions."""
        for entry in read_list(None, raw):
            end = parse_time(entry["until"])
            if at < end:
                self._operator[scope(entry["about"])] = Decision(True, entry["class"] == "child-abuse", end)
        self._apply(at)

    def follow(self, listing: Record, raw: bytes, at: datetime, *, agreed: bool = False,
               classes: Collection[str] | None = None) -> tuple[int, bool]:
        """The caller verified the listing. Check the file before changing any choices."""
        if listing.get("withdrawn") is True:
            # A withdrawal has no file to fetch. Keep its revision so an
            # older announcement cannot bring the entries back (MSH-070).
            check(listing, "wwap.listing")
            entries = []
        else:
            entries = read_list(listing, raw)
        return self.revise(listing, entries, at, agreed=agreed, classes=classes)

    def revise(self, listing: Record, entries: Iterable[Record], at: datetime, *, agreed: bool = False,
               classes: Collection[str] | None = None) -> tuple[int, bool]:
        """Consider a complete, verified revision. Return the impact and whether consent is needed."""
        name = listing["issuer"], listing["listing_id"]
        number = int(listing["revision"])
        prior = self._lists.get(name)
        require(not prior or number > prior.number, "NOT_CURRENT", "The list has not advanced")
        selected = prior.classes if prior else None
        if classes is not None:
            selected = frozenset(classes)
        ends: dict[Scope, datetime] = {}
        if not listing["withdrawn"]:
            for entry in entries:
                if selected is None or entry["class"] in selected:
                    key = scope(entry["about"])
                    ends[key] = max(ends.get(key, at), parse_time(entry["until"]))
        revision = Revision(number, parse_time(listing["expires_at"]), ends, selected)
        total = count = 0
        for item in self._held():
            total += 1
            scopes = self._scopes(item)
            if revision.applies(scopes, at) and self._resolve(scopes, at) is None:
                count += 1
        if not agreed and (not prior or count > rules.REVIEW_ABOVE and count * rules.REVIEW_FRACTION > total):
            return count, True
        self._lists[name] = revision
        self._apply(at)
        return count, False

    def leave(self, issuer: str, listing_id: str, at: datetime) -> None:
        self._lists.pop((issuer, listing_id), None)
        self._apply(at)

    def agree(self, file: str, pieces: Iterable[str]) -> None:
        """Names of pieces or tiles brought to the file store. No bytes are held here."""
        self.changed = True
        for name in pieces:
            self._files.setdefault(name, set()).add(file)

    def accept_object(self, name: str, at: datetime) -> bool:
        self.advance(at)
        if name not in self._files or self.refusal(Subject(name), at):
            return False
        self.changed = True
        self._objects.add(name)
        return True

    def get_error(self, name: str, at: datetime) -> str | None:
        """For a name missing from the record store. None if held in the file store."""
        self.advance(at)
        decision = self.refusal(self._hidden.get(name, Subject(name)), at)
        if decision and not decision.private:
            return "NOT_WANTED"
        return None if name in self._objects and not decision else "NOT_HELD"

    def status(self, about: Record, at: datetime) -> tuple[bool, Decision | None, str | None]:
        """Known here, currently refused, and who could object as issuer."""
        self.advance(at)
        key = scope(about)
        for item in self.subjects():
            if key in self._scopes(item):
                return True, None, item.issuer or None
        for item in self._hidden.values():
            if key in self._scopes(item) and (not item.end or at < item.end):
                return False, self.refusal(item, at), item.issuer or None
        scopes = (key, ("issuer", key[1])) if key[0] == "listing" else (key,)
        choice = self._resolve(scopes, at)
        return False, choice if choice and choice.refuse else None, about.get("issuer")

    def left_out(self, region: Region, types: Collection[str], at: datetime) -> Record | None:
        count, lists = 0, set()
        for item in list(self._hidden.values()):
            decision = self.refusal(item, at)
            if not decision or item.end and at >= item.end:
                self._forget(item.name)
            elif (not decision.private and (not types or item.kind in types)
                  and any(region.contains(Region.of(key)) for key in item.keys)):
                count += 1
                if self.name_lists:
                    lists.update(decision.lists)
        if count:
            return {"count": str(count), "lists": [{"issuer": who, "listing_id": name}
                                                   for who, name in sorted(lists)[:rules.LISTS_NAMED]]}
        return None

    def state(self) -> Record:
        """Private local state for the same transaction as the removal of the records."""
        return {
            "operator": [[list(key), d.refuse, d.private, format_time(d.until) if d.until else None]
                         for key, d in self._operator.items()],
            "lists": [[list(name), str(rev.number), format_time(rev.until),
                       [[list(key), format_time(end)] for key, end in rev.entries.items()],
                       sorted(rev.classes) if rev.classes is not None else None]
                      for name, rev in self._lists.items()],
            "name_lists": self.name_lists,
            "hidden": [[s.name, s.kind, s.issuer, list(s.slot) if s.slot else None, list(s.keys),
                        format_time(s.end) if s.end else None] for s in self._hidden.values()],
            "files": [[key, sorted(names)] for key, names in self._files.items()],
            "objects": sorted(self._objects),
        }

    def restore(self, state: Record, at: datetime) -> None:
        """Restore a local snapshot after the holder has loaded its rows."""
        self._operator = {tuple(key): Decision(refuse, private, parse_time(end) if end else None)
                          for key, refuse, private, end in state["operator"]}
        self._lists = {}
        for name, number, until, entries, classes in state["lists"]:
            ends = {tuple(k): parse_time(t) for k, t in entries}
            selected = frozenset(classes) if classes is not None else None
            self._lists[tuple(name)] = Revision(int(number), parse_time(until), ends, selected)
        self.name_lists = state["name_lists"]
        self._files = {key: set(names) for key, names in state["files"]}
        self._objects = set(state["objects"])
        self._hidden.clear()
        self._counts.clear()
        self._by_slot.clear()
        for name, kind, issuer, slot, keys, end in state["hidden"]:
            self.remember(Subject(name, kind, issuer, tuple(slot) if slot else None, tuple(keys),
                                  parse_time(end) if end else None))
        self._apply(at)
