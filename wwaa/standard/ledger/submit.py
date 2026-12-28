"""The entries and records of a Submit can arrive in separate copies (LDG-036)."""
from collections.abc import Iterable, Sequence
from copy import deepcopy

from ..encoding import digest
from ..mesh.tree import Tree
from ..records import Record, require
from . import certificates, groups
from .causes import Evidence
from .forms import check
from .groups import CheckSignature, bound


def history(entries: Sequence[Record]) -> Record:
    return {"size": str(len(entries)), "root": Tree(digest(e) for e in entries).root}


def extends(entries: Sequence[Record], start: Record) -> bool:
    size = int(start["size"])
    return size <= len(entries) and history(entries[:size])["root"] == start["root"]


def missing(condition: bool) -> None:
    require(condition, "EVIDENCE_MISSING", "The member needs more evidence for this history")


def previous(entry: Record) -> str | None:
    return (entry["from"] or entry["to"] or {}).get("entry")


class Submissions:
    """Cache for one authenticated term. Callers bound storage and check the records they supply."""

    def __init__(self, book: str):
        self.book = book
        self._segments: dict[str, dict[int, Record]] = {}
        self.records: dict[str, Record] = {}
        self.certificates: dict[str, Record] = {}
        self._consents: dict[str, list[Record]] = {}
        self._ready: dict[str, list[Record]] = {}

    def receive(self, papers: Record) -> None:
        """Combine records by digest. Associate consent and readiness with their actual proposal."""
        for name, record in deepcopy(papers).items():
            if name == "certificates":
                self.certificates.update(record)
            elif name in ("consents", "ready"):
                index = self._consents if name == "consents" else self._ready
                key = "book_record" if name == "consents" else "subject"
                for vote in record:
                    bucket = index.setdefault(vote[key], [])
                    if vote not in bucket:
                        bucket.append(vote)
            else:
                bound(digest(record) == name)
                self.records[name] = record

    def collect(self, start: Record, held: Sequence[Record], entries: Iterable[Record]) -> list[Record]:
        """Overlay entries for this root on the local history, without changing it."""
        size = int(start["size"])
        parts = self._segments.setdefault(start["root"], {})
        for item in entries:
            check(item, "wwap.entry")
            i = int(item["position"])
            bound(item["book"] == self.book and i < size)
            parts[i] = deepcopy(item)
        missing(size <= len(held) + len(parts))
        line = list(held[:size])
        for i in sorted(parts):
            missing(i <= len(line))
            if i == len(line):
                line.append(parts[i])
            else:
                line[i] = parts[i]
        missing(len(line) == size)
        if not parts:
            missing(extends(line, start))
        else:
            bound(extends(line, start))
        return line

    def for_change(self, name: str, consents: list[Record], ready: list[Record]) -> None:
        """Set the rechecked evidence for the membership entry in a rescue proposal."""
        self._consents[name] = deepcopy(consents)
        self._ready[name] = deepcopy(ready)

    def change(self, term: Record, entry: Record, before: Record, verify: CheckSignature) -> None:
        bound(len(entry["records"]) == 1)
        name, = entry["records"]
        missing(name in self.records)
        groups.check_change(term, self.records[name], entry, before, self._consents.get(name, []),
                            self._ready.get(name, []), verify=verify)

    def evidence(self, entry: Record, term: Record, verify: CheckSignature, *, binding: bool) -> Evidence:
        """A related entry must be certified by the other book before it can be used."""
        other = previous(entry)
        related = {}
        if other:
            missing(other in self.certificates)
            cert = self.certificates[other]
            certificates.coverage(cert, cert["book"], verify=groups.historical(verify) if binding else verify)
            related = {digest(v["entry"]): v["entry"] for v in cert["entries"]}
            bound(other in related)
        return Evidence((self.records | related).values(), writers=term["writers"], binding=binding)

    def supporting(self, entries: Sequence[Record]) -> Record:
        """Only return evidence for the requested suffix, including a previous send on a return."""
        names = {name for entry in entries for name in entry["records"]}
        extra = {}
        for entry in entries:
            if entry["kind"] == "members":
                name, = entry["records"]
                if name in self._consents:
                    extra["consents"] = self._consents[name]
                if name in self._ready:
                    extra["ready"] = self._ready[name]
            other = previous(entry)
            if other:
                names.add(other)
                if entry["kind"] == "back" and other in self.records:
                    sent = previous(self.records[other])
                    if sent:
                        names.add(sent)
        related = names.intersection(self.certificates)
        if related:
            extra["certificates"] = {name: self.certificates[name] for name in related}
        return {name: self.records[name] for name in names.intersection(self.records)} | extra
