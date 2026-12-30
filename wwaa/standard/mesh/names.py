"""Names of objects, keys, topics and regions (mesh.md 3, MSH-001 to MSH-003, MSH-011)."""
import re
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import shake_256
from typing import Any

from ..encoding import DIGEST_ALGORITHM, MAX_RECORD_BYTES, canonical, digest, parse, raw_digest
from ..errors import Refused
from ..records import Record
from . import rules
from .bundled import require

ROLE_TOPICS = "/wwap/"
BOOK_RECORDS = ("wwap.book", "wwap.book-consent", "wwap.turn", "wwap.checkpoint", "wwap.cosign")
_KINDS = ("id", "topic", "object", "to")
_REGION = re.compile(r"([0-9a-f]{0,128})/(0|[1-9][0-9]{0,2})")
_TOPIC = re.compile(r"(?:/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,8}")
_OF_THEIR_IDENTITY = ("wwap.delegation", "wwap.revocation")
_OF_THEIR_ISSUER = ("wwap.node", "wwap.listing", "wwap.feed", "wwap.notice", "wwap.sealing-key")


# Objects

def read_object(name: str, raw: bytes) -> Record | None:
    """Compare received bytes with the name under which they were asked for (MSH-001).

    Returns the record when the name is that of a record, and None for other bytes. The
    signatures of a record are not checked here, because its name does not cover them.
    """
    require(len(raw) > 0, "MALFORMED", "An object has bytes")
    require(len(raw) <= rules.MAX_OBJECT_BYTES, "TOO_LARGE",
            f"An object has 1 to {rules.MAX_OBJECT_BYTES} bytes")
    if raw_digest(raw) == name:
        return None
    try:
        record = parse(raw, max_bytes=MAX_RECORD_BYTES)
        same = canonical(record) == bytes(raw) and digest(record) == name
    except Refused:
        same = False
    require(same, "BINDING_MISMATCH", "The bytes do not have this name")
    return record


# Topics

def check_topic(topic: str) -> str:
    """Refuse another form. Nothing is ever repaired (MSH-011)."""
    require(isinstance(topic, str) and _TOPIC.fullmatch(topic) is not None, "MALFORMED",
            "A topic is a solidus and 2 to 8 components of a-z, 0-9 and hyphen")
    return topic


def listed_under(topic: str) -> list[str]:
    """Every prefix of two or more components, the shortest first (MSH-002)."""
    parts = check_topic(topic).split("/")
    return ["/".join(parts[:end]) for end in range(3, len(parts) + 1)]


# Keys

def key_of(kind: str, value: str) -> str:
    """The key of 64 bytes in hexadecimal under which records are listed (MSH-002)."""
    if kind not in _KINDS:
        raise ValueError(f"There is no kind of key {kind!r}")
    text = "\0".join((DIGEST_ALGORITHM, rules.KEY_LABEL, kind, value))
    return shake_256(text.encode("ascii")).hexdigest(rules.KEY_BYTES)


def _topics(record: Mapping[str, Any]) -> set[str]:
    if record["type"] == "wwap.node":
        topics = {ROLE_TOPICS + role for role in record["roles"]}
        return {topic for topic in topics if _TOPIC.fullmatch(topic) is not None}
    return {prefix for topic in record["topics"] for prefix in listed_under(topic)}


def old_keys(earlier: Mapping[str, Any], newer: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Keys that only the earlier revision had, which stay due until that revision expires (MSH-035)."""
    return sorted(set(keys_of(earlier)) - set(keys_of(newer)))


def keys_of(record: Mapping[str, Any], book: str | None = None) -> list[tuple[str, str]]:
    """Kind and value of every key of a record, and an empty list for one that is never listed.

    `book` is the name of the book of a `wwap.book-consent`, which does not contain it, and
    of a `wwap.book` of a later term. The record was checked before.
    """
    kind = record["type"]
    if kind == "wwap.identity":
        return [("id", record["identity"] or digest(record))]
    if kind in _OF_THEIR_IDENTITY:
        return [("id", record["identity"])]
    if kind == "wwap.held":
        return [("object", record["of"]["name"] or record["root"])]
    if kind == "wwap.witness":
        few = len(record["subjects"]) <= rules.WITNESS_SUBJECTS_LISTED
        return [("object", subject) for subject in record["subjects"]] if few else []
    if kind == "wwap.parcel":
        return [("to", record["to"])]
    if kind in BOOK_RECORDS:
        name = book or record.get("book") or (digest(record) if kind == "wwap.book" else None)
        if name is None:
            raise ValueError("A consent does not contain the name of its book")
        return [("object", name)]
    if kind not in _OF_THEIR_ISSUER:
        return []
    keys = [("id", record["issuer"])]
    if kind == "wwap.notice":
        keys.append(("object", record["subject"]))
    if kind in ("wwap.node", "wwap.listing"):
        keys += [("topic", topic) for topic in sorted(_topics(record))]
    return keys


# Regions

@dataclass(frozen=True, order=True)
class Region:
    """All keys that begin with the same `bits` bits. `lead` is these bits as a number (MSH-003)."""
    bits: int
    lead: int

    @classmethod
    def parse(cls, text: str) -> "Region":
        match = _REGION.fullmatch(text) if isinstance(text, str) else None
        require(match is not None, "MALFORMED", "A region is a prefix in hexadecimal, a solidus and a number of bits")
        digits, bits = match[1], int(match[2])
        unused = 4 * len(digits) - bits
        require(bits <= rules.MAX_BITS and 0 <= unused < 4, "MALFORMED",
                "The prefix of a region has as many digits as its bits need")
        value = int(digits or "0", 16)
        require(value & ((1 << unused) - 1) == 0, "MALFORMED", "The unused bits of a region are zero")
        return cls(bits, value >> unused)

    @classmethod
    def of(cls, key: str, bits: int = rules.MAX_BITS) -> "Region":
        """The region of the first `bits` bits of a key in hexadecimal. With 512 bits it is the key alone."""
        return cls(rules.MAX_BITS, int(key, 16)).first(bits)

    def __str__(self) -> str:
        digits = -(-self.bits // 4)
        lead = f"{self.lead << (4 * digits - self.bits):0{digits}x}" if digits else ""
        return f"{lead}/{self.bits}"

    def first(self, bits: int) -> "Region":
        """The wider region of the first `bits` bits, or this one when it has fewer."""
        bits = min(bits, self.bits)
        return Region(bits, self.lead >> (self.bits - bits))

    def shared(self, other: "Region") -> int:
        """How many leading bits both have in common, at most those of the wider one."""
        bits = min(self.bits, other.bits)
        return bits - (self.first(bits).lead ^ other.first(bits).lead).bit_length()

    def contains(self, other: "Region") -> bool:
        return self.bits <= other.bits and self.shared(other) == self.bits

    def neighbour(self, i: int) -> "Region":
        """`N(i)`: the same first `i` bits and the opposite bit after them (MSH-032)."""
        if not 0 <= i < self.bits:
            raise ValueError("A region of b bits has the neighbours 0 to b - 1")
        near = self.first(i + 1)
        return Region(near.bits, near.lead ^ 1)

    def halves(self) -> tuple["Region", "Region"]:
        """The two regions with one bit more."""
        if self.bits == rules.MAX_BITS:
            raise ValueError("The region of one key has no halves")
        return Region(self.bits + 1, 2 * self.lead), Region(self.bits + 1, 2 * self.lead + 1)


WHOLE_SPACE = Region(0, 0)


def region_or_none(text: str | None) -> Region | None:
    """Read the member `region` of a record."""
    return None if text is None else Region.parse(text)
