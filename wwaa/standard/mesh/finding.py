"""Questions and answers: positions, `filter/1`, and the check of an answer (MSH-018, MSH-019, MSH-040)."""
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any

from ..encoding import canonical, digest, parse_time, raw_digest
from ..errors import Refused
from ..records import Record, counter, label
from .bundled import form, require
from .forms import build, check
from .names import Region, keys_of, key_of, region_or_none

LISTING = "wwap.listing"
_FILTER = "filter/1"
_LAST_PART = 16                             # hexadecimal characters
_ORDER = re.compile(r"[A-Za-z0-9_-]{1,32}")


def check_destination(question: Mapping[str, Any], mesh: str, node: str) -> None:
    """Check the destination of a well-formed question before recording its nonce (MSH-018)."""
    require(question["mesh"] == mesh, "NOT_WANTED", "This node belongs to another mesh")
    if question["issuer"] is not None:
        require(question["audience"] == node, "BINDING_MISMATCH", "The question is for another node")


# Positions

def filter_of(question: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The value of `filter/1` in a question."""
    return question.get("extensions", {}).get(_FILTER)


def last_part(question: Mapping[str, Any]) -> str:
    """The last part of `next`. It is the same for every question about the same records (MSH-019)."""
    same = canonical([question["mesh"], question["region"], question["types"], filter_of(question)])
    return raw_digest(same).rpartition(":")[2][:_LAST_PART]


def next_of(order: str, position: int, question: Mapping[str, Any]) -> str:
    """The member `next` of an answer. `order` is the name of the present order of this holder."""
    if not _ORDER.fullmatch(order):
        raise ValueError("The name of an order has 1 to 32 letters, digits, _ and -")
    return f"{order}.{counter(position)}.{last_part(question)}"


def start_of(question: Mapping[str, Any], order: str) -> int:
    """The position from which to answer. 0 when `after` belongs to a lost order or to another question."""
    parts = (question["after"] or "").split(".")
    fits = len(parts) == 3 and parts[0] == order and parts[2] == last_part(question)
    return int(parts[1]) if fits else 0


# filter/1

_COMPARE: Mapping[str, Callable[[Any, Any], bool]] = {
    "eq": lambda there, wanted: type(there) is type(wanted) and there == wanted,
    "ge": lambda there, wanted: type(there) is int and there >= wanted,
    "le": lambda there, wanted: type(there) is int and there <= wanted,
}


def _price_fits(price: Mapping[str, Any] | None, most: Mapping[str, Any]) -> bool:
    """A price in another asset or with another exponent never fits, because nothing is converted."""
    return (price is not None and all(price[part] == most[part] for part in ("asset_id", "exponent"))
            and int(price["amount"]) <= int(most["amount"]))


def matches(wanted: Mapping[str, Any], listing: Mapping[str, Any]) -> bool:
    """Whether a listing has every property that the value of `filter/1` asks for (MSH-040)."""
    there = {
        "kinds": [listing["kind"]], "availability": [listing["availability"]], "issuers": [listing["issuer"]],
        "places": listing["places"], "languages": listing["languages"],
        "evidence": [item["kind"] for item in listing["evidence"]]}
    facts = listing["facts"]
    return (all(not set(there[name]).isdisjoint(values) for name, values in wanted.items() if name in there)
            and ("max_price" not in wanted or _price_fits(listing["price"], wanted["max_price"]))
            and all(fact["name"] in facts and _COMPARE[fact["op"]](facts[fact["name"]], fact["value"])
                    for fact in wanted.get("facts", ())))


# What a question asks for

def wants_only_listings(question: Mapping[str, Any]) -> bool:
    """Whether a directory covers the question whatever its region is (MSH-041)."""
    return question["types"] == [LISTING] or filter_of(question) is not None


def asks_for(question: Mapping[str, Any], record: Mapping[str, Any]) -> bool:
    """Whether type and filter of a question fit a record. Its keys are looked at elsewhere."""
    types, wanted = question["types"], filter_of(question)
    return ((not types or record["type"] in types)
            and (wanted is None or (record["type"] == LISTING and matches(wanted, record))))


def item_of(record: Record) -> Record:
    """The entry of a record in `items`."""
    return {"name": digest(record), "type": record["type"], "size": counter(len(canonical(record)))}


# Answers

def found(question: Record, issuer: str, as_of: str, *, items: Sequence[Mapping[str, Any]], following: str,
          more: bool, covers: bool, near: Sequence[Mapping[str, Any]], region: Region | None = None,
          **members: Any) -> Record:
    """Make the answer to a question. Sign it when `sign` is true in the question."""
    return build("wwap.found", signed=question["sign"], issuer=issuer, query=digest(question), as_of=as_of,
                 region=None if region is None else str(region), covers=covers and question["region"] is not None,
                 items=list(items), next=following, more=more, near=list(near), **members)


def _readable(record: Record) -> bool:
    """Check the form of a listed record. False for a type or version that is not implemented here."""
    try:
        check(record, label(record)[0])
    except Refused as error:
        if error.code != "UNSUPPORTED_RECORD":
            raise
        return False
    return True


def _in_region(region: Region, record: Mapping[str, Any], books: Mapping[str, str]) -> bool:
    if record["type"] == "wwap.book-consent" and record["book_record"] not in books:
        # Its key is the name of a book that it does not contain. The reader learns it with the book record.
        return True
    keys = keys_of(record, books.get(record.get("book_record", "")))
    return any(region.contains(Region.of(key_of(*key))) for key in keys)


def counts_evidence(question: Mapping[str, Any], node: str, identity: str) -> bool:
    """Only a signed answer carries the node's own evidence outside the allowance (MSH-022)."""
    return not question["sign"] or identity != node


def _bytes_of(body: Mapping[str, Any], question: Mapping[str, Any], asked: str) -> int:
    evidence = [record for records in body["evidence"].values() for record in records]
    needed = [record for record in evidence if counts_evidence(question, asked, record.get("identity") or digest(record))]
    return sum(len(canonical(record)) for record in (*body["with"], *needed))


def check_found(question: Mapping[str, Any], asked: str, body: Any, at: datetime,
                books: Mapping[str, str] | None = None) -> list[str]:
    """Check an answer and return the names of its records that have not ended (MSH-019, MSH-022).

    Checks everything but the signatures. Verify those of each record in `with`, and that of
    the answer when it has one. A record of a type that is not implemented here stays in the
    answer unread. `books` has the names of the books of known `wwap.book` records, by the
    digest of the record.
    """
    form("body.find-reply")(body, "The body")
    answer, there = body["record"], body["with"]
    check(answer, "wwap.found")

    def agrees(holds: bool, detail: str) -> None:
        require(holds, "BINDING_MISMATCH", detail)

    agrees(answer["issuer"] == asked and answer["query"] == digest(question), "This answers another question")
    agrees(("signatures" in answer) == question["sign"], "The answer is not signed as asked")
    agrees(answer["next"].endswith("." + last_part(question)), "next belongs to another question")
    agrees(len(answer["items"]) <= question["limit"], "The answer has more items than asked for")
    region = None if question["region"] is None else Region.parse(question["region"])
    agrees(region is not None or not (answer["items"] or answer["covers"]), "The question was only about near")
    own = region_or_none(answer["region"])
    agrees(not answer["covers"] or wants_only_listings(question)
           or (own is not None and region is not None and own.contains(region)),
           "covers names more than the region of the answering node")
    wanted = question["types"]
    filtered = filter_of(question) is not None
    agrees(all((not wanted or item["type"] in wanted) and (not filtered or item["type"] == LISTING)
               for item in answer["items"]),
           "An item has a type that was not asked for")
    agrees(len(there) <= len(answer["items"]), "The answer has more records than items")
    agrees(_bytes_of(body, question, asked) <= question["bytes"], "The answer has too many bytes")
    known = {**_books_of(there), **(books or {})}
    used = []
    for item, record in zip(answer["items"], there):
        agrees(item_of(record) == item, "A record is not the one in items")
        if _readable(record):
            agrees(asks_for(question, record), "A record is not what was asked for")
            agrees(region is not None and _in_region(region, record, known), "A record has no key in the region")
        ends = record.get("expires_at")
        if ends is None or at < parse_time(ends):
            used.append(digest(record))
    return used


def _books_of(records: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    return {digest(record): record.get("book") or digest(record) for record in records
            if record.get("type") == "wwap.book"}
