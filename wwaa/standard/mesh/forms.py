"""The form of every record of mesh.md, and of the bodies of `find`, `get` and `put`.

`check` looks at one record alone, as `records.check` does for the records of the other
documents. It says nothing about signatures, about the time or about other records.
"""
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .. import records
from ..data.schema import strictly_sorted
from ..encoding import MAX_DEPTH, MAX_RECORD_BYTES, canonical, digest, parse_time, raw_digest, unb64
from ..errors import Refused
from ..records import Record, label, seconds_between
from . import rules
from .addresses import check_locator
from .bundled import entries, form, read_frame, require
from .names import BOOK_RECORDS, ROLE_TOPICS, Region, read_object
from .tree import Tree, pieces_in

__all__ = ["FORM_RULES", "TYPES", "build", "check", "check_get_reply", "check_put", "check_put_reply",
           "check_question", "object_names", "read_content"]

_VERSION = 1
_START = "1970-01-01T00:00:00Z"
_PROFILE = re.compile(r"\S+/[1-9][0-9]*")
_UNSIGNED = frozenset({"wwap.card", "wwap.parcel"})
# The extension that this document defines for a record type. Both are always critical.
_EXTENSIONS = {"wwap.find": "filter/1", "wwap.found": "placement/1"}
_PLACEHOLDER = {"suite": "urn:wwaa:unsigned/1", "key_id": "k" + "0" * 32, "value": "AAAA"}


def _sorted(record: Mapping[str, Any], *members: str) -> None:
    for member in members:
        require(member not in record or strictly_sorted(record[member]), "MALFORMED",
                f"{member} is not sorted, or names something twice")


def _agrees(holds: bool, detail: str) -> None:
    require(holds, "BINDING_MISMATCH", detail)


def _slot(record: Mapping[str, Any]) -> None:
    """Revision and period of a record that is replaced by revisions (MSH-006, MSH-007)."""
    require(int(record["revision"]) <= seconds_between(_START, record["issued_at"]), "MALFORMED",
            "The revision is above the number of seconds since 1970")
    life = seconds_between(record["issued_at"], record["expires_at"])
    require(life == rules.RECORD_LIFE if record["withdrawn"] else life <= rules.RECORD_LIFE, "MALFORMED",
            "A record lasts at most 90 days, and a withdrawal exactly 90")


def _node(record: Mapping[str, Any]) -> None:
    if record["region"] is not None:
        Region.parse(record["region"])
    require(all(_PROFILE.fullmatch(name) for name in record["profiles"]), "MALFORMED",
            "profiles has a name that does not end with one version number")
    for locator in record["at"]:
        check_locator(locator["binding"], locator["address"])
    _slot(record)
    _agrees(not record["withdrawn"] or (not record["at"] and record["region"] is None and record["listed"]),
            "A withdrawn node has no address and no region, and stays listed")


def _facts(facts: Mapping[str, Any]) -> None:
    require(len(facts) <= 32, "MALFORMED", "facts has more than 32 members")
    for name in facts:
        records.schema.definition(f"{records.schema.CORE}#/$defs/name")(name, "A name in facts")


def _listing(record: Mapping[str, Any]) -> None:
    _sorted(record, "topics", "nodes", "languages", "places")
    require(strictly_sorted([item["digest"] for item in record["evidence"]]), "MALFORMED",
            "evidence is not sorted by digest, or names a record twice")
    require(not any(topic.startswith(ROLE_TOPICS) for topic in record["topics"]), "MALFORMED",
            "Topics below /wwap/ are reserved for roles")
    _facts(record["facts"])
    _slot(record)


def _held(record: Mapping[str, Any]) -> None:
    _slot(record)
    kind, name = record["of"]["kind"], record["of"]["name"]
    first, end, count = (int(record[member]) for member in ("from", "to", "count"))
    _agrees((name is None) == (kind == "set"), "Only a set has no name")
    _agrees((record["size"] is None) == (kind != "file"), "A size belongs to a file and to nothing else")
    _agrees(first < end <= count, "The positions held are not in the list")
    _agrees(kind != "file" or count == pieces_in(int(record["size"])), "The count of pieces does not fit the size")
    _agrees(kind != "set" or (first, end) == (0, count), "A set is always held whole")
    _agrees(record["state"] == "held" or (kind == "set" and count == 1),
            "Only a set of one name can be delivered")


def _witness(record: Mapping[str, Any]) -> None:
    _sorted(record, "subjects")


def _introduced(nodes: Iterable[Mapping[str, Any]]) -> None:
    for node in nodes:
        for locator in node["at"]:
            check_locator(locator["binding"], locator["address"])


def _card(record: Mapping[str, Any]) -> None:
    _introduced(record["peers"])


def _filter(value: Any) -> None:
    form("filter/1")(value, "filter/1")
    require(bool(value), "MALFORMED", "filter/1 asks for nothing")
    _sorted(value, "kinds", "availability", "places", "languages", "evidence", "issuers")
    require(all(fact["op"] == "eq" or type(fact["value"]) is int for fact in value.get("facts", ())), "MALFORMED",
            "Only integers can be compared with le and ge")


def _find(record: Mapping[str, Any]) -> None:
    if record["region"] is not None:
        Region.parse(record["region"])
    if "filter/1" in record.get("extensions", {}):
        _filter(record["extensions"]["filter/1"])
    signed = "signatures" in record
    _agrees((record["issuer"] is not None) == signed == (record["audience"] is not None),
            "A question names its issuer and its audience and is signed, or none of these")


def _placement(value: Any, items: int) -> None:
    form("placement/1")(value, "placement/1")
    _agrees(len(value) == items, "placement/1 has one entry for each item")
    for entry in value:
        paid = entry["status"] == "paid"
        _agrees((entry["payer"] is not None) == paid == (entry["amount"] is not None),
                "payer and amount belong to a place that was paid for")


def _found(record: Mapping[str, Any]) -> None:
    if record["region"] is not None:
        Region.parse(record["region"])
    for node in record["near"]:
        if node["region"] is not None:
            Region.parse(node["region"])
    _introduced(record["near"])
    if "placement/1" in record.get("extensions", {}):
        _placement(record["extensions"]["placement/1"], len(record["items"]))


def _parcel(record: Mapping[str, Any]) -> None:
    file = record["file"]
    _agrees((record["frame"] is None) != (file is None), "A parcel has a frame or a file")
    _agrees(file is None or int(file["count"]) == pieces_in(int(file["size"])),
            "The count of pieces does not fit the size")
    require(file is None or int(file["size"]) > rules.MAX_PARCEL_FRAME, "MALFORMED",
            "A file that fits into a parcel frame belongs in frame")
    if record["frame"] is not None:
        raw = unb64(record["frame"])
        require(len(raw) <= rules.MAX_PARCEL_FRAME, "MALFORMED",
                f"The frame of a parcel has at most {rules.MAX_PARCEL_FRAME} bytes")
        if record["seal"] is None:
            _complete_frame(raw)


def _complete_frame(raw: bytes) -> None:
    try:
        read_frame(raw)
    except Refused as error:
        # Whoever carries a parcel need not know the operation inside. The recipient reads the frame again.
        if error.code != "UNSUPPORTED_RECORD":
            raise


def _book(record: Mapping[str, Any]) -> None:
    pass


FORM_RULES: dict[str, Callable[[Mapping[str, Any]], None]] = {
    "wwap.node": _node,
    "wwap.listing": _listing,
    "wwap.held": _held,
    "wwap.feed": _slot,
    "wwap.witness": _witness,
    "wwap.card": _card,
    "wwap.find": _find,
    "wwap.found": _found,
    "wwap.parcel": _parcel,
    **{kind: _book for kind in BOOK_RECORDS},
}
TYPES = frozenset(FORM_RULES)


def _check_extensions(record: Mapping[str, Any], known: Iterable[str]) -> None:
    present, critical = record.get("extensions", {}), record.get("critical_extensions", [])
    implemented = {*known, _EXTENSIONS.get(record["type"])}
    for name in critical:
        require(name in present and name in implemented, "UNSUPPORTED_CRITICAL",
                f"The critical extension {name[:80]} is absent or not implemented here")
    for name in present:
        meaning = entries("extensions").get(name, {}).get("meaning", "")
        require(name in critical or "Always critical" not in meaning, "MALFORMED",
                f"The extension {name[:80]} is always critical")


def check(record: Record, expected_type: str, known_extensions: Iterable[str] = ()) -> Record:
    """Return the record when it is a well-formed `expected_type`, and raise `Refused` otherwise.

    Takes every record type of this package. `known_extensions` names further critical
    extensions whose effect the caller carries out. `filter/1` and `placement/1` are known.
    """
    if expected_type not in TYPES:
        return records.check(record, expected_type, known_extensions)
    kind, version = label(record)
    if kind in _UNSIGNED:
        require(version == _VERSION, "UNSUPPORTED_RECORD", "This is another version of the record")
    require(kind in entries("record-types") and (kind not in TYPES or version == _VERSION), "UNSUPPORTED_RECORD",
            f"This record type or version is not implemented: {kind[:80]}/{version}")
    _agrees(kind == expected_type, f"Expected {expected_type} and got {kind[:80]}")
    require(len(canonical(record, max_depth=MAX_DEPTH)) <= MAX_RECORD_BYTES, "TOO_LARGE",
            f"The limit is {MAX_RECORD_BYTES} bytes")
    form(kind)(record, "")
    if "issued_at" in record and "expires_at" in record:
        require(parse_time(record["issued_at"]) < parse_time(record["expires_at"]), "MALFORMED",
                "The period is empty")
    _check_extensions(record, known_extensions)
    FORM_RULES[kind](record)
    return record


def build(type_name: str, *, signed: bool | None = None, **members: Any) -> Record:
    """Make a record of this document without signatures, checked like a received one.

    A question is anonymous when its `issuer` is null. For an answer say with `signed`
    whether you are going to sign it. Sign a signed one before you send it.
    """
    if type_name not in TYPES:
        raise ValueError(f"mesh.md does not define {type_name}")
    if "signatures" in members:
        raise TypeError("A record is built first and signed afterwards")
    record = {"type": type_name, "version": _VERSION, **members}
    if signed is None:
        signed = type_name not in _UNSIGNED | {"wwap.found"} and members.get("issuer") is not None
    check({**record, "signatures": [_PLACEHOLDER]} if signed else record, type_name,
          known_extensions=members.get("critical_extensions", ()))
    return record


# Bodies, MSH-022

def check_question(operation: str, body: Any) -> Record:
    """Return the body of a `find`, `get` or `put` request when it has exactly its members."""
    require(operation in ("find", "get", "put"), "UNSUPPORTED_RECORD", "This is no operation of the mesh")
    form(f"body.{operation}")(body, "The body")
    return check_put(body) if operation == "put" else body


def check_put(body: Record) -> Record:
    """The number and the bytes of what is offered (MSH-021). The evidence does not count."""
    form("body.put")(body, "The body")
    books = {digest(record) for record in body["records"] if record.get("type") == "wwap.book"}
    consents = [record for record in body["records"]
                if record.get("type") == "wwap.book-consent" and record.get("book_record") in books]
    counted = len(body["records"]) + len(body["objects"]) - len(consents)
    require(1 <= counted <= rules.MAX_PUT_OBJECTS, "MALFORMED",
            f"put offers 1 to {rules.MAX_PUT_OBJECTS} objects, beside consents of a book in it")
    for record in body["records"]:
        label(record)
    sizes = [len(canonical(record)) for record in body["records"]] + [len(unb64(text)) for text in body["objects"]]
    require(max(sizes) <= rules.MAX_OBJECT_BYTES, "TOO_LARGE",
            f"An object has at most {rules.MAX_OBJECT_BYTES} bytes")
    require(sum(sizes) <= rules.MAX_PUT_BYTES, "TOO_LARGE",
            f"The objects together have at most {rules.MAX_PUT_BYTES} bytes")
    return body


def object_names(body: Mapping[str, Any]) -> list[str]:
    """The names of what a `put` offers, in the order of its results: the records first (MSH-022)."""
    return [digest(record) for record in body["records"]] + [raw_digest(unb64(text)) for text in body["objects"]]


def check_put_reply(request: Mapping[str, Any], reply: Any) -> Record:
    """Return the answer to a `put` when it fits the request. A signature on `held` is not checked here."""
    form("body.put-reply")(reply, "The body")
    names = [result["name"] for result in reply["results"]]
    _agrees(names == object_names(request), "The results do not belong to what was offered")
    held = reply["held"]
    if held is not None:
        check(held, "wwap.held")
        kept = [result["name"] for result in reply["results"] if result["status"] == "kept"]
        there = [result["name"] for result in reply["results"] if result["status"] != "refused"]
        _agrees(held["of"]["kind"] == "set" and any(
            (held["root"], held["count"]) == (Tree(some).root, str(len(some))) for some in (kept, there)),
            "held does not name what was kept")
    return reply


def check_get_reply(name: str, reply: Any) -> bytes:
    """The bytes in the answer to a `get` in a frame, when they have the name that was asked for."""
    form("body.get-reply")(reply, "The body")
    _agrees(reply["name"] == name, "This is the answer to another question")
    raw = unb64(reply["bytes"])
    read_object(name, raw)
    return raw


def read_content(name: str, raw: bytes) -> Record | None:
    """Like `read_object`, and checks the form of a record of this document."""
    record = read_object(name, raw)
    return check(record, record["type"]) if record is not None and record["type"] in TYPES else record
