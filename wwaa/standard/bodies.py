"""The bodies that every binding carries (WWAP Core, sections 9.1 and 10).

`check_request` and `read_reply` look at the members of a body, and at the files that travel
in `objects`. The records inside it are checked on their own afterwards, with
`identity.check_statement` and `exchange`. `read_objects` gives the files by their digests, and
`status_of` the HTTP status that a server returns with a success body.

The operations are `manifest`, `quote`, `accept`, `lookup`, `close`, `open-operations` and
`submit`. The success body of `manifest` is the manifest record itself.
"""
from collections.abc import Iterator
from typing import Any

from .data import registry, schema
from .encoding import digest, raw_digest, unb64
from .errors import Refused
from .records import MAX_CONTENT_BYTES, Record, require

__all__ = ["OPERATIONS", "Unreadable", "check_request", "read_objects", "read_reply", "status_of"]

_BODIES = "urn:wwap:schema:bodies:1"
# The definitions in the schema of the request and of the success body.
_FORMS = {
    "quote": ("quote", "quote-reply"),
    "accept": ("accept", "accept-reply"),
    "lookup": ("lookup", "lookup-reply"),
    "close": ("close", "close-reply"),
    "open-operations": ("open-operations", "open-operations-reply"),
    "submit": ("submit", "submit-reply"),
}
OPERATIONS = ("manifest", *_FORMS)
_WITH_OUTCOME = ("accept", "lookup", "close")


class Unreadable(Exception):
    """A reply that counts as no reply at all (WIR-037). Look the operation up.

    `refusal` says what was wrong with the body. It is None for an error object whose code
    this version does not know.
    """

    def __init__(self, reason: str, refusal: Refused | None = None):
        super().__init__(reason)
        self.refusal = refusal


def _check(form: str, body: Any) -> None:
    schema.definition(f"{_BODIES}#/$defs/body.{form}")(body, "The body")


def _known(operation: str) -> None:
    require(operation in OPERATIONS, "UNSUPPORTED_RECORD", f"This operation is not implemented: {operation[:80]}")


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def read_objects(body: Record) -> dict[str, bytes]:
    """The files of a message by their digests, for example the documents of a quote.

    A record of the message has to name each of them (WIR-043), so a file cannot arrive
    without a place where it belongs.
    """
    files = {}
    for text in body.get("objects", ()):
        data = unb64(text)
        files[raw_digest(data)] = data
    if files:
        named = set(_texts([value for name, value in body.items() if name not in ("objects", "evidence")]))
        require(files.keys() <= named, "BINDING_MISMATCH", "No record of the message names one of its objects")
    return files


def _inside(value: Any, *path: str) -> Any:
    """A member of a record that nobody has checked yet, or None."""
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def _orders_of(quote: Record, others: list[Record]) -> list[Record]:
    """The order that a quote names, out of the records that came with it."""
    orders = [record for record in others if record.get("type") == "wwap.order"]
    name = _inside(quote, "extensions", "order/1", "order_digest")
    if name is None:
        return orders
    orders = [order for order in orders if digest(order) == name]
    require(bool(orders), "BINDING_MISMATCH", "The order that the quote names is missing")
    return orders


def _check_quoted(body: Record, files: dict[str, bytes]) -> None:
    """The bytes of every document and of the goods have to be here before anybody accepts (WIR-030)."""
    documents = _inside(body["record"], "terms", "documents")
    wanted = [_inside(document, "content") for document in documents] if isinstance(documents, list) else []
    wanted += [_inside(order, "goods") for order in _orders_of(body["record"], body["with"])]
    found = [files.get(str(_inside(item, "digest"))) for item in wanted]
    require(None not in found, "BINDING_MISMATCH", "The bytes of a document or of the goods are missing")
    require(all(str(len(data)) == _inside(item, "size") for item, data in zip(wanted, found)), "BINDING_MISMATCH",
            "A document or the goods have another size than stated")
    require(sum(map(len, found)) <= MAX_CONTENT_BYTES, "MALFORMED",
            f"The documents and the goods are larger than {MAX_CONTENT_BYTES} bytes")


def check_request(operation: str, body: Any) -> Record:
    """Return the body of a request when it has exactly the members of its operation (WIR-043)."""
    _known(operation)
    if operation == "manifest":
        require(body == {}, "MALFORMED", "The body of a manifest request is empty")
        return body
    _check(_FORMS[operation][0], body)
    if operation == "quote":
        unb64(body["input"])
    read_objects(body)
    return body


def _check_outcome(body: Record) -> None:
    settled, answer, content = body["operation"], body["answer"], body["content"]
    require(settled is not None or body["receipt"] is not None, "MALFORMED",
            "The body has neither an operation nor a receipt")
    if content is not None:
        unb64(content)
        require(answer is not None, "BINDING_MISMATCH", "There is content without an answer")
    if answer is None:
        return
    require(settled is not None and settled.get("state") == "ready"
            and settled.get("answer_digest") == digest(answer), "BINDING_MISMATCH",
            "The operation in this body is not ready with this answer")


def _check_success(operation: str, body: Any) -> None:
    if operation == "manifest":
        require(isinstance(body, dict), "MALFORMED", "The reply is not a record")
        return
    _check(_FORMS[operation][1], body)
    files = read_objects(body)
    if operation in _WITH_OUTCOME:
        _check_outcome(body)
    if operation == "quote":
        _check_quoted(body, files)


def status_of(body: Record) -> int:
    """The HTTP status for a success body (WIR-043). A caller goes by the signed state and not by it."""
    return 202 if _inside(body, "operation", "state") in ("accepted", "unknown") else 200


def _stated(body: Record) -> Refused:
    """The error that an error object states."""
    try:
        _check("error", body)
    except Refused as error:
        raise Unreadable("The error object is not in the right form", error) from None
    if body["code"] not in registry("errors"):
        raise Unreadable("The error has a code that this version does not know")
    return Refused.from_problem(body)


def read_reply(operation: str, body: Any) -> Record:
    """Return the success body of a reply (WIR-043, 046, 050).

    Raises the `Refused` that the other side states in an error object. It is not signed,
    and its text is written by the other side. Raises `Unreadable` for everything else. Neither
    one says that an operation failed: only a signed record does.
    """
    _known(operation)
    if isinstance(body, dict) and "code" in body:  # No success body has this member (WIR-045).
        raise _stated(body)
    try:
        _check_success(operation, body)
    except Refused as error:
        raise Unreadable("The body is not one that this operation returns", error) from None
    return body

