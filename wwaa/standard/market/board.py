"""Unranked Market board pages and message checks (MKT-031 to 036)."""

from collections.abc import Iterable

from ..data import schema
from ..encoding import canonical, raw_digest
from ..records import Record
from .calls import form

FIELDS = ("digest", "title", "max_price", "slots", "choose", "offers_close")
MAX_PAGE = 16_384


def check_body(name: str, body: Record) -> None:
    form(name in ("body.call-list", "body.call-list-reply", "body.call-get", "body.call-get-reply"), "operation")
    schema.definition(f"urn:wwap:schema:market:1#/$defs/{name}")(body, name)
    if name == "body.call-list-reply":
        form(len(canonical(body)) <= MAX_PAGE, "page")


def page(received: Iterable[Record], at: str, topic: str | None, after: str | None, maximum: int) -> Record:
    """Page a board whose cursor is the local position. Never treat the page as a signed offer."""
    check_body("body.call-list", {"topic": topic, "after": after, "max": maximum})
    out = {"as_of": at, "calls": [], "after": after, "more": False}
    if after is not None:
        form(after.isascii() and after.isdecimal(), "cursor")
    start = int(after or 0)
    available = (
        row
        for row in received
        if int(row["position"]) > start
        and not row["ended"]
        and at < row["offers_close"]
        and (topic is None or topic in row["topics"])
    )
    item = next(available, None)
    while item is not None and len(out["calls"]) < maximum:
        # Look ahead first. JSON true is one byte shorter than false.
        following = next(available, None)
        row = {k: item[k] for k in FIELDS}
        candidate = {
            **out,
            "calls": [*out["calls"], row],
            "after": item["position"],
            "more": following is not None,
        }
        if len(canonical(candidate)) > MAX_PAGE:
            out["more"] = True
            break
        out, item = candidate, following
    check_body("body.call-list-reply", out)
    return out


def matches_edition(claim: Record, index: bytes) -> bool:
    """Check only the edition and exact index bytes. This does not measure conformance."""
    return (
        claim.get("document") == "WWAP-MARKET"
        and type(claim.get("document_version")) is int
        and claim["document_version"] == 1
        and claim.get("vectors") == raw_digest(index)
    )
