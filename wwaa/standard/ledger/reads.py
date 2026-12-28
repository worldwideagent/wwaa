"""Read a book (LDG-037, LDG-038). The caller authenticates the parties and checks coverage."""
from collections.abc import Collection, Iterable

from ..data import schema
from ..encoding import digest, parse, raw_digest, unb64
from ..errors import Refused
from ..records import Record, require
from . import forms, groups


def check_body(body: Record, *, reply: bool) -> None:
    """Check the form of the question or answer. Verify signatures and coverage separately."""
    kind = "body.book-read-reply" if reply else "body.book-read"
    schema.definition(f"urn:wwap:schema:ledger:1#/$defs/{kind}")(body, "body")
    if not reply:
        forms.check(body["record"], "wwap.book-read")


def read_objects(names: Collection[str], objects: Iterable[str]) -> dict[str, bytes]:
    """Return the supplied objects by requested name. Omission proves nothing."""
    requested = set(names)
    found = {}
    for text in objects:
        data = unb64(text)
        name = raw_digest(data)
        if name not in requested:
            try:
                name = digest(parse(data))
            except Refused:
                raise Refused("BINDING_MISMATCH", "Unrequested object") from None
        require(name in requested and name not in found, "BINDING_MISMATCH",
                "Unrequested or repeated object")
        found[name] = data
    return found


def positions(entries: Iterable[Record], names: Collection[str]) -> list[int]:
    """Positions to show in a certificate for these LDG-041 names, even after expiry."""
    wanted = set(names)
    last = {}
    for entry in entries:
        for item in entry["names"]:
            name = item["name"]
            if name in wanted:
                last[name] = max(last.get(name, -1), int(entry["position"]))
    return sorted(set(last.values()))


def check_writer(asked: str, current: str) -> None:
    """Only the current writer answers Core questions, such as a lookup."""
    require(asked == current, "EPOCH_ENDED", "Core question for another writer")


def _joining(asker: str, term: Record, proposed: Record, consents: Iterable[Record],
             verify: groups.CheckSignature) -> bool:
    """Consent for disclosure uses identity keys even for a light replacement."""
    forms.check(proposed, "wwap.book")
    try:
        groups.successor(term, proposed)
    except Refused:
        return False
    if asker not in groups.participants(proposed):
        return False
    name = digest(proposed)
    agreed = set()
    for statement in (proposed, *consents):
        if statement is not proposed:
            forms.check(statement, "wwap.book-consent")
            if statement["book_record"] != name:
                continue
        who = statement["issuer"]
        if who in term["members"] and who not in agreed:
            status = verify(statement)
            if status and status.current and status.identity_key:
                agreed.add(who)
    return len(agreed) >= term["quorum"]


def can_read(term: Record, asker: str | None, *, entry: Record | None = None,
             signers: Collection[str] = (), books: Collection[str] = (),
             proposed: Record | None = None, consents: Iterable[Record] = (),
             verify: groups.CheckSignature | None = None) -> bool:
    """Decide whether to give this entry, or a row or node when entry is omitted.

    Supply the confirmed term and the authenticated asker (None for anonymous).
    Derive signers from records in this entry and books from the asker's
    verified memberships and writer roles. Never take these lists from a request.
    """
    if entry is not None:
        if entry["book"] != (term["book"] or digest(term)):
            return False
        if entry["kind"] in ("limit", "turn", "members"):
            return True
    if asker is None:
        return False
    if asker in groups.participants(term) or asker in term["rules"]["readers"]:
        return True
    if proposed is not None and verify is not None and _joining(asker, term, proposed, consents, verify):
        return True
    if entry is None:
        return False
    if asker in signers or any(posting["account"] == asker for posting in entry["postings"]):
        return True
    if entry["to"] and entry["to"]["account"] == asker:
        return True
    return any(link and link["book"] in books for link in (entry["from"], entry["to"]))
