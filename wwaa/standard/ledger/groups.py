"""Membership, quorum and recovery rules for a reader of a book."""
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from itertools import accumulate

from .. import identity
from ..encoding import digest, parse_time
from ..errors import Refused
from ..mesh.books import promoted_member
from ..records import Record, require
from .forms import check, check_group


def tolerance(members: int, quorum: int, places: Iterable[int] | None = None,
              standby: int | None = None, standby_quorum: int | None = None) -> dict[str, int]:
    """The effect of losing whole locations, largest first (LDG-002)."""
    check_group(members, quorum)
    sizes = list(places) if places is not None else [1] * members
    require(all(type(n) is int and n > 0 for n in sizes) and sum(sizes) == members, "BINDING_MISMATCH",
            "Each member needs one location")
    sizes.sort(reverse=True)
    loss = members - quorum
    dishonest = quorum - loss - 1
    totals = list(accumulate(sizes))
    result = {"can_be_lost": loss, "can_be_dishonest": dishonest,
              "places_lost": sum(n <= loss for n in totals),
              "places_dishonest": sum(n <= dishonest for n in totals)}
    if standby is not None or standby_quorum is not None:
        require(standby is not None and standby_quorum is not None and loss >= 1, "MALFORMED",
                "A book with standby members must tolerate a missing member")
        check_group(standby, standby_quorum)
        result.update(standby_can_be_lost=standby - standby_quorum,
                      standby_can_be_dishonest=2 * standby_quorum - standby - 1, rescue_needs=loss + 1)
    return result


def after_rescue(members: int, quorum: int, old_members: int) -> Record:
    """Report the threshold under which the halted term can still decide (LDG-002)."""
    check_group(members, quorum)
    authorized(type(old_members) is int and members - quorum < old_members <= members)
    needed = old_members - (members - quorum)
    return {"old_members": old_members, "cheating_old_members_enough": needed, "warns": old_members < quorum}


@dataclass(frozen=True)
class Signature:
    """Result of checking a signature under WIR-021. None stands for an unchecked signature."""

    current: bool
    identity_key: bool
    signers: frozenset[str] = frozenset()


CheckSignature = Callable[[Record], Signature | None]


def historical(verify: CheckSignature) -> CheckSignature:
    """A checked signature can still support a past decision under LDG-010 or LDG-016."""
    def earlier(item: Record) -> Signature | None:
        checked = verify(item)
        if checked is not None:
            return Signature(True, checked.identity_key, checked.signers)
        return None
    return earlier


def current_keys(known: identity.Known, at: datetime, *,
                 planned_by: Mapping[str, str] | None = None) -> CheckSignature:
    """A reader with current WIR-024 evidence and no archived signatures.

    A reader with historical evidence can supply a verifier that also checks
    those signatures under LDG-014. Never infer prior authority from an
    unverified time of issue. For a planned change to another writer,
    map the turn digest to the preceding writer in the verified history.
    """
    def verify(record: Record) -> Signature | None:
        kind = record["type"]
        try:
            if kind == "wwap.turn" and record["reason"] == "planned":
                check(record, kind)
                candidate = record["writer"]
                previous = (planned_by or {}).get(digest(record), candidate)
                signers = sorted({previous, candidate})
                checked = identity.check_signers(record, signers, "write-book", known, at)
                return Signature(True, checked[candidate] is None, frozenset(checked))
            if kind in ("wwap.book", "wwap.book-consent"):
                # Only consent() for an LDG-059 promotion accepts a working key here.
                who = record["issuer"]
                role = "write-book" if kind == "wwap.book" else "cosign"
                signed = identity.check_signers(record, [who], role, known, at)[who]
            else:
                signed = identity.check_statement(record, kind, known, at)
        except Refused:
            return None
        return Signature(current=True, identity_key=signed is None)

    return verify


def bound(condition: bool) -> None:
    require(condition, "BINDING_MISMATCH", "These records do not describe the same history")


def authorized(condition: bool) -> None:
    require(condition, "NOT_AUTHORIZED", "Insufficient authority for this book")


def participants(term: Record) -> set[str]:
    return {*term["writers"], *term["members"], *(term["standby"] or ())}


class MissingConsent(Refused):
    """During recovery a missing consent may still arrive (LDG-061)."""

    def __init__(self):
        super().__init__("NOT_AUTHORIZED", "A required consent for this book is missing")


def consent(term: Record, signatures: list[Record], previous: Record | None, verify: CheckSignature,
            *, proposal: bool = False) -> str | None:
    """Check consent of everyone named, or the narrower LDG-059 promotion rule."""
    name = digest(term)
    new_member = promoted_member(term, previous) if previous and not term["rescue"] else None
    agreed = set()
    for record in (term, *signatures):
        if record is not term:
            check(record, "wwap.book-consent")
            bound(record["book_record"] == name)
        status = verify(record)
        authorized(status is not None and (status.identity_key or new_member is not None))
        if proposal:
            authorized(status.current)
        agreed.add(record["issuer"])
    if proposal or new_member is not None:
        authorized(previous is not None)
        if len(agreed.intersection(previous["members"])) < previous["quorum"]:
            raise MissingConsent()
    if new_member is not None:
        required = {new_member}
    else:
        required = participants(term)
        if term["carried"]:
            required.add(term["carried"]["keeper"])
    if not required <= agreed:
        raise MissingConsent()
    return new_member


def check_statement(item: Record, kind: str, subject: Record, history: Record, term: Record, name: str) -> None:
    eligible = term["standby"] if kind in ("rescue", "rescue-seen") else term["members"]
    check(item, "wwap.cosign")
    bound(item["statement"] == kind and item["subject"] == name and item["book"] == subject["book"]
          and item["term"] == term["term"] and item["size"] == history["size"] and item["root"] == history["root"])
    authorized(eligible is not None and item["issuer"] in eligible)
    if kind in ("checkpoint", "turn"):
        bound(item["epoch"] == subject["epoch"])
    if kind == "ready":
        bound(item["epoch"] == "0")


def checked_votes(kind: str, subject: Record, history: Record, term: Record, statements: Iterable[Record],
                  verify: CheckSignature) -> Iterable[Record]:
    """Yield the statements that count now, after checking their subject and signers."""
    name = digest(subject)
    for item in statements:
        check_statement(item, kind, subject, history, term, name)
        status = verify(item)
        if status is None:
            continue
        if kind in ("stop", "rescue"):
            authorized(status.identity_key)
        if status.current or kind == "turn":
            yield item


def votes(kind: str, subject: Record, history: Record, term: Record, statements: list[Record],
          verify: CheckSignature) -> dict[str, set[str]]:
    """Count distinct members in each epoch or rescue round under LDG-014."""
    groups: dict[str, set[str]] = defaultdict(set)
    for item in checked_votes(kind, subject, history, term, statements, verify):
        groups[item["epoch"]].add(item["issuer"])
    return groups


def successor(previous: Record, term: Record) -> None:
    """Membership entries, consent checks and term proofs have the same link."""
    prior = digest(previous)
    bound(term["previous"] == prior and term["book"] == (previous["book"] or prior)
          and int(term["term"]) == int(previous["term"]) + 1)


def check_entry(term: Record, entry: Record) -> None:
    """Bind a membership entry to the unique record of the next term (LDG-020)."""
    bound(entry["kind"] == "members" and entry["records"] == [digest(term)])
    require(parse_time(entry["recorded_at"]) < parse_time(term["enter_by"]), "NOT_CURRENT",
            "The term must be entered before its deadline")


def check_change(previous: Record, term: Record, entry: Record, history: Record,
                 consents: list[Record], ready: list[Record], *, verify: CheckSignature) -> None:
    """Check LDG-020 evidence before accepting a proposed membership entry.

    Supply the certified previous term and the size and root of the local
    history just before entry. This does not certify the entry or vote for it.
    """
    check(previous, "wwap.book")
    check(term, "wwap.book")
    check(entry, "wwap.entry")
    successor(previous, term)
    bound(term["rescue"] is None and term["book"] == entry["book"] and entry["position"] == history["size"])
    check_entry(term, entry)
    promoted = consent(term, consents, previous, verify, proposal=True)
    check_ready(term, history, ready, verify, promoted)


def check_ready(term: Record, history: Record, ready: list[Record], verify: CheckSignature,
                promoted: str | None = None) -> None:
    """Each new member holds the history and a quorum checked it from the start."""
    prepared, complete = set(), set()
    name = digest(term)
    for item in ready:
        check_statement(item, "ready", term, history, term, name)
        status = verify(item)
        authorized(status is not None and status.current)
        prepared.add(item["issuer"])
        if item["ready_from"] == {"held": "0", "checked": "0"}:
            complete.add(item["issuer"])

    required = {promoted} if promoted is not None else set(term["members"])
    require(required <= prepared, "EVIDENCE_MISSING", "A required member has not confirmed this history")
    authorized(len(complete) >= term["quorum"])
