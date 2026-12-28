"""Membership, quorum and recovery rules for a reader of a book."""
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from itertools import accumulate

from .. import identity
from ..encoding import digest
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


CheckSignature = Callable[[Record], Signature | None]


def current_keys(known: identity.Known, at: datetime) -> CheckSignature:
    """A reader with current WIR-024 evidence and no archived signatures.

    A reader with historical evidence can supply a verifier that also checks
    those signatures under LDG-014. Never infer prior authority from an
    unverified time of issue.
    """
    def verify(record: Record) -> Signature | None:
        kind = record["type"]
        try:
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


def consent(term: Record, signatures: list[Record], previous: Record | None, verify: CheckSignature) -> None:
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
        agreed.add(record["issuer"])
    if new_member is not None:
        authorized(new_member in agreed and len(agreed.intersection(previous["members"])) >= previous["quorum"])
    else:
        required = participants(term)
        if term["carried"]:
            required.add(term["carried"]["keeper"])
        authorized(required <= agreed)


def votes(kind: str, subject: Record, history: Record, term: Record, statements: list[Record],
          verify: CheckSignature) -> dict[str, set[str]]:
    """Count distinct members in each epoch or rescue round under LDG-014."""
    eligible = term["standby"] if kind == "rescue" else term["members"]
    groups: dict[str, set[str]] = defaultdict(set)
    name = digest(subject)
    for item in statements:
        check(item, "wwap.cosign")
        bound(item["statement"] == kind and item["subject"] == name and item["book"] == subject["book"]
              and item["term"] == term["term"] and item["size"] == history["size"] and item["root"] == history["root"])
        authorized(item["issuer"] in eligible)
        if kind in ("checkpoint", "turn"):
            bound(item["epoch"] == subject["epoch"])
        if kind == "stop":
            bound(item["epoch"] == "0")
        status = verify(item)
        if status is None:
            continue
        if kind in ("stop", "rescue"):
            authorized(status.identity_key)
        if status.current or kind == "turn":
            groups[item["epoch"]].add(item["issuer"])
    return groups
