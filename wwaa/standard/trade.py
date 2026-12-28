"""The calculations and decisions of WWAP Trade (trade.md).

A record goes through `check_record` and its signatures through `identity` before it
comes here. These functions then compare it with other records, calculate, and decide.
None of them reads a clock: `at` is always the time of the party that decides.

`Hold`, `PledgeHold`, `CoverHold` and `Reservation` never change. Each step returns the
next one, or the same object when nothing changed. Store the result before you answer.
When a step raises `Refused`, keep the one you have.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from graphlib import CycleError, TopologicalSorter
from types import MappingProxyType
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence, TypeVar

from . import hold_history, order_terms, records, suites
from .data.schema import strictly_sorted
from .encoding import canonical, digest, format_time, parse_time, raw_digest, signed_bytes, unb64
from .errors import Contradiction, Refused
from .exchange import _after_pause, after_pauses, check_acceptance, pause_extension
from .identity import Delegation, Known, check_signers, check_statement
from .records import asset_of, check_period, check_start, counter, require, seconds_between

Record = Mapping[str, Any]
_Single = TypeVar("_Single", bound="SingleHold")

EXTENSIONS = ("arbiter-from/1", "pay-out/1", "order/1")
MILLION = 1_000_000
MAX_PRESENTATION_SECONDS = 600
TWO_DAYS_SECONDS = 172_800
MAX_RELEASE_NUMBERS = 1_000
SINGLE_SLICE = "all"
_TIMES_OF_A_HOLD = frozenset({"until", "recorded_at", "confirm_by", "last_hour"})
_DELTA = re.compile(r"0|-?[1-9][0-9]{0,37}")
_NUMBER = re.compile(r"[1-9][0-9]{0,37}")
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")
_CLAIM_UNITS = frozenset({"job", "person", "hour", "item"})


def _bound(holds: bool, detail: str) -> None:
    require(holds, "BINDING_MISMATCH", detail)


# Numbers and times

def split(amount: int, weights: Sequence[int]) -> list[int]:
    """Share whole units by whole weights (TRD-040). The only split in this package.

    Units left over go one each to the largest remainders, and among equal ones to the
    first in the list. Put the weights in the order of the terms, or in the byte order
    of the payees when the terms give no order.
    """
    if any(type(value) is not int or value < 0 for value in (amount, *weights)):
        raise ValueError("Amounts and weights are whole numbers from zero")
    whole = sum(weights)
    if whole == 0:
        return [0] * len(weights)
    shares = [amount * weight // whole for weight in weights]
    by_remainder = sorted(range(len(weights)), key=lambda i: (-(amount * weights[i] % whole), i))
    for index in by_remainder[:amount - sum(shares)]:
        shares[index] += 1
    return shares


def _second(at: datetime) -> datetime:
    """The instant as a record states it: UTC, without a part of a second."""
    if at.tzinfo is None:
        raise ValueError("An instant needs a time zone")
    return at.astimezone(timezone.utc).replace(microsecond=0)


def _after(start: datetime, seconds: int) -> datetime:
    try:
        return start + timedelta(seconds=seconds)
    except OverflowError:
        raise Refused("MALFORMED", "A period ends after the year 9999") from None


# Published work, section 1

@dataclass(frozen=True)
class Work:
    """What a user of a module or an answer has to remember about it (TRD-003).

    `sources` and `contents` are digests. A source can name a record or one of the
    parts of a record, so both lead back to it.
    """
    issuer: str
    sources: tuple[str, ...] = ()
    contents: tuple[str, ...] = ()


def work_of(record: Record) -> Work:
    """The `Work` of a module or an answer."""
    parts = record["parts"] if record["type"] == "wwap.module" else [{"content": record["content"]}]
    return Work(record["issuer"], tuple(source["digest"] for source in record["sources"]),
                tuple(part["content"]["digest"] for part in parts))


def check_next_edition(earlier: Record, later: Record) -> None:
    """A correction is a new edition by the same issuer that names the one before it (TRD-001, 002)."""
    for member in ("issuer", "module_id"):
        _bound(earlier[member] == later[member], f"The editions differ in {member}")
    _bound(int(later["edition"]) == int(earlier["edition"]) + 1, "The edition is not the next one")
    _bound(later["previous"] == digest(earlier), "previous names another edition")


def notices_in_force(works: Mapping[str, Work], notices: Mapping[str, Record]) -> dict[str, Record]:
    """The notices that have their effect, by digest (TRD-002).

    `works` holds what this user knows about each record, by digest. A correction or
    withdrawal counts only from the issuer of its subject. When the issuer of a subject
    is not known here, its notice has no effect until the subject is fetched. A
    withdrawal that its own issuer took back is left out.
    """
    withdrawals = {name: notice for name, notice in notices.items() if notice["kind"] == "withdrawn"}
    taken_back = {notice["subject"] for notice in notices.values()
                  if notice["kind"] == "reinstated" and notice["subject"] in withdrawals
                  and withdrawals[notice["subject"]]["issuer"] == notice["issuer"]}

    def counts(name: str, notice: Record) -> bool:
        if notice["kind"] in ("disputed", "confirmed"):
            return True
        subject = works.get(notice["subject"])
        return (notice["kind"] in ("corrected", "withdrawn") and name not in taken_back
                and subject is not None and subject.issuer == notice["issuer"])
    return {name: notice for name, notice in notices.items() if counts(name, notice)}


def withdrawn(works: Mapping[str, Work], notices: Mapping[str, Record]) -> set[str]:
    """Records that allow no new use (TRD-002). Old uses and receipts stay as they are."""
    return {notice["subject"] for notice in notices_in_force(works, notices).values()
            if notice["kind"] == "withdrawn"}


def needs_review(works: Mapping[str, Work], notices: Mapping[str, Record]) -> set[str]:
    """Stored items that depend on corrected or withdrawn work, through every source (TRD-003).

    Calculate it again from all notices each time. A mark that only a withdrawal had
    set then disappears when the withdrawal is taken back.
    """
    users: dict[str, set[str]] = defaultdict(set)
    for name, work in works.items():
        for source in work.sources:
            users[source].add(name)
    waiting = [notice["subject"] for notice in notices_in_force(works, notices).values()
               if notice["kind"] in ("corrected", "withdrawn")]
    found: set[str] = set()
    done: set[str] = set()
    while waiting:
        name = waiting.pop()
        if name in done:
            continue
        done.add(name)
        reached = set().union(*(users[source] for source in (name, *works[name].contents)))
        found |= reached
        waiting += reached
    return found


def review_on_use(name: str, works: Mapping[str, Work], notices: Mapping[str, Record],
                  marked: Collection[str] = ()) -> bool:
    """Check before use, even if the current markings have only reached some sources (TRD-003)."""
    return name in marked or name in needs_review(works, notices)


def notices_about(name: str, work: Work, notices: Mapping[str, Record]) -> list[str]:
    """What the issuer of a work answers to somebody who sends it back: digests of notices (TRD-003).

    `name` is the digest of the work, and `notices` are all that the issuer knows. The
    answer has those about the work and about the sources that it lists, by anybody. It
    also has those that take back one of them, because the asker would otherwise keep a
    mark without a reason.
    """
    found = {key for key, notice in notices.items() if notice["subject"] in (name, *work.sources)}
    found |= {key for key, notice in notices.items() if notice["kind"] == "reinstated" and notice["subject"] in found}
    return sorted(found)


def uses_to_review(notice: Record, uses: Mapping[str, datetime]) -> list[str]:
    """Which uses of its subject a correction or withdrawal puts in doubt (TRD-002).

    `uses` maps a name to the time of the use. Without `applies_from` the notice says
    nothing about the beginning, so every use is listed. Mark them. Do not rewrite them.
    """
    if notice["kind"] not in ("corrected", "withdrawn"):
        return []
    since = notice["applies_from"]
    return sorted(name for name, used in uses.items() if since is None or used >= parse_time(since))


def check_work_terms(terms: Record) -> None:
    """A share has payees, and no share has none (TRD-004, TRD-005 point 7)."""
    _bound((terms["share_ppm"] == 0) == (not terms["payees"]), "A share needs a payee, and payees need a share")


def check_terms_open(terms: Record, at: datetime, ended: bool = False) -> None:
    """Terms allow a new agreement up to and including `accept_until` (TRD-004).

    Set `ended` when a withdrawal of the terms is in force. Agreements that were
    accepted before stay valid, so never use this for them.
    """
    check_start(terms["issued_at"], at)
    require(not ended and _is_open(terms, at), "NOT_CURRENT", "These terms are closed for new agreements")


def _is_open(terms: Record, at: datetime) -> bool:
    until = terms["accept_until"]
    return until is None or _second(at) <= parse_time(until)


def allowed_uses(terms: Record | None) -> set[str]:
    """What others may do with a work. Without terms they may only read it (TRD-004)."""
    return {"read"} if terms is None else set(terms["uses"])


def uses_beyond_sources(uses: Iterable[str], sources: Iterable[Record | None]) -> list[str]:
    """Uses that new terms must not allow, because a source does not (TRD-005 point 6)."""
    allowed = [allowed_uses(terms) for terms in sources]
    return sorted(use for use in set(uses) if any(use not in source for source in allowed))


def share_due(total: int, paid: int, share_ppm: int) -> int:
    """What one more sale adds to the share of a source (TRD-005 point 3).

    `total` is the sum of all sales under these terms with this one, and `paid` is what
    the earlier ones paid. Count a sale only when its answer listed the source.
    """
    return max(0, total * share_ppm // MILLION - paid)


@dataclass(frozen=True)
class SourceShare:
    """The share of one source in one quote. `names` are the digests that mean this source."""
    issuer: str
    module_id: str
    names: frozenset[str]
    payees: tuple[Record, ...]


def one_per_source(modules: Iterable[Record]) -> dict[tuple[str, str], frozenset[str]]:
    """Group modules that count as one source: all editions and parts of one work (TRD-005 point 2)."""
    names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for module in modules:
        names[module["issuer"], module["module_id"]] |= {digest(module), *work_of(module).contents}
    return {work: frozenset(found) for work, found in names.items()}


def source_share(terms: Record, modules: Iterable[Record], *, total: int, paid: int, record_keeper: str,
                 at: datetime, consents: Iterable[str] = (), ended: bool = False) -> SourceShare:
    """The payees that a quote has to name for one source (TRD-005).

    `total` and `paid` are those of `share_due`. `consents` are payees that agreed to
    this record keeper in a signed record of their own.
    """
    check_work_terms(terms)
    check_terms_open(terms, at, ended)
    require("build-on" in terms["uses"], "USE_NOT_OFFERED", "The source does not allow others to build on it")
    work = (terms["issuer"], terms["module_id"])
    grouped = one_per_source(modules)
    _bound(set(grouped) == {work}, "The terms are for another work")
    if record_keeper not in terms["record_keepers"]:
        missing = {payee["identity"] for payee in terms["payees"]} - set(consents)
        require(not missing, "NOT_AUTHORIZED", "A payee of the source did not accept this record keeper")
    amounts = split(share_due(total, paid, terms["share_ppm"]),
                    [int(payee["weight"]) for payee in terms["payees"]])
    payees = tuple({"identity": payee["identity"], "role": payee["role"], "amount": counter(amount)}
                   for payee, amount in zip(terms["payees"], amounts))
    return SourceShare(*work, grouped[work], payees)


def quote_payees(price: int, own: Sequence[Record], shares: Sequence[SourceShare],
                 most: int | None = None) -> list[Record]:
    """All payees of a quote: the seller's own and those of each source (TRD-005 points 1, 2 and 4).

    `most` is the largest sum that the seller gives to its sources. A share is never
    cut. When the sum is above `most`, there is no quote.
    """
    _bound(len({(share.issuer, share.module_id) for share in shares}) == len(shares),
           "One work is counted as two sources")
    payees = [payee for share in shares for payee in share.payees]
    given = records.total(payees)
    require(given <= (price if most is None else most), "NOT_AVAILABLE",
            "The shares of the sources are more than the seller gives")
    whole = [*own, *payees]
    _bound(records.total(whole) == price, "The payees do not add up to the price")
    return whole


def charge_amounts(own: Sequence[Record], shares: Sequence[SourceShare], answer: Record) -> list[str] | None:
    """The value of the extension `charge/1` in this answer, or None when it needs none (TRD-005 point 5).

    It has one amount for each payee in the order of `quote_payees`, and `"0"` for each
    payee of a source that the answer does not list. None means that the whole price is
    charged.
    """
    listed = {source["digest"] for source in answer["sources"]}
    price = [payee["amount"] for payee in [*own, *(payee for share in shares for payee in share.payees)]]
    amounts = [payee["amount"] for payee in own]
    for share in shares:
        amounts += [payee["amount"] if share.names & listed else "0" for payee in share.payees]
    return None if amounts == price else amounts


def unclaimed_share(provider: str, amount: int) -> tuple[Record, str]:
    """A part that a tariff keeps for sources when no source is owed it (TRD-005 point 7).

    Returns the payee for the quote, who is the provider itself, and the sentence for
    `limits` of the answer. A share without a payee is not allowed.
    """
    return ({"identity": provider, "role": "provider", "amount": counter(amount)},
            f"The provider knows of no source that is owed the {amount} units that its tariff keeps for sources.")


# The order, section 2.1

def _by_name(order: Record) -> dict[str, Record]:
    return {part["slice_id"]: part for part in order["slices"]}


def _dependents(order: Record, slice_id: str) -> set[str]:
    """Every slice that waits for this one, directly or through others."""
    found = {slice_id}
    grown = True
    while grown:
        more = {part["slice_id"] for part in order["slices"] if found & set(part["depends_on"])} - found
        found |= more
        grown = bool(more)
    return found - {slice_id}


def _waits_for(order: Record, slice_id: str) -> set[str]:
    return {name for name in _by_name(order) if slice_id in _dependents(order, name)}


def check_order(order: Record, *, under_call: bool = False) -> None:
    """The rules that an order keeps on its own (TRD-006, 007)."""
    _order(order)
    parts = _by_name(order)
    _bound(all(int(part["amount"]) > 0 for part in order["slices"]), "A slice has no amount")
    _bound(records.total(order["slices"]) == int(order["price"]["amount"]),
           "The slices do not add up to the price")
    confirm_by = parse_time(order["confirm_by"])
    _bound(all(parse_time(part["deadline"]) > confirm_by for part in order["slices"]),
           "A deadline is not later than confirm_by")
    _bound(all(name in parts for part in order["slices"] for name in part["depends_on"]),
           "A slice depends on an unknown slice")
    try:
        TopologicalSorter({name: part["depends_on"] for name, part in parts.items()}).prepare()
    except CycleError:
        raise Refused("BINDING_MISMATCH", "The slices depend on each other in a circle") from None
    order_terms.chosen_by(order, under_call=under_call)
    latest_hold(order)


def check_assisted_order(order: Record) -> None:
    """An order that was placed for a person who acts without a device (TRD-048).

    That person cannot object quickly, so nothing may be paid out by silence.
    """
    check_order(order)
    _bound(order["arbiter"] is not None, "Nobody can decide an objection of this person")
    _bound(order["object_within_seconds"] >= TWO_DAYS_SECONDS, "The time for objections is below two days")
    _bound(all(part["if_silent"] == "return" for part in order["slices"]), "Silence would pay a slice out")


@dataclass(frozen=True)
class Consent:
    """What one person has in an order: the slices that it is paid for, and those whose event it states."""
    slice_ids: tuple[str, ...] = ()
    events: tuple[str, ...] = ()
    statement: Record | None = field(default=None, compare=False)


def part_of(order: Record, person: str) -> Consent:
    """What the consent of this person has to say, with nothing more and nothing less (TRD-008)."""
    return Consent(tuple(part["slice_id"] for part in order["slices"] if part["payee"] == person),
                   tuple(part["slice_id"] for part in order["slices"] if part["event_by"] == person))


def people_to_ask(order: Record) -> list[str]:
    """Everyone who has to agree besides the issuer and the caller: payees, those who state events, the arbiter."""
    found = [person for part in order["slices"] for person in (part["payee"], part["event_by"])]
    return [person for person in dict.fromkeys([*found, order["arbiter"]])
            if person not in (None, order["issuer"], order["caller"])]


def check_consents(order: Record, consents: Mapping[str, Consent], at: datetime, *, terms: Iterable[Record] = (),
                   agreed: Iterable[str] = (), models: Mapping[str, Record] = MappingProxyType({}),
                   notices: Mapping[str, Record] = MappingProxyType({})) -> None:
    """Everyone to whom the order gives a payment or a duty agreed to it (TRD-008).

    `consents` comes from `consented`. `terms` are work-terms that the caller sends in
    place of the consent of a source. `agreed` are those who agreed in advance by a
    confirmed notice about a call for work (WWAP Market). It counts for a duty, not for a
    payment. The caller checks this before it accepts, and the record keeper before it
    sets money aside. `models` and `notices` hold verified records by digest.
    """
    for person, consent in consents.items():
        _bound(consent == part_of(order, person), "A consent differs from the order")
        if person == order["arbiter"]:
            order_terms.check_ties(order, consent.statement)
    in_advance = {person for person in agreed if not part_of(order, person).slice_ids}
    in_advance.update(order_terms.model_consents(order, models, notices, at))
    missing = [person for person in people_to_ask(order) if person not in consents and person not in in_advance]
    require(_paid_by_terms(order, missing, terms, at), "NOT_AUTHORIZED",
            "Somebody with a payment or a duty did not agree to this order")


def _paid_by_terms(order: Record, people: Sequence[str], terms: Iterable[Record], at: datetime) -> bool:
    """Whether work-terms can stand in for the consent of all these people (TRD-008).

    The order has to pay every share in full. One amount never pays two sources, so the
    shares of several terms are added. What the running total of the seller adds to a
    share (TRD-005) is not visible here.
    """
    for person in people:
        part = part_of(order, person)
        roles = {entry["role"] for entry in order["slices"] if entry["payee"] == person}
        if roles != {"source"} or part.events:
            return False
    used = [entry for entry in terms if order["record_keeper"] in entry["record_keepers"] and _is_open(entry, at)
            and any(payee["identity"] in people for payee in entry["payees"])]
    named = {payee["identity"] for entry in used for payee in entry["payees"] if payee["role"] == "source"}
    if not named.issuperset(people):
        return False
    left = defaultdict(int, _by_payee(order["slices"], "payee"))
    missing = []                        # for each source: its payees, and the units that rounding left over
    for entry in used:
        share = int(order["price"]["amount"]) * entry["share_ppm"] // MILLION
        weights = [int(payee["weight"]) for payee in entry["payees"]]
        parts = [share * weight // sum(weights) for weight in weights]
        payees = [(payee["identity"], payee["role"]) for payee in entry["payees"]]
        for payee, amount in zip(payees, parts):
            left[payee] -= amount
        missing.append((set(payees), share - sum(parts)))
    if min(left.values()) < 0 or any(sum(left[payee] for payee in payees) < units for payees, units in missing):
        return False
    everyone = set().union(*(payees for payees, _ in missing))
    return sum(left[payee] for payee in everyone) >= sum(units for _, units in missing)


def consented(order: Record, consents: Iterable[Record], ended: Iterable[str] = ()) -> dict[str, Consent]:
    """What people agreed to in signed consents. `ended` holds the digests of those withdrawn in time."""
    found: dict[str, Consent] = {}
    gone, name = set(ended), digest(order)
    for record in consents:
        _bound(record["order_digest"] == name, "A consent is for another order")
        if digest(record) not in gone:
            statement = record.get("extensions", {}).get("arbiter-statement/1")
            if record["issuer"] == order["arbiter"]:
                if statement is None:
                    continue
                order_terms.check_ties(order, statement)
            consent = Consent(tuple(record["slice_ids"]), tuple(record["events"]), statement)
            _bound(found.setdefault(record["issuer"], consent) == consent, "One person signed two different consents")
    return found


def _by_payee(entries: Iterable[Record], identity: str) -> dict[tuple[str, str], int]:
    sums: dict[tuple[str, str], int] = defaultdict(int)
    for entry in entries:
        sums[entry[identity], entry["role"]] += int(entry["amount"])
    return dict(sums)


def check_quote_payees(order: Record, payees: Iterable[Record]) -> None:
    """The quote shows for each identity and role what the slices add up to (TRD-008)."""
    _bound(_by_payee(order["slices"], "payee") == _by_payee(payees, "identity"),
           "The payees of the quote are not those of the order")


def order_of_quote(quote: Record) -> str | None:
    """The digest of the order that a quote sells, or None for a quote without an order."""
    extension = quote.get("extensions", {}).get("order/1")
    return None if extension is None else extension["order_digest"]


def check_order_quote(order: Record, quote: Record) -> None:
    """A quote and the order that it sells agree with each other (TRD-006, 008)."""
    _bound(order_of_quote(quote) == digest(order), "The quote is for another order")
    for member in ("issuer", "caller", "price", "rail", "record_keeper"):
        _bound(quote[member] == order[member], f"The quote and the order differ in {member}")
    check_quote_payees(order, quote["terms"]["payees"])


def latest_after(order: Record, slice_id: str, deadline: str) -> datetime:
    """What to show before extending a waiting slice of a new order (TRD-038)."""
    parts = _by_name(order)
    _bound(slice_id in parts, "The order has no such slice")
    added = parse_time(deadline) - parse_time(parts[slice_id]["deadline"])
    require(added > timedelta(0), "NOT_CURRENT", "The deadline has to be later")
    names = {slice_id, *_dependents(order, slice_id)}
    return latest_hold({**order, "slices": [
        {**part, "deadline": format_time(parse_time(part["deadline"]) + added)} if name in names else part
        for name, part in parts.items()]})


def latest_hold(order: Record) -> datetime:
    """The latest instant at which money of this order can still be held (TRD-009).

    This bound precedes any later settlement or keeper pause (WIR-057).
    """
    arbiter = 0 if order["arbiter"] is None else order["decide_within_seconds"] * len(order["slices"])
    return _after(max(parse_time(part["deadline"]) for part in order["slices"]),
                  order["object_within_seconds"] + arbiter)


@dataclass(frozen=True)
class SliceFacts:
    """What a payee has to see before it agrees to a slice (TRD-008)."""
    slice_id: str
    payee: str
    role: str
    amount: int
    event: str
    stated_by: str
    stated_by_caller: bool
    stated_by_payees_of: tuple[str, ...]
    deadline: datetime
    if_silent: str
    waits_for: tuple[str, ...]
    arbiter: str | None


@dataclass(frozen=True)
class DutyFacts:
    """What somebody has to see before it agrees to a duty without a payment for it (TRD-008).

    `latest` is the last date on which the duty can still be asked for. Only a pause of
    the record keeper, or a later deadline that the payees agree to, can move it.
    """
    states: tuple[SliceFacts, ...]
    decides_disputes: bool
    decide_within_seconds: int
    if_undecided: str
    latest: datetime


@dataclass(frozen=True)
class OrderFacts:
    """What a caller has to see before it accepts an order (TRD-009).

    When the seller stays silent until `confirm_by`, everything returns. When nobody
    states an event, `if_silent` of the slice decides. When the arbiter stays silent,
    `if_undecided` decides.
    """
    latest_hold: datetime
    paid_without_last: int
    confirm_by: datetime
    object_within_seconds: int
    arbiter: str | None
    decide_within_seconds: int
    if_undecided: str
    seller_keeps_the_record: bool
    slices: tuple[SliceFacts, ...]


def slice_facts(order: Record, slice_id: str) -> SliceFacts:
    part = _by_name(order)[slice_id]
    return SliceFacts(
        slice_id=slice_id, payee=part["payee"], role=part["role"], amount=int(part["amount"]),
        event=part["event"], stated_by=part["event_by"], stated_by_caller=part["event_by"] == order["caller"],
        stated_by_payees_of=tuple(other["slice_id"] for other in order["slices"]
                                  if other["payee"] == part["event_by"]),
        deadline=parse_time(part["deadline"]), if_silent=part["if_silent"],
        waits_for=tuple(sorted(_waits_for(order, slice_id))), arbiter=order["arbiter"])


def duty_facts(order: Record, person: str) -> DutyFacts:
    """The duties of somebody who states an event or decides disputes. Without any, it is a mistake to ask."""
    states = tuple(slice_facts(order, name) for name in part_of(order, person).events)
    decides = person == order["arbiter"]
    if not states and not decides:
        raise ValueError("This person has no duty in the order")
    latest = latest_hold(order)
    if not decides:
        # A dispute stops deadlines. Each one ends a slice for good, so there are no more than slices.
        stops = 0 if order["arbiter"] is None else order["decide_within_seconds"] * len(order["slices"])
        latest = _after(max(facts.deadline for facts in states), stops)
    return DutyFacts(states=states, decides_disputes=decides, decide_within_seconds=order["decide_within_seconds"],
                     if_undecided=order["if_undecided"], latest=latest)


def paid_without_last(order: Record) -> int:
    """How much can be paid although the slice with the latest deadline never arrives (TRD-009).

    When several slices share that deadline, it is the largest of their results.
    """
    parts, price = _by_name(order), int(order["price"]["amount"])
    last = max(parse_time(part["deadline"]) for part in order["slices"])
    return max(price - sum(int(parts[name]["amount"]) for name in {slice_id, *_dependents(order, slice_id)})
               for slice_id, part in parts.items() if parse_time(part["deadline"]) == last)


def order_facts(order: Record) -> OrderFacts:
    return OrderFacts(
        latest_hold=latest_hold(order), paid_without_last=paid_without_last(order),
        confirm_by=parse_time(order["confirm_by"]), object_within_seconds=order["object_within_seconds"],
        arbiter=order["arbiter"], decide_within_seconds=order["decide_within_seconds"],
        if_undecided=order["if_undecided"], seller_keeps_the_record=order["issuer"] == order["record_keeper"],
        slices=tuple(slice_facts(order, part["slice_id"]) for part in order["slices"]))


# The hold, sections 2.2 and 2.3

@dataclass
class _Slice:
    amount: int
    deadline: datetime
    stated: str | None = None           # "met" or "not-met", from an event or from silence
    cause: str | None = None            # what stated or ended it, see `Hold.cause`
    open_until: datetime | None = None  # the end of the time for objections. None for an event during a stop
    stopped_at: datetime | None = None
    seen: datetime | None = None        # arrival during a stop, pending the actual deadline
    last_hour: datetime | None = None   # WIR-057, for the current deadline or objection time
    delays: list[list[str]] = field(default_factory=list)  # intervals that may overlap during a stop
    counts: str | None = None           # "met" or "not-met" once the slice is final
    released: int = 0

    @property
    def final(self) -> bool:
        return self.counts is not None

    @property
    def state(self) -> str:
        if self.final:
            return "final"
        if self.stopped_at is not None:
            return "stopped"
        return "waiting" if self.stated is None else "stated"


@dataclass
class _Dispute:
    issuer: str
    slice_ids: tuple[str, ...]
    until: datetime                     # the end of the time of the arbiter
    heard_until: datetime               # from here on the arbiter need not wait for answers
    record: str | None = None           # the digest of the signed dispute
    answers: dict[str, str] = field(default_factory=dict)
    decision: str | None = None
    ended: bool = False
    began: datetime | None = None
    hearing: datetime | None = None
    moves_from: datetime | None = None
    last_hour: datetime | None = None
    heard_hour: datetime | None = None
    previous_answers: list[str] = field(default_factory=list)
    again: list[str] = field(default_factory=list)
    renewed: bool = False

    def hear(self, at: datetime, seconds: int) -> None:
        """An event for a named slice starts a new hearing, including the person who disputed."""
        self.moves_from = self.moves_from or at
        self.renewed, self.hearing = True, at
        self.until, self.heard_until = _after(at, seconds), _after(at, (seconds + 1) // 2)
        self.last_hour = self.heard_hour = None
        self.previous_answers.extend(self.answers.values())
        self.answers.clear()
        self.again.clear()


class Hold:
    """The money of one order at its record keeper, and every rule that moves it (TRD-010 to 018, 038, 044).

    Only the record keeper decides with this class, with its own clock and in one order.
    `reserve` makes the first revision. `tick` applies what the clock alone decides, and
    `next_change` says when that happens next. Every other step does the same first, so
    a late `tick` gives the same result as one in time. After a pause of the record keeper
    `pause` comes before every other step.

    `receive` takes a whole signed record. The single steps (`confirm`, `event`, ...)
    take its members and leave the check of digests and names to the caller.
    """

    def __init__(self, order: Record, *, hold_id: str, subject: str, acceptance_digest: str | None,
                 at: datetime, service_until: datetime | None = None, under_call: bool = False,
                 cover: CoverHold | None = None):
        check_order(order, under_call=under_call)
        if service_until is not None:
            require(latest_hold(order) <= service_until, "NOT_AVAILABLE",
                    "The hold can last longer than the service of the record keeper")
        self.order = {name: deepcopy(value) for name, value in order.items() if name != "signatures"}
        self.hold_id, self.subject, self.acceptance_digest = hold_id, subject, acceptance_digest
        self.service_until = service_until
        self.state, self.revision = "reserved", 1
        self.previous: str | None = None
        self.recorded_at = self._clock = _second(at)
        require(self._clock < parse_time(order["confirm_by"]), "NOT_CURRENT", "confirm_by has passed")
        self._parts = _by_name(self.order)
        self._slices = {name: _Slice(int(part["amount"]), parse_time(part["deadline"]))
                        for name, part in self._parts.items()}
        self._disputes: dict[str, _Dispute] = {}
        self._withdrawn = False
        self._cover = None
        if cover is not None:
            check_trial_ready(cover.trial, order, cover.record(), at)
            self._cover = (cover.slice_id, cover.owner)
        self._owed: list[dict[str, str]] = []
        self._settlements: dict[str, dict[str, Record]] = {}

    # What it shows

    @property
    def slices(self) -> list[dict[str, str]]:
        """The entries of `slices` in the signed hold."""
        return [{"slice_id": name, "state": part.state, "result": part.counts if part.final else part.stated,
                 "until": None if part.final else format_time(self._until(name)),
                 "held": counter(0 if part.final else part.amount), "released": counter(part.released),
                 "returned": counter(part.amount - part.released if part.final else 0)}
                for name, part in self._slices.items()]

    def _until(self, name: str) -> datetime:
        """The date that `until` states for a slice that is not final (TRD-010)."""
        part = self._slices[name]
        if part.stopped_at is None:
            return part.open_until or part.deadline
        by_name = [self._disputes[key].until for key in self.open_disputes if name in self._undecided(key)]
        return max(by_name or [self._disputes[key].until for key in self.open_disputes
                               if name in self._stopped_by(key)])

    def cause(self, slice_id: str) -> str | None:
        """What stated or ended a slice, or None while it waits.

        `event`, `silence`, `settlement`, `decision` of the arbiter, `undecided` when the
        arbiter was silent, `dependency` when a slice before it was not met, or
        `unconfirmed` when the order never began.
        """
        return self._named(slice_id).cause

    @property
    def held(self) -> int:
        """Money that can still go either way. It is `still_chargeable` in the receipt."""
        return sum(part.amount for part in self._slices.values() if not part.final)

    @property
    def released(self) -> int:
        """Money that the payees received. It is `charged` in the receipt."""
        return sum(part.released for part in self._slices.values())

    @property
    def ended(self) -> bool:
        """The hold never changes again."""
        return self.state in ("lapsed", "closed", "finished")

    @property
    def owed(self) -> list[dict[str, str]]:
        """What payees have to give back after a decision. Each entry is a debt of that payee alone (TRD-017)."""
        return deepcopy(self._owed)

    @property
    def open_disputes(self) -> list[str]:
        return [name for name in self._disputes if self._undecided(name)]

    @property
    def next_change(self) -> datetime | None:
        """When the clock alone changes this hold, or None. Call `tick` at that time or later."""
        if self.state == "reserved":
            return parse_time(self.order["confirm_by"])
        times = [self._disputes[name].until for name in self.open_disputes]
        for name, part in self._slices.items():
            if part.final:
                continue
            if part.stated is None:
                if part.stopped_at is None:
                    times.append(part.deadline)
            elif part.stopped_at is None and (part.stated == "not-met" or self._dependencies_final(name)):
                times.append(part.open_until)
        return min(times, default=None)

    @property
    def people(self) -> list[str]:
        """Everyone whom the order names. They get each revision and each dispute, and may ask (TRD-010, 011, 015)."""
        return list(dict.fromkeys([self.order["caller"], self.order["issuer"], *people_to_ask(self.order)]))

    def can_answer(self, dispute_id: str) -> list[str]:
        """Who can answer an open dispute, and has to be heard before the arbiter decides (TRD-044)."""
        stopped = self._stopped_by(dispute_id)
        found = [self.order["caller"], self.order["issuer"], *(self._parts[name]["payee"] for name in stopped)]
        if self._cover and self._cover[0] in stopped:
            found.append(self._cover[1])
        dispute = self._disputes[dispute_id]
        if dispute.renewed:
            found.append(dispute.issuer)
        return [person for person in dict.fromkeys(found) if dispute.renewed or person != dispute.issuer]

    def next_decision(self, dispute_id: str) -> datetime | None:
        """From when the arbiter can decide: None when everyone was heard, else the half of its time (TRD-044)."""
        dispute = self._disputes[dispute_id]
        return None if dispute.answers.keys() >= set(self.can_answer(dispute_id)) else dispute.heard_until

    def record(self) -> dict[str, Any]:
        """The `wwap.hold` record of this revision, without signatures. It is the same each time."""
        return records.build("wwap.hold", **self._members())

    def _members(self) -> dict[str, Any]:
        return dict(hold_id=self.hold_id, issuer=self.order["record_keeper"], caller=self.order["caller"],
                    subject=self.subject, acceptance_digest=self.acceptance_digest, revision=counter(self.revision),
                    previous=self.previous, state=self.state, slices=self.slices, recorded_at=format_time(self.recorded_at))

    def receipt(self, quote: Record, acceptance: Record, *, receipt_id: str,
                previous: Record | None) -> dict[str, Any]:
        """The receipt that goes with this revision, without signatures (TRD-010).

        `previous` is the receipt before this one, and None for the first. A refund also
        makes a new receipt (`refunded`), so receipts have a count of their own, and what
        was returned under TRD-042 is taken over from the one before.
        """
        _bound(digest(acceptance) == self.acceptance_digest and order_of_quote(quote) == self.subject,
               "The hold belongs to another purchase")
        received: dict[tuple[str, str], int] = defaultdict(int)
        for name, part in self._slices.items():
            received[self._parts[name]["payee"], self._parts[name]["role"]] += part.released
        payees = []
        for payee in quote["terms"]["payees"]:
            pair = payee["identity"], payee["role"]
            amount = min(received[pair], int(payee["amount"]))
            received[pair] -= amount
            payees.append({"identity": pair[0], "role": pair[1], "amount": counter(amount)})
        returned = 0 if previous is None else int(previous["returned"]["amount"])
        recorded_at = self.recorded_at
        if previous is not None:
            recorded_at = max(recorded_at, parse_time(previous["recorded_at"]))

        def amount_of(value: int) -> dict[str, Any]:
            return {**self.order["price"], "amount": counter(value)}
        return records.build(
            "wwap.receipt", receipt_id=receipt_id,
            revision=counter(1 if previous is None else int(previous["revision"]) + 1),
            previous=None if previous is None else digest(previous),
            issuer=self.order["record_keeper"], caller=self.order["caller"], provider=self.order["issuer"],
            operation_key=acceptance["operation_key"], acceptance_digest=digest(acceptance),
            answer_digest=None, rail=self.order["rail"], charged=amount_of(self.released),
            returned=amount_of(returned), still_chargeable=amount_of(self.held), payees=payees,
            status="reversed" if 0 < returned == self.released else "booked", recorded_at=format_time(recorded_at))

    # Steps

    def tick(self, at: datetime, *, noted: datetime | None = None) -> Hold:
        """Apply decisions through `at`. Supply the last note if reachability is uncertain.

        Affected dates need a note strictly after them. A pending confirmation is
        independent of the keeper's availability (WIR-057).
        """
        if noted is not None and self.state == "confirmed":
            at = min(at, _second(noted) - timedelta(seconds=1))
        return self._done(self._step(at))

    def withdraw(self, at: datetime, *, issuer: str) -> Hold:
        """A verified withdrawal by the arbiter bars future decisions, even after reservation."""
        new = self._step(at)
        if issuer == new.order["arbiter"]:
            new._withdrawn = True
        return self._done(new)

    def pause(self, begins: datetime, at: datetime) -> Hold:
        """The record keeper could not be reached from `begins` until now (WIR-057).

        Work strictly before the first note uses the old dates. A pause inside a
        counted stop moves only the hearing and arbiter dates. Keep it with the
        stop until we know whether that stop actually moves any dates.
        """
        begins, now = _second(begins), _second(at)
        if not pause_extension(begins, now) or now <= self._clock:
            return self.tick(at)
        new = self._step(begins - timedelta(seconds=1))
        for name in new.open_disputes:
            d = new._disputes[name]
            d.until, d.last_hour = _after_pause(d.until, begins, now, d.last_hour)
            d.heard_until, d.heard_hour = _after_pause(d.heard_until, begins, now, d.heard_hour)
        for part in new._slices.values():
            if part.final:
                continue
            if part.stopped_at is not None:
                part.delays.append([format_time(begins), format_time(now), "pause"])
            elif part.stated is None:
                part.deadline, part.last_hour = _after_pause(part.deadline, begins, now, part.last_hour)
            elif part.cause in ("event", "settlement"):
                part.open_until, part.last_hour = _after_pause(part.open_until, begins, now, part.last_hour)
        new._run(now)
        return self._done(new)

    def ask(self, at: datetime, person: str) -> Hold:
        """The hold as it is now, for somebody who sent a lookup (TRD-010).

        A stranger gets the same reply as for an order that does not exist. A person who
        has only the order names it by its digest, which is `subject`.
        """
        require(person in self.people, "OPERATION_NOT_FOUND", "There is no such operation")
        return self.tick(at)

    def confirm(self, at: datetime) -> Hold:
        """The seller confirmed. The first of confirmation, close and `confirm_by` wins (TRD-011)."""
        new = self._step(at)
        if new.state == "reserved":
            new.state = "confirmed"
        return self._done(new)

    def close(self, at: datetime) -> Hold:
        """The caller closed. It returns everything only when the seller has not confirmed (TRD-011)."""
        new = self._step(at)
        if new.state == "reserved":
            new._end("closed")
        return self._done(new)

    def event(self, at: datetime, *, slice_id: str, issuer: str, result: str,
              delegation: Delegation | None = None, confirmed: bool = True) -> Hold:
        """The named person stated the event of a slice. Only the first one in time counts (TRD-014).

        `delegation` is the authority of the working key that signed, or None for identity
        keys. An event `met` by the caller pays its money out, so its key also has to be
        allowed to spend the amount of the slice.
        """
        new = self._step(at)
        new._confirmed()
        part = new._named(slice_id)
        require(issuer == new._parts[slice_id]["event_by"], "NOT_AUTHORIZED",
                "Somebody else states the event of this slice")
        require(result in ("met", "not-met"), "MALFORMED", "An event is met or not-met")
        if issuer == new.order["caller"] and result == "met":
            require(delegation is None or confirmed, "BUSY", "The buyer key needs confirmation after a loss")
            new._check_key(delegation, part.amount, "serve", "spend")
        if part.final or part.stated is not None:
            return self._done(new)
        if slice_id in new._disputed() and new._clock >= new._deadline(slice_id):
            return self._done(new)
        new._state(part, result, "event")
        for key in new.open_disputes:
            if slice_id in new._undecided(key):
                new._disputes[key].hear(new._clock, new.order["decide_within_seconds"])
        new._apply_rules()
        return self._done(new)

    def dispute(self, at: datetime, *, dispute_id: str, issuer: str, slice_ids: Sequence[str],
                record: str | None = None) -> Hold:
        """The caller or a payee stops slices until the arbiter decides (TRD-015).

        `record` is the digest of the signed dispute. Answers name it.
        """
        new = self._step(at)
        new._confirmed()
        require(new.order["arbiter"] is not None, "NOT_AUTHORIZED", "This order has no arbiter")
        require(issuer == new.order["caller"] or any(part["payee"] == issuer for part in new._parts.values()),
                "NOT_AUTHORIZED", "Only the caller or a payee can open a dispute")
        names = tuple(slice_ids)
        require(0 < len(names) == len(set(names)), "MALFORMED", "A dispute names each slice once")
        known = new._disputes.get(dispute_id)
        if known is not None:
            require((known.issuer, set(known.slice_ids), known.record) == (issuer, set(names), record),
                    "OPERATION_KEY_CONFLICT", "This name was used for another dispute")
            return self._done(new)
        parts = [new._named(name) for name in names]
        taken = {name for dispute in new.open_disputes for name in new._disputes[dispute].slice_ids}
        require(not any(part.final or part.cause == "undecided" for part in parts)
                and not taken.intersection(names), "NOT_CURRENT",
                "A slice is final, in another dispute or stated by an undecided one")
        time = new.order["decide_within_seconds"]
        # A hold counts whole seconds, so the half of an odd time has passed one half later.
        new._disputes[dispute_id] = _Dispute(issuer, names, until=_after(new._clock, time),
                                             heard_until=_after(new._clock, (time + 1) // 2), record=record,
                                             began=new._clock, hearing=new._clock,
                                             moves_from=new._clock if any(p.cause == "event" for p in parts) else None)
        new._move_stops()
        return self._done(new)

    def answer(self, at: datetime, *, dispute_id: str, issuer: str, record: str) -> Hold:
        """Somebody whom a dispute concerns answered it (TRD-044).

        `record` is the digest of the signed answer. The first one of each person counts.
        It changes nothing in the signed hold, but the arbiter need not wait any longer
        for this person.
        """
        new = self._step(at)
        _bound(dispute_id in new._disputes, "There is no such dispute")
        dispute = new._disputes[dispute_id]
        if record in dispute.previous_answers or dispute.answers.get(issuer) == record:
            return self._done(new)
        require(bool(new._undecided(dispute_id)), "NOT_CURRENT", "This dispute has ended")
        # A new hearing adds the issuer to the people a decision waits for.
        # The deadline for that person's evidence stays at the new midpoint.
        if issuer == dispute.issuer:
            require(new._clock < dispute.heard_until, "NOT_CURRENT", "The time for later evidence has passed")
            dispute.again = list(dispute.answers)
        else:
            paid = any(p.released and new._parts[k]["payee"] == issuer for k, p in new._slices.items())
            require(issuer in new.can_answer(dispute_id) or paid, "NOT_AUTHORIZED",
                    "The dispute does not concern this person")
        if issuer in dispute.answers:
            require(issuer in dispute.again and issuer != dispute.issuer, "NOT_CURRENT",
                    "This person has answered before")
            dispute.again.remove(issuer)
            dispute.previous_answers.append(dispute.answers[issuer])
        dispute.answers[issuer] = record
        return self._done(new)

    def decide(self, at: datetime, *, dispute_id: str, issuer: str, awards: Sequence[Record],
               owed: Sequence[Record] = (), issued_at: str | None = None) -> Hold:
        """The arbiter ended a dispute, after it could hear everyone (TRD-016, 017, 044)."""
        new = self._step(at)
        new._confirmed()
        require(issuer == new.order["arbiter"] and not new._withdrawn, "NOT_AUTHORIZED",
                "Only an arbiter that has not withdrawn can decide")
        _bound(dispute_id in new._disputes, "There is no such dispute")
        dispute = new._disputes[dispute_id]
        content = raw_digest(canonical([list(awards), list(owed)]))
        open_names = new._undecided(dispute_id)
        if not open_names:
            require(dispute.decision == content, "NOT_CURRENT", "This dispute has ended")
            return self._done(new)
        require(issued_at is None or parse_time(issued_at) >= dispute.hearing, "NOT_CURRENT",
                "The decision predates the latest hearing")
        required = set(new.can_answer(dispute_id))
        required.update(entry["from"] for entry in owed if entry["from"] != dispute.issuer)
        require(new._clock >= dispute.heard_until or dispute.answers.keys() >= required, "NOT_CURRENT",
                "Somebody can still answer the dispute before it is decided")
        _bound(sorted(award["slice_id"] for award in awards) == sorted(open_names),
               "A decision has one award for each open slice of its dispute")
        for award in awards:
            _bound(int(award["to_payee"]) + int(award["to_caller"]) == new._slices[award["slice_id"]].amount,
                   "An award does not add up to what is held")
        new._add_owed(owed)
        dispute.decision = content
        new._count_stop(dispute_id)
        for award in awards:
            new._finish(award["slice_id"], int(award["to_payee"]), "met" if award["met"] else "not-met", "decision")
        new._move_stops()
        new._apply_rules()
        return self._done(new)

    def settle(self, at: datetime, *, signers: Iterable[str], slice_id: str, to_payee: str | None,
               to_caller: str | None, deadline: str | None,
               delegations: Mapping[str, Delegation | None] = MappingProxyType({})) -> Hold:
        """The people concerned ended or extended a slice (TRD-038).

        `signers` are the issuers of matching settlements that are all in force now.
        `settlement` collects them one by one. `delegations` has the authority of each
        working key among them. The caller releases `to_payee` with it, and the payee
        gives up `to_caller`. What a payee gives up also counts towards the total of its
        key, which only the record keeper knows: see `promised`.
        """
        new = self._step(at)
        new._confirmed()
        part = new._named(slice_id)
        new._check_settlement(slice_id, to_payee, to_caller, deadline)
        signed, caller, payee = set(signers), new.order["caller"], new._parts[slice_id]["payee"]
        both = {caller, payee} <= signed
        if deadline is None:
            for person, amount in ((caller, to_payee), (payee, to_caller)):
                new._check_key(delegations.get(person), int(amount), "spend")
        if deadline is not None:
            others = _dependents(new.order, slice_id)
            require(both and {new._parts[name]["payee"] for name in others} <= signed, "NOT_AUTHORIZED",
                    "Everyone whose payment depends on this slice has to agree")
            for name, date in new._moved(slice_id, parse_time(deadline)).items():
                new._slices[name].deadline = date
        elif both or (caller in signed and int(to_caller) == 0):
            for key in new.open_disputes:
                if slice_id in new._undecided(key):
                    new._count_stop(key)
            new._finish(slice_id, int(to_payee), "met", "settlement")
        elif payee in signed and int(to_payee) == 0 and slice_id not in new._disputed():
            if part.stated == "met":
                new._finish(slice_id, 0, "met", "settlement")
            else:
                new._state(part, "not-met", "settlement")
        else:
            raise Refused("NOT_AUTHORIZED", "The people who signed cannot decide this alone")
        new._move_stops()
        new._apply_rules()
        return self._done(new)

    def settlement(self, at: datetime, record: Record, delegation: Delegation | None = None) -> Hold:
        """One settlement arrived. It has its effect as soon as every needed one is here (TRD-038).

        Until then the returned hold keeps it and has the same revision. A later one by
        the same person for the same slice replaces it. `delegation` is the authority of
        the working key that signed. It is checked now and not again.
        """
        slice_id, issuer = record["slice_id"], record["issuer"]
        stored = self._settlements.get(slice_id, {}).get(issuer)
        if stored is not None and digest(stored) == digest(record):
            return self.tick(at)
        new = self._step(at)
        new._named(slice_id)
        check_period(record, at)
        concerned = {new.order["caller"], new._parts[slice_id]["payee"]}
        if record["deadline"] is not None:
            concerned |= {new._parts[name]["payee"] for name in _dependents(new.order, slice_id)}
        require(issuer in concerned, "NOT_AUTHORIZED", "This person has no part in this settlement")
        check_settlement_form(record["to_payee"], record["to_caller"], record["deadline"])
        if record["deadline"] is None:
            given = record["to_payee" if issuer == new.order["caller"] else "to_caller"]
            new._check_key(delegation, int(given), "spend")
        require(stored is None or parse_time(stored["issued_at"]) < parse_time(record["issued_at"]), "NOT_CURRENT",
                "This person signed a later settlement for the slice")
        kept = new._settlements.setdefault(slice_id, {})
        kept[issuer] = {name: value for name, value in record.items() if name != "signatures"}
        signers = [person for person, other in kept.items()
                   if _settlement_content(other) == _settlement_content(record)
                   and new._clock < parse_time(other["expires_at"])]
        try:
            return self._done(new.settle(at, signers=signers, slice_id=slice_id, to_payee=record["to_payee"],
                                         to_caller=record["to_caller"], deadline=record["deadline"]))
        except Refused as error:
            if error.code != "NOT_AUTHORIZED":
                raise
            return self._done(new)

    def receive(self, at: datetime, record: Record, delegation: Delegation | None = None) -> Hold:
        """Apply one signed record from a party (TRD-041). Verify its signatures first.

        `delegation` is what `identity.check_statement` returned for it. The same record
        sent again changes nothing and gives the current hold.
        """
        kind = record.get("type")
        if kind == "wwap.operation":
            records.check(record, kind)
            require(record["issuer"] == self.order["issuer"], "NOT_AUTHORIZED", "Only the seller confirms")
            _bound(record["acceptance_digest"] == self.acceptance_digest and record["state"] == "accepted",
                   "This does not confirm the acceptance of this hold")
            return self.confirm(at)
        if kind == "wwap.close":
            records.check(record, kind)
            check_start(record["issued_at"], at)
            require(record["caller"] == self.order["caller"], "NOT_AUTHORIZED", "Only the caller closes")
            _bound(record["audience"] == self.order["issuer"], "The close names another seller")
            require(record["acceptance_digest"] == self.acceptance_digest, "OPERATION_KEY_CONFLICT",
                    "The close names another acceptance")
            return self.close(at)
        steps: dict[str, Callable[[], Hold]] = {
            "wwap.event": lambda: self.event(at, slice_id=record["slice_id"], issuer=record["issuer"],
                                             result=record["result"], delegation=delegation),
            "wwap.dispute": lambda: self.dispute(at, dispute_id=record["dispute_id"], issuer=record["issuer"],
                                                 slice_ids=record["slice_ids"], record=digest(record)),
            "wwap.dispute-answer": lambda: self.answer(at, dispute_id=self._dispute_of(record["dispute_digest"]),
                                                       issuer=record["issuer"], record=digest(record)),
            "wwap.decision": lambda: self.decide(at, dispute_id=record["dispute_id"], issuer=record["issuer"],
                                                 awards=record["awards"], owed=record["owed"],
                                                 issued_at=record["issued_at"]),
            "wwap.settlement": lambda: self.settlement(at, record, delegation),
        }
        if kind not in steps:
            raise Refused("UNSUPPORTED_RECORD", "A hold has no rule for this record")
        check_record(record, kind)
        _bound(record.get("order_digest", self.subject) == self.subject, "The record is about another order")
        if "issued_at" in record:
            check_start(record["issued_at"], at)
        if kind == "wwap.event":
            self._named(record["slice_id"])
            _bound(record["event"] == self._parts[record["slice_id"]]["event"],
                   "The slice waits for another event")
        return steps[kind]()

    # The rules

    def _step(self, at: datetime) -> Hold:
        new = deepcopy(self)
        new._run(_second(at))
        return new

    def _done(self, new: Hold) -> Hold:
        """Number the new revision, or keep the old object when nothing changed.

        Only what the signed hold shows makes a revision. An answer to a dispute or the
        first of two settlements is stored without one.
        """
        if (new.state, new.slices) != (self.state, self.slices):
            new.previous = digest({"type": "wwap.hold", "version": 1, **self._members()})
            new.revision, new.recorded_at = self.revision + 1, new._clock
        elif new._inside() == self._inside():
            return self
        return new

    def _inside(self) -> tuple[Any, ...]:
        return self.state, self._slices, self._disputes, self._owed, self._settlements, self._withdrawn

    def _run(self, until: datetime) -> None:
        # The clock of a record keeper that was set back does not undo a decision.
        until = max(until, self._clock)
        while (moment := self.next_change) is not None and moment <= until:
            self._clock = max(moment, self._clock)
            if self.state == "reserved":
                self._end("lapsed")
                continue
            for name in self.open_disputes:
                if self._disputes[name].until <= self._clock:
                    self._undecided_in_time(name)
            self._move_stops()
            for name, part in self._slices.items():
                if part.state == "waiting" and part.deadline <= self._clock:
                    # Silence has no time for objections: nobody made a statement to object to.
                    self._silent(name, part.deadline)
            self._apply_rules()
        self._clock = until

    def _undecided_in_time(self, dispute_id: str) -> None:
        dispute = self._disputes[dispute_id]
        if dispute.moves_from is not None:
            self._count_stop(dispute_id)
        for name in self._undecided(dispute_id):
            part = self._slices[name]
            if part.cause == "event":
                part.stated = "met" if self.order["if_undecided"] == "payee" else "not-met"
                part.cause, part.open_until = "undecided", self._clock
        dispute.ended = True

    def _apply_rules(self) -> None:
        """The three rules of TRD-014, for as long as they change something."""
        changed = True
        while changed:
            changed = False
            for name, part in self._slices.items():
                if part.final or part.stopped_at is not None:
                    continue
                needed = [self._slices[other].counts for other in self._parts[name]["depends_on"]]
                if "not-met" in needed:
                    self._finish(name, 0, "not-met", "dependency")
                elif part.stated is None or part.open_until > self._clock:
                    continue
                elif part.stated == "not-met":
                    self._finish(name, 0, "not-met", part.cause)
                elif None not in needed:
                    self._finish(name, part.amount, "met", part.cause)
                else:
                    continue
                changed = True
        if all(part.final for part in self._slices.values()):
            self.state = "finished"

    def _silent(self, name: str, deadline: datetime) -> None:
        part = self._slices[name]
        part.stated = "met" if self._parts[name]["if_silent"] == "release" else "not-met"
        part.cause, part.open_until = "silence", deadline

    def _count_stop(self, key: str) -> None:
        """Record the interval up to a decision, settlement or expiry."""
        dispute = self._disputes[key]
        start = dispute.moves_from or dispute.began
        for name in self._stopped_by(key):
            self._slices[name].delays.append([format_time(start), format_time(self._clock), "stop"])
        dispute.moves_from = self._clock

    @staticmethod
    def _adjusted(part: _Slice, date: datetime,
                  ongoing: Iterable[list[str]] = ()) -> tuple[datetime, datetime | None]:
        """Union overlapping stops and omit a pause covered by a stop (TRD-015, WIR-057).

        No keeper operation takes place between the two notes of a pause, so
        a stop either covers the entire pause or none of it.
        """
        hour, through = part.last_hour, None
        for first, last, kind in sorted([*part.delays, *ongoing], key=lambda row: (row[0], row[2] == "pause")):
            begin, end = parse_time(first), parse_time(last)
            if through is not None:
                begin = max(begin, through)
            if end <= begin:
                continue
            if kind == "stop":
                if date > begin:
                    date = _after(date, int((end - begin).total_seconds()))
                through = end
            else:
                date, hour = _after_pause(date, begin, end, hour)
        return date, hour

    def _deadline(self, name: str, *, pending: bool = False) -> datetime:
        """For silence, allow for a decision that could still count the entire stop."""
        part = self._slices[name]
        spans = []
        for key in self.open_disputes:
            dispute = self._disputes[key]
            if (pending or dispute.moves_from) and name in self._stopped_by(key):
                spans.append([format_time(dispute.moves_from or dispute.began), format_time(self._clock), "stop"])
        return self._adjusted(part, part.deadline, spans)[0]

    def _move_stops(self) -> None:
        """Release each slice only when its last direct or indirect stop has ended."""
        stopped = set().union(*(self._stopped_by(key) for key in self.open_disputes))
        named = self._disputed()
        for name, part in self._slices.items():
            if name in stopped:
                part.stopped_at = part.stopped_at or self._clock
                if name not in named and part.stated is None:
                    due = self._deadline(name, pending=True)
                    if due <= self._clock:
                        self._silent(name, due)
            elif part.stopped_at is not None:
                if not part.final:
                    if part.stated is None:
                        part.deadline, part.last_hour = self._adjusted(part, part.deadline)
                    elif part.open_until is None:
                        due = self._deadline(name)
                        if part.seen >= due:
                            self._silent(name, due)
                        else:
                            part.open_until = _after(self._clock, self.order["object_within_seconds"])
                    elif part.cause in ("event", "settlement"):
                        part.open_until, part.last_hour = self._adjusted(part, part.open_until)
                part.stopped_at = part.seen = None
                part.delays.clear()

    def _state(self, part: _Slice, result: str, cause: str) -> None:
        if part.final or part.stated is not None:
            return
        part.stated, part.cause, part.last_hour = result, cause, None
        if part.stopped_at is None:
            part.open_until = _after(self._clock, self.order["object_within_seconds"])
        else:
            part.seen = self._clock

    def _finish(self, name: str, to_payee: int, counts: str, cause: str | None) -> None:
        part = self._slices[name]
        part.released, part.counts, part.cause = to_payee, counts, cause

    def _end(self, state: str) -> None:
        self.state = state
        for name in self._slices:
            self._finish(name, 0, "not-met", "unconfirmed")

    def _check_key(self, delegation: Delegation | None, amount: int, *purposes: str) -> None:
        """A working key may move this amount of the order (TRD-014, 038, WIR-022).

        What the caller releases counted towards `max_total` when it accepted, so only the
        limit for one operation applies here.
        """
        if delegation is None or amount == 0:
            return
        fitting = tuple(record for record in delegation.records if set(purposes) <= set(record["purposes"]))
        limit = replace(delegation, records=fitting).limit(*asset_of(self.order["price"]), self.order["record_keeper"])
        require(limit is not None and amount <= limit.per_operation, "NOT_AUTHORIZED",
                "The working key may not move this amount")

    def _add_owed(self, owed: Sequence[Record]) -> None:
        received: dict[str, int] = defaultdict(int)
        for name, part in self._slices.items():
            received[self._parts[name]["payee"]] += part.released
        for entry in owed:
            _bound(entry["to"] == self.order["caller"], "Only the caller gets money back")
            _bound(received[entry["from"]] > 0, "This payee received nothing")
            self._owed.append({name: entry[name] for name in ("from", "to", "amount")})
        for payee in {entry["from"] for entry in owed}:
            _bound(sum(int(entry["amount"]) for entry in self._owed if entry["from"] == payee) <= received[payee],
                   "A payee would owe more than it received")

    def _check_settlement(self, slice_id: str, to_payee: str | None, to_caller: str | None,
                          deadline: str | None) -> None:
        check_settlement_form(to_payee, to_caller, deadline)
        part = self._slices[slice_id]
        require(not part.final, "NOT_CURRENT", "The slice is final")
        if deadline is None:
            _bound(int(to_payee) + int(to_caller) == part.amount,
                   "The settlement does not add up to what is held")
            return
        require(part.state == "waiting" and parse_time(deadline) > part.deadline, "NOT_CURRENT",
                "A deadline only moves to a later instant, while the slice waits")
        moved = self._moved(slice_id, parse_time(deadline))
        end = latest_hold({**self.order, "slices": [
            {**self._parts[name], "deadline": format_time(moved.get(name, other.deadline))}
            for name, other in self._slices.items() if not other.final]})
        require(self.service_until is None or end <= self.service_until, "NOT_AVAILABLE",
                "The hold could last longer than the service of the record keeper")

    def _moved(self, slice_id: str, deadline: datetime) -> dict[str, datetime]:
        """The deadlines after an extension. Those that wait for this slice move by the same time (TRD-038)."""
        length = int((deadline - self._slices[slice_id].deadline).total_seconds())
        return {name: _after(self._slices[name].deadline, length)
                for name in (slice_id, *_dependents(self.order, slice_id)) if self._slices[name].state == "waiting"}

    def _confirmed(self) -> None:
        require(self.state in ("confirmed", "finished"), "NOT_CURRENT", "The seller has not confirmed")

    def _named(self, slice_id: str) -> _Slice:
        _bound(slice_id in self._slices, "The order has no such slice")
        return self._slices[slice_id]

    def _undecided(self, dispute_id: str) -> list[str]:
        dispute = self._disputes[dispute_id]
        if dispute.ended:
            return []
        return [name for name in dispute.slice_ids if not self._slices[name].final]

    def _disputed(self) -> set[str]:
        return {name for dispute in self._disputes for name in self._undecided(dispute)}

    def _stopped_by(self, dispute_id: str) -> list[str]:
        """The slices that a dispute stops, in order: those it names and all that depend on them (TRD-015)."""
        named = self._undecided(dispute_id)
        found = set(named).union(*(_dependents(self.order, name) for name in named))
        return [name for name, part in self._slices.items() if name in found and not part.final]

    def _dispute_of(self, record: str) -> str:
        found = [name for name, dispute in self._disputes.items() if dispute.record == record]
        _bound(bool(found), "The answer names no dispute of this order")
        return found[0]

    def _dependencies_final(self, name: str) -> bool:
        return all(self._slices[other].final for other in self._parts[name]["depends_on"])

    # Storage

    def to_dict(self) -> dict[str, Any]:
        """Everything as JSON values, for the store of the record keeper."""
        def plain(value: Any) -> Any:
            return format_time(value) if isinstance(value, datetime) else value
        return {
            "order": self.order, "hold_id": self.hold_id, "subject": self.subject,
            "acceptance_digest": self.acceptance_digest, "service_until": plain(self.service_until),
            "state": self.state, "revision": self.revision, "previous": self.previous,
            "recorded_at": plain(self.recorded_at),
            "clock": plain(self._clock), "owed": self._owed, "settlements": self._settlements,
            "withdrawn": self._withdrawn, "cover": list(self._cover) if self._cover else None,
            "slices": {name: {key: plain(value) for key, value in asdict(part).items()}
                       for name, part in self._slices.items()},
            "disputes": {name: {**{key: plain(value) for key, value in asdict(dispute).items()},
                                "slice_ids": list(dispute.slice_ids)}
                         for name, dispute in self._disputes.items()}}

    @classmethod
    def from_dict(cls, stored: Mapping[str, Any]) -> Hold:
        """The hold that `to_dict` wrote. Read it only from your own store."""
        def time(value: str | None) -> datetime | None:
            return None if value is None else parse_time(value)
        stored = deepcopy(dict(stored))
        hold = cls.__new__(cls)
        hold.order, hold._parts = stored["order"], _by_name(stored["order"])
        hold.previous = stored.get("previous")
        require(stored["revision"] == 1 or hold.previous is not None,
                "EVIDENCE_MISSING", "The prior revision of this hold is missing")
        for name in ("hold_id", "subject", "acceptance_digest", "state", "revision"):
            setattr(hold, name, stored[name])
        hold.service_until, hold.recorded_at = time(stored["service_until"]), time(stored["recorded_at"])
        hold._clock, hold._owed, hold._settlements = time(stored["clock"]), stored["owed"], stored["settlements"]
        hold._withdrawn = stored.get("withdrawn", False)
        hold._cover = tuple(stored["cover"]) if stored.get("cover") else None
        for part in stored["slices"].values():
            part.update({name: time(part.get(name)) for name in ("deadline", "open_until", "stopped_at", "last_hour", "seen")})
        hold._slices = {name: _Slice(**part) for name, part in stored["slices"].items()}
        hold._disputes = {}
        for name, dispute in stored["disputes"].items():
            dispute["slice_ids"] = tuple(dispute["slice_ids"])
            for key in ("until", "heard_until", "began", "hearing", "moves_from", "last_hour", "heard_hour"):
                dispute[key] = time(dispute.get(key))
            hold._disputes[name] = _Dispute(**dispute)
        return hold


def _settlement_content(record: Record) -> dict[str, Any]:
    own = ("settlement_id", "issuer", "issued_at", "expires_at", "signatures")
    return {name: value for name, value in record.items() if name not in own}


def check_settlement_form(to_payee: str | None, to_caller: str | None, deadline: str | None) -> None:
    """A settlement divides the money or moves the deadline, never both (TRD-038)."""
    amounts = (to_payee is not None, to_caller is not None)
    _bound(amounts == ((True, True) if deadline is None else (False, False)),
           "A settlement has either two amounts or a new deadline")


def reserve(quote: Record, order: Record, consents: Iterable[Record], acceptance: Record, *, at: datetime,
            hold_id: str, record_keeper: str, delegation: Delegation | None = None, ended: Iterable[str] = (),
            service_until: datetime | None = None, terms: Iterable[Record] = (), agreed: Iterable[str] = (),
            models: Iterable[Record] = (), notices: Iterable[Record] = (), under_call: bool = False,
            cover: CoverHold | None = None) -> Hold:
    """Compare the records of a purchase and make the first revision of its hold (TRD-010).

    `delegation` is the result of `identity.check_signer` for the acceptance. `ended` holds
    the digests of quotes, orders, consents and terms whose withdrawal the record keeper
    has recorded. `terms` and `agreed` are those of `check_consents`. The record keeper
    itself checks, in the same durable step: every signature, the total of a working key,
    one operation for each quote and key, the balance of the caller, and with
    `check_not_paid_offline` that nobody has paid this order already. Do not call this
    again for a quote that already has a hold.
    """
    gone = set(ended)
    _bound(quote["record_keeper"] == record_keeper == order["record_keeper"],
           "The purchase names another record keeper")
    check_order_quote(order, quote)
    check_period(quote, at, expired="QUOTE_EXPIRED")
    check_period(order, at)
    check_acceptance(quote, acceptance, at, delegation)
    require(not gone & {digest(quote), digest(order)}, "NOT_CURRENT", "The offer was withdrawn")
    consents, terms = list(consents), [entry for entry in terms if digest(entry) not in gone]
    for record in (*consents, *terms):
        check_start(record["issued_at"], at)
    verified = {digest(r): r for r in notices}
    for notice in verified.values():
        check_start(notice["issued_at"], at)
    check_consents(order, consented(order, consents, gone), at, terms=terms, agreed=agreed,
                   models={digest(r): r for r in models if digest(r) not in gone}, notices=verified)
    return Hold(order, hold_id=hold_id, subject=digest(order), acceptance_digest=digest(acceptance), at=at,
                service_until=service_until, under_call=under_call, cover=cover)


def lookup_hold(hold: Hold | None, person: str, at: datetime) -> Hold:
    """The same refusal for a missing order as for a person outside that order (TRD-010)."""
    require(hold is not None, "OPERATION_NOT_FOUND", "There is no such operation")
    return hold.ask(at, person)


def check_accepted(acceptance: Record, first_hold: Record, known: Known) -> Delegation | None:
    """The seller checks who signed the acceptance of an order (TRD-011).

    A working key of the caller counts as it was when the record keeper set the money
    aside, which is `recorded_at` of the first revision of the hold. A key that ended or
    was revoked later changes nothing. Check the hold itself with `check_hold`.
    """
    _bound(first_hold["revision"] == "1" and first_hold["acceptance_digest"] == digest(acceptance),
           "This is not the first revision of the hold for this acceptance")
    return check_statement(dict(acceptance), "wwap.acceptance", known, parse_time(first_hold["recorded_at"]))


def _slices_of(hold: Record) -> list[Record]:
    """The slices of a received hold in the order of the names, because no rule says how a hold lists them."""
    return sorted(hold["slices"], key=lambda part: part["slice_id"])


def check_hold(order: Record, hold: Record, acceptance_digest: str | None = None) -> None:
    """What a caller, seller or payee checks in the hold of an order that it receives (TRD-010)."""
    _bound(hold["subject"] == digest(order), "The hold is for another order")
    _bound(hold["issuer"] == order["record_keeper"] and hold["caller"] == order["caller"],
           "The hold has another record keeper or caller")
    _bound(acceptance_digest is None or hold["acceptance_digest"] == acceptance_digest,
           "The hold is for another acceptance")
    _hold(hold)
    _bound([(part["slice_id"], int(part["amount"])) for part in order["slices"]]
           == [(part["slice_id"], _sum_of(part)) for part in _slices_of(hold)],
           "The amounts of the hold are not those of the order")
    states = {part["state"] for part in hold["slices"]}
    fits = {"reserved": states == {"waiting"}, "confirmed": states != {"final"}}
    _bound(fits.get(hold["state"], states == {"final"}),
           f"The slices do not fit a hold in state {hold['state']}")
    for part, agreed in zip(_slices_of(hold), order["slices"]):
        _bound(part["state"] == "final" or int(part["held"]) == _sum_of(part),
               "A slice is either held in full or final")
        _bound(part["state"] != "waiting" or parse_time(part["until"]) >= parse_time(agreed["deadline"]),
               "A deadline moved to an earlier instant")
    if hold["state"] in ("lapsed", "closed"):
        _bound(all(part["released"] == "0" and part["result"] == "not-met" for part in hold["slices"]),
               "Money was released before the seller confirmed")


def _sum_of(part: Record) -> int:
    return int(part["held"]) + int(part["released"]) + int(part["returned"])


def check_hold_change(first: Record, second: Record) -> None:
    """Compare two valid holds by one record keeper for one order (TRD-010, WIR-034).

    Raises `Contradiction` when they cannot both be true. Check each with `check_hold`
    first. `hold_that_counts` says which of the two binds the record keeper.
    """
    first, second = sorted((first, second), key=lambda hold: int(hold["revision"]))

    older, newer = digest(first), digest(second)
    if older == newer:
        return
    gap = int(second["revision"]) - int(first["revision"])
    if gap == 1 and second["previous"] != older or gap > 1 and second["previous"] == older:
        raise Contradiction("BINDING_MISMATCH", "The hold names another predecessor", (first, second))
    if not hold_history.follows(first, second):
        raise Contradiction("BINDING_MISMATCH", "These holds cannot belong to one history", (first, second))


def hold_that_counts(first: Record, second: Record) -> Record:
    """The newer of two holds, or when they contradict each other the one that costs the caller less."""
    try:
        check_hold_change(first, second)
    except Contradiction:
        return min(first, second, key=lambda hold: (sum(int(p["released"]) for p in hold["slices"]),
                                                    sum(int(p["held"]) for p in hold["slices"]), digest(hold)))
    return max(first, second, key=lambda hold: int(hold["revision"]))


def may_replace(hold: Record) -> bool:
    """The caller can buy the same thing elsewhere without the risk of paying twice (TRD-012).

    True for a signed `lapsed` or `closed`, and for a finished hold that paid nobody.
    Otherwise the owner has to accept both amounts.
    """
    return hold["state"] in ("lapsed", "closed", "finished") \
        and all(int(part["held"]) == int(part["released"]) == 0 for part in hold["slices"])


def seller_state(hold: Record) -> str:
    """The state of the seller's operation while the hold decides about the money (TRD-008)."""
    if hold["state"] not in ("lapsed", "closed", "finished"):
        return "accepted"
    return "ready" if any(int(part["released"]) for part in hold["slices"]) else "failed"


def order_answer(hold: Record) -> tuple[dict[str, str], bytes]:
    """The content of the seller's answer after a finished order: the last signed hold (TRD-008)."""
    require(seller_state(hold) == "ready", "NOT_CURRENT", "The order has no answer in this state")
    content = canonical(hold)
    return {"media_type": "application/json", "size": counter(len(content)), "digest": raw_digest(content)}, content


# Paying a debt or a refund, section 2.4

@dataclass(frozen=True)
class Payable:
    """What a payment can pay: who owes it to whom, in which asset, and how much is open (TRD-042)."""
    debtor: str
    creditor: str
    asset_id: str
    exponent: int
    open: int


def payable_receipt(receipt: Record) -> Payable:
    """What a provider can return on a purchase. Pass the newest revision of the receipt."""
    charged = receipt["charged"]
    return Payable(receipt["provider"], receipt["caller"], *asset_of(charged),
                   int(charged["amount"]) - int(receipt["returned"]["amount"]))


def payable_debt(obligation: Record, open_now: int) -> Payable:
    """What the debtor of an obligation can still pay. `open_now` is what `open_part` returns."""
    return Payable(obligation["debtor"], obligation["creditor"], *asset_of(obligation["amount"]), open_now)


def payable_award(decision: Record, order: Record, issuer: str, booked: int = 0) -> Payable | None:
    """What an arbiter told the `issuer` of a payment to give back. `booked` is what it has paid for this decision.

    When the decision names only others, the result is about one of them, and
    `decide_payment` refuses. It is None when nobody has to give anything back.
    """
    people = [entry["from"] for entry in decision["owed"]]
    if not people:
        return None
    debtor = issuer if issuer in people else people[0]
    return Payable(debtor, order["caller"], *asset_of(order["price"]),
                   sum(int(entry["amount"]) for entry in decision["owed"] if entry["from"] == debtor) - booked)


def decide_payment(payment: Record, *, record_keeper: str, at: datetime, free: int, pays: Payable | None = None,
                   earlier: tuple[str, str | None] | None = None, delegation: Delegation | None = None,
                   used: int | None = None) -> str | None:
    """`booked`, `refused`, or None while a payment out waits for evidence (TRD-042, 050).

    `earlier` is the digest and the result of the payment that is stored for the same
    issuer and `payment_id`. `pays` is what `for` names, or None when this record keeper
    cannot resolve it. `free` is the free money of the issuer in this asset, and `used` is
    what its working key has used of its total limit. State it whenever a working key
    signed. When the result is new and `booked`, move the money, lower the open part and
    store the result in one step. A `Refused` decides nothing, so the same payment can still
    be booked later.
    """
    _bound(payment["record_keeper"] == record_keeper, "The payment is for another record keeper")
    if earlier is not None:
        require(earlier[0] == digest(payment), "OPERATION_KEY_CONFLICT", "This payment_id names another payment")
        return earlier[1]
    if _second(at) >= parse_time(payment["expires_at"]):
        return "refused"
    check_period(payment, at)
    amount = payment["amount"]
    outside = "pay-out/1" in payment.get("extensions", {})
    if outside:
        _bound(payment["payee"] == record_keeper and payment["for"] is None,
               "An outgoing payment is to this keeper and names no debt")
    if payment["for"] is not None:
        _bound(pays is not None, "The record that this payment pays is not known here")
        require(payment["issuer"] == pays.debtor, "NOT_AUTHORIZED", "Somebody else owes this")
        _bound(payment["payee"] == pays.creditor, "This is owed to somebody else")
        require(asset_of(amount) == (pays.asset_id, pays.exponent), "ASSET_MISMATCH", "This is owed in another asset")
        _bound(int(amount["amount"]) <= pays.open, "The payment is above the open part")
    _check_new_spending(delegation, amount, record_keeper, used)
    require(int(amount["amount"]) <= free, "FUNDS_NOT_AVAILABLE", "The free money does not cover the payment")
    return None if outside else "booked"


def _check_spending(delegation: Delegation | None, amount: Record, record_keeper: str, used: int | None) -> None:
    """A working key may promise this amount. `used` is None where its earlier operations are not known."""
    if delegation is None:
        return
    delegation = replace(delegation, records=tuple(
        record for record in delegation.records if "spend" in record["purposes"]))
    delegation.check_amount(amount, record_keeper)
    if used is not None:
        delegation.check_total(amount, record_keeper, used)


def _check_new_spending(delegation: Delegation | None, amount: Record, record_keeper: str, used: int | None) -> None:
    """The same where money moves or is set aside now. A forgotten total would let a stolen key spend without end."""
    if delegation is not None and used is None:
        raise ValueError("Say what this working key has used of its total limit. Zero is an answer too")
    _check_spending(delegation, amount, record_keeper, used)


def refunded(receipt: Record, amount: int, at: datetime) -> dict[str, Any]:
    """The next revision of a receipt after a booked payment for it, without signatures (TRD-042).

    The form of a receipt does not allow that more is returned than was charged.
    """
    charged, returned = int(receipt["charged"]["amount"]), int(receipt["returned"]["amount"]) + amount
    kept = {name: value for name, value in receipt.items() if name != "signatures"}
    return records.build("wwap.receipt", **{
        **kept, "revision": counter(int(receipt["revision"]) + 1), "previous": digest(receipt),
        "returned": {**receipt["returned"], "amount": counter(returned)},
        "status": "reversed" if 0 < returned == charged else receipt["status"],
        "recorded_at": format_time(max(_second(at), parse_time(receipt["recorded_at"])))})


# Set-off of debts, section 3

def is_due(obligation: Record, proposed_at: datetime, agreed_earlier: bool = False) -> bool:
    """A debt can enter a proposal issued at `proposed_at` (TRD-019).

    `agreed_earlier` means that debtor and creditor agreed in writing to an earlier
    discharge at face value.
    """
    return agreed_earlier or parse_time(obligation["matures_at"]) <= proposed_at


@dataclass(frozen=True)
class Reduction:
    """What lowered a debt without a change signed by its creditor (TRD-019).

    `source` is the digest of a `committed` decision, of a booked payment, or of an
    offline payment whose `pays` names the debt. `amount` is what it took from this debt.
    For an offline payment that is `paid`, and not the amount that was promised.
    """
    source: str
    amount: int
    recorded_at: datetime


def offline_reduction(obligation: Record, source: str, owner: str, payee: str, amount: int,
                      paid: int | None, at: datetime) -> Reduction | None:
    """A debt counts the amount at handover, then only the settled part (TRD-019, 026)."""
    if (owner, payee) != (obligation["debtor"], obligation["creditor"]):
        return None
    _bound(paid is None or 0 <= paid <= amount, "An offline settlement exceeds its payment")
    return Reduction(source, amount if paid is None else paid, at)


def open_part(obligation: Record, changes: Mapping[str, Record], reductions: Iterable[Reduction] = (),
              can_expire: bool = False) -> int:
    """What is still open of a debt, after checking its whole history (TRD-019, 036, 042).

    `changes` maps the digest of each change to the change. Leave out reductions of a
    batch that counts as abandoned. `can_expire` says that the agreement behind the
    debt states its expiry.
    """
    left = int(obligation["amount"]["amount"])
    waiting = sorted({(entry.recorded_at, entry.source, entry.amount) for entry in reductions})
    _bound(len({source for _, source, _ in waiting}) == len(waiting), "One record reduced this debt twice")
    previous = None
    for number, (name, change) in enumerate(sorted(changes.items(), key=lambda item: int(item[1]["sequence"])), 1):
        require(change["issuer"] == obligation["creditor"], "NOT_AUTHORIZED", "Only the creditor changes a debt")
        _bound(int(change["sequence"]) == number and change["previous"] == previous,
               "A change is missing or names another one before it")
        _bound(change["kind"] != "expired" or can_expire, "No expiry was agreed for this debt")
        while waiting and waiting[0][0] <= parse_time(change["recorded_at"]):
            left -= waiting.pop(0)[2]
        left -= int(change["amount"])
        _bound(int(change["open"]) == left, "The change states another open amount")
        previous = name
    left -= sum(amount for _, _, amount in waiting)
    _bound(left >= 0, "More was paid or set off than was open")
    return left


def passed_on(old: Record, new: Record, open_before: int, released: int) -> dict[str, int]:
    """Whom a debtor owes how much when its creditor passes a debt on (TRD-019).

    `old` is the debt and `open_before` its open part, `new` is what the debtor signed for
    the new creditor, and `released` is what the old creditor signed as `released` in a
    change that names `new` in its evidence, or 0. Until that change exists, everything is
    owed to the old creditor.
    """
    _bound(new["source"] == digest(old), "The new obligation is for another debt")
    _bound(new["debtor"] == old["debtor"], "Another debtor signed the new obligation")
    require(asset_of(new["amount"]) == asset_of(old["amount"]), "ASSET_MISMATCH", "The two debts differ in asset")
    amount = int(new["amount"]["amount"])
    _bound(amount <= open_before, "More is passed on than is open")
    _bound(released in (0, amount), "The old creditor released another amount than was passed on")
    owed = {old["creditor"]: open_before - released}
    owed[new["creditor"]] = owed.get(new["creditor"], 0) + released
    return {creditor: left for creditor, left in owed.items() if left}


def _delta(text: str) -> int:
    require(isinstance(text, str) and _DELTA.fullmatch(text) is not None, "MALFORMED",
            "A delta is not a whole number")
    return int(text)


def check_clearing(proposal: Record, obligations: Iterable[Record] = ()) -> None:
    """Check entries and positions, including all verified names of each obligation (TRD-021)."""
    _clearing_proposal(proposal)
    names = {entry["obligation_digest"] for entry in proposal["entries"]}
    algorithms = {name.partition(":")[0] for name in names if ":" in name}
    for debt in obligations:
        aliases = {digest(debt, algorithm) for algorithm in algorithms}
        _bound(len(names.intersection(aliases)) <= 1, "The same debt appears under two names")
    expected: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    exponents: dict[str, int] = {}
    for entry in proposal["entries"]:
        asset, reduce = entry["asset_id"], int(entry["reduce"])
        require(reduce > 0, "MALFORMED", "A reduction is positive")
        _bound(reduce <= int(entry["open"]), "An entry reduces more than is open")
        require(exponents.setdefault(asset, entry["exponent"]) == entry["exponent"], "ASSET_MISMATCH",
                "One asset has two exponents")
        expected[entry["debtor"]][asset] += reduce
        expected[entry["creditor"]][asset] -= reduce
    positions = proposal["positions"]
    _bound(sorted(position["party"] for position in positions) == sorted(expected),
           "The positions do not name each party of the entries once")
    # Each entry adds and takes the same amount, so positions that pass here add up to zero.
    for position in positions:
        shown = [(change["asset_id"], change["exponent"], _delta(change["delta"])) for change in position["changes"]]
        right = [(asset, exponents[asset], change)
                 for asset, change in sorted(expected[position["party"]].items()) if change]
        _bound(shown == right, "A position shows another change than its entries make")


def clearing_parties(proposal: Record) -> list[str]:
    return [position["party"] for position in proposal["positions"]]


@dataclass(frozen=True)
class OwnDebt:
    """What the books of a party say about one of its debts or claims.

    `reserved` is the part that it promised to another open proposal.
    """
    debtor: str
    creditor: str
    asset_id: str
    exponent: int
    open: int
    due: bool
    reserved: int = 0
    disputed: bool = False
    set_off_allowed: bool = True


def check_own_entries(proposal: Record, party: str, books: Mapping[str, OwnDebt]) -> None:
    """What a party checks against its own books before it signs a consent (TRD-019, 022).

    `books` maps the digest of an obligation to what the party knows about it.
    """
    check_clearing(proposal)
    _bound(party in clearing_parties(proposal), "This party has no part in the proposal")
    for entry in proposal["entries"]:
        if party not in (entry["debtor"], entry["creditor"]):
            continue
        own = books.get(entry["obligation_digest"])
        _bound(own is not None, "An entry names a debt that is not in the books")
        for member in ("debtor", "creditor", "asset_id", "exponent"):
            _bound(getattr(own, member) == entry[member], f"The books show another {member}")
        _bound(int(entry["open"]) <= own.open and int(entry["reduce"]) <= own.open - own.reserved,
               "The books show a smaller open amount")
        require(own.due, "NOT_CURRENT", "A debt in the proposal is not due")
        require(own.set_off_allowed and not own.disputed, "NOT_AUTHORIZED",
                "A debt is disputed or its parties did not allow a set-off")


def set_off_amounts(proposal: Record, party: str) -> dict[tuple[str, int], int]:
    """How much `party` gives up as creditor, by asset. It counts against the limits of its key (WIR-022)."""
    given: dict[tuple[str, int], int] = defaultdict(int)
    for entry in proposal["entries"]:
        if entry["creditor"] == party:
            given[asset_of(entry)] += int(entry["reduce"])
    return dict(given)


def check_clearing_consent(proposal: Record, consent: Record) -> None:
    """A party agreed to its own position in this proposal (TRD-022)."""
    _bound(consent["proposal_digest"] == digest(proposal), "The consent is for another proposal")
    own = next((position for position in proposal["positions"] if position["party"] == consent["issuer"]), None)
    require(own is not None, "NOT_AUTHORIZED", "The issuer has no part in the proposal")
    _bound(consent["position"] == own, "The consent shows another position")


def clearing_result(proposal: Record, consents: Mapping[str, datetime], at: datetime) -> str | None:
    """What the decider signs now: `committed`, `abandoned`, or None while it waits (TRD-023).

    `consents` maps each party to the instant when its valid consent arrived. The
    decider signs one result and never another one.
    """
    decide_by = parse_time(proposal["decide_by"])
    in_time = {party for party, arrived in consents.items() if arrived < decide_by}
    if in_time.issuperset(clearing_parties(proposal)):
        return "committed"
    return "abandoned" if _second(at) >= decide_by else None


def check_clearing_decision(proposal: Record, decision: Record, consents: Iterable[Record] = ()) -> str:
    """The result that a party may apply (TRD-023). Verify the signatures of all consents first.

    `committed` without the consent of every party is refused. It proves a fault of the
    decider and changes nothing.
    """
    _bound(decision["proposal_digest"] == digest(proposal), "The decision is for another proposal")
    require(decision["issuer"] == proposal["decider"], "NOT_AUTHORIZED", "Somebody else decides this proposal")
    if decision["result"] == "committed":
        agreed = set()
        for consent in consents:
            check_clearing_consent(proposal, consent)
            agreed.add(consent["issuer"])
        require(agreed.issuperset(clearing_parties(proposal)), "NOT_AUTHORIZED",
                "The decision comes without the consent of every party")
    return decision["result"]


@dataclass(frozen=True)
class Reservation:
    """One party of a set-off after its consent (TRD-022, 023, 037).

    `state` is `reserved`, `reduced` when the set-off has its effect, or `free` when it
    never will. Time does not change it. Store each new object before you send an answer
    that it contains. `missing` names the parties that still have to send this party its
    own answers after it may have lost some. Until then it answers and applies nothing.
    """
    party: str
    parties: tuple[str, ...]
    state: str = "reserved"
    results: frozenset[str] = frozenset()
    answers: Mapping[str, str] = field(default_factory=dict)
    others: Mapping[str, Mapping[str, frozenset[str]]] = field(default_factory=dict)
    missing: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.party not in self.parties:
            raise ValueError("The party has no part in this set-off")

    @property
    def decider_contradicted_itself(self) -> bool:
        """The decider signed both results, so the batch counts as abandoned. Send both records to all others."""
        return len(self.results) == 2

    @property
    def contradicting_parties(self) -> set[str]:
        """Parties that gave two answers to one number. Pass both records on."""
        return {party for answers in self.others.values() for party, given in answers.items() if len(given) == 2}

    def decided(self, result: str) -> Reservation:
        """A decision arrived that passed `check_clearing_decision`.

        It has no effect yet while this party has agreed to a number that nobody refused.
        With both results every debt is again what it was before (TRD-023).
        """
        if result not in ("committed", "abandoned"):
            raise ValueError("A decision is committed or abandoned")
        return replace(self, results=self.results | {result})._settled()

    def release(self, number: str, willing: bool = True) -> Reservation:
        """Answer a numbered release (TRD-037). The answer is in `answers` and never changes.

        There is no answer there while `missing` names somebody.
        """
        if number in self.answers or self.missing:
            return self
        self._check_number(number)
        answer = "agree" if willing and self.state != "reduced" else "refuse"
        return replace(self, answers={**self.answers, number: answer})._settled()

    def answered(self, number: str, party: str, answer: str) -> Reservation:
        """Another party's signed answer to a number arrived. It can come before the own answer."""
        self._check_other(party)
        require(answer in ("agree", "refuse"), "MALFORMED", "An answer is agree or refuse")
        self._check_number(number)
        given = dict(self.others.get(number, {}))
        given[party] = given.get(party, frozenset()) | {answer}
        return replace(self, others={**self.others, number: given})._settled()

    def restored(self) -> Reservation:
        """This party started from a copy that can lack its last answers (TRD-037). Ask every other party for them."""
        return replace(self, missing=frozenset(self.parties) - {self.party})

    def reminded(self, party: str, answers: Mapping[str, str]) -> Reservation:
        """`party` sent back every answer that it holds from this party, as number and answer (TRD-037)."""
        self._check_other(party)
        new = replace(self, missing=self.missing - {party})
        for number, answer in answers.items():
            require(answer in ("agree", "refuse"), "MALFORMED", "An answer is agree or refuse")
            new._check_number(number)
            # If this party ever gave two answers, the one that others can rely on is the agreement.
            stated = "agree" if "agree" in (answer, new.answers.get(number)) else "refuse"
            new = replace(new, answers={**new.answers, number: stated})
        return new._settled()

    def _check_other(self, party: str) -> None:
        require(party in self.parties and party != self.party, "NOT_AUTHORIZED",
                "This party has no part in the set-off")

    def _check_number(self, number: str) -> None:
        require(_NUMBER.fullmatch(number) is not None, "MALFORMED", "Numbers of a release start at 1")
        require(len({*self.answers, *self.others, number}) <= MAX_RELEASE_NUMBERS, "TOO_LARGE",
                "This set-off has too many release numbers")

    def _settled(self) -> Reservation:
        rest = [party for party in self.parties if party != self.party]
        for number, answer in self.answers.items():
            given = self.others.get(number, {})
            # This also undoes an applied decision. It takes a party that gave two answers.
            if answer == "agree" and all("agree" in given.get(party, ()) for party in rest):
                return replace(self, state="free")
        still_agreed = any(not any("refuse" in given for given in self.others.get(number, {}).values())
                           for number, answer in self.answers.items() if answer == "agree")
        if not self.results or still_agreed or self.missing:
            return self
        # Two results of one decider count as abandoned, also after one of them was applied.
        return replace(self, state="reduced" if self.results == {"committed"} else "free")

    def to_dict(self) -> dict[str, Any]:
        """Everything as JSON values, for the store of the party."""
        return {"party": self.party, "parties": list(self.parties), "state": self.state,
                "results": sorted(self.results), "answers": dict(self.answers), "missing": sorted(self.missing),
                "others": {number: {party: sorted(given) for party, given in answers.items()}
                           for number, answers in self.others.items()}}

    @classmethod
    def from_dict(cls, stored: Mapping[str, Any]) -> Reservation:
        others = {number: {party: frozenset(given) for party, given in answers.items()}
                  for number, answers in stored["others"].items()}
        return cls(stored["party"], tuple(stored["parties"]), stored["state"], frozenset(stored["results"]),
                   dict(stored["answers"]), others, frozenset(stored["missing"]))


# Payments while offline, section 4

def check_allowance(allowance: Record, given: Mapping[str, Delegation | None]) -> None:
    """What a payee checks before it relies on an allowance: two signatures and their authority (TRD-024).

    `given` says who signed: identity keys as None, and a working key with its authority.
    `allowance_signers` returns it. The keys must last until `present_by`, because a payee
    that is cut off could otherwise not check them any more.
    """
    _check_authority(allowance, given, [(allowance["issuer"], "record-payment"), (allowance["owner"], "spend")])
    _check_spending(given[allowance["owner"]], allowance["ceiling"], allowance["issuer"], None)


def accept_allowance(allowance: Record, given: Mapping[str, Delegation | None], *, record_keeper: str, at: datetime,
                     free: int, used: int | None = None) -> None:
    """The record keeper may sign an allowance that its owner signed (TRD-024). Raises `Refused` when it may not.

    `free` is the free money of the owner in this asset, and `used` is what its working key
    has used of its total limit. State it whenever a working key signed. Set the whole
    ceiling aside and sign in one step, once for each allowance. The same record sent again
    gets the same reply without this check.
    """
    _bound(record_keeper == allowance["issuer"], "The allowance is for another record keeper")
    check_start(allowance["issued_at"], at)
    require(_second(at) < parse_time(allowance["expires_at"]), "NOT_CURRENT", "The allowance has expired")
    _check_authority(allowance, given, [(allowance["owner"], "spend")])
    _check_new_spending(given[allowance["owner"]], allowance["ceiling"], record_keeper, used)
    require(int(allowance["ceiling"]["amount"]) <= free, "FUNDS_NOT_AVAILABLE",
            "The free money does not cover the ceiling")


def _check_authority(allowance: Record, given: Mapping[str, Delegation | None],
                     needed: Sequence[tuple[str, str]]) -> None:
    _allowance(allowance)
    present_by = parse_time(allowance["present_by"])
    for person, purpose in needed:
        require(person in given, "SIGNATURE_INVALID", "The allowance lacks a signature")
        key = given[person]
        fits = key is None or any(purpose in record["purposes"] and parse_time(record["expires_at"]) >= present_by
                                  for record in key.records)
        require(fits, "NOT_AUTHORIZED", f"The working key ends before present_by, or has no purpose {purpose}")


def allowance_signers(allowance: Record, known: Known, at: datetime) -> dict[str, Delegation | None]:
    """Verify each signature of an allowance (TRD-024, WIR-016). The result is for `check_allowance`.

    The owner signs first. The record keeper is in the result when it has signed as well.
    A signature of anybody else is refused. A record keeper that pays with its own money
    signs for both, so its working key needs both purposes.
    """
    owner, keeper = allowance["owner"], allowance["issuer"]
    keys = {person: _keys_of(person, known) if person in known.states else set() for person in (owner, keeper)}
    present = {item["key_id"] for item in allowance["signatures"]}
    purposes = [(owner, "spend")]
    if present & keys[keeper]:
        purposes.append((keeper, "record-payment"))
    found: dict[str, Delegation | None] = {}
    asked = set().union(*(keys[person] for person, _ in purposes))
    for person, purpose in purposes:
        others = asked - keys[person]
        own = {**allowance, "signatures": [item for item in allowance["signatures"] if item["key_id"] not in others]}
        found |= check_signers(own, (person,), purpose, known, at)
    return found


def _keys_of(person: str, known: Known) -> set[str]:
    return {*known.state(person).key_ids,
            *(item["key"]["key_id"] for item in known.delegations if item["identity"] == person)}


def check_offline_payment(allowance: Record, payment: Record, *, before: tuple[str | None, int] | None = None,
                          spent: int = 0) -> None:
    """A payment is valid against its allowance (TRD-025). The payee and the record keeper both check this.

    `before` is the digest and the sequence of the last payment under this allowance, or
    `(None, 0)` when this has to be the first one, and `spent` is the sum of all so far.
    Pass both when the allowance names the payee, who then has every payment. In another
    allowance pass them only as far as they are known.
    """
    _numbered_chain(payment, "sequence")
    _bound(payment["allowance_digest"] == digest(allowance), "The payment names another allowance")
    _bound(allowance["payee"] in (None, payment["payee"]), "The allowance is for another payee")
    require(asset_of(payment["amount"]) == asset_of(allowance["ceiling"]), "ASSET_MISMATCH",
            "The payment is in another asset")
    amount = int(payment["amount"]["amount"])
    require(amount > 0, "MALFORMED", "An offline payment is positive")
    _bound(amount <= int(allowance["ceiling"]["amount"]), "The amount is above the ceiling")
    _bound(before is None or (payment["previous"], int(payment["sequence"])) == (before[0], before[1] + 1),
           "The payment does not follow the one before it")
    _bound(spent + amount <= int(allowance["ceiling"]["amount"]),
           "The payments together are above the ceiling")
    paid_at = parse_time(payment["issued_at"])
    require(parse_time(allowance["not_before"]) <= paid_at < parse_time(allowance["expires_at"]), "NOT_CURRENT",
            "The payment is outside the period of the allowance")
    _check_holder_signature(allowance["holder"], payment)


@dataclass(frozen=True)
class OfflineFacts:
    """What a payee has to see before it takes an offline payment (TRD-025).

    Without `names_payee` a dishonest holder can pay others with the same ceiling and leave
    this payee almost nothing. Neither value of `overflow` guarantees an amount then.
    """
    amount: int
    ceiling: int
    sequence: int
    present_by: datetime
    overflow: str
    names_payee: bool


def offline_facts(allowance: Record, payment: Record) -> OfflineFacts:
    return OfflineFacts(amount=int(payment["amount"]["amount"]), ceiling=int(allowance["ceiling"]["amount"]),
                        sequence=int(payment["sequence"]), present_by=parse_time(allowance["present_by"]),
                        overflow=allowance["overflow"], names_payee=allowance["payee"] == payment["payee"])


def _check_holder_signature(holder: Record, payment: Record) -> None:
    require(suites.supports(holder["suite"]), "UNSUPPORTED_SUITE", "The suite of the holder is not implemented")
    public, message = unb64(holder["public_key"]), signed_bytes(payment)
    require(all((item["key_id"], item["suite"]) == (holder["key_id"], holder["suite"])
                and suites.verify(item["suite"], public, message, unb64(item["value"]))
                for item in payment["signatures"]), "SIGNATURE_INVALID", "The holder did not sign this payment")


def takes_place_of_charge(allowance: Record, payment: Record, purchase: Iterable[str], *, caller: str,
                          provider: str) -> bool:
    """Whether an offline payment pays a purchase instead of its charge (TRD-026).

    `purchase` holds the digests of the acceptance and, when there is one, of the order. A
    payment that names a purchase of somebody else has nothing to do with it.
    """
    return payment["pays"] in set(purchase) and (allowance["owner"], payment["payee"]) == (caller, provider)


def check_not_paid_offline(presented: Iterable[tuple[Record, Record]], purchase: Collection[str], *, caller: str,
                           provider: str) -> None:
    """The price of a purchase can be set aside or charged, because nobody has paid it offline (TRD-026).

    `presented` has the allowance and the payment of everything presented in time.
    """
    _bound(not any(takes_place_of_charge(*entry, purchase, caller=caller, provider=provider) for entry in presented),
           "The caller has already paid this purchase offline")


def check_not_charged(allowance: Record, payment: Record, purchase: Collection[str], *, caller: str,
                      provider: str) -> None:
    """An offline payment can be taken, although `purchase` has money set aside or was charged (TRD-026)."""
    _bound(not takes_place_of_charge(allowance, payment, purchase, caller=caller, provider=provider),
           "The price of this purchase is set aside or charged already")


@dataclass(frozen=True)
class Presented:
    """One valid offline payment as it reached the record keeper."""
    digest: str
    sequence: int
    amount: int
    presented_at: datetime
    charged: int | None = None          # immediate purchase charge, including zero


@dataclass(frozen=True)
class AllowanceSettlement:
    """What the record keeper pays after `present_by`. `total` and `paid` go into its signed statements."""
    total: int
    paid: Mapping[str, int]
    returned: int


def settle_allowance(ceiling: int, overflow: str, present_by: datetime,
                     payments: Iterable[Presented]) -> AllowanceSettlement:
    """Divide the ceiling among all valid payments that were presented in time (TRD-026).

    Give payments that passed `check_offline_payment`. `present_by` is the date that
    applies now, see `after_pauses`. A payment that came too late is paid `0` and does not
    lower the part of the others. When one was presented twice, the first time counts.
    """
    if overflow not in ("share", "first"):
        raise ValueError("overflow is share or first")
    first: dict[str, Presented] = {}
    for entry in sorted(payments, key=lambda entry: (entry.digest, entry.presented_at)):
        first.setdefault(entry.digest, entry)
    paid = dict.fromkeys(first, 0)
    valid = {name: entry for name, entry in first.items() if _second(entry.presented_at) < present_by}
    total = sum(entry.amount for entry in valid.values())
    for name, entry in valid.items():
        if entry.charged is not None:
            _bound(0 <= entry.charged <= entry.amount, "The charge does not fit the offline payment")
            paid[name] = entry.charged
    left = ceiling - sum(paid.values())
    _bound(left >= 0, "The purchases exceed the allowance")
    waiting = {name: entry for name, entry in valid.items() if entry.charged is None}
    if sum(entry.amount for entry in waiting.values()) <= left:
        paid.update({name: entry.amount for name, entry in waiting.items()})
    elif overflow == "share":
        paid.update(zip(waiting, split(left, [entry.amount for entry in waiting.values()])))
    else:
        for name in sorted(waiting, key=lambda key: (waiting[key].sequence, key)):
            paid[name] = min(left, waiting[name].amount)
            left -= paid[name]
    return AllowanceSettlement(total, paid, ceiling - sum(paid.values()))


def presented_statement(payment_digest: str, *, record_keeper: str, presented_at: datetime, present_by: datetime,
                        settlement: AllowanceSettlement | None = None) -> dict[str, Any]:
    """The `wwap.payment-presented` record without signatures: before the settlement, or with its result (TRD-026)."""
    done = settlement is not None
    return records.build("wwap.payment-presented", payment_digest=payment_digest, issuer=record_keeper,
                         presented_at=format_time(presented_at), present_by=format_time(present_by),
                         total=counter(settlement.total) if done else None,
                         paid=counter(settlement.paid[payment_digest]) if done else None)


def owner_still_owes(ceiling: int, paid: int, late: Iterable[int]) -> int:
    """What the owner owes in all for valid payments that were presented late (TRD-026).

    Together with what the record keeper paid it is never more than the ceiling.
    """
    return min(sum(late), max(0, ceiling - paid))


def double_uses(ceiling: int, payments: Iterable[Record]) -> list[str]:
    """The payments that together prove that a holder used an allowance twice (TRD-027).

    Give valid payments under one allowance. Returns digests: all payments with a common
    `sequence` or `previous`, and every payment when they together exceed the ceiling. Keep
    them, and give them to each payee among them.
    """
    held = {digest(payment): payment for payment in payments}
    if sum(int(payment["amount"]["amount"]) for payment in held.values()) > ceiling:
        return sorted(held)
    places: dict[tuple[str, str | None], set[str]] = defaultdict(set)
    for name, payment in held.items():
        for member in ("sequence", "previous"):
            places[member, payment[member]].add(name)
    return sorted(set().union(*(names for names in places.values() if len(names) > 1)))


# First jobs and reputation, section 5

def job_of(observation: Record) -> str:
    """The one job that an observation is about (TRD-028)."""
    jobs = [observation[name] for name in ("acceptance_digest", "order_digest") if observation[name] is not None]
    _bound(len(jobs) == 1, "An observation names one acceptance or one order")
    return jobs[0]


def independent(observations: Sequence[tuple[str, str]]) -> list[int]:
    """The largest choice of observations with no two about one job and no two from one owner (TRD-029).

    Each observation is an owner and a job. The owner is what the reader knows about who
    controls the issuer, or the issuer itself when nothing is known. The result holds
    positions in the list, and its length is the number of independent observations. Show
    it beside the number of jobs. One more observation never lowers it.
    """
    reports: dict[str, dict[str, int]] = defaultdict(dict)
    for index, (owner, job) in enumerate(observations):
        reports[owner].setdefault(job, index)
    owner_of: dict[str, str] = {}
    job_of_owner: dict[str, str] = {}
    for first in reports:
        # Look for a free job, and let owners change to another of their jobs on the way.
        reached: dict[str, str] = {}
        waiting, free = deque([first]), None
        while waiting and free is None:
            owner = waiting.popleft()
            for job in reports[owner]:
                if job in reached:
                    continue
                reached[job] = owner
                if job not in owner_of:
                    free = job
                    break
                waiting.append(owner_of[job])
        while free is not None:
            owner = reached[free]
            owner_of[free] = owner
            free, job_of_owner[owner] = job_of_owner.get(owner), free
    return sorted(reports[owner][job] for owner, job in job_of_owner.items())


@dataclass(frozen=True)
class Reported:
    """What a reader does with a statement after the notices about it (TRD-028, 039).

    `use` is the digest of the record to go by, or None when there is none any more. `show`
    lists every record that belongs together, and a reader shows all of them.
    """
    use: str | None
    show: tuple[str, ...]
    disputed: bool


def reported(name: str, record: Record, notices: Mapping[str, Record], others: Mapping[str, Record]) -> Reported:
    """The effect of notices on an observation or an attestation (TRD-028).

    `name` is the digest of the record. `notices` maps digests to notices, also to those
    that take back a withdrawal. `others` has the replacements by digest. A statement
    about the past cannot be taken back, so a withdrawal only disputes it. A permission
    that still holds ends with it.
    """
    past = record["type"] == "wwap.observation" \
        or parse_time(record["period_end"]) <= parse_time(record["issued_at"])
    about = {key: notice for key, notice in notices.items() if notice["subject"] == name}
    for notice in about.values():
        require(notice["kind"] in ("disputed", "confirmed") or notice["issuer"] == record["issuer"], "NOT_AUTHORIZED",
                "Only its issuer can correct or withdraw a statement")
    taken_back = {notice["subject"] for notice in notices.values()
                  if notice["kind"] == "reinstated" and notice["issuer"] == record["issuer"]}
    kinds = {notice["kind"] for key, notice in about.items() if key not in taken_back}
    use: str | None = name
    show = {name}
    corrections = [notice for notice in about.values() if notice["kind"] == "corrected"]
    corrections.sort(key=lambda notice: (parse_time(notice["issued_at"]), notice["replacement"] or ""))
    for notice in corrections:
        use = notice["replacement"]
        _bound(use in others, "A corrected statement needs its replacement")
        _bound(all(others[use].get(member) == record.get(member) for member in (
            "type", "issuer", "subject", "acceptance_digest", "order_digest", "period_start", "period_end")),
            "The replacement is by somebody else, or about another person, job or period")
        show.add(use)
    if "withdrawn" in kinds and not past:
        use = None
    return Reported(use, tuple(sorted(show)), "disputed" in kinds or ("withdrawn" in kinds and past))


def check_permission(attestation: Record, *, issuers: Collection[str], criterion: str, at: datetime,
                     withdrawn: bool = False) -> None:
    """An attestation states a permission or qualification that holds now, such as a licence to nurse (TRD-039).

    `issuers` are those that the reader relies on, and `criterion` is the rule that it asks
    for. The text in `name` decides nothing. Use `identity.verdict` around this check to
    show whether the information behind it is current or as of an earlier time.
    """
    require(attestation["issuer"] in issuers, "NOT_AUTHORIZED", "The reader does not rely on this issuer")
    _bound(attestation["criterion"] == criterion, "The attestation is about another permission")
    claims = [(claim["unit"], claim["exponent"], claim["count"], claim["out_of"]) for claim in attestation["claims"]]
    _bound(claims == [("person", None, "1", None)] and attestation["unresolved"] == "0"
           and attestation["population"] == attestation["criterion"]
           and attestation["expires_at"] == attestation["period_end"], "This attestation states no permission")
    require(not withdrawn, "NOT_CURRENT", "The issuer ended this permission")
    check_start(attestation["issued_at"], at)
    require(parse_time(attestation["period_start"]) <= at < parse_time(attestation["period_end"]), "NOT_CURRENT",
            "The permission does not hold at this time")


def reliable_count(attestations: Iterable[Record], *, subject: str, criterion: str, name: str, unit: str,
                   exponent: int | None = None) -> int | None:
    """The largest total that one attestation states, or None without any (TRD-039).

    Totals are never added, because they can cover the same jobs. Give `exponent` for a
    claim about money, whose unit is the asset.
    """
    return max((int(claim["count"]) for record in attestations
                if (record["subject"], record["criterion"]) == (subject, criterion) for claim in record["claims"]
                if (claim["name"], claim["unit"], claim["exponent"]) == (name, unit, exponent)), default=None)


def check_presentation(presentation: Record, shown: Iterable[Record], *, audience: str, nonce: str,
                       at: datetime) -> None:
    """The subject itself shows these records to this reader now (TRD-039).

    `nonce` is the one that the reader chose. The reader uses it once.
    """
    _bound(presentation["audience"] == audience, "The records are shown to another reader")
    _bound(presentation["nonce"] == nonce, "The presentation has another nonce")
    check_period(presentation, at)
    shown = list(shown)
    _bound(sorted({digest(record) for record in shown}) == presentation["records"],
           "The records are not those of the presentation")
    _bound(all(record.get("subject") == presentation["issuer"] for record in shown),
           "A record is about somebody else")


def check_trial(trial: Record, order: Record, at: datetime | None = None) -> None:
    """A trial and the order of the work that it is about fit together (TRD-030).

    Its pay in two parts, the neutral arbiter and the time for objections protect the
    newcomer from a silent and from a lying buyer. One risk stays, and the buyer should
    see it: a worker that failed is paid when it opens a dispute and the arbiter is silent.

    Verify the two signatures with `trial_signers`. Give `at` to check the period as well.
    """
    _trial(trial)
    check_order(order)
    if at is not None:
        check_period(trial, at)
    _bound(trial["order_digest"] == digest(order) and order["caller"] == trial["caller"],
           "The trial is for another order or caller")
    worker, evaluator, pay = trial["worker"], trial["evaluator"], trial["worker_pay_on_fail"]
    require(asset_of(order["price"]) == asset_of(pay), "ASSET_MISMATCH", "The trial is in another asset")
    sure, rest = _trial_slices(trial, order)
    _bound(sure["amount"] == pay["amount"], "The first slice is not worker_pay_on_fail")
    _bound((sure["if_silent"], rest["if_silent"]) == ("release", "return"),
           "Silence releases the sure pay of the worker and returns the rest")
    _bound(sure["event_by"] == rest["event_by"] == evaluator, "Somebody else states an event of the trial")
    _bound(not sure["depends_on"] and not rest["depends_on"], "A slice of the trial depends on another one")
    _bound(order["arbiter"] not in (None, worker, trial["caller"], trial["underwriter"], evaluator),
           "The order needs an arbiter who has no other part in the trial")
    _bound(order["object_within_seconds"] >= TWO_DAYS_SECONDS, "The time for objections is below two days")
    _bound(order["if_undecided"] == "payee", "A silent arbiter would take the pay of the worker")


def _trial_slices(trial: Record, order: Record) -> tuple[Record, Record]:
    """The sure pay of the worker and the rest."""
    own = {part["event"]: part for part in order["slices"] if part["payee"] == trial["worker"]}
    count = sum(part["payee"] == trial["worker"] for part in order["slices"])
    _bound(count == 2 and own.keys() == {"delivered", "approved"},
           "The pay of the worker is one slice for delivered and one for approved")
    return own["delivered"], own["approved"]


def trial_signers(trial: Record, order: Record, known: Known, at: datetime) -> dict[str, Delegation | None]:
    """The underwriter and the worker signed the trial, each for itself, and nobody else did (TRD-030, WIR-016).

    A working key of either of them has to be allowed to promise its amount.
    """
    given = check_signers(dict(trial), (trial["underwriter"], trial["worker"]), "spend", known, at)
    promises = ((trial["underwriter"], trial["max_loss"], order["record_keeper"]),
                (trial["worker"], trial["worker_owes_on_fail"], None))
    for person, amount, keeper in promises:
        _check_spending(given[person], amount, keeper, None)
    return given


def check_cover(trial: Record, order: Record, hold: Record) -> None:
    """The money of the underwriter is on hold for this trial, where the work order is (TRD-030)."""
    check_single_hold(hold, subject=digest(trial), record_keeper=order["record_keeper"],
                      owner=trial["underwriter"], amount=trial["max_loss"])


def check_trial_ready(trial: Record, order: Record, hold: Record, at: datetime) -> None:
    """The caller may accept the order of a trial now (TRD-030). `hold` is the cover.

    The evaluator also has to agree to the order first. `check_consents` asks for that.
    """
    check_trial(trial, order, at)
    check_cover(trial, order, hold)


def trial_debt(trial: Record, hold: Record) -> int:
    """What the worker owes to the underwriter, once (TRD-030). `hold` is the newest revision of the cover.

    It is the only claim that a failed trial creates.
    """
    _bound(hold["subject"] == digest(trial), "The hold is for something else")
    return int(trial["worker_owes_on_fail"]["amount"]) if hold["slices"][0]["released"] != "0" else 0


def trial_event(result: str) -> str | None:
    """What the evaluator states for the second slice, or None when it states no event (TRD-030).

    The observation about the order says `pass`, `fail` or `unresolved` in every case.
    """
    return {"pass": "met", "fail": "not-met", "unresolved": None}[result]


# Holds without an order, section 2.2

@dataclass(frozen=True, kw_only=True)
class SingleHold:
    """Money on hold for another record than an order: one slice with the name `all` (TRD-010).

    The rules of that record say what moves the money, and `until` is when it moves if
    nothing else happens. The hold is confirmed from its first revision, so its owner
    cannot close it.
    """
    hold_id: str
    record_keeper: str
    owner: str
    subject: str
    amount: Record
    until: datetime
    recorded_at: datetime
    revision: int = 1
    previous: str | None = None
    released: int = 0
    returned: int = 0
    final: bool = False

    @property
    def state(self) -> str:
        return "finished" if self.final else "confirmed"

    @property
    def held(self) -> int:
        return int(self.amount["amount"]) - self.released - self.returned

    @property
    def next_change(self) -> datetime | None:
        """When the clock alone moves the money, or None. Call `tick` at that time or later."""
        return None if self.final else self.until

    @property
    def slices(self) -> list[dict[str, Any]]:
        """The one entry of `slices` in the signed hold."""
        return [{"slice_id": SINGLE_SLICE, "state": "final" if self.final else "waiting",
                 "result": ("met" if self.released else "not-met") if self.final else None,
                 "until": None if self.final else format_time(self.until), "held": counter(self.held),
                 "released": counter(self.released), "returned": counter(self.returned)}]

    def record(self) -> dict[str, Any]:
        """The `wwap.hold` record of this revision, without signatures. It has no receipt."""
        return records.build("wwap.hold", hold_id=self.hold_id, issuer=self.record_keeper, caller=self.owner,
                             subject=self.subject, acceptance_digest=None, revision=counter(self.revision),
                             previous=self.previous, state=self.state, slices=self.slices, recorded_at=format_time(self.recorded_at))

    def _next(self: _Single, at: datetime, **changes: Any) -> _Single:
        """The next revision, or the same object when the changes change nothing."""
        new = replace(self, **changes)
        if new == self:
            return self
        return replace(new, revision=self.revision + 1, previous=digest(self.record()),
                       recorded_at=max(_second(at), self.recorded_at))

    def _end(self: _Single, released: bool, at: datetime) -> _Single:
        """Everything that is held goes to the other side, or back to its owner."""
        side = "released" if released else "returned"
        return self._next(at, final=True, **{side: getattr(self, side) + self.held})

    def to_dict(self) -> dict[str, Any]:
        """Everything as JSON values, for the store of the record keeper."""
        return {name: format_time(value) if isinstance(value, datetime) else deepcopy(value)
                for name, value in ((name, getattr(self, name)) for name in self.__dataclass_fields__)}

    @classmethod
    def from_dict(cls: type[_Single], stored: Mapping[str, Any]) -> _Single:
        """The hold that `to_dict` wrote. Read it only from your own store."""
        if stored["revision"] > 1 and not stored.get("previous"):
            raise ValueError("A later revision needs the digest of the preceding hold")
        return cls(**{name: parse_time(value) if name in _TIMES_OF_A_HOLD and value is not None else deepcopy(value)
                      for name, value in stored.items()})


def check_single_hold(hold: Record, *, subject: str, record_keeper: str, owner: str, amount: Record) -> None:
    """A hold without an order still has all of this money for this record (TRD-010).

    A signed hold names no asset. It is the one of `amount`.
    """
    _hold(hold)
    _bound(hold["subject"] == subject and hold["acceptance_digest"] is None, "The hold is for something else")
    _bound(hold["issuer"] == record_keeper and hold["caller"] == owner,
           "The hold has another record keeper or owner")
    require(hold["state"] == "confirmed", "NOT_CURRENT", "The money has left this hold")
    entry = hold["slices"][0]
    _bound(entry["slice_id"] == SINGLE_SLICE and entry["held"] == amount["amount"]
           and entry["released"] == entry["returned"] == "0", "The hold has another amount")


@dataclass(frozen=True, kw_only=True)
class CoverHold(SingleHold):
    """The money of the underwriter for one trial, at the record keeper of the work order (TRD-030)."""
    trial: Record
    slice_id: str
    confirm_by: datetime

    @classmethod
    def reserve(cls, trial: Record, order: Record, *, hold_id: str, record_keeper: str, at: datetime) -> CoverHold:
        """Set `max_loss` aside, before the caller accepts the order. The signed trial is the order to do so.

        Verify it with `trial_signers`, and check the free money of the underwriter.
        """
        check_trial(trial, order, at)
        _bound(order["record_keeper"] == record_keeper, "The work order names another record keeper")
        confirm_by = parse_time(order["confirm_by"])
        require(_second(at) < confirm_by, "NOT_CURRENT", "confirm_by of the work order has passed")
        body = {name: deepcopy(value) for name, value in trial.items() if name != "signatures"}
        return cls(hold_id=hold_id, record_keeper=record_keeper, owner=trial["underwriter"], subject=digest(trial),
                   amount=body["max_loss"], until=confirm_by, recorded_at=_second(at), trial=body,
                   slice_id=_trial_slices(trial, order)[1]["slice_id"], confirm_by=confirm_by)

    def follow(self, order_hold: Hold | None, at: datetime) -> CoverHold:
        """The cover after a step of the work order. Store both in the same step.

        `order_hold` is the hold of the order after that step, or None while its money is
        not set aside. The caller gets the cover only when the evaluator or the arbiter
        found that the work failed. In every other case it returns.
        """
        if self.final:
            return self
        if order_hold is None:
            return self if _second(at) < self.confirm_by else self._end(False, at)
        _bound(order_hold.subject == self.trial["order_digest"], "The hold is for another order")
        order_hold = order_hold.tick(at)
        part = next(part for part in order_hold.slices if part["slice_id"] == self.slice_id)
        if part["state"] == "final":
            failed = part["result"] == "not-met" and order_hold.cause(self.slice_id) in ("event", "decision")
            return self._end(failed, at)
        return self._next(at, until=self.confirm_by if order_hold.state == "reserved" else parse_time(part["until"]))


# Funding something together, section 6

def counted_value(funding_round: Record, amount: Record) -> int | None:
    """What a pledge is worth in the count asset, or None when its asset does not count (TRD-031)."""
    if asset_of(amount) == asset_of(funding_round["count_asset"]):
        return int(amount["amount"])
    for rate in funding_round["rates"]:
        if asset_of(rate) == asset_of(amount):
            return int(amount["amount"]) * int(rate["numerator"]) // int(rate["denominator"])
    return None


@dataclass(frozen=True)
class HeldPledge:
    """A pledge and what its record keeper confirms. `held_at` is None while no hold exists."""
    digest: str
    hold_digest: str
    amount: Record
    counted: int
    record_keeper: str
    held_at: datetime | None


@dataclass(frozen=True)
class FundingCount:
    result: str
    counted_total: int
    pledges: tuple[str, ...]


def count_pledges(funding_round: Record, pledges: Iterable[HeldPledge]) -> FundingCount:
    """The result that the decider signs (TRD-032).

    Of several pledges with one hold, the one with the lowest digest counts.
    """
    closes_at, keepers = parse_time(funding_round["closes_at"]), set(funding_round["record_keepers"])
    counted: dict[str, HeldPledge] = {}
    for pledge in sorted(pledges, key=lambda pledge: pledge.digest):
        if (pledge.record_keeper in keepers and pledge.held_at is not None and pledge.held_at < closes_at
                and pledge.counted == counted_value(funding_round, pledge.amount)):
            counted.setdefault(pledge.hold_digest, pledge)
    whole = sum(pledge.counted for pledge in counted.values())
    return FundingCount("met" if whole >= int(funding_round["minimum"]) else "not-met", whole,
                        tuple(pledge.digest for pledge in counted.values()))


def check_pledge(funding_round: Record, pledge: Record, hold: Record) -> None:
    """A pledge, its round and its money fit together (TRD-031)."""
    name = digest(funding_round)
    _bound(pledge["round_digest"] == name, "The pledge is for another round")
    _bound(hold["issuer"] in funding_round["record_keepers"], "The round does not list this record keeper")
    _bound(pledge["hold_digest"] == digest(hold) and hold["revision"] == "1",
           "The pledge names another hold than its first revision")
    check_single_hold(hold, subject=name, record_keeper=hold["issuer"], owner=pledge["issuer"],
                      amount=pledge["amount"])
    _bound(counted_value(funding_round, pledge["amount"]) == int(pledge["counted"]),
           "The pledge counts another amount than the rate gives")


def record_keepers_can_differ(funding_round: Record) -> bool:
    """The giver has to see this before a pledge (TRD-032).

    With several record keepers one that is cut off until `give_up_at` returns its part,
    although the others have released theirs.
    """
    return len(funding_round["record_keepers"]) > 1


def check_funding_result(funding_round: Record, result: Record) -> None:
    """The decider signed a result of this round in time, and it fits the minimum (TRD-032)."""
    _bound(result["round_digest"] == digest(funding_round), "The result is for another round")
    require(result["issuer"] == funding_round["decider"], "NOT_AUTHORIZED", "Somebody else decides this round")
    require(parse_time(result["recorded_at"]) < parse_time(funding_round["decide_by"]), "NOT_CURRENT",
            "The result was not recorded before decide_by")
    reached = int(result["counted_total"]) >= int(funding_round["minimum"])
    _bound((result["result"] == "met") == reached, "The total does not fit the result")


@dataclass(frozen=True, kw_only=True)
class PledgeHold(SingleHold):
    """The money of one pledge at its record keeper (TRD-010, 031, 032). `until` is `give_up_at`."""
    funding_round: Record
    last_hour: datetime | None = None
    first: str = ""
    """The digest of the first revision, which the pledge names."""

    @classmethod
    def reserve(cls, funding_round: Record, *, giver: str, amount: Record, record_keeper: str, hold_id: str,
                at: datetime) -> PledgeHold:
        _bound(record_keeper in funding_round["record_keepers"], "The round does not list this record keeper")
        require(counted_value(funding_round, amount) is not None, "ASSET_MISMATCH", "This asset does not count here")
        check_start(funding_round["issued_at"], at)
        require(_second(at) < parse_time(funding_round["closes_at"]), "NOT_CURRENT", "The round is closed")
        body = {name: deepcopy(value) for name, value in funding_round.items() if name != "signatures"}
        hold = cls(hold_id=hold_id, record_keeper=record_keeper, owner=giver, subject=digest(funding_round),
                   amount=dict(amount), until=parse_time(funding_round["give_up_at"]), recorded_at=_second(at),
                   funding_round=body)
        return replace(hold, first=digest(hold.record()))

    def tick(self, at: datetime) -> PledgeHold:
        """Return the money when there is still no result at `until`.

        From `decide_by` on, ask the decider and the other record keepers for the result.
        """
        return self if _second(at) < self.until else self._end(False, at)

    def pause(self, begins: datetime, at: datetime) -> PledgeHold:
        """The record keeper could not be reached from `begins` until now (WIR-057). See `Hold.pause`."""
        if self.final or _second(at) <= self.recorded_at:
            return self
        until, hour = _after_pause(self.until, _second(begins), _second(at), self.last_hour)
        return self._next(at, until=until, last_hour=hour).tick(at)

    def result(self, at: datetime, result: Record, pledges: Iterable[Record]) -> PledgeHold:
        """The signed result arrived. `pledges` are the records behind the digests in it.

        A missing record is refused, because this money could be among the listed ones.
        """
        now = self.tick(at)
        if now.final:
            return now
        check_funding_result(self.funding_round, result)
        by_name = {digest(pledge): pledge for pledge in pledges}
        _bound(set(result["pledges"]) <= set(by_name), "A listed pledge is missing")
        listed = any(by_name[name]["hold_digest"] == self.first for name in result["pledges"])
        return now._end(result["result"] == "met" and listed, at)


# Help for a person who cannot sign, section 7

def check_assisted_action(action: Record) -> None:
    """Somebody other than the recorder is the second observer (TRD-034)."""
    _bound(action["second_observer"] != action["recorder"], "The recorder is not a second observer")


def _observed(name: str, action: Record, notices: Iterable[Record]) -> bool:
    """The second observer signed that it saw this. Its name in the record alone proves nothing."""
    return any((notice["kind"], notice["subject"], notice["issuer"]) == ("confirmed", name, action["second_observer"])
               for notice in notices)


def follow_up_by(name: str, action: Record, notices: Iterable[Record]) -> datetime | None:
    """Before when somebody else has to follow up, or None after the second observer confirmed (TRD-034).

    `name` is the digest of the assisted action.
    """
    return None if _observed(name, action, notices) else parse_time(action["follow_up_by"])


def delivery_confirmed(provider: str, actions: Mapping[str, Record], notices: Iterable[Record]) -> bool:
    """Somebody besides the paid provider recorded that a person acknowledged a delivery (TRD-034).

    `actions` maps digests to assisted actions, and `notices` are those about them.
    """
    notices = list(notices)
    return any(action["recorder"] != provider
               or (action["second_observer"] != provider and _observed(name, action, notices))
               for name, action in actions.items() if action["action"] == "acknowledge")


# Limits of a working key

@dataclass(frozen=True)
class Spending:
    """One commitment for one owner, net of returns, with every signing key (WIR-022)."""
    record_keeper: str | None
    amount: Record
    keys: Collection[str]
    allowance_keys: Collection[str] = ()

    def counts(self, key: Delegation) -> bool:
        return key.key_id in self.keys and key.key_id not in self.allowance_keys


def key_total(key: Delegation, new: Spending, done: Iterable[Spending]) -> int:
    """Before signing, apply the same limit entry across all keepers and providers.

    Supply one item per record, including commitments that this key signed
    again later. A key that signed the allowance already counted its ceiling.
    The purchase still needs per-operation authority from that key.
    """
    key = replace(key, records=tuple(r for r in key.records if "spend" in r["purposes"]))
    key.check_amount(new.amount, new.record_keeper)
    unit = asset_of(new.amount)
    limit = key.limit(*unit, new.record_keeper)
    if limit is None:  # only a zero amount can reach here
        return 0
    total = sum(int(entry.amount["amount"]) for entry in done
                if entry.counts(key) and asset_of(entry.amount) == unit
                and key.limit(*unit, entry.record_keeper) == limit)
    if new.counts(key):
        key.check_total(new.amount, new.record_keeper, total)
        total += int(new.amount["amount"])
    return total


def promised(record: Record, signer: str, order: Record | None = None) -> list[Record]:
    """The money that a record promises or gives up for `signer` (WIR-022).

    When a working key signed, whoever relies on the record passes each amount to
    `Delegation.check_amount`, with the record keeper that holds the money, or None for a
    debt between two people. Whoever knows what the key has used calls `check_total` as
    well. A settlement also needs its `order`. What the caller of an
    order releases is not here, because the acceptance promised it: see `paid_out`. For a
    consent to a set-off use `set_off_amounts`.
    """
    kind = record["type"]
    if kind == "wwap.settlement" and order is not None:
        given = record["to_caller"] if _by_name(order)[record["slice_id"]]["payee"] == signer else None
        return [] if given is None else [{**order["price"], "amount": given}]
    if kind not in _PROMISES:
        raise ValueError(f"The amounts of {kind} are not known here")
    return [record[amount] for member, amount in _PROMISES[kind] if record[member] == signer]


# For each record: who promises, and which member has the amount.
_PROMISES: Mapping[str, Sequence[tuple[str, str]]] = {
    "wwap.obligation": (("debtor", "amount"),),
    "wwap.pledge": (("issuer", "amount"),),
    "wwap.payment": (("issuer", "amount"),),
    "wwap.allowance": (("owner", "ceiling"),),
    "wwap.trial": (("underwriter", "max_loss"), ("worker", "worker_owes_on_fail")),
}


def paid_out(record: Record, order: Record) -> Record | None:
    """What the caller of an order pays out with an event or a settlement, or None (TRD-014, 038, WIR-022).

    A working key needs an entry for the record keeper of the order whose
    `max_per_operation` covers it. It adds nothing to the total, because the acceptance
    counted the amount. `Hold` checks this at the record keeper, and the software of the
    caller checks it before it signs.
    """
    if record["issuer"] != order["caller"]:
        return None
    if record["type"] == "wwap.event":
        amount = _by_name(order)[record["slice_id"]]["amount"] if record["result"] == "met" else None
    elif record["type"] == "wwap.settlement":
        amount = record["to_payee"]
    else:
        raise ValueError(f"A {record['type']} pays nothing out")
    return None if amount is None else {**order["price"], "amount": amount}


# Rules for one record

def _in_order(values: Sequence[Any], what: str) -> None:
    require(strictly_sorted(list(values)), "MALFORMED", f"{what} is not sorted, or names something twice")


def _numbered_chain(record: Record, number: str) -> None:
    require(record[number] != "0", "MALFORMED", f"{number} starts at 1")
    _bound((record["previous"] is None) == (record[number] == "1"),
           f"previous is null in {number} 1 and in no other")


def _module(record: Record) -> None:
    _numbered_chain(record, "edition")


def _work_terms(record: Record) -> None:
    _in_order(record["record_keepers"], "record_keepers")
    require(all(int(payee["weight"]) > 0 for payee in record["payees"]), "MALFORMED", "A weight is not above zero")
    check_work_terms(record)


def _order(record: Record) -> None:
    _in_order([part["slice_id"] for part in record["slices"]], "slices")
    for part in record["slices"]:
        _in_order(part["depends_on"], "depends_on")


def _order_consent(record: Record) -> None:
    _in_order(record["slice_ids"], "slice_ids")
    _in_order(record["events"], "events")


def _hold(record: Record) -> None:
    require(record["revision"] != "0", "MALFORMED", "The first revision is 1")
    _bound((record["revision"] == "1") == (record["previous"] is None),
           "Only the first revision has no predecessor")
    for part in record["slices"]:
        final, state = part["state"] == "final", part["state"]
        _bound((part["until"] is None) == final, "Every slice has a date until it is final, and none afterwards")
        _bound(state == "stopped" or (part["result"] is None) == (state == "waiting"),
               "A slice has no result while it waits, and one as soon as it is stated or final")
        _bound(not final or part["held"] == "0", "A final slice still holds money")
    if record["acceptance_digest"] is None:
        _bound(len(record["slices"]) == 1 and record["slices"][0]["slice_id"] == SINGLE_SLICE
               and record["state"] in ("confirmed", "finished"),
               "A hold without an order has one slice and is confirmed from the start")


def _offline_payment(record: Record) -> None:
    _numbered_chain(record, "sequence")
    require(len(record["signatures"]) == 1, "MALFORMED", "An offline payment has one signature, by the holder")


def _payment_presented(record: Record) -> None:
    _bound((record["total"] is None) == (record["paid"] is None), "total and paid belong together")


def _clearing_proposal(record: Record) -> None:
    _in_order([entry["obligation_digest"] for entry in record["entries"]], "entries")
    for position in record["positions"]:
        _position(position)


def _position(position: Record) -> None:
    _in_order([change["asset_id"] for change in position["changes"]], "changes")


def _allowance(record: Record) -> None:
    _bound(parse_time(record["present_by"]) > parse_time(record["expires_at"]),
           "present_by is not later than expires_at")


def _attestation(record: Record) -> None:
    _bound(parse_time(record["period_start"]) <= parse_time(record["period_end"]), "The period ends before it starts")
    for claim in record["claims"]:
        own_word = claim["unit"] in _CLAIM_UNITS
        if claim["exponent"] is None:
            _bound(own_word or _URI.fullmatch(claim["unit"]) is not None,
                   "The unit is no registered word and no URI. A claim about money needs an exponent")
        else:
            _bound(not own_word, "Only a claim about money has an exponent")


def _presentation(record: Record) -> None:
    _in_order(record["records"], "records")
    require(seconds_between(record["issued_at"], record["expires_at"]) <= MAX_PRESENTATION_SECONDS, "MALFORMED",
            f"A presentation lasts at most {MAX_PRESENTATION_SECONDS} seconds")


def _trial(record: Record) -> None:
    most, sure, owed = (record[name] for name in ("max_loss", "worker_pay_on_fail", "worker_owes_on_fail"))
    require(asset_of(most) == asset_of(sure) == asset_of(owed), "ASSET_MISMATCH",
            "The amounts are in different assets")
    _bound(int(sure["amount"]) <= int(most["amount"]), "worker_pay_on_fail is above max_loss")
    _bound(int(owed["amount"]) <= int(sure["amount"]), "worker_owes_on_fail is above worker_pay_on_fail")
    _bound(record["evaluator"] not in (record["worker"], record["caller"], record["underwriter"]),
           "The evaluator is a party of the trial")


def _funding_round(record: Record) -> None:
    times = [parse_time(record[name]) for name in ("closes_at", "decide_by", "give_up_at")]
    _bound(times[0] < times[1] < times[2], "The three instants of the round do not follow each other")
    _in_order([rate["asset_id"] for rate in record["rates"]], "rates")
    require(all(int(rate[name]) > 0 for rate in record["rates"] for name in ("numerator", "denominator")),
            "MALFORMED", "A rate is not above zero")
    _bound(record["count_asset"]["asset_id"] not in {rate["asset_id"] for rate in record["rates"]},
           "The count asset has a rate")


# `records.check` applies these after the schema. A rule that the example records of
# `forms.json` do not keep is in `_WHOLE_RULES` instead.
FORM_RULES: dict[str, Callable[[Record], Any]] = {
    "wwap.module": _module,
    "wwap.work-terms": _work_terms,
    "wwap.order": _order,
    "wwap.order-consent": _order_consent,
    "wwap.settlement": lambda record: check_settlement_form(record["to_payee"], record["to_caller"],
                                                            record["deadline"]),
    "wwap.hold": _hold,
    "wwap.clearing-proposal": _clearing_proposal,
    "wwap.clearing-consent": lambda record: _position(record["position"]),
    "wwap.clearing-release": lambda record: require(record["number"] != "0", "MALFORMED", "number starts at 1"),
    "wwap.obligation-change": lambda record: _numbered_chain(record, "sequence"),
    "wwap.allowance": _allowance,
    "wwap.offline-payment": _offline_payment,
    "wwap.payment-presented": _payment_presented,
    "wwap.observation": job_of,
    "wwap.attestation": _attestation,
    "wwap.presentation": _presentation,
    "wwap.trial": _trial,
    "wwap.funding-round": _funding_round,
    "wwap.funding-result": lambda record: _in_order(record["pledges"], "pledges"),
}


_WHOLE_RULES: dict[str, Callable[[Record], Any]] = {
    "wwap.order": check_order,
    "wwap.clearing-proposal": check_clearing,
    "wwap.clearing-consent": lambda record: _bound(record["position"]["party"] == record["issuer"],
                                                   "The position is that of another party"),
    "wwap.assisted-action": check_assisted_action,
}


def check_record(record: dict[str, Any], expected_type: str, known_extensions: Iterable[str] = ()) -> dict[str, Any]:
    """Every rule of trade.md that one record keeps on its own.

    Use this for received records instead of `records.check`, which checks the form only.
    It does not look at signatures.
    """
    records.check(record, expected_type, (*EXTENSIONS, *known_extensions))
    rule = _WHOLE_RULES.get(expected_type)
    if rule is not None:
        rule(record)
    return record


# Which party acts on each record, and who also needs it (TRD-011, 023, 027, 030, 034, 037, 041, 042, 048).
SUBMIT_TO: Mapping[str, tuple[str, ...]] = {
    "wwap.order": ("record keeper",),
    "wwap.event": ("record keeper",),
    "wwap.dispute": ("record keeper",),
    "wwap.dispute-answer": ("record keeper",),
    "wwap.decision": ("record keeper",),
    "wwap.settlement": ("record keeper",),
    "wwap.payment": ("record keeper",),
    "wwap.payment-result": ("issuer of the payment", "payee when booked"),
    # Signed by the owner alone it is a request. With both signatures it goes to its users.
    "wwap.allowance": ("record keeper", "owner and holder when both have signed"),
    "wwap.offline-payment": ("record keeper",),
    "wwap.payment-presented": ("payee", "owner of the allowance after the settlement"),
    "wwap.trial": ("record keeper", "caller", "evaluator"),
    "wwap.clearing-proposal": ("each party",),
    "wwap.clearing-consent": ("decider",),
    "wwap.clearing-decision": ("each party",),
    "wwap.clearing-release": ("each party",),
    "wwap.pledge": ("decider",),
    "wwap.funding-result": ("each listed record keeper",),
    "wwap.observation": ("subject",),
    "wwap.attestation": ("subject",),
    "wwap.assisted-action": ("second observer", "caller of the order when it is a complaint"),
    "wwap.notice": ("everyone known to hold the subject",),
}
