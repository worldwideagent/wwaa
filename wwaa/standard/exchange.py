"""One purchase, from request to receipt, and its recovery (WWAP Core, sections 6 to 8).

The functions compare records whose signatures were checked before with
`identity.check_statement`. Three parties use them:

- the caller: `check_manifest`, `find_service`, `usable_suites`, `account_terms`, `check_quote`,
  `check_record_keeper`, `check_reply`, `set_aside`, `owed_by_provider`, `check_open_operations`
- the provider: `check_request`, `check_acceptance`, `check_money_is_held` and `OperationRules`
- a record keeper that is not the provider: `RecordKeeperRules`

The two rule classes decide. They keep nothing themselves: a `Book` does, and the caller
of the rules makes each call one durable transaction together with what the book saves.
"""
from abc import ABC, abstractmethod
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Protocol

from . import data, records
from .encoding import (DIGEST_ALGORITHM, MAX_RECORD_BYTES, canonical, digest, format_time, parse_time,
                       other_digest_algorithms, raw_digest, supports_digest)
from .errors import Contradiction, Refused
from .identity import Delegation, Evidence, Known, check_signer, check_statement, gather
from .records import (CLOCK_DIFFERENCE, Record, asset_of, check_papers, check_period, check_start, counter,
                      money, require)

__all__ = ["Book", "Entry", "ListCheck", "MemoryBook", "OperationRules", "RecordKeeperRules", "SetAside",
           "account_terms", "answer_counts", "after_pauses", "asked_amounts", "check_acceptance", "check_content", "check_manifest",
           "check_money_is_held", "check_open_operations", "check_operation_change", "check_quote",
           "check_receipt_change", "check_record_keeper", "check_reply", "check_request", "convert_amount",
           "extension_agreement", "extension_reach", "find_service", "late_charge", "newest_receipts", "owed_by_provider", "pause_extension",
           "record_to_sign_again", "set_aside", "usable_suites"]

FINAL_STATES = frozenset({"ready", "failed", "refused"})
MAX_OPEN_OPERATIONS = 1024
# How long after its last quote a refusal still has to hold, for two clocks that differ (WIR-040).
REFUSAL_KEPT = timedelta(seconds=600)
# How long the other parties have to give back what an issuer lost for good (WIR-053).
LOST_RECORDS_WAIT = timedelta(days=90)
# A silence up to this length is no pause. After a longer one everybody has an hour more (WIR-057).
LONGEST_SILENCE_SECONDS = 300
AFTER_A_PAUSE_SECONDS = 3_600
# The part of a list of open operations that stays free for a signature of any suite.
_SIGNATURE_ROOM = 70_000


def _bound(holds: bool, detail: str) -> None:
    require(holds, "BINDING_MISMATCH", detail)


def _amount(value: Mapping[str, Any]) -> int:
    return int(value["amount"])


def _named(name: str, record: Mapping[str, Any]) -> bool:
    algorithm = name.partition(":")[0]
    return supports_digest(algorithm) and digest(record, algorithm) == name


def _names(record: Mapping[str, Any]) -> tuple[str, ...]:
    return (digest(record), *(digest(record, algorithm) for algorithm in other_digest_algorithms()))


def check_content(content: Mapping[str, Any], received: bytes) -> None:
    """Compare exact bytes with the size and digest that a record states for them."""
    _bound(content["size"] == str(len(received)), "The bytes do not have the stated size")
    _bound(content["digest"] == raw_digest(received), "The bytes do not have the stated digest")


def convert_amount(amount: str, exponent: int, target_exponent: int) -> str:
    """Write an amount with another exponent for a bridge (WIR-042). Refuse when it is not exact."""
    value = int(amount)
    if target_exponent >= exponent:
        value *= 10 ** (target_exponent - exponent)
    else:
        value, rest = divmod(value, 10 ** (exponent - target_exponent))
        require(rest == 0, "ASSET_MISMATCH", "The amount has no exact form with this exponent")
    require(value < 10**38, "ASSET_MISMATCH", "The amount needs more than 38 digits")
    return counter(value)


def pause_extension(begins: datetime, ends: datetime) -> int:
    """By how many seconds a pause of the deciding party moves the dates of others (WIR-057).

    `begins` and `ends` are two notes that follow each other. Each says that a message from
    outside arrived, or that the test through the own public address came back.
    """
    length = int((ends - begins).total_seconds())
    return length + AFTER_A_PAUSE_SECONDS if length > LONGEST_SILENCE_SECONDS else 0


def _after_pause(date: datetime, begins: datetime, ends: datetime,
                 last_hour: datetime | None) -> tuple[datetime, datetime | None]:
    length = int((ends - begins).total_seconds())
    if date < begins or length <= LONGEST_SILENCE_SECONDS:
        return date, last_hour
    with_hour = last_hour is None or ends - last_hour >= timedelta(days=1)
    date += timedelta(seconds=length + (AFTER_A_PAUSE_SECONDS if with_hour else 0))
    return date, ends if with_hour else last_hour


def after_pauses(date: datetime, pauses: Iterable[tuple[datetime, datetime]]) -> datetime:
    """The date that applies after these pauses. One before the beginning stays (WIR-057)."""
    last_hour = None
    for begins, ends in sorted(pauses):
        date, last_hour = _after_pause(date, begins, ends, last_hour)
    return date


# The manifest

def check_manifest(manifest: Record, at: datetime, held: Record | None = None, known: Known = Known(), *,
                   identity: str | None = None, known_extensions: Iterable[str] = (),
                   accepted: Collection[str] | None = None) -> Known:
    """Verify a manifest completely (WIR-025), and return what is known after it.

    `held` is the manifest of this issuer that was verified before. `identity` is the
    provider that the caller means to reach, when it knows the name (WIR-044). The same
    revision with other content raises `Contradiction`: start no new purchase then until a
    higher revision was verified.
    """
    records.check(manifest, "wwap.manifest", known_extensions)
    issuer = manifest["issuer"]
    _bound(identity is None or identity == issuer, "The manifest belongs to another identity")
    first = manifest["identity_records"][0]
    known = gather(Evidence(*(manifest[name] for name in ("identity_records", "delegations", "revocations"))),
                   known, accepted)
    _bound(digest(first) == issuer, "The manifest does not begin with the first identity record of its issuer")
    _bound(all(item["identity"] == issuer for item in manifest["identity_records"][1:]),
           "The manifest has identity records of somebody else")
    check_statement(manifest, "wwap.manifest", known, at, known_extensions=known_extensions, accepted=accepted)
    check_period(manifest, at)
    if held is not None:
        _bound(held["issuer"] == issuer, "The stored manifest belongs to another identity")
        new, old = int(manifest["revision"]), int(held["revision"])
        require(new >= old, "NOT_CURRENT", "A newer revision of this manifest is known")
        if new == old and digest(manifest) != digest(held):
            raise Contradiction("NOT_CURRENT", "The issuer signed two manifests with one revision", (held, manifest))
    return known


def account_terms(manifest: Mapping[str, Any]) -> str | None:
    """How money comes in and goes out at a party that keeps balances (WIR-025).

    Ask this for the record keeper of every quote with the rail `prepaid` or `clearing`.
    None says that its manifest lacks these terms. Show people that before they pay in.
    """
    return next((service["description"] for service in manifest["services"]
                 if service["service_id"] == "account" and service["kind"] == "action"), None)


def _implemented(registry: str, name: str, also: Collection[str]) -> None:
    require(name in data.registry(registry) or name in also, "UNSUPPORTED_CRITICAL",
            f"{name} is not implemented here")


def find_service(manifest: Mapping[str, Any], service_id: str, *, implemented: Collection[str] = ()) -> Record:
    """The entry of a service. One of a kind that is not implemented here is refused (WIR-048).

    `implemented` names the kinds beyond the registry that the application implements.
    """
    service = next((entry for entry in manifest["services"] if entry["service_id"] == service_id), None)
    _bound(service is not None, "This service is not offered")
    _implemented("service-kinds", service["kind"], implemented)
    return service


def usable_suites(manifest: Mapping[str, Any], own: Iterable[str]) -> list[str]:
    """Which of the caller's own signature suites this provider accepts, in the order given (WIR-025).

    Choose from this signed list and never on the word of an error. Refuses when none is left,
    or when the provider accepts no digest that this package makes.
    """
    named = set(manifest["suites"])
    digests = named & set(data.registry("digests"))
    require(not digests or DIGEST_ALGORITHM in digests, "UNSUPPORTED_SUITE",
            f"The provider does not accept digests of {DIGEST_ALGORITHM}")
    usable = [suite for suite in own if suite in named - digests]
    require(bool(usable), "UNSUPPORTED_SUITE", "The provider accepts none of these signature suites")
    return usable


# The reach of a critical extension

def _of_purchase(record: Mapping[str, Any], quote: Mapping[str, Any], acceptance: Mapping[str, Any]) -> bool:
    own = {digest(quote), digest(acceptance), quote["request_digest"],
           quote.get("extensions", {}).get("order/1", {}).get("order_digest")} - {None}
    return digest(record) in own or any(record.get(name) in own
                                       for name in ("request_digest", "quote_digest", "acceptance_digest", "order_digest"))


def extension_reach(extension: str, quote: Mapping[str, Any], acceptance: Mapping[str, Any],
                    record: Mapping[str, Any]) -> str:
    """Where a critical extension applies in one purchase (WIR-005)."""
    if _of_purchase(record, quote, acceptance) and any(
            extension in item.get("critical_extensions", ()) for item in (quote, acceptance)):
        return "purchase"
    return "record" if extension in record.get("critical_extensions", ()) else "nothing"


def extension_agreement(extension: str, quote: Mapping[str, Any], acceptance: Mapping[str, Any],
                        signed: Iterable[Mapping[str, Any]], loses: Collection[str]) -> bool:
    """Whether everybody who loses money, a right or a protection agreed to the replacement (WIR-005)."""
    mine = [record for record in (quote, acceptance, *signed) if _of_purchase(record, quote, acceptance)]
    carried = {digest(record) for record in mine if extension in record.get("critical_extensions", ())}
    agreed = set()
    for record in mine:
        names_record = carried & {value for value in record.values() if isinstance(value, str)}
        if extension in record.get("critical_extensions", ()) or names_record:
            signer = data.registry("record-types")[record["type"]]["signer"]
            agreed.add(record[signer])
    return set(loses) <= agreed


# Request and quote

def _pairs(payment: Iterable[Mapping[str, Any]]) -> set[tuple[str, str]]:
    return {(way["rail"], way["record_keeper"]) for way in payment}


def check_request(request: Mapping[str, Any], manifest: Mapping[str, Any], received: bytes, at: datetime, *,
                  free: bool = False, implemented: Collection[str] = ()) -> Record:
    """Whether a provider can quote for this request (WIR-027, WIR-028). Returns the service entry.

    Pass `free` for a service without a price. Then it does not matter how the caller can pay.
    `implemented` names further kinds of service, as in `find_service`.
    """
    _bound(request["audience"] == manifest["issuer"], "The request is for another provider")
    check_period(request, at)
    service = find_service(manifest, request["service_id"], implemented=implemented)
    _bound(request["input"]["media_type"] in service["input_types"], "This media type is not offered")
    check_content(request["input"], received)
    missing = [use for use in request["usage"] if use not in service["rights"]]
    require(not missing, "USE_NOT_OFFERED", f"These uses are not offered: {', '.join(missing)}")
    missing = [name for name in request["required_profiles"] if name not in manifest["profiles"]]
    if missing:
        raise Refused("UNSUPPORTED_PROFILE", "A required profile is not supported", missing=missing)
    named, offered = _pairs(request["payment"]), _pairs(manifest["payment"])
    paid = {way for way in offered if way[0] != "none"}
    require(free or not named or not paid or bool(named & paid), "NOT_AVAILABLE",
            "The provider accepts none of the ways in which the caller can pay")
    return service


def _check_rail(rail: str, issuer: str, caller: str, record_keeper: str) -> None:
    keeper = data.registry("rails").get(rail, {}).get("record_keeper")
    _bound(keeper != "provider" or record_keeper == issuer, f"The provider keeps the record of the rail {rail}")
    _bound(keeper != "neither the provider nor the caller" or record_keeper not in (issuer, caller),
           f"Another party than the provider and caller keeps the record of the rail {rail}")


def check_quote(request: Mapping[str, Any], quote: Mapping[str, Any], at: datetime,
                assets: Iterable[Mapping[str, Any]] | None = None, *, implemented: Collection[str] = ()) -> None:
    """Everything that a caller compares before it accepts a quote (WIR-050).

    `assets` is the list in the manifest of the provider. Without it, only the assets of the
    bundled registry pass. `implemented` names rails, refund rules and roles beyond the
    registry that the application implements. Two things are left to do: the policy of the
    owner, and `check_record_keeper` when somebody else keeps the payment record.
    """
    check_period(quote, at, expired="QUOTE_EXPIRED")
    _bound(quote["issuer"] == request["audience"], "The quote is by another issuer")
    _bound(quote["caller"] == request["caller"], "The quote is for another caller")
    _bound(_named(quote["request_digest"], request), "The quote answers another request")
    _bound(quote["service_id"] == request["service_id"], "The quote is for another service")
    terms = quote["terms"]
    _implemented("rails", quote["rail"], implemented)
    _implemented("refund-rules", terms["refund"], implemented)
    for payee in terms["payees"]:
        _implemented("payee-roles", payee["role"], implemented)
    missing = set(request["usage"]) - set(terms["rights"])
    _bound(not missing, f"The quote does not grant these uses: {', '.join(sorted(missing))}")
    selected, required = set(quote["selected_profiles"]), set(request["required_profiles"])
    require(required <= selected <= required | set(request["optional_profiles"]), "UNSUPPORTED_PROFILE",
            "The quote leaves out a required profile or adds one that was not asked for")
    offered = data.registry("assets").values() if assets is None else assets
    require(asset_of(quote["price"]) in {asset_of(asset) for asset in offered}, "ASSET_MISMATCH",
            "The provider does not list this asset with this exponent")
    # `records.check` compared the payees with the price, and the price with the rail `none`.
    _check_rail(quote["rail"], quote["issuer"], quote["caller"], quote["record_keeper"])
    _bound(not request["payment"] or quote["rail"] == "none"
           or (quote["rail"], quote["record_keeper"]) in _pairs(request["payment"]),
           "The request does not name this rail with this record keeper")


def check_record_keeper(quote: Mapping[str, Any], manifest: Mapping[str, Any] | None) -> None:
    """Refuse a quote whose separate record keeper could not be reached (WIR-050).

    `manifest` is the verified manifest of the record keeper. Only that party can release
    the money, so a caller without an address for it could lose the amount for good.
    """
    if quote["record_keeper"] == quote["issuer"]:
        return
    _bound(manifest is not None and manifest["issuer"] == quote["record_keeper"] and bool(manifest["endpoints"]),
           "There is no verified manifest with an address of the record keeper")


def record_to_sign_again(stored: Mapping[str, Any] | None, at: datetime, *, withdrawn: bool = False) -> Record:
    """The own quote, order, consent or terms that a holder sent back after a change of keys (WIR-029).

    `stored` is the record with this digest among those that the issuer keeps, or None. Sign
    the result with a current key and return it. The digest stays the same.
    """
    _bound(stored is not None, "This issuer has no record of it")
    _bound(not withdrawn, "The issuer withdrew this record")
    check_period(stored, at, expired="QUOTE_EXPIRED" if stored["type"] == "wwap.quote" else "NOT_CURRENT")
    return {name: value for name, value in stored.items() if name != "signatures"}


# Acceptance

def check_acceptance(quote: Mapping[str, Any], acceptance: Mapping[str, Any], at: datetime,
                     delegation: Delegation | None = None) -> None:
    """The checks of WIR-031 and WIR-033 that need only the two records.

    `delegation` is the result of `check_statement` for the acceptance. The total of a
    working key and the balance depend on earlier operations: see `OperationRules`.
    """
    _bound(_named(acceptance["quote_digest"], quote), "The acceptance names another quote")
    _bound(acceptance["audience"] == quote["issuer"], "The acceptance is for another provider")
    _bound(acceptance["caller"] == quote["caller"], "The quote is for another caller")
    _bound(parse_time(acceptance["expires_at"]) <= parse_time(quote["expires_at"]),
           "The acceptance ends after its quote")
    price, limit = quote["price"], acceptance["max_total"]
    require(asset_of(limit) == asset_of(price), "ASSET_MISMATCH", "max_total is not in the asset of the price")
    require(_amount(limit) >= _amount(price), "LIMIT_TOO_LOW", "The price is above max_total")
    check_period(acceptance, at)
    if delegation is not None:
        delegation.check_amount(limit, quote["record_keeper"])


# What the caller does with a reply

_CHANGES = {
    "accepted": frozenset({"ready", "failed", "unknown"}),
    "unknown": frozenset({"ready", "failed"}),
    "ready": frozenset(),
    "failed": frozenset(),
    "refused": frozenset(),
}


def _payee_amounts(payees: Iterable[Mapping[str, Any]]) -> tuple[int, ...]:
    return tuple(_amount(payee) for payee in payees)


def asked_amounts(answer: Mapping[str, Any], agreed: Sequence[int]) -> tuple[int, ...]:
    """What an answer charges for each payee of its quote, in the same order (WIR-041).

    `agreed` are the amounts in the quote. The answer charges all of them unless it carries
    `charge/1`, for example because it did not use every source.
    """
    if "charge/1" not in answer.get("critical_extensions", ()):
        return tuple(agreed)
    asked = tuple(int(amount) for amount in answer["extensions"]["charge/1"])
    _bound(len(asked) == len(agreed), "charge/1 needs one amount for each payee of the quote")
    _bound(all(amount <= most for amount, most in zip(asked, agreed)), "charge/1 goes above the quote")
    return asked


def _check_answer(quote: Mapping[str, Any], acceptance: Mapping[str, Any], answer: Mapping[str, Any]) -> None:
    _bound(answer["issuer"] == quote["issuer"], "The answer is by another issuer")
    _bound(answer["audience"] == quote["caller"], "The answer is for another caller")
    asked_amounts(answer, _payee_amounts(quote["terms"]["payees"]))


def _check_operation(quote: Mapping[str, Any], acceptance: Mapping[str, Any], operation: Mapping[str, Any]) -> None:
    issuer, keeper = quote["issuer"], quote["record_keeper"]
    _bound(operation["caller"] == quote["caller"], "The operation is of another caller")
    _bound(operation["issuer"] == issuer or (operation["issuer"] == keeper and operation["state"] == "refused"),
           "This issuer does not decide about the operation")
    # The delivery time runs from this record, so a late one would make it longer.
    _bound((operation["state"], operation["revision"]) != ("accepted", "1")
           or parse_time(operation["recorded_at"]) <= parse_time(acceptance["expires_at"]),
           "The operation was accepted after the acceptance had ended")
    if _amount(quote["price"]) == 0 or operation["receipt_digest"] is not None:
        return
    # A separate record keeper that never got the answer cannot charge. The provider may then fail alone.
    alone = operation["state"] == "failed" and keeper != issuer
    _bound(operation["state"] not in ("ready", "failed") or alone, "A paid operation ends with a receipt")


def _check_receipt(quote: Mapping[str, Any], acceptance: Mapping[str, Any], receipt: Mapping[str, Any]) -> None:
    _bound(receipt["issuer"] == quote["record_keeper"], "The receipt is not by the record keeper of the quote")
    _bound(receipt["provider"] == quote["issuer"], "The receipt names another provider")
    _bound(receipt["caller"] == quote["caller"], "The receipt names another caller")
    _bound(receipt["rail"] == quote["rail"], "The receipt names another rail")
    require(asset_of(receipt["charged"]) == asset_of(quote["price"]), "ASSET_MISMATCH",
            "The receipt is not in the asset of the price")
    _bound(_amount(receipt["charged"]) + _amount(receipt["still_chargeable"]) <= _amount(quote["price"]),
           "The receipt goes above the price")
    payees = quote["terms"]["payees"]
    _check_payees(receipt, payees, _payee_amounts(payees))


def _check_payees(receipt: Mapping[str, Any], payees: Sequence[Mapping[str, Any]], limits: Sequence[int]) -> None:
    """The limits follow quote order. A receipt can split or rearrange its rows."""
    left: dict[tuple[str, str], int] = {}
    for row, limit in zip(payees, limits, strict=True):
        pair = row["identity"], row["role"]
        left[pair] = left.get(pair, 0) + limit
    for row in receipt["payees"]:
        pair = row["identity"], row["role"]
        _bound(pair in left and _amount(row) <= left[pair], "A payee exceeds its share")
        left[pair] -= _amount(row)


_REPLIES = {"wwap.answer": _check_answer, "wwap.operation": _check_operation, "wwap.receipt": _check_receipt}


def _check_reply(quote: Mapping[str, Any], acceptance: Mapping[str, Any], record: Mapping[str, Any]) -> None:
    require(record.get("type") in _REPLIES, "UNSUPPORTED_RECORD", "This record is no reply to an acceptance")
    _bound(record["operation_key"] == acceptance["operation_key"], "The record names another operation")
    _bound(_named(record["acceptance_digest"], acceptance), "The record names another acceptance")
    _REPLIES[record["type"]](quote, acceptance, record)


def _check_charge(quote: Mapping[str, Any], acceptance: Mapping[str, Any], receipt: Mapping[str, Any],
                  answer: Mapping[str, Any] | None) -> None:
    if answer is None:
        return
    _check_reply(quote, acceptance, answer)
    _bound(_named(receipt["answer_digest"] or "", answer), "The receipt belongs to another answer")
    payees = quote["terms"]["payees"]
    _check_payees(receipt, payees, asked_amounts(answer, _payee_amounts(payees)))


def _same_paper(first: Mapping[str, Any], second: Mapping[str, Any], acceptance: Record | None) -> bool:
    a, b = first["acceptance_digest"], second["acceptance_digest"]
    if a == b:
        return True
    return acceptance is not None and _named(a, acceptance) and _named(b, acceptance)


def answer_counts(answer: Mapping[str, Any], beside: Iterable[Mapping[str, Any]], *,
                  acceptance: Record | None = None) -> bool:
    """WIR-050. Pass records already verified against the quote and acceptance.

    These can arrive in different replies. Only the ready operation or a
    receipt showing a charge for this answer lets the caller use it. Pass
    the acceptance to check references under different names (WIR-013).
    """
    for item in beside:
        if (item["operation_key"] != answer["operation_key"]
                or not _same_paper(item, answer, acceptance)
                or item["caller"] != answer["audience"] or not item.get("answer_digest")):
            continue
        ready = item["type"] == "wwap.operation" and item["state"] == "ready" and item["issuer"] == answer["issuer"]
        paid = item["type"] == "wwap.receipt" and item["provider"] == answer["issuer"] and _amount(item["charged"]) > 0
        if (ready or paid) and _named(item["answer_digest"], answer):
            return True
    return False


def late_charge(quote: Mapping[str, Any], first: Mapping[str, Any], answer: Mapping[str, Any]) -> bool:
    """Whether the first accepted record and answer prove a charge after the delivery time (WIR-034)."""
    due = parse_time(first["recorded_at"]) + timedelta(seconds=quote["terms"]["deliver_within_seconds"])
    return (first["state"] == "accepted" and first["revision"] == "1" and parse_time(answer["issued_at"]) >= due
            and sum(asked_amounts(answer, _payee_amounts(quote["terms"]["payees"]))) > 0)


def check_reply(quote: Mapping[str, Any], acceptance: Mapping[str, Any], record: Mapping[str, Any], *,
                at: datetime, content: bytes | None = None, answer: Mapping[str, Any] | None = None) -> None:
    """Compare one record of a reply with the stored quote and acceptance (WIR-034, 036, 050).

    A refusal here means that the reply is unreadable: look the operation up again. It never
    means that the purchase failed. For an answer pass the bytes as `content`. None says
    that the reply had none, as after the time in `retain_seconds`.
    """
    _check_reply(quote, acceptance, record)
    if record["type"] == "wwap.answer":
        check_start(record["issued_at"], at)
        if content is not None:
            check_content(record["content"], content)
    elif answer is not None:
        _check_charge(quote, acceptance, record, answer)


def check_money_is_held(quote: Mapping[str, Any], acceptance: Mapping[str, Any],
                        receipt: Mapping[str, Any]) -> None:
    """Whether a separate record keeper has set the whole price aside (WIR-033).

    A provider begins the work after this. It gets the receipt beside the acceptance, or with a
    lookup at the record keeper. For an order the hold comes with it.
    """
    _bound(receipt["type"] == "wwap.receipt", "This is not a receipt")
    _check_reply(quote, acceptance, receipt)
    _bound(_amount(receipt["still_chargeable"]) == _amount(quote["price"]),
           "The record keeper does not hold the whole price")


def _reachable(before: str, after: str) -> bool:
    return before == after or any(_reachable(step, after) for step in _CHANGES[before])


def check_operation_change(first: Record, second: Record, *, acceptance: Record | None = None) -> None:
    """Compare two valid operation records by one issuer for one acceptance (WIR-034).

    Raises `Contradiction` when they cannot both be true. The issuer is then bound by the
    one after which less is charged.
    """
    if (any(first[name] != second[name] for name in ("issuer", "caller", "operation_key"))
            or not _same_paper(first, second, acceptance)):
        raise ValueError("These records are not about one operation by one issuer")
    first, second = sorted((first, second), key=lambda record: int(record["revision"]))
    if first["state"] == second["state"] == "refused" or digest(first) == digest(second):
        return
    if first["revision"] == second["revision"]:
        raise Contradiction("BINDING_MISMATCH", "Two different records have one revision", (first, second))
    if not _reachable(first["state"], second["state"]):
        raise Contradiction("BINDING_MISMATCH", f"State {first['state']} cannot change to {second['state']}",
                            (first, second))


def check_receipt_change(before: Record, after: Record) -> None:
    """Whether `after` can be a later revision of the receipt `before` (WIR-036)."""
    def holds(condition: bool, detail: str) -> None:
        if not condition:
            raise Contradiction("BINDING_MISMATCH", detail, (before, after))

    step = int(after["revision"]) - int(before["revision"])
    holds(step >= 1, "The revision did not rise")
    holds(after["receipt_id"] == before["receipt_id"], "The correction belongs to another receipt")
    holds((step == 1) == _named(after["previous"] or "", before), "The correction follows another receipt")
    charged, returned, open_ = ("charged", "returned", "still_chargeable")
    holds(_amount(after[charged]) >= _amount(before[charged]), "The charge fell")
    holds(_amount(after[returned]) >= _amount(before[returned]), "The returned amount fell")
    holds(_amount(after[charged]) + _amount(after[open_]) <= _amount(before[charged]) + _amount(before[open_]),
          "The largest possible charge rose")


@dataclass(frozen=True)
class SetAside:
    """What became of the amount that a caller set aside, in the smallest unit of its asset."""
    spent: int
    held: int
    free: int
    errors: tuple[str, ...] = ()
    """The code for each record that was refused, in the order of the records."""
    contradictions: tuple[tuple[Record, Record], ...] = field(default=(), repr=False)
    """Pairs that prove a fault of the record keeper. Keep them and tell the user."""


def _after(receipt: Mapping[str, Any], amount: int) -> SetAside:
    spent = _amount(receipt["charged"]) - _amount(receipt["returned"])
    held = _amount(receipt["still_chargeable"])
    return SetAside(spent, held, amount - spent - held)


def _corrected(receipt: Record, previous: str | None, lines: Sequence[list[str]],
               seen: Mapping[str, Record]) -> list[str]:
    """The part of a line that this receipt continues. It is empty for the beginning of a line."""
    revision = int(receipt["revision"])
    for line in lines:
        if previous in line:
            check_receipt_change(seen[previous], receipt)
            return line[:line.index(previous) + 1]
    # A different held receipt of the immediately preceding revision proves another line.
    if any(int(seen[name]["revision"]) == revision - 1 for line in lines for name in line):
        return []
    # After a larger gap the receipt can belong to each line that it could correct.
    possible, refusal = [], None
    for line in lines:
        before = [name for name in line if int(seen[name]["revision"]) < revision]
        if before:
            try:
                check_receipt_change(seen[before[-1]], receipt)
                possible.append(before)
            except Refused as error:
                refusal = error
    if refusal is not None and not possible:
        raise refusal
    # In doubt every line stays as it is, because the one that frees less counts.
    return possible[0] if len(possible) == 1 else []


def _receipt_lines(received: Sequence[tuple[int, Record]], errors: dict[int, Refused],
                   pairs: list[tuple[Record, Record]]) -> list[list[Record]]:
    """Every line of receipts, each in order (WIR-041). More than one shows a fault of the issuer.

    A receipt that breaks a rule of WIR-036 goes into `errors`, and into `pairs` with the one before it.
    """
    held: dict[str, tuple[int, Record]] = {}
    # Keep one entry per record. Its successor may use a different name (WIR-013).
    names = {}
    for place, receipt in received:
        local, *others = _names(receipt)
        held.setdefault(local, (place, receipt))
        names.update((name, local) for name in others)
    seen: dict[str, Record] = {}
    lines: list[list[str]] = []
    for name in sorted(held, key=lambda key: int(held[key][1]["revision"])):
        place, receipt = held[name]
        try:
            # A named predecessor can be in hand but absent from every
            # earlier line, for example when both claim the same revision.
            previous = names.get(receipt["previous"], receipt["previous"])
            if previous in held and previous not in seen:
                check_receipt_change(held[previous][1], receipt)
            before = _corrected(receipt, previous, lines, seen)
        except Contradiction as error:
            errors[place] = error
            pairs.append(error.records)
            continue
        if previous not in seen:
            other = next((seen[item] for line in lines for item in line
                          if int(seen[item]["revision"]) == int(receipt["revision"]) - 1), None)
            if other is not None:
                pairs.append((other, receipt))
        seen[name] = receipt
        if before in lines:
            lines.remove(before)
        lines.append([*before, name])
    return [[seen[name] for name in line] for line in lines]


def newest_receipts(receipts: Iterable[Record]) -> list[Record]:
    """The newest receipt of every line, leaving out corrections that break WIR-036."""
    given = list(enumerate(receipts))
    return [line[-1] for line in _receipt_lines(given, {}, [])]


def _same_revision(lines: Iterable[list[Record]]) -> list[tuple[Record, Record]]:
    """Pairs of different receipts with one revision. Each pair proves that the issuer contradicted itself."""
    first: dict[str, Record] = {}
    pairs: dict[str, tuple[Record, Record]] = {}
    for receipt in (item for line in lines for item in line):
        other = first.setdefault(receipt["revision"], receipt)
        if digest(other) != digest(receipt):
            pairs[digest(receipt)] = other, receipt
    return list(pairs.values())


def set_aside(quote: Mapping[str, Any], acceptance: Mapping[str, Any], records: Iterable[Record],
              others: Iterable[tuple[Mapping[str, Any], Mapping[str, Any]]] = ()) -> SetAside:
    """What is spent, still held and free again after these verified records (WIR-036, 041).

    Pass every operation and receipt that the caller holds for the acceptance, in any order.
    Nothing else frees money: no timer, no error and no expired acceptance. `others` are
    further pairs of quote and acceptance that were sent to the same provider with the same
    operation key. Only one of them can take effect, so the largest amount counts once.
    """
    sent = [(quote, acceptance), *others]
    for other_quote, other in sent[1:]:
        _bound(all(other[name] == acceptance[name] for name in ("operation_key", "caller", "audience"))
               and other_quote["record_keeper"] == quote["record_keeper"],
               "These acceptances do not belong to one operation with one record keeper")
        require(asset_of(other["max_total"]) == asset_of(acceptance["max_total"]), "ASSET_MISMATCH",
                "The acceptances are in different assets")
    records = list(records)
    by_digest = {name: (item_quote, item) for item_quote, item in sent for name in _names(item)}
    amount = max(_amount(item["max_total"]) for _, item in sent)
    answers = {}
    for record in records:
        its_quote, its_acceptance = by_digest.get(record.get("acceptance_digest"), (quote, acceptance))
        if record.get("type") == "wwap.answer":
            try:
                _check_reply(its_quote, its_acceptance, record)
                answers.update((name, record) for name in _names(record))
            except Refused:
                pass
    errors: dict[int, Refused] = {}
    receipts, refusals, settled = [], [], False
    for place, record in enumerate(records):
        try:
            its_quote, its_acceptance = by_digest.get(record.get("acceptance_digest"), (quote, acceptance))
            _check_reply(its_quote, its_acceptance, record)
            if record["type"] == "wwap.receipt":
                _check_charge(its_quote, its_acceptance, record, answers.get(record["answer_digest"]))
        except Refused as error:
            errors[place] = error
            continue
        if record["type"] == "wwap.answer":
            continue
        if record["type"] == "wwap.receipt":
            receipts.append((place, record))
        elif record["type"] == "wwap.operation":
            if record["state"] == "refused" and record["issuer"] == its_quote["record_keeper"]:
                refusals.append(record)
            settled |= _amount(its_quote["price"]) == 0 and record["state"] in FINAL_STATES
    pairs: list[tuple[Record, Record]] = []
    lines = _receipt_lines(receipts, errors, pairs)
    newest = [line[-1] for line in lines]
    pairs += _same_revision(lines)
    charged = [receipt for receipt in newest if _amount(receipt["charged"]) > 0]
    if refusals and charged:
        pairs.append((refusals[0], charged[0]))
    if refusals and not charged or settled:
        result = SetAside(0, 0, amount)
    elif newest:
        result = min((_after(receipt, amount) for receipt in newest), key=lambda item: (item.free, -item.spent))
    else:
        result = SetAside(0, amount, 0)
    return replace(result, errors=tuple(errors[place].code for place in sorted(errors)), contradictions=tuple(pairs))


def owed_by_provider(quote: Mapping[str, Any], acceptance: Mapping[str, Any], records: Iterable[Record], *,
                     asked_at: datetime, has_content: bool) -> int:
    """What the provider still has to return of a charge, in the smallest unit of the price (WIR-034, 035).

    Call it after a lookup at `asked_at`, with every operation and receipt for the acceptance.
    `has_content` says whether the caller holds the bytes of the answer. The provider owes the
    charge after `failed`, when the delivery time has passed without an answer, and when the
    content does not come within `retain_seconds`. It owes it without a signed `failed`, because
    only the provider could sign that. The money of an order follows its hold instead.
    """
    if _order_digest(quote) is not None:
        raise ValueError("The hold of an order says what goes back")
    records, terms = list(records), quote["terms"]
    spent = set_aside(quote, acceptance, records).spent
    own = []
    for record in records:
        try:
            _check_reply(quote, acceptance, record)
        except Refused:
            continue
        if record["type"] == "wwap.operation" and record["issuer"] == quote["issuer"]:
            own.append(record)
    newest = max(own, key=lambda record: int(record["revision"]), default=None)
    if newest is not None and newest["state"] in ("failed", "refused"):
        return spent
    if has_content:
        return 0
    if newest is not None and newest["state"] == "ready":
        until = parse_time(newest["recorded_at"]) + timedelta(seconds=terms["retain_seconds"])
        return spent if asked_at < until else 0
    # Without the first record the latest possible start counts.
    begins = [parse_time(record["recorded_at"]) for record in own if record["revision"] == "1"]
    begins = begins or [parse_time(acceptance["expires_at"])]
    return spent if asked_at >= min(begins) + timedelta(seconds=terms["deliver_within_seconds"]) else 0


@dataclass(frozen=True)
class ListCheck:
    """What a list of open operations settles for the owner who asked for it (WIR-055)."""
    change_applied: bool
    """False: an acceptance with a lost key could still take effect there. Buy no replacement."""
    ask_after: str | None
    """The digest for `after` in the next question when the list was cut, else None."""
    ask_again_at: datetime | None = None
    """When the issuer holds the whole change but a revocation is still to come, ask again at this instant."""


def check_open_operations(question: Mapping[str, Any], reply: Mapping[str, Any], *, sequence: int = 0,
                          revocations: Iterable[Mapping[str, Any]] = ()) -> ListCheck:
    """Compare a list of open operations with the question of an owner after a loss (WIR-055).

    `sequence` is that of the newest own identity record, and `revocations` are the own records
    that ended the lost keys. The result says whether the other party already applies them.
    """
    _bound(reply["issuer"] == question["audience"], "The list is by another party")
    _bound(reply["caller"] == question["caller"] and reply["nonce"] == question["nonce"],
           "The list answers another question")
    for row in reply["operations"]:
        _bound(reply["issuer"] in (row["provider"], row["record_keeper"]),
               "The list contains an operation of another party")
        _bound(row["order_digest"] is not None or reply["caller"] in (row["caller"], row["provider"]),
               "The operation does not concern the requester")
    names = [row["acceptance_digest"] for row in reply["operations"]] + [row["digest"] for row in reply["other"]]
    _bound(question["after"] is None or all(name > question["after"] for name in names),
           "The list begins before the place that was asked for")
    _bound(bool(names) or not reply["more"], "The list was cut before its first entry")
    after = max(names) if reply["more"] else None
    if int(reply["identity_sequence"]) < sequence:
        return ListCheck(False, after)
    listed = set(reply["revocations"])
    recorded_at = starts = parse_time(reply["recorded_at"])
    for item in revocations:
        if listed.isdisjoint(_names(item)):
            return ListCheck(False, after)
        starts = max(starts, parse_time(item["effective_at"]))
    if starts > recorded_at:
        return ListCheck(False, after, starts)
    return ListCheck(True, after)


# What the owner of an effect decides

@dataclass(frozen=True)
class Entry:
    """What a provider or a record keeper stores about one operation. It is never deleted (WIR-053)."""
    provider: str
    caller: str
    operation_key: str
    acceptance_digest: str
    state: str
    decided_at: datetime
    recorded_at: datetime
    """When the state was reached. For `ready`, `retain_seconds` runs from here."""
    revision: int = 1
    """The revision of the operation record."""
    identity_sequence: int = 0
    """The newest identity record of the caller when the operation was decided."""
    code: str | None = None
    quote_digest: str | None = None
    order_digest: str | None = None
    parties: tuple[str, ...] = ()
    """Everyone whom the order names. They can ask about it too (WIR-038)."""
    asset: tuple[str, int] | None = None
    agreed: tuple[int, ...] = ()
    """The amount of each payee in the quote, in its order."""
    record_keeper: str | None = None
    kept_here: bool = False
    """Whether the owner of this book is that record keeper. The amounts count in its balances only then."""
    charged: int = 0
    charged_to: tuple[int, ...] = ()
    """What each of these payees received, in the same order."""
    returned: int = 0
    still_chargeable: int = 0
    receipt_revision: int = 0
    """The number of the newest receipt, and 0 when none is here. Each number is one receipt (WIR-036)."""
    booked_at: datetime | None = None
    """When the newest receipt was made."""
    deliver_until: datetime | None = None
    """No charge begins from this instant on. None for an order, because its hold decides."""
    delivery_moved: bool = False
    pause_ended: datetime | None = None
    """When this operation went on again during a pause (WIR-053, 057)."""
    pause_hour: datetime | None = None
    """The pause end when this delivery time last received the extra hour."""
    retain_seconds: int = 0
    answer_stored: bool = False
    """For a record keeper: the answer has arrived, and the charge with it."""
    answer_in_time: bool = False
    """For a provider: the answer was durable before the delivery time ended (WIR-034)."""
    to_charge: tuple[int, ...] | None = None
    """What the stored answer charges for each payee, when it carries `charge/1`."""
    acceptance_names: tuple[str, ...] = ()
    """The digests of the acceptance under every implemented digest algorithm (WIR-013)."""
    working_keys: tuple[str, ...] = ()
    """Every working key that signed the acceptance, each counting the whole amount (WIR-022)."""
    working_key: str | None = None
    """The name of the working key whose total this operation uses, or None for identity keys."""
    delegation: str | None = None
    """The digest of the delegation of that key."""
    keep_until: datetime | None = None
    """Only for a refusal: it may be deleted after this instant."""
    shown_by: tuple[str, ...] = ()
    """After a loss: who gave back the records of this operation (WIR-053)."""
    answer_names: tuple[str, ...] = ()
    """Names of the signed answer stored before a charge (WIR-013, 035)."""

    def matches_acceptance(self, name: str) -> bool:
        """A name on file or one computed from the same acceptance (WIR-013)."""
        return name == self.acceptance_digest or name in self.acceptance_names

    @property
    def price(self) -> int:
        return sum(self.agreed)

    def refund_due(self, total: int) -> int:
        """Given the latest receipt, how much is left to refund in the smallest unit."""
        _bound(type(total) is int and 0 <= total <= self.charged, "More would be returned than was charged")
        return max(0, total - self.returned)

    @property
    def used(self) -> int:
        """What the operation takes from the total of a working key (WIR-022)."""
        return self.charged - self.returned + self.still_chargeable if self.kept_here else 0

    @property
    def charge_until(self) -> datetime | None:
        """The value of `charge-until/1` for the receipt, after a pause moved the delivery time (WIR-057)."""
        return self.deliver_until if self.delivery_moved and self.still_chargeable else None

    @property
    def last_record_at(self) -> datetime:
        return max(self.recorded_at, self.booked_at or self.recorded_at)

    def content_available(self, at: datetime) -> bool:
        return self.state == "ready" and at < self.recorded_at + timedelta(seconds=self.retain_seconds)

    def shows_answer_to(self, identity: str) -> bool:
        """Whether a lookup by this identity gets the answer: only the caller, and only in state `ready`."""
        return self.state == "ready" and identity == self.caller


class Book(Protocol):
    """The storage behind the rules. Every call of a rule is one transaction."""

    def find(self, provider: str, caller: str, operation_key: str) -> Entry | None: ...

    def about(self, name: str) -> Iterable[Entry]:
        """The operations whose acceptance or order has this digest."""

    def accepted(self, quote_digest: str) -> Entry | None:
        """The operation that took this quote and was not refused."""

    def of_party(self, identity: str) -> Iterable[Entry]:
        """The operations with this caller or provider, or with an order that names this identity."""

    def set_aside(self) -> Iterable[Entry]:
        """The operations for which an amount is still set aside."""

    def save(self, entry: Entry) -> None: ...

    def stored_digest(self, entry: Entry, kind: str) -> str | None:
        """The digest of this party's last stored record of this type for the operation."""

    def quote(self, quote_digest: str) -> Record | None: ...

    def last_quote_end(self, caller: str) -> datetime | None:
        """The latest `expires_at` of all quotes to this caller, or None without a quote."""

    def available(self, caller: str, asset_id: str, exponent: int) -> int:
        """The balance of the caller here less what is charged or set aside for operations (`Entry.used`)."""

    def balances(self, identity: str) -> Iterable[tuple[str, int, int]]:
        """Asset, exponent and free amount of everything that this identity owns here."""

    def other(self, identity: str) -> Iterable[Record]:
        """What else is held for this identity or owed to it: `type`, `digest` and `open` (WIR-055)."""

    def payments(self, identity: str, since: datetime) -> Iterable[Record]:
        """Booked payments of this caller since the instant, with open amount zero (WIR-055)."""

    def use_nonce(self, caller: str, nonce: str, until: datetime, at: datetime) -> bool:
        """Store a nonce until this instant. False when it is stored already."""


class MemoryBook:
    """A `Book` in memory for tests and for reading. It forgets everything when the program ends."""

    def __init__(self, quotes: Iterable[Record] = (), paid_in: Mapping[tuple[str, str, int], int] | None = None,
                 others: Mapping[str, Iterable[Record]] | None = None, payments: Iterable[Record] = ()):
        self.entries: dict[tuple[str, str, str], Entry] = {}
        self._issued: dict[tuple[str, str], str] = {}
        self.quotes = {digest(quote): quote for quote in quotes}
        self.paid_in = dict(paid_in or {})
        self.others = {identity: list(rows) for identity, rows in (others or {}).items()}
        self.payment_records = list(payments)
        self._nonces: dict[tuple[str, str], datetime] = {}

    def find(self, provider: str, caller: str, operation_key: str) -> Entry | None:
        return self.entries.get((provider, caller, operation_key))

    def about(self, name: str) -> list[Entry]:
        return [entry for entry in self.entries.values()
                if name == entry.order_digest or entry.matches_acceptance(name)]

    def accepted(self, quote_digest: str) -> Entry | None:
        return next((entry for entry in self.entries.values()
                     if entry.quote_digest == quote_digest and entry.state != "refused"), None)

    def of_party(self, identity: str) -> list[Entry]:
        return [entry for entry in self.entries.values()
                if identity in (entry.caller, entry.provider, *entry.parties)]

    def set_aside(self) -> list[Entry]:
        return [entry for entry in self.entries.values() if entry.still_chargeable]

    def save(self, entry: Entry) -> None:
        old = self.find(entry.provider, entry.caller, entry.operation_key)
        if old is not None:
            if old.revision != entry.revision:
                self._issued.pop((old.acceptance_digest, "wwap.operation"), None)
            if old.receipt_revision != entry.receipt_revision:
                self._issued.pop((old.acceptance_digest, "wwap.receipt"), None)
        self.entries[entry.provider, entry.caller, entry.operation_key] = entry

    def remember(self, entry: Entry, *issued: Record) -> None:
        """Keep the exact digests in the decision that issued these records (WIR-038)."""
        for record in issued:
            _bound(entry.matches_acceptance(record["acceptance_digest"]),
                   "Record about a different acceptance")
            self._issued[entry.acceptance_digest, record["type"]] = digest(record)

    def stored_digest(self, entry: Entry, kind: str) -> str | None:
        return self._issued.get((entry.acceptance_digest, kind))

    def quote(self, quote_digest: str) -> Record | None:
        found = self.quotes.get(quote_digest)
        if found is not None or quote_digest.partition(":")[0] not in other_digest_algorithms():
            return found
        return next((quote for quote in self.quotes.values() if _named(quote_digest, quote)), None)

    def last_quote_end(self, caller: str) -> datetime | None:
        return max((parse_time(quote["expires_at"]) for quote in self.quotes.values()
                    if quote["caller"] == caller), default=None)

    def available(self, caller: str, asset_id: str, exponent: int) -> int:
        return self.paid_in.get((caller, asset_id, exponent), 0) - sum(
            entry.used for entry in self.entries.values()
            if entry.caller == caller and entry.asset == (asset_id, exponent))

    def balances(self, identity: str) -> list[tuple[str, int, int]]:
        return [(asset_id, exponent, self.available(identity, asset_id, exponent))
                for owner, asset_id, exponent in self.paid_in if owner == identity]

    def other(self, identity: str) -> list[Record]:
        return self.others.get(identity, [])

    def payments(self, identity: str, since: datetime) -> list[Record]:
        return [{"type": "wwap.payment", "digest": row["digest"], "open": money(*asset_of(row["amount"]), 0)}
                for row in self.payment_records if parse_time(row["booked_at"]) >= since]

    def use_nonce(self, caller: str, nonce: str, until: datetime, at: datetime) -> bool:
        self._nonces = {name: end for name, end in self._nonces.items() if end >= at}
        if (caller, nonce) in self._nonces:
            return False
        self._nonces[caller, nonce] = until
        return True


def _check_question(question: Mapping[str, Any], audience: str, at: datetime, book: Book) -> None:
    """A signed question is fresh and new (WIR-038). Check its signature first."""
    _bound(question["audience"] == audience, "The question is for another party")
    issued = parse_time(question["issued_at"])
    if abs(at - issued) > CLOCK_DIFFERENCE:
        raise Refused("NOT_CURRENT", "The question is more than 300 seconds away from this clock",
                      provider_time=format_time(at))
    if not book.use_nonce(question["caller"], question["nonce"], issued + CLOCK_DIFFERENCE, at):
        raise Refused("NOT_CURRENT", "This question was asked before", provider_time=format_time(at))


def _take(book: Book, quote: Mapping[str, Any], caller: str, delegation: Delegation | None,
          exclude: Entry | None = None, funds: bool = True) -> None:
    """Check a price against earlier operations: the total of the key, then the balance.

    One book has one record keeper, so one entry of the limits applies to each asset. The
    operations count by key, because all delegations of one key count together (WIR-022).
    """
    price, asset = quote["price"], asset_of(quote["price"])
    if delegation is not None:
        used = sum(entry.used for entry in book.of_party(caller) if entry is not exclude and entry.caller == caller
                   and entry.asset == asset and delegation.key_id in (entry.working_key, *entry.working_keys))
        delegation.check_total(price, quote["record_keeper"], used)
    require(not funds or _amount(price) == 0 or book.available(caller, *asset) >= _amount(price),
            "FUNDS_NOT_AVAILABLE", "The balance does not cover the price")


def _check_keeper_record(entry: Entry, record: Mapping[str, Any], kind: str) -> None:
    """Bind a verified receipt or refusal to this purchase (WIR-034, WIR-041)."""
    _bound(record["type"] == kind and record["issuer"] == entry.record_keeper
           and record["caller"] == entry.caller and record["operation_key"] == entry.operation_key
           and (kind != "wwap.receipt" or record["provider"] == entry.provider)
           and entry.matches_acceptance(record["acceptance_digest"]),
           "The record does not belong to this reservation")


def _same_acceptance(entry: Entry, name: str) -> None:
    require(entry.matches_acceptance(name), "OPERATION_KEY_CONFLICT",
            "The operation key was used with another acceptance")


def _one_use(book: Book, quote_digest: str) -> None:
    other = book.accepted(quote_digest)
    if other is not None:
        raise Refused("OPERATION_KEY_CONFLICT", "The quote was accepted under another key",
                      operation_key=other.operation_key)


def _order_digest(quote: Mapping[str, Any]) -> str | None:
    return quote.get("extensions", {}).get("order/1", {}).get("order_digest")


def _check_order(quote: Mapping[str, Any], order: Mapping[str, Any] | None) -> None:
    """Whether this is the order that the quote sells, with the same record keeper (WIR-041)."""
    _bound((order and digest(order)) == _order_digest(quote), "The order is not the one that the quote names")
    _bound(order is None or order["record_keeper"] == quote["record_keeper"],
           "The order names another record keeper than its quote")
    check_papers(quote, order)


def _named_by(order: Mapping[str, Any] | None) -> tuple[str, ...]:
    if order is None:
        return ()
    names = {order["issuer"], order["caller"], order["arbiter"]}
    names |= {part[member] for part in order["slices"] for member in ("payee", "event_by")}
    return tuple(sorted(names - {None}))


def _shown(entry: Entry, record: Mapping[str, Any]) -> Entry:
    """The entry after a signed record of its own issuer came back. The newest revision of each kind counts."""
    revision, recorded_at = int(record["revision"]), parse_time(record["recorded_at"])
    if record["type"] == "wwap.operation":
        # Of two records with one revision the issuer is bound by the one that charges less (WIR-034).
        if entry.state == "refused" or revision < entry.revision or (revision == entry.revision
                                                                     and entry.state == "failed"):
            return entry
        return replace(entry, state=record["state"], code=record["code"], revision=revision, recorded_at=recorded_at,
                       answer_stored=entry.answer_stored or record["state"] == "ready")
    if revision <= entry.receipt_revision:
        return entry
    until = record.get("extensions", {}).get("charge-until/1")
    return replace(entry, charged=_amount(record["charged"]), charged_to=_payee_amounts(record["payees"]),
                   returned=_amount(record["returned"]), still_chargeable=_amount(record["still_chargeable"]),
                   receipt_revision=revision, booked_at=recorded_at,
                   deliver_until=parse_time(until) if until else entry.deliver_until,
                   delivery_moved=entry.delivery_moved or until is not None,
                   answer_stored=entry.answer_stored or record["answer_digest"] is not None)


class _Rules(ABC):
    """What a provider and a separate record keeper do in the same way.

    Check the signature, the form and the evidence of every message first. Run each method
    in one transaction of the store that is behind `book`, and send nothing before that
    transaction is durable. When a method raises `Refused`, keep what it saved all the same:
    the nonce of a question, a returned record, or the end of an operation whose delivery
    time has passed.

    After a restored backup, make the rules with `complete=False`. Call `rebuilt` when every
    missing decision was found again. When records are gone for good, publish a manifest with
    `records-lost/1`, give it to `announce`, and pass what comes back to `take_back`. Keep
    `announced_at` and pass it again after the next start (WIR-053).
    """

    def __init__(self, issuer: str, book: Book, complete: bool, announced_at: datetime | None):
        self.issuer, self.book = issuer, book
        self.complete, self.announced_at = complete, announced_at

    def _stored(self, entry: Entry, record: Mapping[str, Any]) -> Record:
        _bound(self.book.stored_digest(entry, record["type"]) == digest(record),
               "The record differs from the one issued here")
        return {name: value for name, value in record.items() if name != "signatures"}

    # Lost records

    def announce(self, manifest: Mapping[str, Any]) -> None:
        """The own manifest that says that records are lost for good. The 90 days run from the first one."""
        _bound(manifest["issuer"] == self.issuer and "records-lost/1" in manifest.get("extensions", {}),
               "This is not an own manifest with records-lost/1")
        self.complete = False
        self.announced_at = self.announced_at or parse_time(manifest["issued_at"])

    def rebuilt(self) -> None:
        """Every decision that the backup lacked is in the book again."""
        self.complete = True

    def _is_complete(self, at: datetime) -> bool:
        return self.complete or (self.announced_at is not None and at >= self.announced_at + LOST_RECORDS_WAIT)

    def _ready(self, at: datetime) -> None:
        if not self._is_complete(at):
            raise Refused("BUSY", "Records are missing after a restart", retry_after_seconds=60)

    def _everybody_showed(self, entry: Entry) -> bool:
        return {entry.provider, entry.caller, *entry.parties} - {self.issuer} <= set(entry.shown_by)

    @abstractmethod
    def _goes_on(self, entry: Entry) -> bool:
        """Whether enough is known about this operation while other records are missing."""

    def _find(self, provider: str, caller: str, operation_key: str, at: datetime) -> Entry | None:
        """The entry of an operation, unless other parties still have to show what they hold about it."""
        entry = self.book.find(provider, caller, operation_key)
        if entry is not None and not self._goes_on(entry):
            self._ready(at)
        return entry

    def take_back(self, question: Mapping[str, Any], shown: Sequence[Record], quote: Mapping[str, Any],
                  acceptance: Mapping[str, Any], at: datetime, *, order: Mapping[str, Any] | None = None,
                  delegation: Delegation | None = None, identity_sequence: int = 0) -> Entry:
        """Take back own records that somebody else still has (WIR-053).

        `question` is the lookup that says who sends them, and `shown` are the latest operation
        and receipt of this issuer for it, with good signatures. The operation goes on when each
        of its parties has done this, and until then the answer is `BUSY`. A record that comes
        after the 90 days still counts.
        """
        _check_question(question, self.issuer, at, self.book)
        name, asker = question["acceptance_digest"], question["caller"]
        _bound(_named(name, acceptance) and acceptance["operation_key"] == question["operation_key"],
               "The acceptance belongs to another operation")
        _bound(_named(acceptance["quote_digest"], quote) and acceptance["audience"] == quote["issuer"]
               and acceptance["caller"] == quote["caller"], "The acceptance names another quote")
        _check_order(quote, order)
        require(asker in (acceptance["caller"], acceptance["audience"], *_named_by(order)), "NOT_AUTHORIZED",
                "The records come from somebody who is no party of this operation")
        _bound(bool(shown) and any(record["issuer"] == self.issuer for record in shown)
               and all(record["issuer"] == self.issuer or record["type"] == "wwap.receipt"
                       and record["issuer"] == quote["record_keeper"] for record in shown),
               "There is no record of this issuer")
        for record in shown:
            require(record["type"] in ("wwap.operation", "wwap.receipt"), "UNSUPPORTED_RECORD",
                    "Only an operation or a receipt can come back in this way")
            _check_reply(quote, acceptance, record)
            if record["type"] == "wwap.operation" and record["receipt_digest"] is not None:
                _bound(any(item["type"] == "wwap.receipt" and _named(record["receipt_digest"], item)
                           for item in shown), "The operation comes without the receipt that it names")
        entry = self.book.find(acceptance["audience"], acceptance["caller"], acceptance["operation_key"])
        if entry is not None:
            _same_acceptance(entry, name)
        if entry is None or entry.quote_digest is None:
            # The first record of the operation cannot be later than the end of the acceptance.
            decided_at = min(parse_time(acceptance["expires_at"]),
                             *(parse_time(record["recorded_at"]) for record in shown))
            opened = self._opened(quote, acceptance, decided_at, delegation, identity_sequence, order)
            if entry is not None:
                # A key that was barred stays barred, and a charge that comes to light goes back.
                opened = replace(opened, state="refused", code=entry.code, revision=entry.revision,
                                 recorded_at=entry.recorded_at)
            # Whoever it was, this entry was not in the backup and waits for its parties.
            entry = replace(opened, shown_by=(asker,))
        elif asker in (entry.provider, entry.caller, *entry.parties):
            entry = replace(entry, shown_by=tuple(sorted({*entry.shown_by, asker})))
        for record in shown:
            entry = _shown(entry, record)
        entry = self._with_amounts(entry, at)
        if not self._goes_on(entry):
            self._ready(at)
        return entry

    def _with_amounts(self, entry: Entry, at: datetime) -> Entry:
        """Let the amounts follow from the state, as far as the receipts that came back do not say them."""
        after = entry
        if not entry.kept_here:
            pass
        elif entry.state in ("failed", "refused"):
            after = replace(entry, returned=entry.charged, still_chargeable=0)
        elif entry.state == "ready" and (entry.still_chargeable or not entry.receipt_revision):
            # The receipt of the charge is missing. A caller that paid less has shown it.
            after = replace(entry, charged=entry.price, charged_to=entry.agreed, still_chargeable=0)
        elif not entry.receipt_revision:
            after = replace(entry, still_chargeable=entry.price)
        if entry.receipt_revision:
            return self._save(entry, after, at)
        # The number stays 0, so a receipt that somebody shows later still counts.
        self.book.save(after)
        return after

    # Entries

    @abstractmethod
    def _delivery_begins(self, acceptance: Mapping[str, Any], decided_at: datetime) -> datetime:
        """The instant from which `deliver_within_seconds` runs (WIR-034)."""

    def _opened(self, quote: Mapping[str, Any], acceptance: Mapping[str, Any], at: datetime,
                delegation: Delegation | None, identity_sequence: int, order: Mapping[str, Any] | None) -> Entry:
        """An accepted operation for which nothing is set aside yet."""
        terms, agreed = quote["terms"], _payee_amounts(quote["terms"]["payees"])
        until = self._delivery_begins(acceptance, at) + timedelta(seconds=terms["deliver_within_seconds"])
        return Entry(acceptance["audience"], acceptance["caller"], acceptance["operation_key"], digest(acceptance),
                     "accepted", at, at, identity_sequence=identity_sequence, quote_digest=digest(quote),
                     order_digest=_order_digest(quote), parties=_named_by(order), asset=asset_of(quote["price"]),
                     agreed=agreed, record_keeper=quote["record_keeper"],
                     kept_here=quote["record_keeper"] == self.issuer, charged_to=(0,) * len(agreed),
                     deliver_until=until if order is None else None, retain_seconds=terms["retain_seconds"],
                     acceptance_names=_names(acceptance), working_keys=(delegation.key_id,) if delegation else (),
                     working_key=delegation and delegation.key_id,
                     delegation=delegation and min(map(digest, delegation.records)))

    def _save(self, before: Entry, entry: Entry, at: datetime) -> Entry:
        """Store the entry. An amount or a date that changed in the receipt needs the next revision of it."""
        def stated(item: Entry) -> tuple[Any, ...]:
            return item.charged, item.returned, item.still_chargeable, item.charge_until
        if entry.kept_here and stated(before) != stated(entry):
            entry = replace(entry, receipt_revision=before.receipt_revision + 1, booked_at=at)
            if entry.provider == self.issuer and entry.state in ("ready", "failed") and entry.revision == before.revision:
                # A refund changes the receipt named by the operation (WIR-034).
                # The state began at the same time, so retention does not start over.
                entry = replace(entry, revision=entry.revision + 1)
        self.book.save(entry)
        return entry

    def _also_signed(self, entry: Entry, quote: Mapping[str, Any], acceptance: Mapping[str, Any],
                     delegation: Delegation | None) -> Entry:
        """Count an already recorded acceptance for another working key that signed it (WIR-022)."""
        if delegation is None or delegation.key_id in entry.working_keys:
            return entry
        delegation.check_amount(acceptance["max_total"], quote["record_keeper"])
        _take(self.book, quote, entry.caller, delegation, exclude=entry, funds=False)
        entry = replace(entry, working_keys=tuple(sorted({*entry.working_keys, delegation.key_id})))
        self.book.save(entry)
        return entry

    def _decided(self, entry: Entry | None, acceptance: Mapping[str, Any], known: Known) -> Entry | None:
        """Check a repeated acceptance with the keys that were current when it was decided (WIR-033)."""
        # A refusal says nothing about an acceptance that was checked, so the usual check follows.
        if entry is None or entry.state == "refused" or not _named(entry.acceptance_digest, acceptance):
            return None
        state = known.state(entry.caller)
        if entry.identity_sequence > state.sequence:
            return None
        # Without the revocations: one that was held then had its effect in the decision, and one that
        # arrived later cancels nothing, whatever instant it names (WIR-023).
        check_signer(acceptance, state.at_sequence(entry.identity_sequence), entry.decided_at, known.delegations)
        return entry

    def _returned(self, entry: Entry, amount: int, at: datetime) -> Entry:
        _bound(0 <= amount <= entry.charged - entry.returned, "More would be returned than was charged")
        return self._save(entry, replace(entry, returned=entry.returned + amount), at)

    def follow_hold(self, receipt: Mapping[str, Any], at: datetime) -> Entry:
        """Take over the amounts of an order from the receipt that goes with its hold (`trade.Hold.receipt`)."""
        entry = self._find(receipt["provider"], receipt["caller"], receipt["operation_key"], at)
        _bound(entry is not None and entry.order_digest is not None and receipt["issuer"] == self.issuer
               and entry.matches_acceptance(receipt["acceptance_digest"]), "The receipt belongs to no order here")
        entry = _shown(entry, receipt)
        self.book.save(entry)
        return entry

    def _for_party(self, question: Mapping[str, Any]) -> Entry | None:
        """The operation or order that a lookup names, when the asker is one of its parties (WIR-038)."""
        found = [entry for entry in self.book.about(question["acceptance_digest"])
                 if question["caller"] in (entry.caller, entry.provider, *entry.parties)]
        return min(found, key=lambda entry: (entry.operation_key != question["operation_key"],
                                             entry.state == "refused"), default=None)

    def _not_found(self, at: datetime) -> Refused:
        self._ready(at)
        return Refused("OPERATION_NOT_FOUND", "There is no record of this operation at this moment")

    # The list for an owner after a loss

    @abstractmethod
    def _is_open(self, entry: Entry, at: datetime) -> bool:
        """Whether the list shows this operation without `since`."""

    def _now(self, entry: Entry, at: datetime) -> Entry:
        """The entry after everything that this clock decided until `at`."""
        return entry

    def open_operations(self, question: Mapping[str, Any], at: datetime, known: Known,
                        room: int = MAX_OPEN_OPERATIONS) -> Record:
        """The list for an owner after a loss, without signatures (WIR-055).

        `known` is what is known of the asker after the evidence of the question was stored.
        With more than `room` rows, or when they do not fit into one record, the list is cut.
        """
        _check_question(question, self.issuer, at, self.book)
        # An incomplete list would look like a promise that nothing else is open.
        self._ready(at)
        asker, after = question["caller"], question["after"] or ""
        since = parse_time(question["since"]) if question["since"] is not None else None
        entries = (self._now(entry, at) for entry in list(self.book.of_party(asker)))
        rows = {entry.acceptance_digest: _row(entry) for entry in entries if entry.state != "refused"
                and (self._is_open(entry, at) or (since is not None and entry.last_record_at >= since))}
        others = {row["digest"]: dict(row) for row in self.book.other(asker)}
        if since is not None:
            others.update({row["digest"]: row for row in self.book.payments(asker, since)})
        members = {
            "issuer": self.issuer, "caller": asker, "nonce": question["nonce"],
            "identity_sequence": counter(known.state(asker).sequence),
            "revocations": sorted(digest(item) for item in known.revocations if item["identity"] == asker),
            "operations": [], "other": [],
            "balances": [money(*balance) for balance in sorted(self.book.balances(asker)) if balance[2] > 0],
            "more": False, "recorded_at": format_time(at)}
        names = sorted(name for name in (*rows, *others) if name > after)
        size = _SIGNATURE_ROOM + len(canonical(members))
        for name in names:
            member, row = ("operations", rows[name]) if name in rows else ("other", others[name])
            size += len(canonical(row)) + 1
            taken = len(members["operations"]) + len(members["other"])
            if taken == min(room, MAX_OPEN_OPERATIONS) or (taken and size > MAX_RECORD_BYTES):
                members["more"] = True
                break
            members[member].append(row)
        return records.build("wwap.open-operations-list", **members)


def _row(entry: Entry) -> Record:
    return {"acceptance_digest": entry.acceptance_digest, "operation_key": entry.operation_key,
            "caller": entry.caller, "provider": entry.provider, "record_keeper": entry.record_keeper,
            "order_digest": entry.order_digest, "state": entry.state,
            "still_chargeable": money(*entry.asset, entry.still_chargeable), "delegation": entry.delegation}


class OperationRules(_Rules):
    """The state table of WIR-034 and the one decision of WIR-033, for a provider.

    The rules of `_Rules` about transactions apply. An operation in state `accepted` ends as
    `failed` when its delivery time passes without an answer. So record `unknown` before
    another party begins work that it could still finish or charge, and end the operation when
    that party has closed its part. Send the signed `failed` to a separate record keeper too,
    because it frees the amount there. An order waits for its hold instead: give each receipt
    of the hold to `follow_hold` when the provider keeps the payment record.

    After a restored backup, pass that instant as `restored_at`, and keep it for every later start.
    Quotes from before it cannot be accepted any more. Without it, the instant of the manifest with
    `records-lost/1` counts. One of the two is needed while the book is not complete.
    """

    def __init__(self, provider: str, book: Book, *, restored_at: datetime | None = None, complete: bool = True,
                 announced_at: datetime | None = None):
        super().__init__(provider, book, complete, announced_at)
        self.provider, self.restored_at = provider, restored_at or announced_at
        if not complete and self.restored_at is None:
            raise ValueError("An older quote could be accepted twice. Say since when decisions can be missing")

    def announce(self, manifest: Mapping[str, Any]) -> None:
        super().announce(manifest)
        # Decisions are lost, so no quote from before this moment can be accepted any more.
        self.restored_at = self.restored_at or self.announced_at

    @staticmethod
    def can_change(before: str, after: str) -> bool:
        """Whether one new record may change the state in this way."""
        return after in _CHANGES[before]

    def _goes_on(self, entry: Entry) -> bool:
        # An entry that nobody had to give back was in the backup.
        return not entry.shown_by or self._everybody_showed(entry)

    def may_change(self, entry: Entry, at: datetime | None = None) -> bool:
        """Whether a new state, receipt or charge may be signed for this operation (WIR-053).

        While records are missing, an operation that the backup holds as open can have ended already, and its work can have
        been done. The same is true of a receipt that this provider keeps itself. So nothing new is signed until every party
        has shown what it holds. A lookup still shows what is here. What was decided after the loss goes on.
        """
        if self.complete or self._everybody_showed(entry) or at is not None and self._is_complete(at):
            return True
        if not entry.shown_by and self.restored_at is not None and entry.decided_at > self.restored_at:
            return True
        return entry.state in FINAL_STATES and not (entry.kept_here and entry.price)

    def needs_keeper(self, entry: Entry) -> bool:
        """A separate keeper may have seen another charge or refund before a loss."""
        return (not entry.kept_here and bool(entry.price) and self.restored_at is not None
                and entry.decided_at <= self.restored_at)

    def before_money(self, entry: Entry, at: datetime, newest: Mapping[str, Any] | None) -> None:
        """Check before asking to charge or return money. Pass a fresh, verified receipt (WIR-053)."""
        self._may_write(entry, at)
        if self.needs_keeper(entry) and newest is None:
            raise Refused("BUSY", "No reply yet from the record keeper", retry_after_seconds=60)
        if newest is not None:
            _check_keeper_record(entry, newest, "wwap.receipt")

    def _may_write(self, entry: Entry, at: datetime) -> None:
        if not self.may_change(entry, at):
            raise Refused("BUSY", "The parties have not shown their records since the loss", retry_after_seconds=60)

    def _delivery_begins(self, acceptance: Mapping[str, Any], decided_at: datetime) -> datetime:
        return decided_at

    def _is_open(self, entry: Entry, at: datetime) -> bool:
        return entry.state not in FINAL_STATES or bool(entry.still_chargeable) or entry.content_available(at)

    def _now(self, entry: Entry, at: datetime) -> Entry:
        """Record that the delivery time has passed, before anything is said about the operation."""
        if (entry.state in FINAL_STATES or entry.answer_stored or entry.deliver_until is None
                or at < entry.deliver_until or not self.may_change(entry, at)):
            return entry
        if entry.state == "accepted":
            return self._change(entry, entry, "failed", at, "NOT_DELIVERED_IN_TIME")
        if entry.still_chargeable:
            # No charge can begin any more, so the caller does not wait for the other party.
            return self._save(entry, replace(entry, still_chargeable=0), at)
        return entry

    def _change(self, before: Entry, entry: Entry, state: str, at: datetime, code: str | None) -> Entry:
        return self._save(before, replace(
            entry, state=state, code=code, recorded_at=at, revision=entry.revision + 1,
            returned=entry.charged if state == "failed" and entry.kept_here else entry.returned,
            still_chargeable=0 if state in FINAL_STATES else entry.still_chargeable,
            answer_stored=entry.answer_stored or state == "ready"), at)

    def decided(self, acceptance: Mapping[str, Any], known: Known, at: datetime) -> Entry | None:
        """The recorded decision about this same acceptance, or None. Ask this first.

        Only the form has to be checked before, with `records.check`. A key that has expired or
        was replaced since the decision does not matter here, so a caller still learns what
        became of its purchase. The signature is checked all the same.
        """
        entry = self._find(self.provider, acceptance["caller"], acceptance["operation_key"], at)
        entry = self._decided(entry, acceptance, known)
        return entry and self._now(entry, at)

    def _recorded(self, acceptance: Mapping[str, Any], at: datetime) -> Entry | None:
        _bound(acceptance["audience"] == self.provider, "The acceptance is for another provider")
        entry = self._find(self.provider, acceptance["caller"], acceptance["operation_key"], at)
        if entry is not None:
            _same_acceptance(entry, digest(acceptance))
            entry = self._now(entry, at)
        return entry

    def _quote_for(self, acceptance: Mapping[str, Any]) -> Record:
        """The unused quote of an acceptance. One from before a restart could have been accepted already."""
        quote = self.book.quote(acceptance["quote_digest"])
        lost = self.restored_at is not None and (quote is None or parse_time(quote["issued_at"]) <= self.restored_at)
        require(not lost, "QUOTE_EXPIRED", "The quote is older than the last restart from a backup")
        _bound(quote is not None, "The quote is not known here")
        _bound(quote["caller"] == acceptance["caller"], "The quote is for another caller")
        _one_use(self.book, digest(quote))
        return quote

    def accept(self, acceptance: Mapping[str, Any], at: datetime, delegation: Delegation | None = None, *,
               identity_sequence: int, order: Mapping[str, Any] | None = None) -> Entry:
        """Decide an acceptance once, or return the decision that exists.

        `delegation` is the result of `check_statement`. `identity_sequence` is the newest one
        that is known of the caller: `known.state(caller).sequence`. `order` is the one that the
        quote sells. While own records are missing, only a quote without a price or with another
        record keeper can be accepted.
        """
        entry = self._recorded(acceptance, at)
        if entry is not None:
            if (entry.state != "refused" and entry.quote_digest is not None and delegation is not None
                    and delegation.key_id not in entry.working_keys):
                quote = self.book.quote(entry.quote_digest)
                _bound(quote is not None, "The quote is not known here")
                entry = self._also_signed(entry, quote, acceptance, delegation)
            return entry
        quote = self._quote_for(acceptance)
        check_acceptance(quote, acceptance, at, delegation)
        _check_order(quote, order)
        entry = opened = self._opened(quote, acceptance, at, delegation, identity_sequence, order)
        if entry.price and entry.kept_here:
            self._ready(at)
            _take(self.book, quote, entry.caller, delegation)
            entry = replace(entry, still_chargeable=entry.price)
        return self._save(opened, entry, at)

    def decline(self, acceptance: Mapping[str, Any], at: datetime, code: str = "NO_CAPACITY") -> Entry:
        """Refuse a valid acceptance. Only for a quote with `subject-to-availability/1` (WIR-029)."""
        if code not in data.registry("outcomes"):
            raise ValueError(f"{code!r} is not an outcome code")
        entry = self._recorded(acceptance, at)
        if entry is not None:
            return entry
        quote = self._quote_for(acceptance)
        require("subject-to-availability/1" in quote.get("critical_extensions", ()), "NOT_AUTHORIZED",
                "This quote binds the provider")
        check_acceptance(quote, acceptance, at)
        entry = Entry(self.provider, acceptance["caller"], acceptance["operation_key"], digest(acceptance),
                      "refused", at, at, code=code)
        self.book.save(entry)
        return entry

    def sign_again(self, record: Mapping[str, Any], at: datetime) -> Record:
        """Sign a current quote or a stored operation, answer or receipt again (WIR-029, 038, 053)."""
        if record["type"] == "wwap.quote":
            return record_to_sign_again(self.book.quote(digest(record)), at)
        require(record["type"] in ("wwap.operation", "wwap.answer", "wwap.receipt"), "UNSUPPORTED_RECORD",
                "Only a quote, operation, answer or receipt is signed again")
        provider = record["provider"] if record["type"] == "wwap.receipt" else record["issuer"]
        entry = self.book.find(provider, record["caller" if record["type"] != "wwap.answer" else "audience"],
                               record["operation_key"])
        _bound(entry is not None and provider == self.provider and record["issuer"] == self.provider
               and entry.matches_acceptance(record["acceptance_digest"]),
               "This is not a stored record of this provider")
        if record["type"] == "wwap.operation":
            _bound(record["state"] == entry.state and int(record["revision"]) == entry.revision,
                   "This is not the last operation record")
        elif record["type"] == "wwap.answer":
            _bound(entry.state == "ready" and entry.answer_stored, "There is no stored answer for this operation")
        else:
            _bound(entry.receipt_revision > 0
                   and (_amount(record["charged"]), _amount(record["returned"]), _amount(record["still_chargeable"]))
                   == (entry.charged, entry.returned, entry.still_chargeable), "This receipt is not recorded here")
        return self._stored(entry, record)

    def store_answer(self, caller: str, operation_key: str, at: datetime,
                     answer: Mapping[str, Any] | None = None) -> Entry:
        """Note that the answer is durable. Call it before any charge begins (WIR-035).

        Pass the signed `answer` to check its name and each payee's share even if the
        receipt comes later and `finish` gets only that receipt.
        """
        entry = self._now(self._existing(caller, operation_key, at), at)
        if entry.state in FINAL_STATES:
            return entry
        self._may_write(entry, at)
        entry = self._with_answer(entry, answer)
        entry = replace(entry, answer_in_time=entry.deliver_until is not None and at < entry.deliver_until)
        self.book.save(entry)
        return entry

    def _with_answer(self, entry: Entry, answer: Mapping[str, Any] | None) -> Entry:
        if answer is None:
            return replace(entry, answer_stored=True)
        _bound(answer["issuer"] == self.provider and answer["audience"] == entry.caller
               and answer["operation_key"] == entry.operation_key and entry.matches_acceptance(answer["acceptance_digest"]),
               "The answer belongs to another operation")
        return replace(entry, answer_stored=True, to_charge=asked_amounts(answer, entry.agreed),
                       answer_names=_names(answer))

    def finish(self, caller: str, operation_key: str, state: str, at: datetime, *, code: str | None = None,
               answer: Mapping[str, Any] | None = None, receipt: Mapping[str, Any] | None = None,
               refusal: Mapping[str, Any] | None = None) -> Entry:
        """Record a new state that the provider reached itself.

        `ready` charges the whole price, or what the `answer` asks for with `charge/1`, when the
        provider keeps the payment record. `failed` returns all that was charged. When another
        party keeps that record, `ready` needs its verified `receipt`, and so does `failed` after
        the answer was stored, because the answer could have been sent there. Instead of it,
        `failed` can also have the signed `refusal` of that party. An order ends with its hold:
        it is `ready` when something was released, and otherwise `failed`.
        """
        entry = before = self._now(self._existing(caller, operation_key, at), at)
        _bound(self.can_change(entry.state, state), f"State {entry.state} cannot change to {state}")
        self._may_write(entry, at)
        if code is not None and (state == "ready" or code not in data.registry("outcomes")):
            raise ValueError(f"State {state} cannot have the code {code!r}")
        if answer is not None:
            entry = self._with_answer(entry, answer)
            entry = replace(entry, answer_in_time=entry.answer_in_time
                            or entry.deliver_until is not None and at < entry.deliver_until)
        amounts = entry.agreed if entry.to_charge is None else entry.to_charge
        if entry.price and not entry.kept_here:
            entry = self._charged_elsewhere(entry, state, receipt, refusal)
            if state == "ready" and entry.answer_names and receipt is not None:
                _bound(receipt.get("answer_digest") in entry.answer_names, "The receipt belongs to another answer")
                quote = self.book.quote(entry.quote_digest)
                _bound(quote is not None, "The stored quote is needed to check the charge")
                _check_payees(receipt, quote["terms"]["payees"], amounts)
        require(state != "ready" or entry.deliver_until is None or at < entry.deliver_until
                or entry.answer_in_time or sum(amounts) <= entry.charged, "NOT_AUTHORIZED",
                "The answer was not stored before the delivery time ended")
        if entry.order_digest is not None:
            _bound(state not in FINAL_STATES or not entry.still_chargeable, "The hold of the order has not ended")
            _bound(state not in FINAL_STATES or (state == "ready") == (entry.charged > 0),
                   "An order is ready when something was released, and has failed otherwise (TRD-008)")
        elif entry.kept_here and state == "ready" and entry.still_chargeable:
            _bound(entry.charged <= sum(amounts) <= entry.charged + entry.still_chargeable,
                   "The answer charges more than can still be charged")
            entry = replace(entry, charged=sum(amounts), charged_to=amounts, still_chargeable=0)
        return self._change(before, entry, state, at, code)

    @staticmethod
    def charge_refused(entry: Entry, receipt: Mapping[str, Any] | None,
                       refusal: Mapping[str, Any] | None) -> bool:
        """Whether verified records prove a separate keeper will never charge (WIR-034, 041).

        Even after a delivery deadline an error alone decides nothing. A receipt
        showing a charge counts beside a contradictory refusal. Keep both as evidence.
        """
        if receipt is not None:
            _check_keeper_record(entry, receipt, "wwap.receipt")
        if refusal is None:
            return False
        _check_keeper_record(entry, refusal, "wwap.operation")
        _bound(refusal["state"] == "refused", "The keeper has not refused the charge")
        return not entry.charged and (receipt is None or not _amount(receipt["charged"]))

    @staticmethod
    def _charged_elsewhere(entry: Entry, state: str, receipt: Mapping[str, Any] | None,
                           refusal: Mapping[str, Any] | None) -> Entry:
        """Take the amounts from the party that keeps the payment record (WIR-034)."""
        settled = refusal if receipt is None else receipt
        if settled is None:
            alone = state == "failed" and not entry.answer_stored and entry.order_digest is None
            _bound(state == "unknown" or alone,
                   "The operation is unknown until the receipt of the record keeper is here")
            return entry
        _check_keeper_record(entry, settled, "wwap.operation" if receipt is None else "wwap.receipt")
        if receipt is None:
            _bound(settled["state"] == "refused" and state != "ready", "The record keeper has not freed the amount")
            return entry
        _bound(state == "unknown" or _amount(receipt["still_chargeable"]) == 0,
               "An operation does not end while something can still be charged")
        return replace(entry, charged=_amount(receipt["charged"]), charged_to=_payee_amounts(receipt["payees"]),
                       returned=_amount(receipt["returned"]))

    def give_back(self, caller: str, operation_key: str, amount: int, at: datetime) -> Entry:
        """Return a part or all of a charge, as the refund rule or WIR-035 says."""
        entry = self._existing(caller, operation_key, at)
        self._may_write(entry, at)
        return self._returned(entry, amount, at)

    def _existing(self, caller: str, operation_key: str, at: datetime) -> Entry:
        entry = self._find(self.provider, caller, operation_key, at)
        if entry is None:
            raise self._not_found(at)
        return entry

    def lookup(self, question: Mapping[str, Any], at: datetime) -> Entry:
        """The state for a signed lookup (WIR-038). `shows_answer_to` says who gets the answer with it.

        Everybody whom an order names can ask when the provider keeps the payment record. Such
        a person gets the receipt and the hold.
        """
        _check_question(question, self.provider, at, self.book)
        entry = self._find(self.provider, question["caller"], question["operation_key"], at)
        if entry is not None:
            _same_acceptance(entry, question["acceptance_digest"])
            return self._now(entry, at)
        entry = self._for_party(question)
        if entry is None or not entry.kept_here:
            raise self._not_found(at)
        if not self._goes_on(entry):
            self._ready(at)
        return self._now(entry, at)

    def close(self, question: Mapping[str, Any], at: datetime) -> Entry:
        """Refuse an operation that was never decided, or return its state (WIR-040)."""
        _bound(question["audience"] == self.provider, "The close is for another provider")
        check_start(question["issued_at"], at)
        caller, operation_key = question["caller"], question["operation_key"]
        entry = self._find(self.provider, caller, operation_key, at)
        if entry is not None:
            _same_acceptance(entry, question["acceptance_digest"])
            return self._now(entry, at)
        self._ready(at)
        entry = Entry(self.provider, caller, operation_key, question["acceptance_digest"], "refused", at, at,
                      code="CLOSED_BY_CALLER")
        last = self.book.last_quote_end(caller)
        if last is not None and at <= last + REFUSAL_KEPT:
            entry = replace(entry, keep_until=last + REFUSAL_KEPT)
            self.book.save(entry)
        return entry


class RecordKeeperRules(_Rules):
    """What a record keeper that is not the provider decides (WIR-041, 054, 057).

    The rules of `_Rules` about transactions apply. The state of an entry is `accepted` while
    an amount is set aside or was charged, and `refused` when the operation is barred.
    `extensions` names critical extensions of quotes whose rules the application carries out
    beyond those of the standard.

    For an order this class sets the price aside and answers questions. The hold of
    `trade.reserve` decides everything after that: give each of its receipts to `follow_hold`.
    """

    def __init__(self, keeper: str, book: Book, *, complete: bool = True, announced_at: datetime | None = None,
                 extensions: Collection[str] = ()):
        super().__init__(keeper, book, complete, announced_at)
        self.keeper = keeper
        self._extensions = {"order/1", "subject-to-availability/1", *extensions}

    def _goes_on(self, entry: Entry) -> bool:
        # A backup can lack a change of any amount, so every party has to show what it holds.
        return self._everybody_showed(entry)

    def _delivery_begins(self, acceptance: Mapping[str, Any], decided_at: datetime) -> datetime:
        return parse_time(acceptance["expires_at"])

    def _is_open(self, entry: Entry, at: datetime) -> bool:
        return bool(entry.still_chargeable)

    def _found(self, provider: str, caller: str, operation_key: str, at: datetime) -> Entry | None:
        entry = self._find(provider, caller, operation_key, at)
        if entry is None:
            self._ready(at)
        return entry

    def decided(self, acceptance: Mapping[str, Any], known: Known, at: datetime) -> Entry | None:
        """As for a provider, what is recorded for this same acceptance, or None. Ask this first."""
        entry = self._found(acceptance["audience"], acceptance["caller"], acceptance["operation_key"], at)
        return self._decided(entry, acceptance, known)

    def reserve(self, quote: Mapping[str, Any], acceptance: Mapping[str, Any], at: datetime,
                delegation: Delegation | None = None, *, identity_sequence: int,
                order: Mapping[str, Any] | None = None) -> Entry:
        """Set the price aside once, or return what is recorded. `order` is the one that the quote sells."""
        _bound(quote["record_keeper"] == self.keeper, "The quote names another record keeper")
        _bound(quote["issuer"] != self.keeper, "The provider keeps its own record here")
        provider, caller = acceptance["audience"], acceptance["caller"]
        entry = self._found(provider, caller, acceptance["operation_key"], at)
        if entry is not None:
            # A close bars the scope. The matching acceptance still gets
            # the same signed refusal every time (WIR-033, WIR-054).
            if entry.state == "refused" and _named(entry.acceptance_digest, acceptance):
                return entry
            self._not_barred(entry)
            _same_acceptance(entry, digest(acceptance))
            return self._also_signed(entry, quote, acceptance, delegation)
        require(set(quote.get("critical_extensions", ())) <= self._extensions, "UNSUPPORTED_CRITICAL",
                "The quote has a critical extension whose rules are not known here")
        _check_order(quote, order)
        _bound(quote["caller"] == caller, "The quote is for another caller")
        _one_use(self.book, digest(quote))
        check_acceptance(quote, acceptance, at, delegation)
        _take(self.book, quote, caller, delegation)
        entry = self._opened(quote, acceptance, at, delegation, identity_sequence, order)
        entry = replace(entry, still_chargeable=entry.price, receipt_revision=1, booked_at=at)
        self.book.save(entry)
        return entry

    @staticmethod
    def _not_barred(entry: Entry) -> None:
        require(entry.state != "refused", "NOT_AUTHORIZED", "This operation was closed")

    def charge(self, answer: Mapping[str, Any], at: datetime) -> Entry:
        """Charge once for the signed answer of the provider, or return the charge that exists.

        The answer charges the whole price, or less with `charge/1`. The rest is free again.
        """
        entry = self._found(answer["issuer"], answer["audience"], answer["operation_key"], at)
        require(entry is not None, "NOT_AUTHORIZED", "Nothing is set aside for this operation")
        self._not_barred(entry)
        _same_acceptance(entry, answer["acceptance_digest"])
        if entry.answer_stored:
            return entry
        require(entry.order_digest is None, "NOT_AUTHORIZED", "The hold of the order decides about this amount")
        require(at < entry.deliver_until, "NOT_AUTHORIZED", "The delivery time has passed")
        amounts = asked_amounts(answer, entry.agreed)
        return self._save(entry, replace(entry, charged=sum(amounts), charged_to=amounts, still_chargeable=0,
                                         answer_stored=True, recorded_at=at), at)

    def lookup(self, question: Mapping[str, Any], at: datetime, *, reached_at: datetime | None = None) -> Entry:
        """What is recorded for a caller, a provider or somebody whom the order names (WIR-038).

        Return the receipt, and the signed refusal when the state is `refused`. Whoever has only
        an order asks with its digest in `acceptance_digest` (TRD-010). A provider
        lookup at or after the delivery deadline also closes an uncharged reservation.
        When a pause can still move the deadline, pass the last verified contact as
        `reached_at`. Always check the signed question against the present time.
        """
        _check_question(question, self.keeper, at, self.book)
        entry = self._for_party(question)
        if entry is None:
            raise self._not_found(at)
        if (question["caller"] == entry.provider and entry.deliver_until is not None
                and (reached_at or at) >= entry.deliver_until
                and (self._is_complete(at) or self._goes_on(entry))):
            return self._end(entry.provider, entry.caller, question, at, None)
        return entry

    def close(self, question: Mapping[str, Any], at: datetime, ended: Mapping[str, Any] | None = None) -> Entry:
        """Bar the operation when nothing was charged and nobody can still deliver (WIR-054).

        `question` is the close of the caller, whose audience is the provider. `ended` is the
        verified operation of the provider in state `failed` or `refused`. A close is never
        refused because the quote or the acceptance is missing. For an order that was set aside,
        close its hold instead.
        """
        check_start(question["issued_at"], at)
        if not self._is_complete(at):
            # A stopped copy may show its last written records, but cannot free money.
            entry = self.book.find(question["audience"], question["caller"], question["operation_key"])
            if entry is not None and not self._goes_on(entry):
                _same_acceptance(entry, question["acceptance_digest"])
                return entry
        return self._end(question["audience"], question["caller"], question, at, ended, "CLOSED_BY_CALLER")

    def provider_ended(self, operation: Mapping[str, Any], at: datetime) -> Entry:
        """The provider itself says that it will not deliver, so the amount is free (WIR-034)."""
        return self._end(operation["issuer"], operation["caller"], operation, at, operation)

    def _end(self, provider: str, caller: str, about: Mapping[str, Any], at: datetime,
             ended: Mapping[str, Any] | None, code: str | None = None) -> Entry:
        name, operation_key = about["acceptance_digest"], about["operation_key"]
        entry = self._found(provider, caller, operation_key, at)
        if ended is not None:
            other = ended["acceptance_digest"]
            same = name == other or (entry is not None and entry.matches_acceptance(name)
                                     and entry.matches_acceptance(other))
            _bound(ended["issuer"] == provider and ended["caller"] == caller
                   and ended["operation_key"] == operation_key and same,
                   "The operation of the provider is another one")
            _bound(ended["state"] in ("failed", "refused"), "The provider has not ended the operation")
        if entry is None:
            entry = Entry(provider, caller, operation_key, name, "refused", at, at, record_keeper=self.keeper,
                          code=code)
            self.book.save(entry)
            return entry
        _same_acceptance(entry, name)
        if (entry.state == "refused" or entry.answer_stored or entry.order_digest is not None
                or (ended is None and at < entry.deliver_until)):
            return entry
        return self._save(entry, replace(entry, state="refused", still_chargeable=0, recorded_at=at), at)

    def pause(self, begins: datetime, ends: datetime,
              acceptance: Mapping[str, Any] | None = None) -> list[Entry]:
        """Move delivery times after a pause, before anything else is decided (WIR-057).

        With `acceptance`, only that operation goes on again at `ends` under WIR-053. Every
        operation in the result needs a new receipt with `charge-until/1`.
        """
        if acceptance is None:
            entries = list(self.book.set_aside())
        else:
            entry = self._found(acceptance["audience"], acceptance["caller"], acceptance["operation_key"], ends)
            _bound(entry is not None, "This operation is not recorded here")
            entries = [entry]
        moved = []
        for entry in entries:
            if entry.pause_ended is not None and begins < entry.pause_ended:
                continue
            until = entry.deliver_until
            if until is not None:
                until, hour = _after_pause(until, begins, ends, entry.pause_hour)
            if until != entry.deliver_until:
                changed = replace(entry, deliver_until=until, delivery_moved=True, pause_hour=hour,
                                  pause_ended=ends if acceptance is not None else entry.pause_ended)
                moved.append(self._save(entry, changed, ends))
        return moved

    def sign_again(self, record: Mapping[str, Any], at: datetime) -> Record:
        """Sign the last stored operation or receipt again with current keys (WIR-038, 053)."""
        require(record["type"] in ("wwap.operation", "wwap.answer", "wwap.receipt"), "UNSUPPORTED_RECORD",
                "Only an operation or a receipt is signed again here")
        _bound(record["type"] != "wwap.answer", "The answer is stored by the provider, not the record keeper")
        entry = self.book.find(record["provider"] if record["type"] == "wwap.receipt" else record["issuer"],
                               record["caller"], record["operation_key"])
        _bound(entry is not None and record["issuer"] == self.keeper
               and entry.matches_acceptance(record["acceptance_digest"]),
               "This is not a stored record of this record keeper")
        if record["type"] == "wwap.receipt":
            _bound(entry.receipt_revision > 0
                   and (_amount(record["charged"]), _amount(record["returned"]), _amount(record["still_chargeable"]))
                   == (entry.charged, entry.returned, entry.still_chargeable), "This receipt is not recorded here")
        elif record["type"] == "wwap.operation":
            _bound(record["state"] == entry.state and int(record["revision"]) == entry.revision,
                   "This is not the last operation record")
        return self._stored(entry, record)

    def give_back(self, provider: str, caller: str, operation_key: str, amount: int, at: datetime) -> Entry:
        """Return a part or all of a charge. The next receipt states it."""
        entry = self._found(provider, caller, operation_key, at)
        if entry is None:
            raise self._not_found(at)
        return self._returned(entry, amount, at)
