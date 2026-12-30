"""Check and build single records (WWAP Core, sections 3 to 7).

`check` looks at one record alone: its type, its structure, its size and whether its
members agree with each other. It does not look at signatures (`identity`), at the time
(`check_period`) or at other records (`exchange`).

A module for another document adds the rules that its schema cannot state. The
registry entry of a record type names its document, for example `trade.md 2.1`, and
`check` then reads `FORM_RULES` of the module `wwaa.standard.trade`. That is a dict
from type name to a function that takes a record with a valid structure and raises
`Refused`. A type without an entry has no rules beyond its schema.
"""
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta
from importlib import import_module
from typing import Any

from . import data
from .data import schema
from .data.schema import strictly_sorted
from .encoding import MAX_DEPTH, MAX_MESSAGE_BYTES, MAX_RECORD_BYTES, canonical, parse_time, supports_digest
from .errors import Refused

Record = dict[str, Any]

CLOCK_DIFFERENCE = timedelta(seconds=300)
DAY = 86_400
MAX_VERSION = 65_535
MAX_CONTENT_BYTES = 2_097_152
MIN_BODY_LIMIT = 1_048_576

# These need nothing from the caller of `check`: this package gives them their whole effect.
# `charge/1` is a duty of every implementation, and `exchange` carries it out (WIR-041).
_ALWAYS_KNOWN = frozenset({"charge/1", "keep-delegations/1"})
_IRREPLACEABLE = frozenset({"WIR-001", "WIR-002", *(f"WIR-{number:03d}" for number in range(11, 25))})
_PLACEHOLDER = {"suite": "urn:wwaa:unsigned/1", "key_id": "k" + "0" * 32, "value": "AAAA"}
_PROFILE = re.compile(r"\S+/[1-9][0-9]*")
_HOST = r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?::[0-9]{1,5})?"
_LOCATORS = {name: re.compile(f"{scheme}://{_HOST}") for name, scheme in
             (("https", "https"), ("frame-websocket", "wss"), ("frame-stream", "tls"))}


def require(holds: bool, code: str, detail: str) -> None:
    """Refuse with `code` unless `holds`."""
    if not holds:
        raise Refused(code, detail)


def counter(value: int) -> str:
    """Write a count or an amount as WIR-006 does. One that does not fit is refused."""
    require(type(value) is int and 0 <= value < 10**38, "MALFORMED", "An amount has 1 to 38 digits")
    return str(value)


def money(asset_id: str, exponent: int, amount: int) -> Record:
    """Money as in WIR-007. `amount` counts the smallest unit."""
    value = {"asset_id": asset_id, "exponent": exponent, "amount": counter(amount)}
    schema.definition(f"{schema.CORE}#/$defs/money")(value, "The money")
    return value


def asset_of(value: Mapping[str, Any]) -> tuple[str, int]:
    """The asset and exponent of an amount or a limit. Only equal ones can be compared."""
    return value["asset_id"], value["exponent"]


def total(payees: Iterable[Mapping[str, Any]]) -> int:
    """What a list of payees or slices adds up to."""
    return sum(int(payee["amount"]) for payee in payees)


def check_start(instant: str, at: datetime) -> None:
    """Refuse a start that lies more than 300 seconds ahead of the receiver's clock (WIR-009)."""
    require(parse_time(instant) <= at + CLOCK_DIFFERENCE, "NOT_CURRENT", "The record starts in the future")


def check_period(record: Mapping[str, Any], at: datetime, expired: str = "NOT_CURRENT") -> None:
    """The period of a record at the receiver's time `at` (WIR-009).

    The start may lie a little ahead, because clocks differ. The end is exact. Use it for
    every record with `expires_at`, and for one that has only `issued_at`.
    """
    check_start(record["not_before"] if "not_before" in record else record["issued_at"], at)
    if record.get("expires_at") is not None:
        require(at < parse_time(record["expires_at"]), expired, "The record has expired")


def seconds_between(first: str, second: str) -> int:
    return int((parse_time(second) - parse_time(first)).total_seconds())


def _longest(record: Mapping[str, Any], start: str, days: int) -> None:
    require(seconds_between(record[start], record["expires_at"]) <= days * DAY,
            "MALFORMED", f"The period is longer than {days} days")


def _profiles(record: Mapping[str, Any], *members: str) -> None:
    for member in members:
        require(all(_PROFILE.fullmatch(name) for name in record[member]), "MALFORMED",
                f"{member} has a name that does not end with one version number")


def _keys(record: Mapping[str, Any]) -> None:
    require(strictly_sorted([key["key_id"] for key in record["keys"]]), "MALFORMED",
            "keys is not sorted by key_id, or has a key twice")
    require(record["threshold"] <= len(record["keys"]), "MALFORMED",
            "The threshold is above the number of keys")


def _identity(record: Mapping[str, Any]) -> None:
    _keys(record)
    following = record["next"]
    require(following is None or record["threshold"] + following["threshold"] <= 16, "MALFORMED",
            "The two thresholds together are above 16")
    first = record["sequence"] == "0"
    require((record["identity"] is None) == first and (record["previous"] is None) == first,
            "BINDING_MISMATCH", "identity and previous are null in the first record and in no other")


def _delegation(record: Mapping[str, Any]) -> None:
    _longest(record, "not_before", 30 if "recover" in record["purposes"] else 400)
    order = [(limit["asset_id"], limit["record_keeper"] is not None, limit["record_keeper"] or "")
             for limit in record["limits"]]
    require(strictly_sorted(order), "MALFORMED",
            "limits is not sorted by asset and record keeper, or has a pair twice")


def _revocation(record: Mapping[str, Any]) -> None:
    require(strictly_sorted(record["delegation_ids"]), "MALFORMED", "delegation_ids is not sorted")


def _manifest(record: Mapping[str, Any]) -> None:
    _longest(record, "issued_at", 90)
    _profiles(record, "profiles")
    require(int(record["revision"]) <= seconds_between("1970-01-01T00:00:00Z", record["issued_at"]),
            "MALFORMED", "The revision is above the number of seconds since 1970")
    require(int(record["limits"]["max_body_bytes"]) >= MIN_BODY_LIMIT, "MALFORMED",
            f"max_body_bytes is below {MIN_BODY_LIMIT}")
    for member, name in (("services", "service_id"), ("assets", "asset_id")):
        names = [entry[name] for entry in record[member]]
        require(len(set(names)) == len(names), "MALFORMED", f"{member} has a {name} twice")
    exponents = {asset["asset_id"]: asset["exponent"] for asset in record["assets"]}
    for hint in (service["price_hint"] for service in record["services"] if "price_hint" in service):
        require(exponents.get(hint["asset_id"], hint["exponent"]) == hint["exponent"], "ASSET_MISMATCH",
                "A price hint has another exponent than its asset in this manifest")
    for binding, form in _LOCATORS.items():
        require(all(form.fullmatch(locator) for locator in record["endpoints"].get(binding, ())),
                "MALFORMED", f"A locator for {binding} is not a scheme, a host and a port")


def _request(record: Mapping[str, Any]) -> None:
    _profiles(record, "required_profiles", "optional_profiles")


def check_papers(quote: Mapping[str, Any], order: Mapping[str, Any] | None = None) -> None:
    """Refuse a quote whose documents, with the goods of its order, do not fit into one reply (WIR-030).

    `check` looks at the documents alone. Call this when the order is known as well.
    """
    files = [document["content"] for document in quote["terms"]["documents"]]
    if order is not None:
        files.append(order["goods"])
    require(sum(int(item["size"]) for item in files) <= MAX_CONTENT_BYTES, "MALFORMED",
            f"The documents of the quote and the goods of its order are larger than {MAX_CONTENT_BYTES} bytes")


def _quote(record: Mapping[str, Any]) -> None:
    _longest(record, "issued_at", 90)
    _profiles(record, "selected_profiles")
    terms, price = record["terms"], int(record["price"]["amount"])
    require(price == 0 or terms["retain_seconds"] >= DAY, "MALFORMED",
            "A paid result has to stay available for at least one day")
    require(strictly_sorted([document["content"]["digest"] for document in terms["documents"]]),
            "MALFORMED", "documents is not sorted by digest, or has a document twice")
    check_papers(record)
    require(price == 0 or record["rail"] != "none", "BINDING_MISMATCH",
            "A quote with a price needs a payment method")
    require(total(terms["payees"]) == price, "BINDING_MISMATCH", "The payees do not add up to the price")


def _numbered(record: Mapping[str, Any]) -> None:
    require(record["revision"] != "0", "MALFORMED", "The first revision is 1")


def _operation(record: Mapping[str, Any]) -> None:
    _numbered(record)
    require((record["answer_digest"] is not None) == (record["state"] == "ready"), "BINDING_MISMATCH",
            "answer_digest belongs to state ready and to no other")
    require(record["code"] is None or record["state"] not in ("accepted", "ready"), "BINDING_MISMATCH",
            f"State {record['state']} has no code")


def _answer(record: Mapping[str, Any]) -> None:
    require(int(record["content"]["size"]) <= MAX_CONTENT_BYTES, "MALFORMED",
            f"The content is larger than {MAX_CONTENT_BYTES} bytes")


def _receipt(record: Mapping[str, Any]) -> None:
    _numbered(record)
    amounts = [record[member] for member in ("charged", "returned", "still_chargeable")]
    require(len({asset_of(amount) for amount in amounts}) == 1, "ASSET_MISMATCH",
            "The amounts of a receipt are in different assets")
    require((record["previous"] is None) == (record["revision"] == "1"), "BINDING_MISMATCH",
            "previous is null in revision 1 and in no other")
    charged, returned = (int(amount["amount"]) for amount in amounts[:2])
    require(returned <= charged, "BINDING_MISMATCH", "More was returned than charged")
    require(total(record["payees"]) == charged, "BINDING_MISMATCH",
            "The payees do not add up to what was charged")
    require((record["status"] == "reversed") == (0 < charged == returned), "BINDING_MISMATCH",
            "The status is reversed exactly when everything charged was returned")


def _outside(record: Mapping[str, Any]) -> None:
    """Outside payments without a ledger always name an owner (WIR-059)."""
    account = record["account"]
    if record["book"] is None:
        require(account != "missing" and not account.startswith("book:"), "BINDING_MISMATCH",
                "Only a book can have this account")
    if record["type"] == "wwap.paid-out":
        require((account == "missing") == (record["for"] is None), "BINDING_MISMATCH",
                "A loss without a payment names the missing account")


def _open_operations_list(record: Mapping[str, Any]) -> None:
    require(strictly_sorted(record["revocations"]), "MALFORMED", "revocations is not sorted")
    for member, name in (("operations", "acceptance_digest"), ("other", "digest"), ("balances", "asset_id")):
        require(strictly_sorted([entry[name] for entry in record[member]]), "MALFORMED",
                f"{member} is not sorted by {name}, or has one twice")


FORM_RULES: dict[str, Callable[[Mapping[str, Any]], None]] = {
    "wwap.identity": _identity,
    "wwap.delegation": _delegation,
    "wwap.revocation": _revocation,
    "wwap.manifest": _manifest,
    "wwap.request": _request,
    "wwap.quote": _quote,
    "wwap.operation": _operation,
    "wwap.answer": _answer,
    "wwap.receipt": _receipt,
    "wwap.paid-in": _outside,
    "wwap.paid-out": _outside,
    "wwap.open-operations-list": _open_operations_list,
}


def _described(name: str) -> Callable[[Any, Mapping[str, Any]], None]:
    """The form of an extension that the core schema describes under its own name."""
    pointer = name.replace("/", "~1")
    return lambda value, record: schema.definition(f"{schema.CORE}#/$defs/{pointer}")(value, name)


def _kept(value: Any, record: Mapping[str, Any]) -> None:
    _described("keep-delegations/1")(value, record)
    require(strictly_sorted(value), "MALFORMED", "keep-delegations/1 is not sorted")


def _rehash(value: Any, record: Mapping[str, Any]) -> None:
    if isinstance(value, dict) and isinstance(value.get("algorithm"), str) and not supports_digest(value["algorithm"]):
        return
    require(isinstance(value, dict) and set(value) == {"algorithm", "digests"}
            and isinstance(value["algorithm"], str) and isinstance(value["digests"], list)
            and all(isinstance(item, str) and item.startswith(value["algorithm"] + ":")
                    for item in value["digests"]),
            "MALFORMED", "rehash/1 needs an algorithm and digests of that algorithm")


def _order(value: Any, record: Mapping[str, Any]) -> None:
    require(isinstance(value, dict) and set(value) == {"order_digest"}, "MALFORMED",
            "order/1 has the one member order_digest")
    _described("digest")(value["order_digest"], record)


def _trade_form(name: str) -> Callable[[Any, Mapping[str, Any]], None]:
    """Trade defines extensions that also occur on Core requests and notices."""
    pointer = name.replace("/", "~1")

    def check(value: Any, record: Mapping[str, Any]) -> None:
        schema.definition(f"urn:wwap:schema:trade:1#/$defs/{pointer}")(value, name)
        if name == "arbiters/1":
            require(strictly_sorted(value), "MALFORMED", "arbiters/1 is not sorted")
        elif name == "arbiter-from/1":
            require(record["arbiter"] is not None, "BINDING_MISMATCH", "The order has no arbiter")
        elif name == "arbiter-statement/1":
            ties = value["ties"]
            require(strictly_sorted([t["identity"] for t in ties])
                    and all(strictly_sorted(t["relations"]) for t in ties),
                    "MALFORMED", "Arbiter ties and relations must be sorted without duplicates")
        elif name == "pay-out/1":
            require(record["payee"] == record["record_keeper"] and record["for"] is None,
                    "BINDING_MISMATCH", "A payment out goes to the record keeper and names no debt")
    return check


# The record type in which each extension has a meaning, and the form of its value.
_EXTENSIONS: dict[str, tuple[str | tuple[str, ...], Callable[[Any, Mapping[str, Any]], None]]] = {
    "arbiters/1": ("wwap.request", _trade_form("arbiters/1")),
    "arbiter-from/1": ("wwap.order", _trade_form("arbiter-from/1")),
    "arbiter-statement/1": (("wwap.order-consent", "wwap.notice"), _trade_form("arbiter-statement/1")),
    "pay-out/1": ("wwap.payment", _trade_form("pay-out/1")),
    "keep-delegations/1": ("wwap.identity", _kept),
    "rehash/1": ("wwap.identity", _rehash),
    "order/1": ("wwap.quote", _order),
    **{name: (kind, _described(name)) for name, kind in (
        ("subject-to-availability/1", "wwap.quote"), ("charge/1", "wwap.answer"),
        ("reversible-until/1", "wwap.receipt"), ("charge-until/1", "wwap.receipt"),
        ("records-lost/1", "wwap.manifest"))},
}


def _applies(kinds: str | tuple[str, ...], kind: str) -> bool:
    return kind == kinds if isinstance(kinds, str) else kind in kinds


def _critical_rule(name: str) -> bool | None:
    """True, False or None: always critical, never critical, or not stated by the registry."""
    entry = data.registry("extensions").get(name)
    if entry is None:
        return None
    return True if "Always critical" in entry["meaning"] else \
        False if "Never critical" in entry["meaning"] else None


def _check_extensions(record: Mapping[str, Any], known: frozenset[str] | None,
                      definitions: Mapping[str, Mapping[str, Any]] | None) -> None:
    definitions = definitions or {}
    present = record.get("extensions", {})
    critical = record.get("critical_extensions", [])
    for name in critical:
        require(name in present, "UNSUPPORTED_CRITICAL", f"The critical extension {name} is absent")
        require(_critical_rule(name) is not False, "MALFORMED", f"The extension {name} is never critical")
        place = _EXTENSIONS.get(name)
        require((known is None or name in known or name in definitions) and (place is None or _applies(place[0], record["type"])),
                "UNSUPPORTED_CRITICAL", f"The critical extension {name} is not implemented here")
        definition = definitions.get(name, {})
        if definition.get("replaces"):
            require(not set(definition["replaces"]) & _IRREPLACEABLE, "MALFORMED",
                    "An extension cannot replace encoding, digest, signature or key rules")
            stated = present[name] if isinstance(present[name], dict) else {}
            require(stated.get("replaces") == sorted(stated.get("replaces", ())), "MALFORMED",
                    "The replaced rules are not sorted")
            require((stated.get("replaces"), stated.get("definition")) ==
                    (definition["replaces"], definition["definition"]), "MALFORMED",
                    "The replaced rules or definition differ from the implemented extension")
    for name, value in present.items():
        place = _EXTENSIONS.get(name)
        here = place is None or _applies(place[0], record["type"])
        require(not here or name in critical or not _critical_rule(name), "MALFORMED",
                f"The extension {name} is always critical")
        if place is not None and here:
            place[1](value, record)


def label(record: Any) -> tuple[str, int]:
    """The type and version that a record states about itself (WIR-003)."""
    require(isinstance(record, dict), "MALFORMED", "A record is an object")
    kind, version = record.get("type"), record.get("version")
    require(isinstance(kind, str) and bool(kind), "MALFORMED", "A record needs a type")
    require(type(version) is int and 1 <= version <= MAX_VERSION, "MALFORMED",
            f"A record needs a version from 1 to {MAX_VERSION}")
    return kind, version


def signed_rule(kind: str, version: int) -> Mapping[str, Any]:
    """Registry rule for a type normally sent with signatures (WIR-003)."""
    entry = data.registry("record-types").get(kind)
    # A type without a signer, such as the key set, has a digest and is never sent.
    if (entry is None or entry["version"] != version or entry["signer"] is None
            or schema.record(kind) is None):
        raise Refused("UNSUPPORTED_RECORD", f"This record type or version is not implemented: "
                                            f"{kind[:80]}/{version}")
    return entry


def _form_rule(kind: str, entry: Mapping[str, Any]) -> Callable[[Mapping[str, Any]], None] | None:
    document = entry["reference"].partition(".md")[0]
    if document == "core":
        return FORM_RULES.get(kind)
    name = f"{__package__}.{document}"
    try:
        module = import_module(name)
    except ModuleNotFoundError as error:
        if error.name != name:
            raise
        raise Refused("UNSUPPORTED_RECORD", f"This package does not implement {document}.md") from None
    return module.FORM_RULES.get(kind)


def _check_size(record: Mapping[str, Any], kind: str) -> None:
    whole = len(canonical(record, max_depth=MAX_DEPTH))
    require(whole <= MAX_MESSAGE_BYTES, "TOO_LARGE", f"The limit is {MAX_MESSAGE_BYTES} bytes")
    inside = sum(len(canonical(item)) for member in schema.embedding(kind)
                 if isinstance(record.get(member), list) for item in record[member])
    require(whole - inside <= MAX_RECORD_BYTES, "TOO_LARGE", f"The limit is {MAX_RECORD_BYTES} bytes")


def _check(record: Record, expected_type: str, known: frozenset[str] | None,
           definitions: Mapping[str, Mapping[str, Any]] = {}) -> Record:
    kind, version = label(record)
    entry = signed_rule(kind, version)
    require(kind == expected_type, "BINDING_MISMATCH", f"Expected {expected_type} and got {kind}")
    _check_size(record, kind)
    schema.record(kind)(record, "")
    if "expires_at" in record and record["expires_at"] is not None:
        start = next((record[name] for name in ("not_before", "issued_at") if name in record), None)
        require(start is None or parse_time(start) < parse_time(record["expires_at"]), "MALFORMED",
                "The period is empty")
    _check_extensions(record, known, definitions)
    rule = _form_rule(kind, entry)
    if rule is not None:
        rule(record)
    return record


def check(record: Record, expected_type: str, known_extensions: Iterable[str] = (), *,
          definitions: Mapping[str, Mapping[str, Any]] | None = None) -> Record:
    """Return the record when it is a well-formed `expected_type`, and raise `Refused` otherwise.

    `known_extensions` names the critical extensions whose effect the caller of this
    function carries out, for example `order/1` in a quote. `definitions` names implemented
    extensions that replace rules, with the rules and definition digest to compare (WIR-005).
    """
    return _check(record, expected_type, _ALWAYS_KNOWN | frozenset(known_extensions), definitions or {})


def build(type_name: str, **members: Any) -> Record:
    """Make a record of this type without signatures, checked like a received one.

    Sign the result before you send it. The digest does not change when you do.
    """
    entry = data.registry("record-types").get(type_name)
    require(entry is not None, "UNSUPPORTED_RECORD", f"This record type is not implemented: {type_name}")
    if "signatures" in members:
        raise TypeError("A record is built first and signed afterwards")
    record = {"type": type_name, "version": entry["version"], **members}
    _check({**record, "signatures": [_PLACEHOLDER]}, type_name, None)
    return record
