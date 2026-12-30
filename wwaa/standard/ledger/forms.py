"""Structure of Ledger records, without checking their signatures or history."""
from collections import Counter
from operator import itemgetter

from .. import records
from ..data import schema
from ..records import Record, require, seconds_between


def _ordered(rows, *keys):
    values = list(map(itemgetter(*keys), rows)) if keys else rows
    require(schema.strictly_sorted(values), "MALFORMED", f"Unordered or duplicate values for {keys}")


def _match(holds: bool) -> None:
    require(holds, "BINDING_MISMATCH", "The members of this Ledger record disagree")


def grace(term: Record) -> int:
    """Time in seconds allowed for the book to make progress (LDG-019)."""
    lost = len(term["members"]) - term["quorum"]
    return 2 * lost * (term["silent_seconds"] + 300) + term["pulse_seconds"] + 300


def check_group(size: int, quorum: int) -> None:
    require(type(size) is int and type(quorum) is int and 4 <= size <= 13 and quorum <= size < 2 * quorum,
            "MALFORMED", "Invalid membership or quorum")


def _book(term: Record) -> None:
    require(term["ledger_version"] == 1, "UNSUPPORTED_RECORD", "Unsupported Ledger version")
    members, writers, quorum = term["members"], term["writers"], term["quorum"]
    rules, standby = term["rules"], term["standby"]
    check_group(len(members), quorum)
    _ordered(members)
    for name in ("opens_with", "prices", "compare_above", "reversible"):
        _ordered(rules[name], "asset_id")
    _ordered(rules["limits"], "book", "asset_id", "exponent")
    _ordered(rules["readers"])
    _ordered(rules["witnesses"], "account", "identity")
    threshold = rules["witnesses_needed"]
    counts = Counter(w["account"] for w in rules["witnesses"])
    require(all(threshold <= n < 2 * threshold for n in counts.values()), "MALFORMED", "Invalid witness count")
    witnesses = {w["identity"] for w in rules["witnesses"]}
    require(not witnesses.intersection(writers) and len(writers) > len(members) - quorum,
            "MALFORMED", "Writers must be numerous enough and cannot be witnesses")
    for name in ("standby_quorum", "replace_seconds", "rescue_seconds"):
        require((standby is None) == (term[name] is None), "MALFORMED", "Incomplete standby settings")
    if standby is not None:
        _ordered(standby)
        check_group(len(standby), term["standby_quorum"])
        require(not set(standby).intersection(members) and not witnesses.intersection(standby)
                and writers[0] in members and len(members) > quorum, "MALFORMED", "Invalid standby group")
        wait = grace(term)
        require(term["replace_seconds"] > wait and term["rescue_seconds"] >= 2 * wait,
                "MALFORMED", "A standby could take over too early")
    first = term["term"] == "0"
    rescue = term["rescue"]
    if rescue:
        _ordered(rescue["old_members"])
    _match(writers[0] == term["issuer"] and (term["previous"] is None) == first and (term["book"] is None) == first)
    _match((term["enter_by"] is None) == (first or rescue is not None))
    _match((first or term["carried"] is None) and (not first or rescue is None))


def _entry(entry: Record) -> None:
    _ordered(entry["records"])
    _ordered(entry["names"], "name")
    _ordered(entry["limits"], "book", "asset_id", "exponent")
    _ordered(entry["spent"], "identity", "key_id", "asset_id", "exponent")
    _ordered(entry["postings"], "account", "part", "asset_id")
    for side in ("from", "to"):
        if entry[side] and entry[side]["open"] is not None:
            _ordered(list(map(int, entry[side]["open"])))
    for result in entry["results"]:
        records.signed_rule(*records.label(result))
        require("signatures" not in result, "MALFORMED", "A result in an entry must be unsigned")


def _cosign(item: Record) -> None:
    _match((item["statement"] == "ready") == (item["ready_from"] is not None))


def _turn(item: Record) -> None:
    require(int(item["epoch"]) <= seconds_between("1970-01-01T00:00:00Z", item["issued_at"]),
            "MALFORMED", "Epoch beyond the time of issue")


def _checkpoint(item: Record) -> None:
    if "outside/1" in item.get("extensions", {}):
        outside = item["extensions"]["outside/1"]
        schema.definition("urn:wwap:schema:ledger:1#/$defs/outside~11")(outside, "outside/1")
        _ordered(outside, "asset_id", "exponent")


def _transfer(item: Record) -> None:
    require(int(item["amount"]["amount"]) > 0, "MALFORMED", "A transfer must have a positive value")
    period = seconds_between(item["issued_at"], item["expires_at"])
    require(0 < period <= 31 * 86400, "MALFORMED", "A transfer lasts at most 31 days")
    books = [item["book"], *item["via"], item["to_book"]]
    _match(len(set(books)) == len(books))


def _question(item: Record) -> None:
    _ordered(item["names"])
    _match((item["issuer"] is None) == (item["audience"] is None) == ("signatures" not in item))


FORM_RULES = {"wwap.book": _book, "wwap.entry": _entry, "wwap.cosign": _cosign, "wwap.turn": _turn,
              "wwap.checkpoint": _checkpoint, "wwap.transfer": _transfer, "wwap.book-read": _question}


def check(record: Record, expected: str) -> Record:
    """Check a single signed or unsigned Ledger record. A certificate still needs verification."""
    kind, version = records.label(record)
    if version == 1 and (kind in ("wwap.entry", "wwap.certificate")
                         or (kind == "wwap.book-read" and "signatures" not in record)):
        _match(kind == expected)
        schema.record(kind)(record, "")
        if kind in FORM_RULES:
            FORM_RULES[kind](record)
        return record
    return records.check(record, expected)
