"""Who signs for an agent, and what a key refuses to sign.

`wwaa.keys` makes and stores the keys. This module uses them. There are three signers
with the same three members (`Signer`):

- `WorkingKeySigner` holds working keys in this process. It signs what their delegations
  allow, and nothing else.
- `IdentitySigner` holds the identity keys for a moment, for an owner whose working keys
  are lost or cannot sign a record.
- `RemoteSigner` holds no key. It asks a signer that runs as a process of its own.

Python is not a security boundary. Code that runs in the same process can read every key
in it, whatever this module does. When a language model can run code or tools beside the
agent, start the signer as another user of the computer and give the agent a
`RemoteSigner`:

    python -m wwaa.signing FOLDER --socket PATH --user NAME

That process checks purposes, periods and limits itself and counts what its keys have
promised (WIR-022, WIR-032). It needs Linux, macOS or BSD.
"""
import argparse
import contextlib
import ctypes
import getpass
import logging
import os
import signal
import socket
import stat
import struct
import sys
import threading
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple, Protocol, TypeVar

from .standard import data, encoding, exchange, records, suites, trade
from .standard.encoding import b64, digest, parse_time, signed_bytes, unb64
from .standard.errors import Refused
from .standard.identity import Delegation, Evidence, Known, attach, key_id
from .standard.records import Record, require
from .standard.suites import KeyPair
from .store import Clock, Store, StoreError, StoreMissing
from .wallet import Commitment, Money, Purse

__all__ = ["IdentitySigner", "KeysError", "Promise", "RemoteSigner", "Signer", "SignerUnreachable", "SigningServer",
           "SpendingCount", "SystemClock", "WorkingKeySigner", "authority", "current_evidence", "ends_at", "main",
           "promises", "revoked_from", "standing"]

_Self = TypeVar("_Self", bound="_KeyHolder")

EVIDENCE_TYPES = frozenset({"wwap.identity", "wwap.delegation", "wwap.revocation"})
_WITHOUT_AMOUNT = frozenset({"wwap.close", "wwap.dispute", "wwap.dispute-answer", "wwap.clearing-release"})
# The registry names one purpose for every other type. An allowance has one for each signer (TRD-024).
_PURPOSES = {"wwap.allowance": {"owner": "spend", "issuer": "record-payment"}}


class KeysError(Exception):
    """The keys cannot do this now. `what_to_do` says how to go on."""

    def __init__(self, what_happened: str, what_to_do: str = ""):
        super().__init__(what_happened, what_to_do)
        self.what_happened = what_happened
        self.what_to_do = what_to_do

    def __str__(self) -> str:
        return f"{self.what_happened} {self.what_to_do}".strip()


class SignerUnreachable(KeysError):
    """The separate signer did not answer. Asking again for the same record is safe."""


class SystemClock:
    """The clock of this computer."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class Signer(Protocol):
    """Signs in the name of one identity."""

    @property
    def identity(self) -> str: ...

    def evidence(self) -> Evidence:
        """What a receiver needs to check these signatures. Send it with every record (WIR-024)."""
        ...

    def sign(self, record: Mapping[str, Any], purpose: str | None, beside: Sequence[Record] = ()) -> Record:
        """A copy of the record with a new signature, or `Refused`.

        `purpose` is the purpose that you mean, and it has to be the one that the registry
        gives for this record type. `beside` holds the records that a promise of money
        depends on:

        - the quote of an acceptance, and the allowance and the offline payment as well when
          they pay for the purchase,
        - the order of a trial, of a settlement and of an event with the result `met`,
        - the hold of a pledge, and the proposal of a consent to a set-off.
        """
        ...


class KeySource(Protocol):
    """Where a signer reads the present public records of its identity. A `KeyFolder` is one."""

    @property
    def identity(self) -> str: ...

    def known(self) -> Known: ...


# What a working key may do now

def revoked_from(delegation: Mapping[str, Any], known: Known) -> datetime | None:
    """The instant from which this delegation is revoked, which can still be to come, or None (WIR-023)."""
    place = int(delegation["identity_sequence"])
    return min((parse_time(item["effective_at"]) for item in known.revocations
                if item["identity"] == delegation["identity"] and place <= int(item["identity_sequence"])
                and delegation["delegation_id"] in item["delegation_ids"]), default=None)


def ends_at(delegation: Mapping[str, Any], known: Known) -> datetime:
    """When this delegation ends: at the end of its period, or earlier when a revocation begins before that."""
    end, revoked = parse_time(delegation["expires_at"]), revoked_from(delegation, known)
    return end if revoked is None else min(end, revoked)


def standing(delegation: Mapping[str, Any], known: Known, at: datetime) -> Refused | None:
    """Why this delegation does not count at this instant, or None when it does (WIR-022, WIR-023)."""
    name, place = digest(delegation), int(delegation["identity_sequence"])
    for later in known.state(delegation["identity"]).records[place + 1:]:
        if name not in later.get("extensions", {}).get("keep-delegations/1", ()):
            return Refused("NOT_AUTHORIZED", "A change of the identity keys ended this working key")
    revoked = revoked_from(delegation, known)
    if revoked is not None and revoked <= at:
        return Refused("NOT_AUTHORIZED", "This working key was revoked")
    try:
        records.check_period(delegation, at)
    except Refused as error:
        return Refused(error.code, "This working key is outside its period. Make a new one")
    return None


def authority(known: Known, identity: str, name: str, purpose: str | Collection[str], at: datetime) -> Delegation:
    """What the working key `name` may do for this purpose now. Refuses when it is nothing.

    With several purposes, only a delegation that has all of them counts.
    """
    needed = {purpose} if isinstance(purpose, str) else set(purpose)
    current, refusal = [], Refused("NOT_AUTHORIZED", "No working key here may sign for the purpose "
                                                     + " and ".join(sorted(needed)))
    for item in known.delegations:
        if (item["identity"], item["key"]["key_id"]) == (identity, name) and needed <= set(item["purposes"]):
            reason = standing(item, known, at)
            if reason is None:
                current.append(item)
            else:
                refusal = reason
    if not current:
        raise refusal
    return Delegation(identity, name, tuple(current))


def current_evidence(known: Known, identity: str, at: datetime, key_ids: Collection[str] | None = None) -> Evidence:
    """The evidence that this identity sends now (WIR-024, WIR-025).

    These are all its identity records, the delegations that count now, only those of
    `key_ids` when it is given, and every revocation of a delegation that has not expired,
    also one that has not begun yet.
    """
    state = known.state(identity)
    own = [item for item in known.delegations if item["identity"] == identity]
    ended = {item["delegation_id"] for item in own if parse_time(item["expires_at"]) <= at}
    return Evidence(
        (*state.records, *([] if state.ended_by is None else [state.ended_by])),
        tuple(item for item in own if (key_ids is None or item["key"]["key_id"] in key_ids)
              and standing(item, known, at) is None),
        tuple(item for item in known.revocations
              if item["identity"] == identity and not ended.issuperset(item["delegation_ids"])))


# What a record promises

class Promise(NamedTuple):
    """An amount that a signer promises or gives up."""

    amount: Record
    record_keeper: str | None
    """Who holds the money. None is a debt that nobody holds."""
    counts: bool = True
    """False when an earlier promise counted the amount. The limit for one operation still applies."""
    paid_by: "_Cover | None" = None
    """The payment from an allowance that pays for the purchase, when that is the earlier promise."""


def _critical(record: Mapping[str, Any]) -> list[str]:
    names = record.get("critical_extensions")
    return [name for name in names if isinstance(name, str)] if isinstance(names, list) else []


class _Beside:
    """The records that came beside the one to sign, by digest. Their signatures are not checked here."""

    def __init__(self, items: Iterable[Record]):
        self._items = [records.check(item, records.label(item)[0], _critical(item)) for item in items]

    def named(self, record: Mapping[str, Any], member: str, kind: str) -> Record:
        for item in self._items:
            if item["type"] == kind and digest(item) == record[member]:
                return item
        raise Refused("BINDING_MISMATCH", f"Give the signer the {kind} that {member} names beside this "
                                          f"{record['type']}. It has to know who keeps the money")

    def offline_payment(self) -> Record | None:
        """The payment from an allowance that came along, or None."""
        found = [item for item in self._items if item["type"] == "wwap.offline-payment"]
        require(len(found) <= 1, "BINDING_MISMATCH", "One payment takes the place of a charge, and not several")
        return found[0] if found else None


class _Cover(NamedTuple):
    """A payment from an allowance that takes the place of the charge for a purchase (TRD-026)."""

    allowance: str
    payment: str
    most: int
    """What the purchase can take from the ceiling: its price or the payment, and never both."""


def _cover(acceptance: Record, quote: Record, around: _Beside) -> _Cover | None:
    """What pays for this purchase instead of a charge, or None when nothing came with it that does."""
    payment = around.offline_payment()
    if payment is None:
        return None
    allowance = around.named(payment, "allowance_digest", "wwap.allowance")
    trade.check_offline_payment(allowance, payment)
    require(trade.order_of_quote(quote) is None
            and allowance["issuer"] == quote["record_keeper"]
            and allowance["payee"] == quote["issuer"]
            and trade.takes_place_of_charge(allowance, payment, [digest(acceptance)],
                                            caller=acceptance["caller"], provider=quote["issuer"]),
            "BINDING_MISMATCH", "The offline payment is not for this purchase at its record keeper")
    require(records.asset_of(payment["amount"]) == records.asset_of(quote["price"]), "ASSET_MISMATCH",
            "The offline payment is in another asset than the price")
    paid = int(payment["amount"]["amount"])
    require(paid == int(quote["price"]["amount"]), "BINDING_MISMATCH",
            "The offline payment does not equal the price")
    require(paid <= int(acceptance["max_total"]["amount"]), "LIMIT_TOO_LOW", "The offline payment is above max_total")
    return _Cover(digest(allowance), digest(payment), paid)


def promises(record: Mapping[str, Any], signer: str, beside: Iterable[Record] = ()) -> list[Promise]:
    """Every amount that `signer` promises, gives up or pays out with this record (WIR-022).

    It is for records of the purpose `spend`, and for an event, with which the caller of an
    order can pay out its money (TRD-014). Each amount is checked against the limits of the
    working key at its record keeper. A type that is not known here is refused.
    """
    return _promises(record, signer, _Beside(beside))


def _promises(record: Mapping[str, Any], signer: str, around: _Beside) -> list[Promise]:
    kind = record["type"]
    if kind in _WITHOUT_AMOUNT or (kind == "wwap.event" and record["result"] != "met"):
        return []
    if kind == "wwap.acceptance":
        quote = around.named(record, "quote_digest", "wwap.quote")
        cover = _cover(record, quote, around)
        return [Promise(record["max_total"], quote["record_keeper"], cover is None, cover)]
    if kind == "wwap.obligation":
        return [Promise(money, None) for money in trade.promised(record, signer)]
    if kind == "wwap.pledge":
        keeper = around.named(record, "hold_digest", "wwap.hold")["issuer"]
        return [Promise(money, keeper) for money in trade.promised(record, signer)]
    if kind in ("wwap.payment", "wwap.allowance"):
        keeper = record["record_keeper" if kind == "wwap.payment" else "issuer"]
        return [Promise(money, keeper) for money in trade.promised(record, signer)]
    if kind in ("wwap.event", "wwap.settlement"):
        order = around.named(record, "order_digest", "wwap.order")
        require(any(part["slice_id"] == record["slice_id"] for part in order["slices"]), "BINDING_MISMATCH",
                "The order has no slice with this name")
        keeper, released = order["record_keeper"], trade.paid_out(record, order)
        if released is not None:  # The acceptance of the order has counted it.
            return [Promise(released, keeper, counts=False)]
        given = trade.promised(record, signer, order) if kind == "wwap.settlement" else []
        return [Promise(money, keeper) for money in given]
    if kind == "wwap.trial":
        # The cover is a hold at the record keeper of the work order. What the worker can owe is a plain debt.
        keeper = around.named(record, "order_digest", "wwap.order")["record_keeper"]
        parts = (("underwriter", "max_loss", keeper), ("worker", "worker_owes_on_fail", None))
        return [Promise(record[amount], place) for member, amount, place in parts if record[member] == signer]
    if kind == "wwap.clearing-consent":
        given = trade.set_off_amounts(around.named(record, "proposal_digest", "wwap.clearing-proposal"), signer)
        return [Promise(records.money(*asset, amount), None) for asset, amount in sorted(given.items())]
    raise Refused("UNSUPPORTED_RECORD", f"This signer does not know what a {kind} promises, so it signs none")


def _check_beside(record: Record, around: _Beside, at: datetime, delegation: Delegation | None = None) -> None:
    """The record agrees with the one that it answers. A mistake here would be found when money depends on it."""
    if record["type"] == "wwap.acceptance":
        exchange.check_acceptance(around.named(record, "quote_digest", "wwap.quote"), record, at, delegation)
    elif record["type"] == "wwap.trial":
        trade.check_trial(record, around.named(record, "order_digest", "wwap.order"), at)


# Signers that hold keys

def _own_names(known: Known, identity: str) -> set[str]:
    """Every key that ever belonged to this identity."""
    state = known.state(identity)
    return {key["key_id"] for record in state.records for key in record["keys"]} | \
        {item["key"]["key_id"] for item in known.delegations if item["identity"] == identity}


def _purposes_for(record: Mapping[str, Any], identity: str) -> set[str | None]:
    """The purposes that the registry gives this signer. It is empty when a record of several does not name it."""
    several = _PURPOSES.get(record["type"])
    if several is None:
        return {data.registry("record-types")[record["type"]]["purpose"]}
    return {purpose for member, purpose in several.items() if record.get(member) == identity}


def _prepared(record: Mapping[str, Any], purpose: str | None, identity: str, known: Known,
              pairs: Sequence[KeyPair]) -> Record:
    """Check a record before it is signed, and take out signatures that must not stay.

    A record of one signer loses all earlier ones: after a change of keys an old signature
    would spoil the record. A record of several keeps those of the others.
    """
    kind, _ = records.label(record)
    entry = data.registry("record-types").get(kind)
    require(entry is not None and entry["signer"] is not None, "UNSUPPORTED_RECORD",
            f"This record type is not implemented: {kind[:80]}")
    needed = _purposes_for(record, identity)
    require(not needed or purpose in needed, "NOT_AUTHORIZED",
            f"A {kind} needs the purpose {' or '.join(name or 'None, and the identity keys' for name in needed)}. "
            f"You asked for {purpose}")
    signers, own = entry["signer"].split(" and "), sorted(_own_names(known, identity))
    earlier = record.get("signatures", []) if len(signers) > 1 else []
    require(isinstance(earlier, list), "MALFORMED", "signatures is not a list")
    kept = [item for item in earlier if not (isinstance(item, dict) and item.get("key_id") in own)]
    blank = [{"suite": pair.suite, "key_id": key_id(pair.suite, pair.public),
              "value": b64(bytes(suites.SUITES[pair.suite].signature_bytes))} for pair in pairs]
    records.check({**record, "signatures": [*kept, *blank]}, kind, _critical(record))
    require(identity in [record.get(member) for member in signers], "BINDING_MISMATCH",
            f"The record does not name this identity as {' or '.join(signers)}")
    return {**record, "signatures": kept}


def _signed(prepared: Record, pairs: Sequence[KeyPair]) -> Record:
    """Sign, and check the result. A signature that a fault has spoiled can give the key away."""
    signed, message = attach(prepared, *pairs), signed_bytes(prepared)
    for pair, item in zip(pairs, signed["signatures"][-len(pairs):], strict=True):
        if not suites.verify(pair.suite, pair.public, message, unb64(item["value"])):
            raise KeysError("A new signature was wrong, so it was thrown away.",
                            "Check the memory of this computer and the installation of liboqs.")
    return signed


class _KeyHolder:
    """Holds secret keys in memory. They never appear in `repr`, in a copy or in a pickle."""

    def __init__(self, source: KeySource, pairs: Iterable[KeyPair], clock: Clock):
        self._source, self._clock = source, clock
        self._pairs = {key_id(pair.suite, pair.public): pair for pair in pairs}

    @property
    def identity(self) -> str:
        return self._source.identity

    @property
    def key_ids(self) -> list[str]:
        """The names of the keys that this signer holds."""
        return sorted(self._pairs)

    def close(self) -> None:
        """Let go of the keys. Python cannot erase them from memory for certain."""
        self._pairs = {}

    def __enter__(self: _Self) -> _Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} with {', '.join(self.key_ids) or 'no key'}>"

    def __reduce__(self) -> Any:
        raise TypeError("A signer holds secret keys and cannot be copied. Use a RemoteSigner in the other process")

    def _open(self) -> tuple[Known, datetime]:
        if not self._pairs:
            raise KeysError("This signer is closed.", "Unlock the keys again.")
        known = self._source.known()
        known.state(self.identity).require_usable()
        return known, self._clock.now()


class IdentitySigner(_KeyHolder):
    """Signs with the identity keys. Make it with `KeyFolder.identity_signer` and close it soon.

    It can sign every record, without a limit, so use a working key for daily work. An owner
    who has lost a computer can ask for what is still open with it (WIR-055). A working key
    with the purpose `recover` can do that too.
    """

    def evidence(self) -> Evidence:
        return current_evidence(self._source.known(), self.identity, self._clock.now())

    def sign(self, record: Mapping[str, Any], purpose: str | None, beside: Sequence[Record] = ()) -> Record:
        known, at = self._open()
        if not self._pairs.keys() <= set(known.state(self.identity).key_ids):
            raise KeysError("The identity keys were changed since this signer was made.", "Unlock the new ones.")
        if records.label(record)[0] in EVIDENCE_TYPES:
            raise Refused("NOT_AUTHORIZED", "A KeyFolder makes the records about keys itself")
        pairs = list(self._pairs.values())
        prepared = _prepared(record, purpose, self.identity, known, pairs)
        _check_beside(prepared, _Beside(beside), at)
        return _signed(prepared, pairs)


class WorkingKeySigner(_KeyHolder):
    """Signs with working keys, within what their delegations allow. Make it with `KeyFolder.signer`.

    It checks the purpose, the period, revocations and the limit for one operation. The
    total of a key is counted by the wallet, which knows every purchase. A signer that
    cannot trust the process of the wallet counts for itself: give it a `SpendingCount`.
    """

    def __init__(self, source: KeySource, pairs: Iterable[KeyPair], clock: Clock,
                 count: "SpendingCount | None" = None):
        super().__init__(source, pairs, clock)
        self._count = count

    def evidence(self) -> Evidence:
        return current_evidence(self._source.known(), self.identity, self._clock.now(), self._pairs.keys())

    def sign(self, record: Mapping[str, Any], purpose: str | None, beside: Sequence[Record] = ()) -> Record:
        known, at = self._open()
        widest = max(self._pairs.values(), key=lambda pair: suites.SUITES[pair.suite].signature_bytes)
        if purpose is None:
            raise Refused("NOT_AUTHORIZED", "A working key cannot sign this. Use KeyFolder.identity_signer")
        prepared = _prepared(record, purpose, self.identity, known, [widest])
        # A record keeper that pays with its own money signs an allowance once for both, so it needs both purposes.
        needed, around = _purposes_for(record, self.identity), _Beside(beside)
        promised = _promises(prepared, self.identity, around) \
            if "spend" in needed or record["type"] == "wwap.event" else []
        if any(int(promise.amount["amount"]) for promise in promised):
            needed.add("spend")
        last_use = record["present_by"] if record["type"] == "wwap.allowance" else None
        delegation = self._choose(known, needed, promised, at, last_use)
        _check_beside(prepared, around, at, delegation)
        if self._count is not None:
            self._count.reserve(prepared, promised, delegation)
        return _signed(prepared, [self._pairs[delegation.key_id]])

    def _choose(self, known: Known, purposes: Collection[str], promised: Sequence[Promise], at: datetime,
                last_use: str | None) -> Delegation:
        """The key for this record. When several may sign it, the one that lasts longest.

        `last_use` is when a payee that was cut off can still have to check an allowance (TRD-024).
        """
        fitting, refusal = [], None
        listed = {item["key"]["key_id"] for item in known.delegations if set(purposes) <= set(item["purposes"])}
        for name in sorted(listed & self._pairs.keys()) or self.key_ids:
            try:
                found = authority(known, self.identity, name, purposes, at)
                for promise in promised:
                    found.check_amount(promise.amount, promise.record_keeper)
                end = min(ends_at(item, known) for item in found.records)
                require(last_use is None or end >= parse_time(last_use), "NOT_AUTHORIZED",
                        "This working key ends before present_by of the allowance. Make a new one first")
                fitting.append((end, name, found))
            except Refused as error:
                refusal = refusal or error
        if not fitting:
            raise refusal
        return max(fitting, key=lambda one: one[:2])[2]

    def settle(self, quote: Record, acceptance: Record, replies: Sequence[Record], evidence: Evidence) -> None:
        """Tell the signer what became of an acceptance, so that a counted amount is free again.

        Pass the receipts and operations of the record keeper with their evidence. Without a
        `SpendingCount` there is nothing to do.
        """
        if self._count is not None:
            self._count.settle(quote, acceptance, replies, evidence)

    def settle_promise(self, record: Record, reply: Record, evidence: Evidence, payment: Record | None = None) -> None:
        """Tell the signer what became of a payment or an allowance. See `SpendingCount.settle_promise`."""
        if self._count is not None:
            self._count.settle_promise(record, reply, evidence, payment)


_FROM_ALLOWANCE = "paid from "
_SETTLED_BY = {"wwap.payment": "wwap.payment-result", "wwap.allowance": "wwap.payment-presented"}


def _operation_kind(audience: str, operation_key: str, record_keeper: str) -> str:
    # A digest and an identifier have no space. Old rows keep kind wwap.acceptance.
    return f"operation {audience} {operation_key} {record_keeper}"


def _reply_settles(quote: Mapping[str, Any], replies: Sequence[Mapping[str, Any]]) -> bool:
    """Whether one of these records may change the sum, as `exchange.set_aside` decides (WIR-041)."""
    keeper, price = quote["record_keeper"], int(quote["price"]["amount"])
    for record in replies:
        kind, state = record.get("type"), record.get("state")
        if kind == "wwap.receipt":
            return True
        if kind == "wwap.operation" and (
                (state == "refused" and record.get("issuer") == keeper)
                or (price == 0 and state in exchange.FINAL_STATES)):
            return True
    return False


class SpendingCount:
    """What the working keys of one signer have promised in all, in a file of its own.

    It applies the total of WIR-022 to purchases, debts, pledges, trials, payments, allowances
    and consents together, and over all record keepers. An amount counts before its
    signature exists. Only a record of the record keeper makes an amount free again: of an
    acceptance, a payment or an allowance. Other promises stay counted for as long as the key
    is in use.

    A purchase that an allowance pays for counts towards the total of the key that signs its
    acceptance, because the acceptance alone lets the provider charge (WIR-022). When the same key
    signed the allowance, it counts once, with the ceiling (TRD-026). The signer cannot see whether
    the provider ever gets that payment. An agent that hides it can then spend the ceiling twice:
    once offline and once by the charge. The record keeper refuses what is above the total of the
    key there, so name it in the limits of the key.

    Several acceptances of one provider, one operation key and one record keeper count once,
    as the largest max_total. A record that settles any of them settles that sum (WIR-041).
    """

    def __init__(self, store: Store, identity: str):
        self.store = store
        self._purse = Purse(store, identity)

    @classmethod
    def open(cls, folder: str | os.PathLike[str], identity: str, clock: Clock, *,
             flush_disk: bool = True) -> "SpendingCount":
        """Open the count in this folder, or begin a new one at zero."""
        try:
            store = Store.open(folder, clock=clock, flush_disk=flush_disk)
        except StoreMissing:
            store = Store.create(folder, clock=clock, flush_disk=flush_disk)
        return cls(store, identity)

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> "SpendingCount":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def reserve(self, record: Mapping[str, Any], promised: Sequence[Promise], delegation: Delegation) -> None:
        """Count what a record promises, or refuse. The same record again counts once."""
        with self.store.within():
            for number, promise in enumerate(promised):
                name, amount = f"{digest(record)}/{number}", Money.from_record(promise.amount)
                if not amount or not (promise.counts or promise.paid_by):
                    continue
                self._require_complete(delegation)
                if self._counted(name) is not None:
                    continue
                if promise.paid_by is not None:
                    self._take_from_ceiling(name, promise.paid_by, promise.record_keeper, delegation)
                elif record["type"] == "wwap.acceptance" and isinstance(promise.record_keeper, str):
                    self._reserve_operation(record, name, amount, promise.record_keeper, delegation)
                else:
                    self._purse.set_aside(name, amount, kind=record["type"], record_keeper=promise.record_keeper,
                                          delegation=delegation, approved=amount, from_balance=False)

    def _reserve_operation(self, record: Mapping[str, Any], name: str, amount: Money, record_keeper: str,
                           delegation: Delegation) -> None:
        """Keep one sum for this operation. A later acceptance can raise it, until the operation is settled."""
        kind = _operation_kind(record["audience"], record["operation_key"], record_keeper)
        rows = self._rows_of_kind(kind)
        if not rows:
            self._purse.set_aside(name, amount, kind=kind, record_keeper=record_keeper, delegation=delegation,
                                  approved=amount, from_balance=False)
            return
        require(len(rows) == 1, "OPERATION_KEY_CONFLICT", "This operation is counted more than once")
        row = rows[0]
        require(row["working_key"] == delegation.key_id, "OPERATION_KEY_CONFLICT",
                "Another working key already counted this operation")
        require((row["asset_id"], int(row["exponent"])) == amount.asset, "ASSET_MISMATCH",
                "This operation was counted in another asset")
        # A record that settles one acceptance settles them all, so nothing would count another one.
        require(not int(row["spent"]) and int(row["held"]) == int(row["set_aside"]), "OPERATION_KEY_CONFLICT",
                "This operation has its result. A new purchase needs a new operation key")
        more = amount.amount - int(row["set_aside"])
        if more <= 0:
            return
        self._purse.require_key_limit(delegation, _units_like(amount, more), record_keeper)
        with self.store.within() as tx:
            self._purse._put(tx, row["name"], int(row["held"]) + more, int(row["spent"]), set_aside=amount.amount)

    def _grouped(self, acceptance: Mapping[str, Any], quote: Mapping[str, Any]) -> str | None:
        """The row shared by this operation, or none when this acceptance was counted on its own."""
        keeper = quote.get("record_keeper")
        if acceptance.get("type") != "wwap.acceptance" or not isinstance(keeper, str):
            return None
        rows = self._rows_of_kind(_operation_kind(acceptance["audience"], acceptance["operation_key"], keeper))
        require(len(rows) <= 1, "OPERATION_KEY_CONFLICT", "This operation is counted more than once")
        return rows[0]["name"] if rows else None

    def _rows_of_kind(self, kind: str) -> list[Any]:
        return self.store.rows("SELECT * FROM commitments WHERE party = ? AND kind = ?", (self._purse.party, kind))

    def _counted(self, name: str) -> Commitment | None:
        try:
            return self._purse.commitment(name)
        except StoreError:
            return None

    def _take_from_ceiling(self, name: str, cover: _Cover, record_keeper: str | None, delegation: Delegation) -> None:
        """Note which payment pays for a purchase, so that no payment and no part of a ceiling does it twice."""
        ceiling = self._counted(f"{cover.allowance}/0")
        require(ceiling is not None and bool(ceiling.held), "BINDING_MISMATCH",
                "This signer has not counted the ceiling of that allowance, or it is settled already")
        covered = self._paid_from(cover.allowance)
        require(cover.payment not in covered, "BINDING_MISMATCH",
                "This offline payment pays for another purchase already")
        require(sum(one.set_aside.amount for one in covered.values()) + cover.most <= ceiling.held.amount,
                "NOT_AUTHORIZED", "The purchases paid from this allowance would be above its ceiling")
        amount = _units_like(ceiling.held, cover.most)
        same_key = self.store.row("SELECT 1 FROM commitments WHERE party = ? AND name = ? AND working_key = ?",
                                  (self._purse.party, ceiling.name, delegation.key_id))
        # Without a working key it adds nothing to a total: the ceiling is there already.
        self._purse.set_aside(name, amount, kind=f"{_FROM_ALLOWANCE}{cover.allowance} {cover.payment}",
                              record_keeper=record_keeper, approved=amount, from_balance=False,
                              delegation=None if same_key else delegation)

    def _paid_from(self, allowance: str, *, with_ceiling: bool = False) -> dict[str, Commitment]:
        """The purchases that this allowance pays for, by the digest of the payment.

        `with_ceiling` leaves out those that count for a key of their own.
        """
        source = f"{_FROM_ALLOWANCE}{allowance} "
        return {row["kind"][len(source):]: self._purse.commitment(row["name"]) for row in self.store.rows(
            "SELECT name, kind FROM commitments WHERE party = ? AND substr(kind, 1, ?) = ? "
            "AND (working_key = '' OR ?)", (self._purse.party, len(source), source, not with_ceiling))}

    def _require_complete(self, delegation: Delegation) -> None:
        """After a loss of records, a key counts only if it is younger than the loss."""
        lost_at = self.store.last_loss
        if lost_at is not None and any(parse_time(item["not_before"]) <= lost_at for item in delegation.records):
            raise KeysError("This signer has lost a part of its count and cannot tell how much of the limit is left.",
                            "Revoke this working key and make a new one. The count of a new key begins at zero.")

    def settle(self, quote: Record, acceptance: Record, replies: Sequence[Record], evidence: Evidence) -> None:
        """Apply the signed records of the record keeper to a counted acceptance (WIR-041)."""
        checked = [self.store.evidence.verify(reply, records.label(reply)[0], evidence=evidence).record
                   for reply in replies]
        require(acceptance["quote_digest"] == digest(quote), "BINDING_MISMATCH", "The acceptance names another quote")
        result = exchange.set_aside(quote, acceptance, checked)
        if result.errors:
            raise Refused(result.errors[0], "A record does not fit this acceptance")
        name = f"{digest(acceptance)}/0"
        grouped = self._grouped(acceptance, quote)
        own = self._counted(name)
        # An empty reply restates this acceptance. Writing that onto the shared row would free
        # the part of a larger max_total that no receipt and no refusal released.
        if not _reply_settles(quote, checked):
            if own is not None or grouped is not None:
                return
        elif grouped is not None and (own is None or own.name == grouped):
            name = grouped
        self._set(name, result.held, result.spent)

    def settle_promise(self, record: Record, reply: Record, evidence: Evidence, payment: Record | None = None) -> None:
        """Apply what the record keeper signed about a counted payment or allowance.

        For a `wwap.payment` that is its result. `refused` is final and makes the amount free
        (TRD-042). For a `wwap.allowance` it is the `wwap.payment-presented` record of one
        `payment` under it. As soon as it states a `total`, the rest of the ceiling is free
        (TRD-026).
        """
        kind, _ = records.label(record)
        require(kind in _SETTLED_BY, "UNSUPPORTED_RECORD", f"Nothing settles a {kind[:80]} here")
        records.check(record, kind, _critical(record))
        about, keeper = record, record["record_keeper" if kind == "wwap.payment" else "issuer"]
        if kind == "wwap.allowance":
            require(payment is not None, "BINDING_MISMATCH", "Give the signer the offline payment of this reply")
            about = records.check(payment, "wwap.offline-payment", _critical(payment))
            require(payment["allowance_digest"] == digest(record), "BINDING_MISMATCH",
                    "The payment is under another allowance")
        found = self.store.evidence.verify(reply, _SETTLED_BY[kind], evidence=evidence).record
        require((found["issuer"], found["payment_digest"]) == (keeper, digest(about)), "BINDING_MISMATCH",
                "The reply is about another payment, or not by the record keeper")
        with self.store.within() as tx:
            if kind == "wwap.payment":
                name = f"{digest(record)}/0"
                counted = self._purse.commitment(name)
                booked = found["result"] == "booked"
                if counted.held:
                    self._set(name, 0, int(record["amount"]["amount"]) if booked else 0)
                elif booked and not counted.spent:
                    self._purse._put(tx, name, 0, int(record["amount"]["amount"]))
            elif found["total"] is not None:
                self._settle_ceiling(tx, record, payment, found)

    def _settle_ceiling(self, tx: Any, allowance: Record, payment: Record, presented: Record) -> None:
        """Free what no payment took. A purchase whose payment never arrived can be charged instead, so it stays.

        One that another key accepted counts for that key in any case, and never for the key of the allowance.
        """
        name = digest(allowance)
        arrived = self._paid_from(name, with_ceiling=True).get(presented["payment_digest"])
        # `total` counts every payment that came in time, also one that was charged nothing (`charge/1`).
        in_time = presented["paid"] != "0" or (
            parse_time(presented["presented_at"]) < parse_time(presented["present_by"])
            and int(presented["total"]) >= int(payment["amount"]["amount"]))
        if arrived is not None and in_time:
            self._set(arrived.name, 0, 0)
        # The record keeper can contradict itself. The largest total that it ever signed counts.
        total = max(int(presented["total"]), int(self.store.setting(f"ceiling-total:{name}", "0")))
        self.store.set_setting(f"ceiling-total:{name}", str(total))
        beside = sum((one.held + one.spent).amount for one in self._paid_from(name, with_ceiling=True).values())
        self._purse._put(tx, f"{name}/0", 0, min(int(allowance["ceiling"]["amount"]), total + beside))

    def _set(self, name: str, held: int, spent: int) -> None:
        """Lower what is counted. An older reply can arrive after a newer one, and what is free stays free."""
        with self.store.within():
            counted = self._purse.commitment(name)
            if held + spent <= (counted.held + counted.spent).amount:
                self._purse.settle(name, held=_units_like(counted.held, held), spent=_units_like(counted.held, spent))


def _units_like(money: Money, amount: int) -> Money:
    return Money.units(amount, money.asset_id, exponent=money.exponent)


# A signer in a process of its own

_LENGTH = struct.Struct("!I")
_READ_SECONDS = 10
_log = logging.getLogger("wwaa.signing")


def _need_unix() -> None:
    if not hasattr(socket, "AF_UNIX"):
        raise KeysError("This system has no local sockets with a user name.",
                        "Use KeyFolder.signer in the process of the agent.")


def _peer(connection: socket.socket) -> int:
    """The user at the other end. The system answers this, and not the other process."""
    if hasattr(socket, "SO_PEERCRED"):
        return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    # macOS and BSD: `struct xucred` begins with a version and the user. 0 and 1 are SOL_LOCAL and LOCAL_PEERCRED.
    return struct.unpack("=II", connection.getsockopt(0, 1, 76)[:8])[1]


def _receive(connection: socket.socket) -> dict[str, Any]:
    (size,) = _LENGTH.unpack(_read(connection, _LENGTH.size))
    if size > encoding.MAX_MESSAGE_BYTES:
        raise Refused("TOO_LARGE", f"The limit is {encoding.MAX_MESSAGE_BYTES} bytes")
    return encoding.parse(_read(connection, size), max_depth=encoding.MAX_MESSAGE_DEPTH)


def _read(connection: socket.socket, size: int) -> bytes:
    found = bytearray()
    while len(found) < size:
        part = connection.recv(min(65536, size - len(found)))
        if not part:
            raise EOFError("The connection ended early")
        found += part
    return bytes(found)


def _send(connection: socket.socket, message: Mapping[str, Any]) -> None:
    raw = encoding.canonical(message)
    connection.sendall(_LENGTH.pack(len(raw)) + raw)


class SigningServer:
    """Lets other processes ask a `WorkingKeySigner` through a local socket.

    Only this user and `users` (numbers) are answered. It works on one request at a time.
    `run` returns after `stop`.
    """

    def __init__(self, signer: WorkingKeySigner, path: str | os.PathLike[str], *, users: Collection[int] = ()):
        _need_unix()
        self.path = Path(path).absolute()
        self._signer, self._users = signer, {os.geteuid(), *users}
        self._stopped = threading.Event()
        self._listener = self._listen(open_to_others=bool(set(users) - {os.geteuid()}))

    def _listen(self, open_to_others: bool) -> socket.socket:
        self._clear_place()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(os.fspath(self.path))
            # Who may ask is decided for each connection. The mode only keeps strangers away earlier.
            os.chmod(self.path, 0o666 if open_to_others else 0o600)
            listener.listen(16)
        except OSError as error:
            listener.close()
            raise KeysError(f"The signer cannot listen at {self.path}: {error}.",
                            "Choose a short path in an existing folder.") from None
        return listener

    def _clear_place(self) -> None:
        """Remove the socket of a signer that has ended, and nothing else."""
        try:
            found = self.path.lstat()
        except FileNotFoundError:
            return
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            if not stat.S_ISSOCK(found.st_mode) or probe.connect_ex(os.fspath(self.path)) == 0:
                raise KeysError(f"There is something else or a running signer at {self.path}.",
                                "Stop that signer, or choose another path.")
        self.path.unlink()

    def run(self) -> None:
        try:
            while not self._stopped.is_set():
                try:
                    connection, _ = self._listener.accept()
                except ConnectionAbortedError:
                    continue
                with connection, contextlib.suppress(OSError, EOFError):
                    connection.settimeout(_READ_SECONDS)
                    if _peer(connection) in self._users and not self._stopped.is_set():
                        self._serve(connection)
        finally:
            self._listener.close()
            self.path.unlink(missing_ok=True)

    def stop(self) -> None:
        """End `run`, from any thread."""
        self._stopped.set()
        with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wake:
            wake.connect(os.fspath(self.path))

    def _serve(self, connection: socket.socket) -> None:
        try:
            request = _receive(connection)
        except Refused as error:
            answer = {"refused": error.problem()}
        else:
            answer = self._answer(request)
        _send(connection, answer)

    def _answer(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            return self._work_on(request)
        except Refused as error:
            return {"refused": error.problem()}
        except (KeysError, StoreError) as error:
            return {"stopped": [error.what_happened, error.what_to_do]}
        except Exception as error:
            # No detail: a message about unexpected input could carry a part of it.
            _log.error("A request failed with %s", type(error).__name__)
            return {"stopped": ["The signer could not work on this request.", "Read its log and compare the versions."]}

    def _work_on(self, request: dict[str, Any]) -> dict[str, Any]:
        match request:
            case {"do": "evidence"}:
                return {"identity": self._signer.identity, "evidence": self._signer.evidence().body()}
            case {"do": "sign", "record": dict(record), "purpose": str() | None as purpose, "beside": list(beside)}:
                return {"record": self._signer.sign(record, purpose, beside)}
            case {"do": "settle", "quote": dict(quote), "acceptance": dict(acceptance), "replies": list(replies),
                  "evidence": evidence}:
                records.check(quote, "wwap.quote", _critical(quote))
                records.check(acceptance, "wwap.acceptance", _critical(acceptance))
                self._signer.settle(quote, acceptance, replies, Evidence.from_body(evidence))
                return {"settled": True}
            case {"do": "settle-promise", "record": dict(record), "reply": dict(reply), "evidence": evidence,
                  "payment": dict() | None as payment}:
                self._signer.settle_promise(record, reply, Evidence.from_body(evidence), payment)
                return {"settled": True}
        raise Refused("MALFORMED", "The signer does not know this request")


class RemoteSigner:
    """Asks a signer in another process. This side never holds a key.

    `identity` is the name that you expect. Without it, the first answer counts.
    """

    def __init__(self, path: str | os.PathLike[str], *, identity: str | None = None, timeout: float = 120):
        _need_unix()
        self._path, self._timeout = Path(path).absolute(), timeout
        self._identity = identity or self._ask({"do": "evidence"}, "identity")

    @property
    def identity(self) -> str:
        return self._identity

    def __repr__(self) -> str:
        return f"<RemoteSigner at {self._path}>"

    def evidence(self) -> Evidence:
        answer = self._ask({"do": "evidence"})
        if answer.get("identity") != self._identity:
            raise KeysError(f"The signer at {self._path} belongs to another identity.", "Check the path.")
        return Evidence.from_body(answer.get("evidence"))

    def sign(self, record: Mapping[str, Any], purpose: str | None, beside: Sequence[Record] = ()) -> Record:
        signed = self._ask({"do": "sign", "record": dict(record), "purpose": purpose, "beside": list(beside)}, "record")
        if not isinstance(signed, dict) or not signed.get("signatures") or digest(signed) != digest(record):
            raise KeysError("The signer returned another record than the one it was given.", "Do not use this signer.")
        return signed

    def settle(self, quote: Record, acceptance: Record, replies: Sequence[Record], evidence: Evidence) -> None:
        """Tell the signer what became of an acceptance. See `WorkingKeySigner.settle`."""
        self._ask({"do": "settle", "quote": quote, "acceptance": acceptance, "replies": list(replies),
                   "evidence": evidence.body()}, "settled")

    def settle_promise(self, record: Record, reply: Record, evidence: Evidence, payment: Record | None = None) -> None:
        """Tell the signer what became of a payment or an allowance. See `SpendingCount.settle_promise`."""
        self._ask({"do": "settle-promise", "record": record, "reply": reply, "evidence": evidence.body(),
                   "payment": payment}, "settled")

    def _ask(self, request: Mapping[str, Any], member: str | None = None) -> Any:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self._timeout)
                connection.connect(os.fspath(self._path))
                _send(connection, request)
                answer = _receive(connection)
        except (OSError, EOFError):
            raise SignerUnreachable(f"The signer at {self._path} does not answer.",
                                    "Check that it runs and that this user may ask it. Then try again.") from None
        if "refused" in answer:
            raise Refused.from_problem(answer["refused"])
        if "stopped" in answer:
            raise KeysError(*answer["stopped"])
        if member is not None and member not in answer:
            raise KeysError("The answer of the signer cannot be read.", "Compare the versions of both sides.")
        return answer if member is None else answer[member]


# The command

def _user_number(name: str) -> int:
    import pwd
    try:
        return int(name) if name.isdecimal() else pwd.getpwnam(name).pw_uid
    except KeyError:
        raise KeysError(f"This computer has no user {name}.", "Check the name.") from None


def _harden() -> None:
    """Keep the keys out of core files and, on Linux, away from debuggers of the same user."""
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE


def _ask_passphrase() -> str:
    if sys.stdin.isatty():
        return getpass.getpass("Passphrase of the working key: ")
    return sys.stdin.readline().rstrip("\r\n")


def main(arguments: Sequence[str] | None = None, *, clock: Clock | None = None) -> int:
    """`python -m wwaa.signing FOLDER`: run a signer until it is stopped."""
    parser = argparse.ArgumentParser(
        prog="python -m wwaa.signing", description="Hold the working keys of an identity in a process of their own.",
        epilog="The passphrase is asked for, or read as one line from standard input. The folder needs identity.json "
               "and the working keys only. Leave the identity keys somewhere else.")
    parser.add_argument("folder", type=Path, help="the folder with the keys")
    parser.add_argument("--socket", type=Path, help="where the agent asks. Default: signer.sock in that folder")
    parser.add_argument("--user", action="append", default=[], help="another user of this computer who may ask")
    options = parser.parse_args(arguments)
    if options.user and options.socket is None:
        parser.error("--user needs --socket with a path that the other user can open")
    from .keys import KeyFolder
    try:
        _need_unix()
        _harden()
        keys = KeyFolder.open(options.folder, clock=clock or SystemClock())
        users = [_user_number(name) for name in options.user]
        with SpendingCount.open(keys.folder / "count", keys.identity, keys.clock) as count, \
                keys.signer(_ask_passphrase, count=count) as signer:
            server = SigningServer(signer, options.socket or keys.folder / "signer.sock", users=users)
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            print(f"Signing for {signer.identity}\nwith {', '.join(signer.key_ids)}\nat {server.path}", flush=True)
            server.run()
    except KeyboardInterrupt:
        pass
    except (KeysError, StoreError, Refused, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    # Run the module that `wwaa.keys` imports, so that every class exists once.
    from wwaa.signing import main as _main
    sys.exit(_main())
