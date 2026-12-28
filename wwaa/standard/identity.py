"""Identities, key changes and working keys (WWAP Core, section 5), and who signed what (WIR-016).

The usual way for a received message:

    known = gather(evidence, held)                      # verifies everything that was sent
    delegation = check_statement(record, "wwap.quote", known, now)

`held` is what the receiver verified and stored before. Store the result again: a later
check must never use less than an earlier one (WIR-021). `check_statement` returns the
working-key authority that applied, or None when enough identity keys signed.

Nothing here reads a clock. `at` is always the time of the receiver, never a time that
the message states about itself.
"""
import hashlib
import threading
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence

from . import data, records, suites
from .data import schema
from .data.schema import key_id
from .encoding import DIGEST_ALGORITHM, b64, digest, format_time, parse_time, signed_bytes, supports_digest, unb64
from .errors import Contradiction, Refused
from .records import CLOCK_DIFFERENCE, Record, asset_of, check_period, check_start, require

__all__ = ["Delegation", "Evidence", "IdentityState", "Known", "Limit", "Memory", "Verdict", "attach", "check_signatures",
           "check_signer", "check_signers", "check_statement", "follow", "gather", "key_id", "key_object",
           "key_set_digest", "remembered", "skipped_suites", "verdict"]

MAX_SIGNATURES = 16
# How many records one message may bring (WIR-047). A message with more would be above
# 4 MiB with the smallest signatures that are registered.
MAX_EVIDENCE = 1024
_KINDS = ("identity_records", "delegations", "revocations")

Key = Mapping[str, Any]


# Keys and signatures

def key_object(pair: suites.KeyPair) -> Record:
    """The public part of a key as records show it."""
    return {"key_id": key_id(pair.suite, pair.public), "suite": pair.suite, "public_key": b64(pair.public)}


def key_set_digest(keys: Iterable[Key], threshold: int, algorithm: str = DIGEST_ALGORITHM) -> str:
    """The commitment to a key set (WIR-018). The keys are put in order first."""
    ordered = sorted((dict(key) for key in keys), key=lambda key: key["key_id"])
    return digest({"type": "wwap.key-set", "version": 1, "keys": ordered, "threshold": threshold}, algorithm)


def attach(record: Record, *pairs: suites.KeyPair) -> Record:
    """A copy of the record with one more signature for each key pair."""
    message = signed_bytes(record)
    new = [{"suite": pair.suite, "key_id": key_id(pair.suite, pair.public),
            "value": b64(suites.sign(pair.suite, pair.secret, message))} for pair in pairs]
    every = [*record.get("signatures", ()), *new]
    if not 1 <= len(every) <= MAX_SIGNATURES:
        raise ValueError(f"A record has 1 to {MAX_SIGNATURES} signatures")
    return {**record, "signatures": every}


class _GoodSignatures:
    """Remembers signatures that were good, by a digest of everything that was checked."""

    def __init__(self, size: int):
        self._size, self._seen, self._lock = size, OrderedDict[bytes, None](), threading.Lock()

    def check(self, suite: str, public: bytes, message: bytes, signature: bytes) -> bool:
        name = hashlib.sha3_256()
        for part in (suite.encode(), public, message, signature):
            name.update(len(part).to_bytes(8, "big") + part)
        with self._lock:
            if name.digest() in self._seen:
                self._seen.move_to_end(name.digest())
                return True
        good = suites.verify(suite, public, message, signature)
        if good:
            with self._lock:
                self._seen[name.digest()] = None
                while len(self._seen) > self._size:
                    self._seen.popitem(last=False)
        return good


_good_signatures = _GoodSignatures(4096)


def skipped_suites(record: Mapping[str, Any], accepted: Collection[str] | None = None) -> list[str]:
    """The suites of signatures that did not count. Show them to the owner's policy (WIR-016)."""
    return sorted({item["suite"] for item in record["signatures"] if not _counts(item["suite"], accepted)})


def _counts(suite: str, accepted: Collection[str] | None) -> bool:
    return suites.supports(suite) and (accepted is None or suite in accepted)


@dataclass(frozen=True)
class _Signed:
    good: frozenset[str]     # names of the keys with a good signature
    skipped: frozenset[str]  # names of the keys whose suite is not implemented or not accepted

    def reaches(self, keys: Mapping[str, Key], threshold: int) -> bool:
        return len(self.good & keys.keys()) >= threshold

    def could_reach(self, keys: Mapping[str, Key], threshold: int) -> bool:
        """Whether the skipped signatures by keys of this set would have been enough.

        A skipped signature by any other key proves nothing. If it counted, a thief with
        replaced keys could add one and make a history look out of reach.
        """
        return len((self.good | self.skipped) & keys.keys()) >= threshold

    def require(self, keys: Mapping[str, Key], threshold: int) -> None:
        if not self.reaches(keys, threshold):
            raise self.refusal(self.could_reach(keys, threshold))

    @staticmethod
    def refusal(skipped_ones_matter: bool) -> Refused:
        if skipped_ones_matter:
            return Refused("UNSUPPORTED_SUITE", "The signatures that would be enough use other suites")
        return Refused("SIGNATURE_INVALID", "There are too few good signatures")


def _signatures(record: Mapping[str, Any], keys: Mapping[str, Key], accepted: Collection[str] | None = None,
                trusted: bool = False) -> _Signed:
    """Check every signature that counts. One that is wrong spoils the whole record."""
    message = signed_bytes(record)
    good, skipped, checks = set(), set(), []
    for item in record["signatures"]:
        name, suite = item["key_id"], item["suite"]
        if not _counts(suite, accepted):
            if name not in keys or keys[name]["suite"] == suite:
                skipped.add(name)
            continue
        key = keys.get(name)
        require(key is not None and key["suite"] == suite, "SIGNATURE_INVALID",
                f"{name} is not a key of the signer")
        checks.append((name, suite, unb64(key["public_key"]), unb64(item["value"])))
    # The cheap conditions come first, for every signature.
    for name, suite, public, signature in checks:
        require(trusted or _good_signatures.check(suite, public, message, signature), "SIGNATURE_INVALID",
                f"The signature by {name} is wrong")
        good.add(name)
    return _Signed(frozenset(good), frozenset(skipped))


def _by_name(keys: Iterable[Key]) -> dict[str, Key]:
    return {key["key_id"]: key for key in keys}


def check_signatures(record: Mapping[str, Any], keys: Iterable[Key], threshold: int = 1,
                     accepted: Collection[str] | None = None) -> None:
    """Require good signatures by `threshold` different keys of `keys`, and none by another key."""
    named = _by_name(keys)
    _signatures(record, named, accepted).require(named, threshold)


# The key history of one identity

@dataclass(frozen=True)
class IdentityState:
    """What a verifier knows about one identity. Make it with `follow`, never by hand."""
    identity: str
    records: tuple[Record, ...] = field(repr=False)
    """Verified identity records, from sequence 0 to the newest."""
    ended_by: Record | None = field(default=None, repr=False)
    """A genuine key change that this verifier cannot check to the end (WIR-019)."""
    ended_code: str = "UNSUPPORTED_SUITE"
    """Which unsupported feature keeps `ended_by` from being checked completely."""
    fork: tuple[Record, Record] | None = field(default=None, repr=False)
    """Two valid records with one sequence (WIR-020). Only a person can repair this."""

    @property
    def current(self) -> Record:
        return self.records[-1]

    @property
    def sequence(self) -> int:
        return len(self.records) - 1

    @property
    def keys(self) -> list[Key]:
        return self.current["keys"]

    @property
    def key_ids(self) -> list[str]:
        return [key["key_id"] for key in self.keys]

    @property
    def threshold(self) -> int:
        return self.current["threshold"]

    def at_sequence(self, sequence: int) -> "IdentityState":
        """The state while the record with this sequence was the newest one.

        Only for a decision that was recorded then and is asked for again (WIR-033).
        """
        if not 0 <= sequence <= self.sequence:
            raise ValueError("This identity never had a record with that sequence")
        return IdentityState(self.identity, self.records[:sequence + 1])

    def require_usable(self) -> None:
        """Refuse every new statement of an identity that is forked or out of reach."""
        if self.fork is not None:
            raise Contradiction("IDENTITY_FORKED", "This identity has two different records with one sequence",
                                self.fork)
        require(self.ended_by is None, self.ended_code,
                "The keys of this identity were replaced by a record that is not implemented here")


def _name_of(record: Mapping[str, Any]) -> str:
    return digest(record) if record["sequence"] == "0" else record["identity"]


def _link(earlier: Sequence[Record], record: Record, name: str) -> str | None:
    """Check the link and commitment. Return the digest feature that cannot be checked, if any."""
    before = earlier[-1]
    require(record["sequence"] == str(len(earlier)), "BINDING_MISMATCH", "An identity record is missing")
    require(record["identity"] == name, "BINDING_MISMATCH", "The record belongs to another identity")
    previous = record["previous"]
    algorithm = previous.partition(":")[0]
    if supports_digest(algorithm):
        require(previous == digest(before, algorithm), "BINDING_MISMATCH",
                "The record does not follow the one before it")
    unsupported = None if supports_digest(algorithm) else "UNSUPPORTED_SUITE"
    if record["version"] == 1:
        require(parse_time(record["issued_at"]) >= parse_time(before["issued_at"]), "BINDING_MISMATCH",
                "The record is older than the one before it")
    rehash = record.get("extensions", {}).get("rehash/1")
    if rehash is not None and supports_digest(rehash["algorithm"]):
        require(rehash["digests"] == [digest(item, rehash["algorithm"]) for item in earlier], "BINDING_MISMATCH",
                "rehash/1 does not match the earlier records")
    promised = before["next"]
    require(promised is not None, "NOT_AUTHORIZED", "The record before it ended all key changes")
    if record["version"] == 1:
        algorithm = promised["keys_digest"].partition(":")[0]
        if supports_digest(algorithm):
            require(promised["threshold"] == record["threshold"]
                    and promised["keys_digest"] == key_set_digest(record["keys"], record["threshold"], algorithm),
                    "NOT_AUTHORIZED", "The new keys are not the ones that were promised")
        else:
            unsupported = "UNSUPPORTED_SUITE"
    return unsupported


def _first(record: Record, accepted: Collection[str] | None, trusted: bool) -> None:
    require(record["sequence"] == "0", "BINDING_MISMATCH", "The first identity record is missing")
    rehash = record.get("extensions", {}).get("rehash/1")
    if rehash is not None and supports_digest(rehash["algorithm"]):
        require(rehash["digests"] == [], "BINDING_MISMATCH", "The first identity record has no earlier records")
    named = _by_name(record["keys"])
    _signatures(record, named, accepted, trusted).require(named, record["threshold"])


def _next(earlier: Sequence[Record], record: Record, name: str, accepted: Collection[str] | None,
          trusted: bool, lacking: str | None = None) -> str | None:
    """Check a later record. A returned code says what keeps it from being checked completely."""
    unsupported = _link(earlier, record, name) or lacking
    before = earlier[-1]
    old = _by_name(before["keys"])
    new = _by_name(record["keys"]) if record["version"] == 1 else {}
    signed_record = record if new else {**record, "signatures": [
        item for item in record["signatures"] if item["key_id"] in old]}
    signed = _signatures(signed_record, {**old, **new}, accepted, trusted)
    try:
        if new:
            signed.require(new, record["threshold"])
        signed.require(old, before["threshold"])
    except Refused as error:
        if error.code != "UNSUPPORTED_SUITE":
            raise
        return error.code
    return unsupported or (None if new else "UNSUPPORTED_RECORD")


def _extend(received: Iterable[Record], confirmed: IdentityState | None, accepted: Collection[str] | None,
            verified_before: int = 0, recorded: set[str] | None = None) -> IdentityState:
    if confirmed is not None and confirmed.fork is not None:
        confirmed.require_usable()
    history = list(confirmed.records) if confirmed else []
    ended = confirmed.ended_by if confirmed else None
    ended_code = confirmed.ended_code if confirmed else "UNSUPPORTED_SUITE"
    name = confirmed.identity if confirmed else None
    last: Record | None = None
    for number, record in enumerate(received):
        trusted = number < verified_before
        counting = None if recorded is not None and digest(record) in recorded else accepted
        lacking = None
        try:
            records.check(record, "wwap.identity")
        except Refused as error:
            supported_link = history and record.get("type") == "wwap.identity" and error.code in (
                "UNSUPPORTED_RECORD", "UNSUPPORTED_CRITICAL", "UNSUPPORTED_SUITE")
            if not supported_link:
                raise
            lacking = error.code
        place = int(record["sequence"])
        if last is not None:
            before = int(last["sequence"])
            require(place > before or (place == before and digest(record) != digest(last)), "MALFORMED",
                    "The identity records are not in order of sequence")
        last = record
        if not history:
            _first(record, counting, trusted)
            history, name = [record], digest(record)
        elif place < len(history):
            if lacking is not None:
                raise Refused(lacking, "A known identity record cannot be checked")
            _repeated(history, record, name, counting, trusted)
        elif ended is not None and place > len(history):
            # It follows a record that cannot be checked here, so the identity stays out of reach.
            require(record["identity"] == name, "BINDING_MISMATCH", "The record belongs to another identity")
        else:
            unsupported = _next(history, record, name, counting, trusted, lacking)
            if unsupported is None:
                history.append(record)
                ended = None
            else:
                ended, ended_code = record, unsupported
    require(bool(history), "BINDING_MISMATCH", "There is no identity record")
    return IdentityState(name, tuple(history), ended, ended_code)


def _repeated(history: Sequence[Record], record: Record, name: str, accepted: Collection[str] | None,
              trusted: bool) -> None:
    """A record for a sequence that is known: the same one again, or a fork."""
    place = int(record["sequence"])
    if record == history[place]:
        return
    same = digest(record) == digest(history[place])
    if same:
        # Its digest was recorded before, so it stays valid after its suite was retired (WIR-051).
        accepted = None
    if place == 0:
        require(same, "BINDING_MISMATCH", "The record belongs to another identity")
        _first(record, accepted, trusted)
        return
    if _next(history[:place], record, name, accepted, trusted) is None and not same:
        raise Contradiction("IDENTITY_FORKED", "This identity has two different records with one sequence",
                            (history[place], record))


def _not_retired(chain: Sequence[Record], retired: Collection[str], recorded: set[str]) -> None:
    """Every record was noted in time, is covered by a noted rehash, or needs no retired algorithm."""
    for place, record in enumerate(chain):
        later = [item for item in chain[place + 1:] if digest(item) in recorded]
        only = lambda item: all(signature["suite"] in retired for signature in item["signatures"])
        texts = [digest(record) if place == 0 else record["previous"]]
        if place and chain[place - 1]["next"] is not None:
            texts.append(chain[place - 1]["next"]["keys_digest"])
        algorithms = {text.partition(":")[0] for text in texts if text is not None}
        rehashed = {item["extensions"]["rehash/1"]["algorithm"] for item in later
                    if "rehash/1" in item.get("extensions", {})}
        weak = (only(record) and all(only(item) for item in later)
                or algorithms & set(retired) and not rehashed - set(retired))
        require(not weak or digest(record) in recorded, "UNSUPPORTED_SUITE", "A retired algorithm is needed here")


def follow(received: Iterable[Record], confirmed: IdentityState | None = None,
           accepted: Collection[str] | None = None, *, retired: Collection[str] = (),
           recorded: Iterable[Record] = ()) -> IdentityState:
    """Check the identity records of one identity in order, and return its newest state.

    `confirmed` is the state that the verifier holds already. The result never goes back
    behind it, even when `received` ends earlier. `accepted` names the suites that still
    count for new records (WIR-051). `retired` names suites and digest algorithms that no
    longer count, and `recorded` records whose digests were noted before their retirement.

    A fork raises `Contradiction` with the code IDENTITY_FORKED. Its `records` are the two
    records. Keep both. A state with `ended_by` is a result and not an error, because it
    has to be stored: the earlier keys must not be used again.
    """
    if retired:
        current = {name for name in suites.SUITES if suites.supports(name)} - set(retired)
        accepted = current if accepted is None else set(accepted) - set(retired)
    noted = {digest(item) for item in [*(confirmed.records if confirmed else ()), *recorded]}
    state = _extend(received, confirmed, accepted, recorded=noted)
    _not_retired(state.records, retired, noted)
    return state


def remembered(stored: Iterable[Record], fork: tuple[Record, Record] | None = None) -> IdentityState:
    """The state for records that this verifier checked before and kept itself.

    Pass `state.records`, and `state.ended_by` after them when there is one. This checks every
    link, and the signatures of the last record only: a later version of this package can
    know the suite that ended the history. Never pass records from a message.
    """
    stored = list(stored)
    return replace(_extend(stored, None, None, len(stored) - 1), fork=fork)


# Working keys

@dataclass(frozen=True)
class Limit:
    """The amounts of one entry of `limits`, in the smallest unit of its asset."""
    per_operation: int
    total: int
    record_keeper: str | None
    """The record keeper that the entry names, or None when it counts over all of them."""


@dataclass(frozen=True)
class Delegation:
    """The authority of one working key: every current delegation that lists the purpose."""
    identity: str
    key_id: str
    records: tuple[Record, ...] = field(repr=False)

    def limit(self, asset_id: str, exponent: int, record_keeper: str | None) -> "Limit | None":
        """What this key may spend with this record keeper, or None when it is nothing.

        With several delegations for one key the lowest amounts apply (WIR-022).
        """
        entries = [entry for record in self.records
                   if (entry := _limit_entry(record, asset_id, exponent, record_keeper)) is not None]
        if not entries:
            return None
        return Limit(min(int(entry["max_per_operation"]) for entry in entries),
                     min(int(entry["max_total"]) for entry in entries),
                     None if any(entry["record_keeper"] is None for entry in entries) else record_keeper)

    def check_amount(self, amount: Mapping[str, Any], record_keeper: str | None) -> None:
        """Refuse an amount that this key may not promise in one record.

        `record_keeper` is None for a debt that nobody holds. Use `check_total` as well
        where the sum of earlier amounts is known.
        """
        if int(amount["amount"]) == 0:
            return
        limit = self.limit(*asset_of(amount), record_keeper)
        require(limit is not None, "NOT_AUTHORIZED", "The working key has no limit for this asset and record keeper")
        require(int(amount["amount"]) <= limit.per_operation, "NOT_AUTHORIZED",
                "The amount is above the limit of the working key for one operation")

    def check_total(self, amount: Mapping[str, Any], record_keeper: str | None, used: int) -> None:
        """Refuse an amount that would bring the total of this key above its limit.

        `used` is what all earlier operations of this key to which the same entry applied took
        and can still take: `charged` less `returned` plus `still_chargeable`.
        """
        if int(amount["amount"]) == 0:
            return
        limit = self.limit(*asset_of(amount), record_keeper)
        require(limit is not None and used + int(amount["amount"]) <= limit.total, "NOT_AUTHORIZED",
                "The total of the working key would be above its limit")


def _limit_entry(record: Mapping[str, Any], asset_id: str, exponent: int,
                 record_keeper: str | None) -> Mapping[str, Any] | None:
    entries = {entry["record_keeper"]: entry for entry in record["limits"]
               if asset_of(entry) == (asset_id, exponent)}
    return entries.get(record_keeper, entries.get(None))


def _by_identity_keys(record: Record, state: IdentityState, accepted: Collection[str] | None) -> None:
    """Check a delegation or a revocation with the keys of the identity record that it names."""
    place = int(record["identity_sequence"])
    require(place <= state.sequence, "BINDING_MISMATCH", "The identity record that this one names is missing")
    source = state.records[place]
    check_signatures(record, source["keys"], source["threshold"], accepted)


def _ended_by_key_change(delegation: Record, state: IdentityState) -> bool:
    name = digest(delegation)
    return any(name not in later.get("extensions", {}).get("keep-delegations/1", ())
               for later in state.records[int(delegation["identity_sequence"]) + 1:])


def _revoked(delegation: Record, revocations: Iterable[Record], at: datetime) -> bool:
    return any(delegation["delegation_id"] in item["delegation_ids"]
               and int(delegation["identity_sequence"]) <= int(item["identity_sequence"])
               and parse_time(item["effective_at"]) <= at for item in revocations)


def _authority(state: IdentityState, name: str, purpose: str, at: datetime, delegations: Iterable[Record],
               revocations: Iterable[Record]) -> Delegation:
    """What the working key `name` may sign now. Refuses when no delegation allows it."""
    current, refusal = [], Refused("NOT_AUTHORIZED", f"No delegation lets this key sign for the purpose {purpose}")
    for item in delegations:
        if _ended_by_key_change(item, state):
            continue
        try:
            check_period(item, at)
        except Refused as error:
            refusal = Refused(error.code, "The delegation of the working key is outside its period")
            continue
        if _revoked(item, revocations, at) or purpose not in item["purposes"]:
            continue
        current.append(item)
    if not current:
        raise refusal
    return Delegation(state.identity, name, tuple(current))


def _signer_of(record: Mapping[str, Any]) -> tuple[str, str | None]:
    """The member that names the signer, and the purpose that a working key needs."""
    kind, version = records.label(record)
    entry = data.registry("record-types").get(kind)
    require(entry is not None and entry["version"] == version, "UNSUPPORTED_RECORD",
            f"This record type or version is not implemented: {kind[:80]}/{version}")
    if kind in ("wwap.identity", "wwap.delegation", "wwap.revocation"):
        raise ValueError(f"{kind} is evidence. Check it with follow or gather")
    if entry["signer"] not in record:
        raise ValueError(f"The signer of {kind} is not one member of it. Use check_signers or check_signatures")
    return entry["signer"], entry["purpose"]


def check_signer(record: Mapping[str, Any], state: IdentityState, at: datetime,
                 delegations: Iterable[Record] = (), revocations: Iterable[Record] = (), *,
                 accepted: Collection[str] | None = None) -> Delegation | None:
    """Whether the identity of `state` made this statement, and whether its key may make it.

    Check the form first with `records.check`. Pass every delegation and revocation that is
    known, those of the message and those that are stored. They are verified here. Returns
    None when enough identity keys signed. Otherwise a working key signed, and the result
    has its limits.
    """
    member, purpose = _signer_of(record)
    require(record[member] == state.identity, "BINDING_MISMATCH", f"{member} is another identity")
    delegations = [records.check(item, "wwap.delegation") for item in delegations]
    revocations = [records.check(item, "wwap.revocation") for item in revocations]
    return _judge(record, state, at, delegations, revocations, purpose, accepted, accepted)


def _judge(record: Mapping[str, Any], state: IdentityState, at: datetime, delegations: Iterable[Record],
           revocations: Iterable[Record], purpose: str | None, accepted: Collection[str] | None,
           accepted_before: Collection[str] | None) -> Delegation | None:
    state.require_usable()
    # The issued_at of an earlier record is never later (WIR-009, WIR-017).
    check_start(state.current["issued_at"], at)
    # Without a purpose no working key counts: it is then not a key of the signer.
    signers = {item["key_id"] for item in record["signatures"]} if purpose is not None else set()
    mine = [item for item in delegations if item["identity"] == state.identity and item["key"]["key_id"] in signers]
    names = {item["delegation_id"] for item in mine}
    against = [item for item in revocations
               if item["identity"] == state.identity and not names.isdisjoint(item["delegation_ids"])]
    for item in (*mine, *against):
        _by_identity_keys(item, state, accepted_before)
    owned = _by_name(state.keys)
    signed = _signatures(record, {**_by_name(item["key"] for item in mine), **owned}, accepted)
    if signed.reaches(owned, state.threshold):
        return None
    refusal: Refused | None = None
    for name in sorted(signed.good - owned.keys()):
        try:
            return _authority(state, name, purpose, at, [item for item in mine if item["key"]["key_id"] == name],
                              against)
        except Refused as error:
            refusal = refusal or error
    # A skipped signature by a key that is not an identity key could be that of a working key.
    raise refusal or signed.refusal(signed.could_reach(owned, state.threshold)
                                    or (purpose is not None and bool(signed.skipped - owned.keys())))


# Evidence that travels with a record

@dataclass(frozen=True)
class Evidence:
    """The object `evidence` of WIR-024, as it arrives or leaves. Nothing in it is verified."""
    identity_records: Sequence[Record] = ()
    delegations: Sequence[Record] = ()
    revocations: Sequence[Record] = ()

    @classmethod
    def from_body(cls, body: Any) -> "Evidence":
        schema.definition("urn:wwap:schema:bodies:1#/$defs/evidence")(body, "evidence")
        return cls(*(tuple(body[name]) for name in _KINDS))

    def body(self) -> Record:
        return {name: list(getattr(self, name)) for name in _KINDS}


@dataclass(frozen=True)
class Known:
    """Verified knowledge about any number of identities."""
    states: Mapping[str, IdentityState] = field(default_factory=dict)
    delegations: tuple[Record, ...] = field(default=(), repr=False)
    revocations: tuple[Record, ...] = field(default=(), repr=False)

    def state(self, identity: str) -> IdentityState:
        require(identity in self.states, "BINDING_MISMATCH", "There is no identity record of the signer")
        return self.states[identity]


def _groups(received: Iterable[Record]) -> dict[str, list[Record]]:
    """The identity records by identity. Those of one identity have to stand together in order."""
    groups: dict[str, list[Record]] = {}
    last, sequence = None, -1
    seen = set()
    for record in received:
        try:
            records.check(record, "wwap.identity")
        except Refused as error:
            supported_link = (record.get("type") == "wwap.identity" and record.get("sequence") != "0"
                              and error.code in ("UNSUPPORTED_RECORD", "UNSUPPORTED_CRITICAL", "UNSUPPORTED_SUITE"))
            if not supported_link:
                raise
        name = _name_of(record)
        require(name == last or name not in groups, "MALFORMED", "The records of one identity do not stand together")
        place = int(record["sequence"])
        require(name != last or place > sequence or (place == sequence and digest(record) != digest(groups[name][-1])),
                "MALFORMED", "The identity records are not in order of sequence")
        require(digest(record) not in seen, "MALFORMED", "The same identity record occurs twice")
        groups.setdefault(name, []).append(record)
        seen.add(digest(record))
        last, sequence = name, place
    return groups


def _joined(held: Sequence[Record], received: Iterable[Record], expected_type: str,
            states: Mapping[str, IdentityState], accepted: Collection[str] | None) -> tuple[Record, ...]:
    found = {digest(record): record for record in held}
    for record in received:
        records.check(record, expected_type)
        state = states.get(record["identity"])
        require(state is not None, "BINDING_MISMATCH", "There is no identity record for a record in the evidence")
        try:
            # What was held before a suite was retired stays valid when it is sent again (WIR-051).
            _by_identity_keys(record, state, None if digest(record) in found else accepted)
        except Refused:
            # Nothing of this identity is accepted, so its evidence must not stop the others (WIR-020).
            if state.fork is None and state.ended_by is None:
                raise
            continue
        found.setdefault(digest(record), record)
    return tuple(found.values())


def gather(evidence: Evidence, held: Known = Known(), accepted: Collection[str] | None = None) -> Known:
    """Verify all evidence of a message, and join it with what was held (WIR-024).

    Raises `Refused` when any part does not verify. A fork is not raised here. It is in the
    state of that identity, and only statements of that identity are refused.
    """
    require(sum(len(getattr(evidence, name)) for name in _KINDS) <= MAX_EVIDENCE, "TOO_LARGE",
            f"The evidence has more than {MAX_EVIDENCE} records")
    states = dict(held.states)
    for name, group in _groups(evidence.identity_records).items():
        before = states.get(name)
        if before is not None and before.fork is not None:
            continue
        try:
            states[name] = follow(group, before, accepted)
        except Contradiction as error:
            known = before or follow(group[:group.index(error.records[1])], None, accepted)
            states[name] = replace(known, fork=error.records)
    return Known(states, _joined(held.delegations, evidence.delegations, "wwap.delegation", states, accepted),
                 _joined(held.revocations, evidence.revocations, "wwap.revocation", states, accepted))


def check_statement(record: Record, expected_type: str, known: Known, at: datetime, *,
                    known_extensions: Iterable[str] = (),
                    accepted: Collection[str] | None = None) -> Delegation | None:
    """Check the form, the signer and the authority of one received record.

    This is the first check of every message. The members of the record, its period and
    its place in the exchange come after it.
    """
    records.check(record, expected_type, known_extensions)
    member, purpose = _signer_of(record)
    return _judge(record, known.state(record[member]), at, known.delegations, known.revocations, purpose,
                  accepted, None)


def check_signers(record: Record, signers: Sequence[str], purpose: str, known: Known, at: datetime, *,
                  accepted: Collection[str] | None = None) -> dict[str, Delegation | None]:
    """Check a record that several identities sign, each for itself (WIR-016).

    Every signature has to belong to one of `signers`. Returns the authority of each one,
    as `check_signer` does. Check the form first.
    """
    owners: dict[str, set[str]] = {}
    for name in signers:
        state = known.state(name)
        owners[name] = set(state.key_ids) | {item["key"]["key_id"] for item in known.delegations
                                             if item["identity"] == name}
    every = set().union(*owners.values())
    require(all(item["key_id"] in every or not _counts(item["suite"], accepted) for item in record["signatures"]),
            "SIGNATURE_INVALID", "A signature belongs to none of the signers")
    result = {}
    for name in signers:
        own = [item for item in record["signatures"]
               if item["key_id"] in owners[name] or not _counts(item["suite"], accepted)]
        result[name] = _judge({**record, "signatures": own}, known.state(name), at, known.delegations,
                              known.revocations, purpose, accepted, None)
    return result


# What a verifier must remember about a working key

def adds_stop(item: Mapping[str, Any], covered: dict[str, int]) -> bool:
    """Track the highest key set that stopped each name. Return whether this record adds anything (WIR-021)."""
    number = int(item["identity_sequence"])
    changed = False
    for name in item["delegation_ids"]:
        if number > covered.get(name, -1):
            covered[name] = number
            changed = True
    return changed


class Memory:
    """The durable state of one identity for WIR-021, with reports under WIR-023.

    Every delegation and revocation passed here was verified before. `room` is how many
    revocations the store can hold. A missing revocation affects the key sets it
    could have stopped, including delegations that later key sets kept.
    """

    IDLE = timedelta(days=400)

    def __init__(self, room: int):
        self.room = room
        self.sequence: str | None = None
        self.known_at: datetime | None = None
        self.lost_at: datetime | None = None
        self.last: datetime | None = None
        self.full_at: int | None = None
        self.delegations: dict[str, Record] = {}
        self.revocations: dict[str, Record] = {}
        self.shown: dict[str, Record] = {}
        self.keeps: tuple[str, ...] = ()

    def receive(self, at: datetime, *, sequence: str | None = None, keeps: Iterable[str] = (),
                delegations: Iterable[Record] = (), revocations: Iterable[Record] = (),
                asked_at: datetime | None = None, issued_at: str | None = None) -> None:
        """Take verified records. An instant inside a record does not refresh the information."""
        self.last = at
        self.known_at = self.known_at or at
        if asked_at is not None:
            self.known_at = max(self.known_at, asked_at)
            if self.lost_at is not None and asked_at >= self.lost_at:
                self.lost_at = None
        if sequence is not None and int(sequence) > int(self.sequence or "-1"):
            self.sequence, self.keeps = sequence, tuple(keeps)
            self.delegations = {name: item for name, item in self.delegations.items()
                                if name in self.keeps or item["identity_sequence"] == sequence}
            self.revocations = {name: item for name, item in self.revocations.items()
                                if set(item["delegation_ids"]) & set(self.keeps)
                                or item["identity_sequence"] == sequence}
        received = {item["delegation_id"]: item for item in delegations}
        self.delegations.update(received)
        self.shown.update(received)
        covered: dict[str, int] = {}
        for item in revocations:
            if not covered:
                self._forget(at)
                for held in self.revocations.values():
                    adds_stop(held, covered)
            if not adds_stop(item, covered):
                continue
            if len(self.revocations) < self.room or item["digest"] in self.revocations:
                self.revocations[item["digest"]] = item
            else:
                sequence_number = int(item["identity_sequence"])
                self.full_at = sequence_number if self.full_at is None else max(self.full_at, sequence_number)

    def _forget(self, at: datetime) -> None:
        over = {name for name, item in self.delegations.items() if at >= parse_time(item["expires_at"])}
        self.revocations = {name: item for name, item in self.revocations.items()
                            if not set(item["delegation_ids"]) <= over}

    def lose(self, at: datetime) -> None:
        """Note a restore that can have lost the newest records."""
        self.lost_at = at

    def tidy(self, at: datetime) -> None:
        """Forget only what WIR-021 permits."""
        held = bool(self.delegations or self.revocations)
        self._forget(at)
        named = {name for item in self.revocations.values() for name in item["delegation_ids"]}
        self.delegations = {name: item for name, item in self.delegations.items()
                            if name in named or at < parse_time(item["expires_at"])}
        if held:
            self.last = at
        elif self.last is not None and at - self.last >= self.IDLE:
            self.sequence = self.known_at = self.last = self.full_at = None
            self.shown = {}

    def use(self, delegation_id: str, at: datetime, *, recent_seconds: int, spend: bool = False) -> Record:
        """Check one delegation and report whether the answer is current or as-of."""
        self.last = at
        item = self.shown.get(delegation_id)
        require(item is not None, "SIGNATURE_INVALID", "The verifier does not hold this delegation")
        require(item["identity_sequence"] == self.sequence or delegation_id in self.keeps,
                "NOT_AUTHORIZED", "A newer identity record ended this delegation")
        require(at < parse_time(item["expires_at"]), "NOT_CURRENT", "The delegation has expired")
        require("not_before" not in item or parse_time(item["not_before"]) <= at + CLOCK_DIFFERENCE,
                "NOT_CURRENT", "The delegation has not begun")
        require(not any(delegation_id in stop["delegation_ids"]
                        and int(stop["identity_sequence"]) >= int(item["identity_sequence"])
                        for stop in self.revocations.values()),
                "NOT_AUTHORIZED", "The delegation was revoked")
        # A newer identity can keep an old delegation. The missing
        # revocation still affects that delegation, but no newer one.
        uncertain = self.full_at is not None and int(item["identity_sequence"]) <= self.full_at
        if spend and (uncertain or self.lost_at is not None):
            raise Refused("NOT_AUTHORIZED" if uncertain else "BUSY", "A revocation can be missing")
        old = self.known_at is None or at - self.known_at > timedelta(seconds=recent_seconds)
        if self.lost_at is not None or uncertain or old:
            return {"report": "as-of", "time": format_time(self.known_at or at)}
        return {"report": "current"}

    def view(self) -> Record:
        """The durable sequence, revocation names and information time."""
        return {"sequence": self.sequence, "revocations": sorted(self.revocations),
                "time": format_time(self.known_at) if self.known_at is not None else None}


# How a check of a stored record is shown

@dataclass(frozen=True)
class Verdict:
    """`current`, `as-of` or `refused` (WIR-023). Never show `as-of` as `current`."""
    result: str
    as_of: datetime | None = None
    refusal: Refused | None = None


def verdict(check: Callable[[], Any], information_from: datetime, at: datetime, max_age: timedelta) -> Verdict:
    """Run a check of a stored record and say how far its result can be trusted.

    `information_from` is when the identity records and revocations were last obtained, and
    `max_age` is what the policy asks for this action. Being unable to reach a service is
    no reason to call this with an error: the older information then gives `as-of`.
    """
    try:
        check()
    except Refused as error:
        return Verdict("refused", refusal=error)
    fresh = at - information_from <= max_age
    return Verdict("current" if fresh else "as-of", information_from)
