"""Signatures on records that come from strangers through strangers (MSH-001, MSH-022, MSH-023, WIR-016).

Anybody can add or spoil a signature, because the name of a record does not cover them. So a
node cleans each copy before it stores it or passes it on.
"""
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any

from .. import identity, suites
from ..encoding import digest, signed_bytes, unb64
from ..errors import Refused
from ..identity import Delegation, Evidence, Known
from ..records import Record, label
from .bundled import entries, require

_EVIDENCE = {"wwap.identity": "identity_records", "wwap.delegation": "delegations",
             "wwap.revocation": "revocations"}


def signer_of(record: Mapping[str, Any]) -> tuple[str, str | None]:
    """The identity that has to sign a record, and the purpose that a working key needs."""
    kind, version = label(record)
    entry = entries("record-types").get(kind)
    require(entry is not None and entry["version"] == version, "UNSUPPORTED_RECORD",
            f"This record type or version is not implemented: {kind[:80]}/{version}")
    if entry["signer"] not in record:
        raise ValueError(f"{kind} is not signed by one identity")
    return record[entry["signer"]] or digest(record), entry["purpose"]


def _keys(signed: Mapping[str, Any], known: Known) -> dict[str, Mapping[str, Any]]:
    """Every key that the evidence gives to the signer, now or earlier."""
    name, state = signer_of(signed)[0], known.states.get(signer_of(signed)[0])
    itself = [signed] if signed["type"] == "wwap.identity" else []
    require(state is not None or bool(itself), "EVIDENCE_MISSING", "There is no identity record of the signer")
    objects = [key for record in (*(state.records if state else ()), *itself) for key in record["keys"]]
    objects += [record["key"] for record in known.delegations if record["identity"] == name]
    return {key["key_id"]: key for key in objects}


def clean(copies: Sequence[Record], known: Known) -> Record:
    """Join the good signatures of several copies of one record (MSH-001).

    Leaves out signatures by keys that are not those of the signer, and those that are
    wrong. One in a suite that is not implemented here stays when the key is right. Whether
    the rest is enough is for `check_signed`.
    """
    first = copies[0]
    require(all(digest(copy) == digest(first) for copy in copies[1:]), "BINDING_MISMATCH",
            "These are copies of different records")
    keys, message = _keys(first, known), signed_bytes(first)
    good: dict[str, Mapping[str, Any]] = {}
    unknown = False
    for item in (item for copy in copies for item in copy["signatures"]):
        key = keys.get(item["key_id"])
        unknown |= key is None
        if key is None or key["suite"] != item["suite"] or item["key_id"] in good:
            continue
        if not suites.supports(item["suite"]) or identity._good_signatures.check(
                item["suite"], unb64(key["public_key"]), message, unb64(item["value"])):
            good[item["key_id"]] = item
    require(bool(good), "EVIDENCE_MISSING" if unknown else "SIGNATURE_INVALID", "No copy has a good signature of the signer")
    return {**first, "signatures": list(good.values())}


def check_signed(record: Record, known: Known, at: datetime,
                 accepted: Collection[str] | None = None) -> Delegation | None:
    """Verify a record for which one identity signed, after its form was checked (WIR-016).

    Refuses with `EVIDENCE_MISSING` when `known` has no identity record of the signer. A
    node does not go looking for it because a stranger sent a record (MSH-023). Returns the
    delegation on which the right to sign rests, or None for identity keys.
    """
    name, purpose = signer_of(record)
    kind = record["type"]
    require(name in known.states or kind == "wwap.identity", "EVIDENCE_MISSING",
            "There is no identity record of the signer")
    if kind in _EVIDENCE:
        identity.gather(Evidence(**{_EVIDENCE[kind]: (record,)}), known, accepted)
        return None
    return identity.check_signers(record, [name], purpose, known, at, accepted=accepted)[name]


def verifier(known: Known, at: datetime, accepted: Collection[str] | None = None) -> Callable[[Record], list[str]]:
    """The check that `Holder.offer` takes.

    It returns the names of the delegations on which the signature rests, so that a later
    revocation of one of them hides the record.
    """
    def verify(record: Record) -> list[str]:
        delegation = check_signed(record, known, at, accepted)
        return [] if delegation is None else [item["delegation_id"] for item in delegation.records]

    return verify


def rights(known: Known) -> Callable[[Record], bool]:
    """Whether a record whose signatures were good still has a signer with the right to it (MSH-007).

    For `Holder.check_again`, after a newer identity record. It checks no signature, so a new
    record of an identity with thousands of records costs little. Revocations and periods are
    not its matter: a holder looks at them in every answer.
    """
    ended = {digest(item): identity._ended_by_key_change(item, known.states[item["identity"]])
             for item in known.delegations if item["identity"] in known.states}
    working: dict[str, list[Record]] = {}
    for item in known.delegations:
        if not ended.get(digest(item), True):
            working.setdefault(item["identity"], []).append(item)

    def still(record: Record) -> bool:
        if record["type"] in _EVIDENCE:
            return True
        name, purpose = signer_of(record)
        state = known.states.get(name)
        if state is None or state.fork is not None or state.ended_by is not None:
            return False
        signers = {item["key_id"] for item in record["signatures"] if suites.supports(item["suite"])}
        return len(signers.intersection(state.key_ids)) >= state.threshold or any(
            item["key"]["key_id"] in signers and purpose in item["purposes"] for item in working.get(name, ()))

    return still


def _of(name: str, evidence: Evidence | Known) -> dict[str, tuple[Record, ...]]:
    return {part: tuple(record for record in getattr(evidence, part) if record["identity"] == name)
            for part in ("delegations", "revocations")}


def gather_each(evidence: Evidence, held: Known = Known(),
                accepted: Collection[str] | None = None) -> tuple[Known, dict[str, Refused]]:
    """Verify evidence of many identities, each alone (MSH-022).

    Returns what is known now, and the refusal for each identity with a fault in its
    evidence. Only the records of that identity are refused with it. Raises `Refused` when a
    part does not even say to whom it belongs, or when there is too much.
    """
    groups: dict[str, list[Record]] = {}
    for record in evidence.identity_records:
        groups.setdefault(_owner(record) or digest(record), []).append(record)
    for record in (*evidence.delegations, *evidence.revocations):
        groups.setdefault(_owner(record) or "", [])
    require(sum(len(getattr(evidence, part)) for part in _EVIDENCE.values()) <= identity.MAX_EVIDENCE, "TOO_LARGE",
            f"The evidence has more than {identity.MAX_EVIDENCE} records")
    require("" not in groups, "MALFORMED", "A record in the evidence belongs to nobody")
    found, faults = [held], {}
    for name, records in groups.items():
        before = Known({name: held.states[name]} if name in held.states else {}, **_of(name, held))
        try:
            found.append(identity.gather(Evidence(tuple(records), **_of(name, evidence)), before, accepted))
        except Refused as refusal:
            faults[name] = refusal
    states = {name: state for known in found for name, state in known.states.items()}
    return Known(states, *(_joined(getattr(known, part) for known in found)
                           for part in ("delegations", "revocations"))), faults


def _owner(record: Any) -> str | None:
    require(isinstance(record, dict), "MALFORMED", "The evidence consists of records")
    name = record.get("identity")
    require(name is None or isinstance(name, str), "MALFORMED", "identity is a name")
    return name


def _joined(parts: Iterable[Iterable[Record]]) -> tuple[Record, ...]:
    return tuple({digest(record): record for part in parts for record in part}.values())
