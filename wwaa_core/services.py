"""WWAP-SERVICE/0.1 proposal. Bounded local discovery, never a dispatcher.

Supply an isolated signer, an authentication callback (verify) and an optional
local policy callback (eligible). Refresh from authorized sources only.
Preserve verified high-water marks across restarts. Single-writer projection.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import json
import re
from types import MappingProxyType

from .canonical import canonical_bytes, digest
from .commerce import signed
from .service_evidence import Subject, Track, assess

PROFILE = "WWAP-SERVICE/0.1"
DOMAIN = PROFILE.encode() + b"\0"
BASIS_DOMAIN = (PROFILE + "/basis").encode() + b"\0"
KEY = ("issuer", "role", "capability", "audience")
BASE = {*KEY, "sequence", "profile"}
FIELDS = BASE | {"release", "endpoint", "transport", "effect", "proof", "terms",
                 "expires", "sponsored", "rails"}
RAIL = ("rail_id", "asset_id", "exponent", "proof_policy", "finality")
ROLES = ("adapter", "service", "settlement")
LIMIT = 128 * 1024
RECORD_LIMIT = 1024 * 1024
MANIFEST_LIMIT = 1024 * 1024
MAX_KEYS = 256
MAX_WITNESSES = 8
MAX_CATALOG = 32
MAX_ORIGINS = 32
MAX_CANDIDATES = 4096
_PROFILE_RE = re.compile(r"WWAP-SERVICE/[0-9]+(?:\.[0-9]+)*")
_STATE_ORDER = {"OBSERVED": 0, "EXPIRED": 1, "TRIAL": 2}


class Unauthentic(ValueError):
    """The record has a signature, and none that the authentication profile accepts."""


class OverBudget(ValueError):
    """The query is valid and has more candidates than one search holds."""


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _name(s):
    _check(type(s) is str and 0 < len(s) <= 256 and s.isascii()
           and s.isprintable() and not any(c.isspace() for c in s), "invalid service identifier")


def _names(values):
    _check(type(values) in (list, tuple) and len(values) <= 32, "bounded list required")
    for s in values:
        _name(s)
    _check(len(values) == len(set(values)), "duplicate identifier")


def _nat(n):
    _check(type(n) is int and 0 <= n < 2**53, "expected safe unsigned integer")


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        _check(key not in out, "duplicate JSON member")
        out[key] = value
    return out


def _uint_token(text):
    _check(text == "0" or (text.isascii() and text.isdigit() and text[0] != "0"),
           "expected safe unsigned integer")
    value = int(text)
    _check(value < 2**53, "expected safe unsigned integer")
    return value


def _reject_number(_):
    raise ValueError("expected safe unsigned integer")


def parse_json(raw):
    """Parse UTF-8 JSON under the PROFILE.md number and duplicate-key rules."""
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    _check(type(raw) is str, "expected UTF-8 JSON")
    try:
        data = json.loads(raw, object_pairs_hook=_pairs, parse_int=_uint_token,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except (RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("malformed JSON") from exc
    canonical_bytes(data)
    return data


def _freeze(value):
    if type(value) is dict:
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if type(value) is list:
        return tuple(_freeze(v) for v in value)
    return value


_ENDPOINT_RE = re.compile(
    r"https://(?:\[(?P<ipv6>[^\]]+)\]|(?P<host>[A-Za-z0-9._-]+))"
    r"(?::(?P<port>[0-9]+))?(?P<path>/.*)?"
)


def _url(url, origin=False):
    _name(url)
    match = _ENDPOINT_RE.fullmatch(url)
    _check(match is not None, "expected bare HTTPS origin or endpoint without credentials")
    if match.group("ipv6") is not None:
        _check("%" not in match.group("ipv6"), "IPv6 zones are not allowed")
        try:
            ipaddress.IPv6Address(match.group("ipv6"))
        except ipaddress.AddressValueError as exc:
            raise ValueError("invalid IPv6 endpoint") from exc
    port = match.group("port")
    if port is not None:
        _check(port == "0" or not port.startswith("0"), "port has a leading zero")
        _check(1 <= int(port) <= 65535, "port is outside 1 to 65535")
    path = match.group("path")
    _check(not origin or path is None, "an origin has no path")
    if path is not None:
        _check(not any(c in path for c in "\\?#@"), "invalid endpoint path")
        _check(re.search(r"%(?![0-9A-Fa-f]{2})", path) is None, "invalid percent escape")


def _record_bytes(raw):
    _check(type(raw) is bytes, "bounded signed bytes required")
    _check(len(raw) <= RECORD_LIMIT, "record text too long")
    return raw


def _key(body):
    return tuple(body[f] for f in KEY)


def _rail_key(rail):
    return tuple(rail[k] for k in RAIL)


def _recognizable_header(body):
    _check(type(body) is dict and BASE <= body.keys(), "unsupported or missing profile")
    profile = body["profile"]
    _name(profile)
    _check(bool(_PROFILE_RE.fullmatch(profile)), "unsupported or missing profile")
    for k in KEY:
        _name(body[k])
    _nat(body["sequence"])
    _check(body["sequence"] > 0 and body["role"] in ROLES, "invalid revision or role")


def _header(body):
    _recognizable_header(body)
    _check(body["profile"] == PROFILE, "unsupported or missing profile")


def validate(body: dict) -> dict:
    """Validate the unsigned body, reject unknown semantics and freeze a copy."""
    raw = canonical_bytes(body)
    _check(len(raw) <= LIMIT, "advertisement too large")
    data = parse_json(raw)
    _header(data)
    if set(data) == BASE | {"withdrawn"} and data["withdrawn"] is True:
        return data
    _check(set(data) == FIELDS, "missing or unknown offer fields")
    for field in ("proof", "terms", "release"):
        _name(data[field])
    _nat(data["expires"])
    _url(data["endpoint"])
    _check(data["transport"] in ("MCP", "A2A", "HTTPS"), "unsupported transport")
    settler = data["role"] == "settlement"
    _check(data["effect"] in (("settle",) if settler else ("observe", "execute")),
           "wrong effect for role")
    _check(type(data["sponsored"]) is bool, "sponsorship must be explicit")
    rails = data["rails"]
    _check(type(rails) is list and int(settler) <= len(rails) <= 16, "invalid rails")
    keys = set()
    for rail in rails:
        _check(type(rail) is dict and set(rail) == {*RAIL, "operations", "allowed_issuers"},
               "invalid settlement terms")
        for k in ("rail_id", "asset_id", "proof_policy", "finality"):
            _name(rail[k])
        _nat(rail["exponent"])
        _check(rail["exponent"] <= 18 and
               (rail["asset_id"] != "KNC-GENESIS" or rail["exponent"] == 6), "wrong exponent")
        _names(rail["operations"])
        _names(rail["allowed_issuers"])
        _check(bool(rail["allowed_issuers"]) != settler, "invalid accepted issuer set")
        _check({"status", "reconcile"} <= set(rail["operations"]), "missing recovery")
        _check(_rail_key(rail) not in keys, "duplicate settlement terms")
        keys.add(_rail_key(rail))
    return data


def basis(offer: dict, rail: dict | tuple | None = None) -> str:
    """Return the portable sha256 evidentiary basis reference (PROFILE.md section 4)."""
    data = validate(offer)
    _check(not data.get("withdrawn"), "withdrawal has no evidentiary basis")
    known = {_rail_key(r) for r in data["rails"]}
    if rail is None:
        _check(not known, "selected rail required")
        selected = None
    elif type(rail) is tuple:
        _check(len(rail) == len(RAIL) and rail in known, "unknown rail")
        selected = dict(zip(RAIL, rail))
    elif type(rail) is dict:
        _check(set(rail) == set(RAIL) or set(rail) == {*RAIL, "operations", "allowed_issuers"},
               "invalid rail")
        key = _rail_key(rail)
        _check(key in known, "unknown rail")
        selected = dict(zip(RAIL, key))
    else:
        raise ValueError("invalid rail")
    trimmed = {k: v for k, v in data.items() if k not in ("sequence", "expires")}
    payload = BASIS_DOMAIN + canonical_bytes([trimmed, selected])
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _subject(body, rail):
    return Subject(body["issuer"], body["role"], body["capability"], body["release"],
                   basis(body, rail))


def publish(body, sign) -> bytes:
    """Return one canonical signed offer for an existing manifest or private feed."""
    record = canonical_bytes(signed(validate(body), DOMAIN, sign))
    _check(len(record) <= LIMIT, "advertisement too large")
    return record


def withdraw(body, sequence, sign) -> bytes:
    original = validate(body)
    _nat(sequence)
    _check(sequence > original["sequence"], "advance withdrawal sequence")
    return publish({**dict(zip(KEY, _key(original))), "profile": PROFILE,
                    "sequence": sequence, "withdrawn": True}, sign)


@dataclass(frozen=True)
class RefreshError:
    origin: str
    index: int | None
    error: str


class Refresh(tuple):
    """Per-entry refresh outcomes (as a tuple) with origin status and failures."""

    def __new__(cls, outcomes, errors=(), sources=()):
        obj = super().__new__(cls, outcomes)
        obj.outcomes = tuple(outcomes)
        obj.errors = tuple(errors)
        obj.sources = dict(sources)
        obj.complete = not obj.errors
        return obj

    def __repr__(self):
        return f"Refresh(outcomes={self.outcomes!r}, errors={self.errors!r}, complete={self.complete!r})"


@dataclass(frozen=True)
class Match:
    """Private recommendation only. Do not forward another observer's result."""
    provider: Subject
    settler: Subject | None
    offer_id: str
    settlement_id: str | None
    rail: tuple | None
    state: str
    track: Track
    settlement_track: Track | None
    sponsored: bool

    def as_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class Search:
    """Local-only scope. The caller retains original query and private policy."""
    matches: tuple[Match, ...]
    eligible: int
    truncated: bool
    coverage: str = "LOCAL_SNAPSHOT_ONLY"
    complete: bool = True
    reasons: tuple[str, ...] = ()
    status: str = "MATCHED"
    sources: tuple[tuple[str, str], ...] = ()


# Held records that offer nothing now and may hide a candidate.
_HIDING = {"CONFLICT": "conflict", "UNSUPPORTED": "unsupported_head", "DROPPED": "witness_overflow"}


def _rank(m):
    # Never reward the price, transaction volume, wallet balance, or a bid.
    def evidence(t):
        return (-min(t.useful, 8), -min(t.knc_backers, 3))
    return (m.sponsored, _STATE_ORDER[m.state], evidence(m.track),
            evidence(m.settlement_track or Track()), m.offer_id, m.settlement_id or "", m.rail or ())


class Directory:
    """Local cache of origin statements, including tombstones and contested heads."""

    def __init__(self, verify, eligible=None, *, incomplete=False, unreadable=False):
        """Pass incomplete=True when a predecessor was incomplete. See restore() and key_accepted()."""
        _check(eligible is None or callable(eligible), "eligible must be callable")
        _check(type(incomplete) is bool and type(unreadable) is bool, "incomplete and unreadable are booleans")
        self._verify = verify
        self._eligible = eligible
        self._heads = {}
        self._sources = {}
        self._reading = 0  # The number of readings of all sources that have begun.
        # What concerns every need until all sources were read again: the reason, and the reading in which it arose.
        self._gaps = {"handover": 0} if incomplete else {}
        self._unreadable = unreadable
        self._dropped = {}  # key: the sequence at which a signature or a record is missing
        self._dropped_in = {}  # key: the reading in which that arose
        self._unseen = set()  # keys whose held record this directory never accepted itself

    @classmethod
    def restore(cls, records, verify, eligible=None, *, incomplete=False, dropped=(), unreadable=False):
        """Continue from snapshot(), incomplete, dropped and unreadable of a predecessor.

        Records remain held when their signatures are no longer accepted. Their
        sequences and bodies still govern stale records, repairs and conflicts.
        """
        directory = cls(verify, eligible, incomplete=incomplete, unreadable=unreadable)
        arrived = []
        for raw in records:
            try:
                packet = parse_json(_record_bytes(raw))
                canon = canonical_bytes(packet)
                _check(type(packet) is dict, "expected JSON object")
                signature = packet.get("signature")
                body = {k: v for k, v in packet.items() if k != "signature"}
                _recognizable_header(body)
                _check(type(signature) is str and bool(signature), "missing signature")
            except (KeyError, TypeError, ValueError, UnicodeError):
                directory._unreadable = True  # Nobody can say which key this was.
            else:
                arrived.append((directory._accepted(raw), body, signature, canon))
        for accepted, body, signature, canon in sorted(arrived, key=lambda r: not r[0]):
            try:  # Accepted signatures first, so that the order of the records decides nothing.
                directory._hold(body, signature, canon, accepted)
            except ValueError:  # No space. What the predecessor held stays the floor of its key.
                directory._floor(_key(body), body["sequence"])
        directory._unseen = {key for key, (_, heads) in directory._heads.items()
                             if not any(directory._accepted(raw) for witnesses in heads.values()
                                        for raw in witnesses.values())}
        for key, sequence in dropped:
            key = tuple(key)
            _check(len(key) == 4, "a dropped entry names issuer, role, capability and audience")
            for name in key:
                _name(name)
            _nat(sequence)
            _check(sequence > 0, "a dropped sequence is at least one")
            directory._floor(key, sequence)
        return directory

    def _floor(self, key, sequence):
        """Something is missing at this sequence. A held higher record has settled it."""
        if key not in self._heads or self._heads[key][0] <= sequence:
            self._drop(key, max(sequence, self._dropped.get(key, 0)))

    def _drop(self, key, sequence):
        self._dropped[key], self._dropped_in[key] = sequence, self._reading

    @property
    def incomplete(self):
        """A key was refused or a signing key accepted later, here or by a predecessor. Store it with the snapshot."""
        return bool(self._gaps)

    @property
    def dropped(self):
        """Keys with a missing signature or record, each with its sequence. Store it too."""
        return tuple(sorted(self._dropped.items()))

    @property
    def unreadable(self):
        """A record of a handover could not be read. Only a new handover settles that. Store it too."""
        return self._unreadable

    def key_accepted(self):
        """Call this whenever `verify` starts to accept a signature that it refused before.

        That is a new key, a key accepted again, or one with a wider scope, also when it
        happened between snapshot() and restore(). The directory has refused what this key
        signed until now and cannot know what it missed, for example a withdrawal. Every
        search is incomplete until refresh(..., all_sources=True) has read every source.
        A retired key needs no call.
        """
        self._gaps["new_key"] = self._reading

    def _authenticate(self, packet):
        _check(type(packet) is dict, "expected JSON object")
        canon = canonical_bytes(packet)
        sig = packet.get("signature")
        _check(type(sig) is str and bool(sig), "missing signature")
        body = {k: v for k, v in packet.items() if k != "signature"}
        _recognizable_header(body)
        domain = body["profile"].encode("ascii") + b"\0"
        if (not sig.strip() or sig.startswith("SYNTHETIC-PLACEHOLDER")
                or self._verify(body["issuer"], domain + canonical_bytes(body), sig) is not True):
            raise Unauthentic("signature or role rejected")
        return body, sig, canon

    def _hold(self, body, sig, canon, accepted=True):
        key, seq = _key(body), body["sequence"]
        prior, heads = self._heads.get(key, (0, {}))
        floor = self._dropped.get(key, 0)
        if seq < prior or seq < floor:
            return "STALE"
        if key not in self._heads and len(self._heads) >= MAX_KEYS:
            self._gaps["catalog_full"] = self._reading
            raise ValueError("catalog scope full")
        if seq > prior:
            heads = {}
            if seq >= floor:
                self._dropped.pop(key, None)
                self._dropped_in.pop(key, None)
        ref = digest(PROFILE + "/offer", body)
        if ref in heads:
            if sig not in heads[ref]:
                if len(heads[ref]) >= MAX_WITNESSES:
                    # A signature that is no longer accepted makes room for one that is.
                    # Each one that is not kept counts as dropped.
                    self._drop(key, seq)
                    old = next((k for k, held in heads[ref].items() if not self._accepted(held)), None)
                    if accepted and old is not None:
                        del heads[ref][old]
                if len(heads[ref]) < MAX_WITNESSES:
                    heads[ref][sig] = canon
        elif len(heads) < 2:  # two witnesses suffice to quarantine equivocation
            heads[ref] = {sig: canon}
        else:
            self._drop(key, seq)
        self._heads[key] = seq, heads
        return "CONFLICT" if len(heads) > 1 else "HELD"

    def ingest(self, raw: bytes):
        _record_bytes(raw)
        packet = parse_json(raw)
        body, sig, canon = self._authenticate(packet)
        held = self._hold(body, sig, canon)
        if held != "STALE":
            self._unseen.discard(_key(body))
        if held != "HELD":
            return held
        # An authentic higher sequence always suppresses its predecessor first,
        # also when a rule of the profile, such as the size, refuses the new record.
        _check(len(canon) <= LIMIT, "advertisement too large")
        data = validate(body)
        if data.get("withdrawn"):
            return "WITHDRAWN"
        if self._eligible is not None and self._eligible(_freeze(data)) is not True:
            return "INELIGIBLE"
        return "CURRENT"

    def snapshot(self):
        """Persist privately with an authenticated, rollback-protected checkpoint.

        Store `incomplete`, `dropped` and `unreadable` next to it. The records alone do not
        show what was refused or lost. restore() reads all four.
        """
        return tuple(raw for key in sorted(self._heads)
                     for _, witnesses in sorted(self._heads[key][1].items())
                     for _, raw in sorted(witnesses.items()))

    def _read(self, origin, fetch, outcomes, errors):
        """Read one source and say how far that went."""
        try:
            raw = fetch(origin + "/wwap/manifest")
        except Exception as exc:
            errors.append(RefreshError(origin, None, str(exc)))
            return "unreachable"
        try:
            _check(type(raw) is bytes and len(raw) <= MANIFEST_LIMIT,
                   "bounded manifest required")
            # Other sections may hold any number. A -0 stays a float, so that ingest refuses it.
            manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                                  parse_int=lambda n: -0.0 if n == "-0" else int(n))
            _check(type(manifest) is dict, "expected manifest")
            records = manifest.get("service_catalog", [])
            _check(type(records) is list, "invalid service catalog")
        except (KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError,
                RecursionError) as exc:
            errors.append(RefreshError(origin, None, str(exc)))
            return "incomplete"
        too_many = len(records) > MAX_CATALOG
        if too_many:
            errors.append(RefreshError(origin, MAX_CATALOG, "invalid service catalog"))
        for idx, record in enumerate(records[:MAX_CATALOG]):
            try:
                outcomes.append(self.ingest(canonical_bytes(record)))
            except (KeyError, TypeError, ValueError, UnicodeError) as exc:
                errors.append(RefreshError(origin, idx, str(exc)))  # Refused, and read all the same.
        return "incomplete" if too_many else "searched"

    def refresh(self, origins, fetch, *, max_contacts=8, all_sources=False):
        """Fetch an additive manifest section through caller-supplied read-only I/O.

        all_sources=True says that these origins are every source there is, also those of
        a predecessor. When each one was read to its end, what was refused or dropped
        before this call is settled, also what a signing key signed before it was accepted.
        Until then nothing is settled, also when `fetch` or `verify` raises. A sequence
        without its record and an unreadable record stay missing.

        The caller supplies approved origins and enforces DNS/redirect/egress,
        size, timeout, privacy and total budget rules through the transport.
        Never contact a locator learned inside an advertisement.
        """
        _nat(max_contacts)
        _check(type(origins) in (tuple, list) and len(origins) <= max_contacts <= MAX_ORIGINS,
               "contact budget exceeded")
        for origin in origins:
            _url(origin, origin=True)
        _check(type(all_sources) is bool and (origins or not all_sources), "name every source")
        if all_sources:
            self._reading += 1
        reading = self._reading
        outcomes = []
        errors = []
        for origin in dict.fromkeys(origins):
            try:
                status = self._read(origin, fetch, outcomes, errors)
            except BaseException:  # Interrupted, so nobody knows what the rest says.
                self._sources[origin] = "incomplete"
                raise
            self._sources[origin] = status
            all_sources = all_sources and status == "searched"
        if all_sources:  # What arose during this reading stays.
            self._gaps = {reason: arose for reason, arose in self._gaps.items() if arose >= reading}
            for key, arose in list(self._dropped_in.items()):
                # A sequence without its record stays the floor of its key.
                if arose < reading and key in self._heads and self._dropped[key] <= self._heads[key][0]:
                    del self._dropped[key], self._dropped_in[key]
            self._unseen.clear()
        return Refresh(outcomes, errors, self._sources)

    def _accepted(self, raw):
        try:
            self._authenticate(parse_json(raw))
            return True
        except (TypeError, ValueError, UnicodeError):
            return False

    def _inspect_key(self, key, now):
        sequence, heads = self._heads[key]
        if self._dropped.get(key, 0) > sequence:
            return "DROPPED", None, None
        if len(heads) > 1:
            return "CONFLICT", None, None
        ref, witnesses = next(iter(heads.items()))
        raw = next((raw for raw in witnesses.values() if self._accepted(raw)), None)
        if raw is None:
            # A signature that did not fit could still be accepted.
            return "DROPPED" if key in self._dropped or key in self._unseen else "UNAUTHENTIC", None, None
        body = {k: v for k, v in parse_json(raw).items() if k != "signature"}
        try:
            _check(len(raw) <= LIMIT, "advertisement too large")
            data = validate(body)
        except (TypeError, ValueError):
            return "UNSUPPORTED", ref, body
        if data.get("withdrawn"):
            return "WITHDRAWN", ref, data
        if now >= data["expires"]:
            return "EXPIRED", ref, data
        if self._eligible is not None and self._eligible(_freeze(data)) is not True:
            return "INELIGIBLE", ref, data
        return "ACTIVE", ref, data

    def offer(self, ref, *, audience, now):
        """Resolve the exact currently advertised body. No implied quote or grant."""
        _nat(now)
        _name(audience)
        for key in self._heads:
            if key[3] == audience:
                status, current, body = self._inspect_key(key, now)
                if current == ref and status == "ACTIVE":
                    return body
                if current == ref and status == "EXPIRED":
                    raise ValueError("offer expired")
        raise ValueError("offer unavailable or superseded")

    def find(self, capability, **options):
        """Tuple of candidates. Use search() to inspect local coverage and truncation."""
        return self.search(capability, **options).matches

    def search(self, capability, *, audience, now, scope, observer, role="service",
               required=(), rows=(), trials=False, include_sponsored=False,
               effect=None, proof=None, terms=None, release=None,
               asset_id=None, rail_id=None, exponent=None, proof_policy=None, finality=None,
               issuers=None, settlers=None, accept=None,
               operation_state="NEW", limit=64, settlement_capability=None, paid=None):
        """Rank new candidates. Never dispatch, replace, pay, or disclose."""
        _name(capability)
        _name(audience)
        _nat(now)
        _nat(limit)
        _check(0 < limit <= 256 and type(trials) is bool and type(include_sponsored) is bool,
               "invalid search policy")
        _check(operation_state == "NEW", "reconcile the original operation first")
        _check(role in ROLES, "unknown role")
        _check(effect in (None, "observe", "execute", "settle"), "unknown effect")
        _names(required)
        for value in (effect, proof, terms, release, asset_id, rail_id,
                      proof_policy, finality, settlement_capability):
            if value is not None:
                _name(value)
        if exponent is not None:
            _nat(exponent)
            _check(exponent <= 18, "wrong exponent")
        _check(paid in (None, "free", "paid"), "paid is free, paid or absent")
        if accept is not None:
            _check(callable(accept), "accept must be callable")
        for values in (issuers, settlers):
            if values is not None:
                _names(values)
        tracks = assess(rows, observer=observer, scope=scope, now=now)
        offers = []
        reasons = set()
        if any(st != "searched" for st in self._sources.values()):
            reasons.add("failed_source")
        reasons.update(self._gaps)
        if self._unreadable:
            reasons.add("handover")
        expired_match = False
        broken_settlers = {}

        def _matches_primary_key(key):
            k_issuer, k_role, k_cap, k_aud = key
            if k_aud != audience or k_role != role or k_cap != capability:
                return False
            if issuers is not None and k_issuer not in issuers:
                return False
            if role == "settlement":
                if settlers is not None and k_issuer not in settlers:
                    return False
                if settlement_capability is not None and k_cap != settlement_capability:
                    return False
            return True

        def _matches_offer_fields(ad):
            return ((effect is None or ad["effect"] == effect)
                    and (proof is None or ad["proof"] == proof)
                    and (terms is None or ad["terms"] == terms)
                    and (release is None or ad["release"] == release))

        def _states():
            for key in self._heads:
                if key[3] == audience:
                    yield key, *self._inspect_key(key, now)
            for key, sequence in self._dropped.items():
                if key[3] == audience and (key not in self._heads or self._heads[key][0] < sequence):
                    yield key, "DROPPED", None, None

        for key, status, ref, data in _states():
            k_issuer, k_role, k_cap, _ = key
            if status == "ACTIVE":
                offers.append((ref, data))
            elif _matches_primary_key(key):
                if status in _HIDING:
                    reasons.add(_HIDING[status])
                elif status == "EXPIRED" and _matches_offer_fields(data):
                    expired_match = True
            elif (role in ("service", "adapter") and k_role == "settlement"
                  and (settlers is None or k_issuer in settlers)
                  and (settlement_capability is None or k_cap == settlement_capability)):
                if status in _HIDING:
                    broken_settlers.setdefault(k_issuer, set()).add(_HIDING[status])

        rails = {}
        for sid, s in offers:
            if (s["role"] == "settlement" and (settlers is None or s["issuer"] in settlers)
                    and (settlement_capability is None or s["capability"] == settlement_capability)):
                for r in s["rails"]:
                    rails.setdefault(_rail_key(r), []).append((sid, s, r))
        matches = []

        def _rail_matches(rail):
            return ((asset_id is None or rail["asset_id"] == asset_id)
                    and (rail_id is None or rail["rail_id"] == rail_id)
                    and (exponent is None or rail["exponent"] == exponent)
                    and (proof_policy is None or rail["proof_policy"] == proof_policy)
                    and (finality is None or rail["finality"] == finality))

        def add(ref, ad, rail=None, rail_obj=None, sid=None, s=None):
            sponsored = ad["sponsored"] or bool(s and s["sponsored"])
            if sponsored and not include_sponsored:
                return
            if accept is not None:
                if accept(_freeze(ad), _freeze(s) if s is not None else None,
                          _freeze(rail_obj) if rail_obj is not None else None) is not True:
                    return
            provider, settler = _subject(ad, rail), _subject(s, rail) if s else None
            track = tracks.get(provider, Track())
            other = tracks.get(settler, Track()) if s else None
            both = (track, other) if other else (track,)
            if any(t.adverse for t in both):
                return
            observed = all(t.useful and not t.unknown for t in both)
            expired = (not observed and not any(t.unknown for t in both)
                       and all(t.useful or t.expired for t in both)
                       and any(t.expired for t in both))
            if observed:
                state = "OBSERVED"
            elif expired:
                state = "EXPIRED"
            elif trials:
                state = "TRIAL"
            else:
                return
            if len(matches) >= MAX_CANDIDATES:
                raise OverBudget("candidate budget exceeded, narrow the query")
            matches.append(Match(provider, settler, ref, sid, rail, state, track, other, sponsored))

        no_payment_filter = (asset_id is None and rail_id is None and exponent is None
                             and proof_policy is None and finality is None
                             and not required and settlers is None and settlement_capability is None)
        for ref, ad in offers:
            if (ad["role"] != role or ad["capability"] != capability
                    or (issuers is not None and ad["issuer"] not in issuers)
                    or not _matches_offer_fields(ad)):
                continue
            if not ad["rails"] and no_payment_filter and paid != "paid":
                add(ref, ad)
            for rail in ad["rails"] if paid != "free" else ():
                if not _rail_matches(rail):
                    continue
                key = _rail_key(rail)
                if role == "settlement":
                    if ((settlement_capability is None or settlement_capability == capability)
                            and set(required) <= set(rail["operations"])
                            and (settlers is None or ad["issuer"] in settlers)):
                        add(ref, ad, key, rail)
                else:
                    # An offer that this need leaves out cannot lose a candidate.
                    wanted = include_sponsored or not ad["sponsored"]
                    for allowed in rail["allowed_issuers"] if wanted else ():
                        if allowed in broken_settlers:
                            reasons.update(broken_settlers[allowed])
                    for sid, s, payment in rails.get(key, ()):
                        if (s["issuer"] in rail["allowed_issuers"]
                                and set(required).union(rail["operations"]) <= set(payment["operations"])):
                            add(ref, ad, key, rail, sid, s)

        if (issuers is not None and not issuers or settlers is not None and not settlers
                or paid == "free" and (role == "settlement" or not no_payment_filter)):
            reasons.clear()  # No offer can meet this need, so nothing can hide one.
        complete = not reasons
        if matches:
            search_status = "MATCHED"
        elif not self._heads and not any(st == "searched" for st in self._sources.values()):
            search_status = "NOTHING_SEARCHED"
        elif "conflict" in reasons:
            search_status = "IN_CONFLICT"
        elif expired_match:
            search_status = "EXPIRED_ONLY"
        else:
            search_status = "NOTHING_FOUND"
        return Search(
            tuple(sorted(matches, key=_rank)[:limit]),
            len(matches),
            len(matches) > limit,
            "LOCAL_SNAPSHOT_ONLY",
            complete,
            tuple(sorted(reasons)),
            search_status,
            tuple(sorted(self._sources.items())),
        )
