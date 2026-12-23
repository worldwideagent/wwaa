"""WWAP-SERVICE/0.1 proposal. Bounded local discovery, never a dispatcher.

Supply an isolated signer and a verifier with independent issuer/role/release
and endpoint policy. Refresh from authorized sources only. Preserve verified
high-water marks across restarts. This directory is a single-writer projection.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from .canonical import canonical_bytes, digest, strict_loads
from .commerce import checked, signed
from .service_evidence import Subject, Track, assess

PROFILE = "WWAP-SERVICE/0.1"
DOMAIN = PROFILE.encode() + b"\0"
KEY = ("issuer", "role", "capability", "audience")
BASE = {*KEY, "sequence", "profile"}
FIELDS = BASE | {"release", "endpoint", "transport", "effect", "proof", "terms",
                 "expires", "sponsored", "rails"}
RAIL = ("rail_id", "asset_id", "exponent", "proof_policy", "finality")
ROLES = ("adapter", "service", "settlement")
LIMIT = 128 * 1024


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


def _url(url, origin=False):
    _name(url)
    parts = urlsplit(url)
    _check(url.startswith("https://") and parts.hostname and parts.port != 0
           and not any(c in url for c in "\\?#@") and "%" not in parts.netloc
           and (not origin or not parts.path), "expected bare HTTPS origin or endpoint without credentials")


def _key(body):
    return tuple(body[f] for f in KEY)


def _subject(body, rail):
    # A release label alone cannot carry a read-only history to a new effect.
    basis = {k: v for k, v in body.items() if k not in ("sequence", "expires")}
    binding = digest(PROFILE + "/subject", [basis, rail])
    return Subject(body["issuer"], body["role"], body["capability"], body["release"], binding)


def _rail_key(rail):
    return tuple(rail[k] for k in RAIL)


def _header(body):
    _check(type(body) is dict and BASE <= body.keys() and body["profile"] == PROFILE,
           "unsupported or missing profile")
    for k in KEY:
        _name(body[k])
    _nat(body["sequence"])
    _check(body["sequence"] > 0 and body["role"] in ROLES, "invalid revision or role")


def validate(body: dict) -> dict:
    """Validate the unsigned body, reject unknown semantics and freeze a copy."""
    data = strict_loads(canonical_bytes(body))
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


def _rank(m):
    # Never reward the price, transaction volume, wallet balance, or a bid.
    def evidence(t):
        return (-min(t.useful, 8), -min(t.knc_backers, 3))
    return (m.sponsored, m.state != "OBSERVED", evidence(m.track),
            evidence(m.settlement_track or Track()), m.offer_id, m.settlement_id or "", m.rail or ())


class Directory:
    """Local cache of origin statements, including tombstones and contested heads."""

    def __init__(self, verify):
        self._verify = verify
        self._heads = {}

    def ingest(self, raw: bytes):
        _check(type(raw) is bytes and len(raw) <= LIMIT, "bounded signed bytes required")
        packet = strict_loads(raw)
        _check(type(packet) is dict and raw == canonical_bytes(packet), "noncanonical offer")
        _name(packet.get("issuer"))
        body = checked(packet, DOMAIN, packet["issuer"], self._verify)
        _header(body)
        key, seq = _key(body), body["sequence"]
        _check(key in self._heads or len(self._heads) < 256, "catalog scope full")
        prior, heads = self._heads.get(key, (0, {}))
        if seq < prior:
            return "STALE"
        if seq > prior:
            heads = {}
        ref = digest(PROFILE + "/offer", body)
        if len(heads) < 2:  # two witnesses suffice to quarantine equivocation
            heads[ref] = raw
        self._heads[key] = seq, heads
        if len(heads) > 1:
            return "CONFLICT"
        # A trusted issuer's unsupported successor must suppress the old head.
        validate(body)
        return "WITHDRAWN" if body.get("withdrawn") else "CURRENT"

    def snapshot(self):
        """Persist privately with an authenticated, rollback-protected checkpoint."""
        return tuple(v for key in sorted(self._heads)
                     for _, v in sorted(self._heads[key][1].items()))

    def refresh(self, origins, fetch, *, max_contacts=8):
        """Fetch an additive manifest section through caller-supplied read-only I/O.

        The caller supplies approved origins and enforces DNS/redirect/egress,
        size, timeout, privacy and total budget rules through the transport.
        Never contact a locator learned inside an advertisement.
        """
        _nat(max_contacts)
        _check(type(origins) in (tuple, list) and len(origins) <= max_contacts <= 32,
               "contact budget exceeded")
        for origin in origins:
            _url(origin, origin=True)
        results = []
        for origin in dict.fromkeys(origins):
            raw = fetch(origin + "/wwap/manifest")
            _check(type(raw) is bytes and len(raw) <= 1024 * 1024, "bounded manifest required")
            manifest = strict_loads(raw)
            _check(type(manifest) is dict, "expected manifest")
            records = manifest.get("service_catalog", [])
            _check(type(records) is list and len(records) <= 32, "invalid service catalog")
            for record in records:
                results.append(self.ingest(canonical_bytes(record)))
        return tuple(results)

    def _active(self, audience, now):
        for (issuer, _, _, scope), (_, heads) in self._heads.items():
            if audience != scope or len(heads) != 1:
                continue
            ref, raw = next(iter(heads.items()))
            try:
                data = validate(checked(strict_loads(raw), DOMAIN, issuer, self._verify))
            except (TypeError, ValueError):
                continue
            if not data.get("withdrawn") and now < data["expires"]:
                yield ref, data

    def offer(self, ref, *, audience, now):
        """Resolve the exact currently advertised body. No implied quote or grant."""
        _nat(now)
        _name(audience)
        for current, body in self._active(audience, now):
            if ref == current:
                return body
        raise ValueError("offer unavailable or superseded")

    def find(self, capability, **options):
        """Tuple of candidates. Use search() to inspect local coverage and truncation."""
        return self.search(capability, **options).matches

    def search(self, capability, *, audience, now, scope, observer, role="service",
             required=(), rows=(), trials=False, include_sponsored=False,
             effect=None, proof=None, asset_id=None, issuers=None, settlers=None,
             operation_state="NEW", limit=64, settlement_capability=None):
        """Rank new candidates. Never dispatch, replace, pay, or disclose."""
        _name(capability)
        _name(audience)
        _nat(now)
        _nat(limit)
        _check(0 < limit <= 256 and type(trials) is bool and type(include_sponsored) is bool,
               "invalid search policy")
        _check(operation_state == "NEW", "reconcile the original operation first")
        _check(role in ROLES, "unknown role")
        _names(required)
        for values in (issuers, settlers):
            if values is not None:
                _names(values)
        tracks = assess(rows, observer=observer, scope=scope, now=now)
        offers = list(self._active(audience, now))
        rails = {}
        for sid, s in offers:
            if (s["role"] == "settlement" and (settlers is None or s["issuer"] in settlers)
                    and (settlement_capability is None or s["capability"] == settlement_capability)):
                for r in s["rails"]:
                    rails.setdefault(_rail_key(r), []).append((sid, s, r))
        matches = []

        def add(ref, ad, rail=None, sid=None, s=None):
            sponsored = ad["sponsored"] or bool(s and s["sponsored"])
            if sponsored and not include_sponsored:
                return
            provider, settler = _subject(ad, rail), _subject(s, rail) if s else None
            track = tracks.get(provider, Track())
            other = tracks.get(settler, Track()) if s else None
            both = (track, other) if other else (track,)
            if any(t.adverse for t in both):
                return
            observed = all(t.useful and not t.unknown for t in both)
            if observed or trials:
                _check(len(matches) < 4096, "candidate budget exceeded, narrow the query")
                matches.append(Match(provider, settler, ref, sid, rail,
                                     "OBSERVED" if observed else "TRIAL", track, other, sponsored))

        for ref, ad in offers:
            if (ad["role"] != role or ad["capability"] != capability
                    or (issuers is not None and ad["issuer"] not in issuers)
                    or (effect is not None and ad["effect"] != effect)
                    or (proof is not None and ad["proof"] != proof)):
                continue
            if not ad["rails"] and asset_id is None and not required and settlers is None and settlement_capability is None:
                add(ref, ad)
            for rail in ad["rails"]:
                if asset_id is not None and rail["asset_id"] != asset_id:
                    continue
                key = _rail_key(rail)
                if role == "settlement":
                    if (settlement_capability is None or settlement_capability == capability) and (set(required) <= set(rail["operations"])
                            and (settlers is None or ad["issuer"] in settlers)):
                        add(ref, ad, key)
                else:
                    for sid, s, payment in rails.get(key, ()):
                        if (s["issuer"] in rail["allowed_issuers"]
                                and set(required).union(rail["operations"]) <= set(payment["operations"])):
                            add(ref, ad, key, sid, s)
        return Search(tuple(sorted(matches, key=_rank)[:limit]), len(matches), len(matches) > limit)
