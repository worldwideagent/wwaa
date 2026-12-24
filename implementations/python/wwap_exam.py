"""Connect the Python SDK to the WWAA-IMPL-EXAM/0.1 test interface.

Reads one JSON request per line and writes one answer per line. The interface is
described in wwaa-spec, conformance/independent-implementation/INTERFACE.md.
This file translates names. Every decision comes from wwaa_core. Test keys only.
"""
import inspect
import json
import platform
import re
import sys
from collections import defaultdict

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from wwaa_core import services, verticals
from wwaa_core.canonical import canonical_bytes
from wwaa_core.service_evidence import Subject, Use, assess

SEARCH = inspect.signature(services.Directory.search).parameters
RENAMED = {"operations": "required"}
OPTIONS = ("effect", "proof", "terms", "release", "asset_id", "rail_id", "exponent",
           "proof_policy", "finality", "issuers", "settlers", "include_sponsored", "operations", "paid")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class Refused(Exception):
    def __init__(self, kind, reason, status="refused"):
        super().__init__(reason)
        self.answer = {"status": status, "class": kind, "reason": str(reason)}


class Unsupported(Exception):
    pass


class Trust:
    """The authentication profile EXAM-ED25519/0.1 of the suite."""

    def __init__(self, entries):
        self.entries = entries

    def __call__(self, issuer, message, signature):
        body = json.loads(message.split(b"\0", 1)[1])
        for e in self.entries:
            if (e["issuer"] == issuer and body.get("role") in e["roles"]
                    and body.get("audience") in e["audiences"]):
                try:
                    raw = bytes.fromhex(signature)
                    if len(signature) == 128 and signature == signature.lower():
                        Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["public_key"])).verify(raw, message)
                        return True
                except (InvalidSignature, ValueError):
                    pass
        return False


def parsed(raw):
    try:
        return services.parse_json(raw)
    except (TypeError, ValueError, UnicodeError) as e:
        raise Refused("MALFORMED", e) from None


def amount(text):
    if type(text) is not str or not re.fullmatch(r"0|[1-9][0-9]*", text):
        raise Refused("MALFORMED", "net is not decimal text")
    return int(text)


def kind_of(body):
    return "withdrawal" if body.get("withdrawn") is True else "offer"


def named(value):
    try:
        services._name(value)
    except (TypeError, ValueError):
        return False
    return True


def refusal(data, error, signed=False):
    """The first class that fits, in the order of the profile, section 3."""
    try:
        head = {k: data[k] for k in services.BASE}
        services._recognizable_header(head | {"profile": services.PROFILE})
        signature = data["signature"] if signed else "x"
        readable = named(head["profile"]) and type(signature) is str and signature != ""
    except (KeyError, TypeError, ValueError):
        readable = False
    if not readable:
        return Refused("MALFORMED", error)
    if not services._PROFILE_RE.fullmatch(head["profile"]):
        return Refused("UNSUPPORTED", error)
    if isinstance(error, services.Unauthentic):
        return Refused("UNAUTHENTIC", error)
    return Refused("MALFORMED" if head["profile"] == services.PROFILE else "UNSUPPORTED", error)


def checked(raw):
    data = parsed(raw)
    try:
        return services.validate(data)
    except (KeyError, TypeError, ValueError) as e:
        raise refusal(data, e) from None


def offer_check(raw):
    body = checked(raw)
    return {"kind": kind_of(body), "body": body}


def offer_sign(raw, secret_key):
    try:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret_key))
    except ValueError as e:
        raise Refused("MALFORMED", e) from None
    body = checked(raw)
    return {"record": services.publish(body, lambda message: key.sign(message).hex()).decode()}


def bounded(record):
    """The library reads no longer text, so it has no class for one."""
    raw = record.encode()
    if len(raw) > services.MANIFEST_LIMIT:
        raise Unsupported("longer than this program reads")
    return raw


def offer_verify(record, trust):
    try:
        services.Directory(Trust(trust)).ingest(bounded(record))
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise refusal(parsed(record), e, signed=True) from None
    body = {k: v for k, v in parsed(record).items() if k != "signature"}
    return {"kind": kind_of(body), "body": body}


def played(now, trust, steps):
    trust = Trust(trust)
    directory = services.Directory(trust)
    for step in steps:
        if "now" in step:
            now = step["now"]
        elif "restart" in step:
            directory = services.Directory.restore(directory.snapshot(), trust, incomplete=directory.incomplete,
                                                   dropped=directory.dropped)
        else:
            keep(directory, bounded(step["ingest"]))
    return directory, now


def keep(directory, raw):
    try:
        directory.ingest(raw)
    except (KeyError, TypeError, ValueError, UnicodeError):
        pass  # A refused record does not end the run.


def directory_run(now, trust, steps, query):
    directory, now = played(now, trust, steps)
    query = dict(query)
    options = {RENAMED.get(k, k): query.pop(k) for k in OPTIONS if k in query}
    role, capability, audience = (query.pop(k) for k in ("role", "capability", "audience"))
    missing = sorted(query) + [k for k in options if k not in SEARCH]
    if missing:
        raise Unsupported("search has no option for " + ", ".join(missing))
    result = directory.search(capability, audience=audience, now=now, scope="exam", observer="exam",
                              role=role, trials=True, limit=256, **options)
    found = []
    for m in result.matches:
        offer = directory.offer(m.offer_id, audience=audience, now=now)
        settler = directory.offer(m.settlement_id, audience=audience, now=now) if m.settlement_id else None
        found.append({
            "issuer": offer["issuer"], "sequence": offer["sequence"], "release": offer["release"],
            "settler": settler and settler["issuer"], "settler_sequence": settler and settler["sequence"],
            "rail": m.rail and dict(zip(services.RAIL, m.rail)), "sponsored": m.sponsored,
        })
    return {"candidates": found, "complete": result.complete}


def directory_export(now, trust, steps):
    directory, _ = played(now, trust, steps)
    return {"records": [raw.decode() for raw in directory.snapshot()]}


def linked(rows):
    """Number text revisions as the library does: one more than the revision they correct."""
    numbered, made, waiting = [], {}, list(rows)

    def use(r, number, prior):
        s = r["subject"]
        return Use(Subject(s["issuer"], s["role"], s["capability"], s["release"], s["basis"]),
                   r["observer"], r["scope"], r["authority"], r["operation"], r["unit"], r["series"],
                   r["observed"], r["mature"], r["expires"], outcome=r["outcome"], independent=r["independent"],
                   revision=number, funding=r["funding"], group=r["funder"], net_micro=amount(r["net"]),
                   final=r["final"], disputed=r["disputed"], payment_disputed=r["payment_disputed"], prior=prior)

    def key(r, revision):
        if DIGEST.fullmatch(revision):  # It names one row anywhere. The library then breaks both histories.
            return r["observer"], r["scope"], revision
        return (r["observer"], r["scope"], r["series"], r["authority"], r["operation"], r["unit"],
                r["subject"]["role"], revision)

    for r in rows:
        if not named(r["revision"]) or r["corrects"] is not None and not named(r["corrects"]):
            raise ValueError("a revision needs a name")

    # Exact copies are one row. Two different rows with one name leave open which one a correction means.
    carriers = defaultdict(set)
    for r in rows:
        carriers[key(r, r["revision"])].add(json.dumps(r, sort_keys=True))

    def clear(name):
        return name in made and len(carriers[name]) == 1

    while waiting:
        ready = [r for r in waiting if r["corrects"] is None or clear(key(r, r["corrects"]))]
        if not ready:  # What remains corrects a revision that nobody supplied, an unclear one, or itself.
            return numbered + [use(r, 2, "unknown-revision") for r in waiting]
        for r in ready:
            before = made.get(key(r, r["corrects"])) if r["corrects"] is not None else None
            row = use(r, before.revision + 1 if before else 1, before and before.fingerprint())
            numbered.append(row)
            made.setdefault(key(r, r["revision"]), row)
            waiting.remove(r)
    return numbered


def evidence_assess(observer, scope, now, rows):
    try:
        # A row from a later time is not used. Its name must not catch a correction that means another row.
        later = [r for r in rows if r["observed"] > now]
        linked_rows = linked([r for r in rows if not r["observed"] > now]) + linked(later)
        tracks = assess(linked_rows, observer=observer, scope=scope, now=now)
    except (KeyError, TypeError, ValueError) as e:
        raise Refused("MALFORMED", e) from None
    return [{"subject": {"issuer": s.issuer, "role": s.role, "capability": s.capability, "release": s.release,
                         "basis": s.binding},
             "useful": t.useful, "adverse": t.adverse, "unknown": t.unknown, "expired": t.expired,
             "funders": t.knc_backers, "net": str(t.knc_micro)} for s, t in tracks.items()]


def case_evaluate(slug, facts):
    if slug not in verticals.PROFILES:
        raise Refused("UNSUPPORTED", f"unknown case {slug}")
    try:
        return {"result": verticals.evaluate(slug, facts)["status"]}
    except (KeyError, TypeError, ValueError) as e:
        raise Refused("MALFORMED", e) from None


def capabilities():
    supported = [k for k in OPTIONS if RENAMED.get(k, k) in SEARCH]
    return {
        "schema": "WWAA-IMPL-CAPABILITIES/0.1",
        "implementation": {
            "name": "wwaa-sdk", "version": "5.6.2", "vendor": "WWAA", "language": "Python",
            "runtime": f"{platform.python_implementation()} {platform.python_version()}",
            "source_available": True, "source_reference": "https://github.com/worldwideagent/wwaa",
        },
        "interface": "WWAA-IMPL-EXAM/0.1", "profiles": [services.PROFILE],
        "auth_profiles": ["EXAM-ED25519/0.1"], "operations": sorted(OPERATIONS),
        "roles": list(services.ROLES),
        "query_requirements": ["role", "capability", "audience", *supported],
        "limits": ["Test adapter around the library. It opens no network connection and holds only public test keys."],
    }


OPERATIONS = {
    "capabilities": capabilities,
    "canonical": lambda raw: {"bytes": canonical_bytes(parsed(raw)).hex()},
    "offer.check": offer_check,
    "offer.signing_input": lambda raw: {"bytes": (services.DOMAIN + canonical_bytes(checked(raw))).hex()},
    "offer.sign": offer_sign,
    "offer.verify": offer_verify,
    "directory.run": directory_run,
    "directory.export": directory_export,
    "evidence.assess": evidence_assess,
    "case.evaluate": case_evaluate,
}


def answer(request):
    try:
        if request["op"] not in OPERATIONS:
            raise Unsupported("unknown operation")
        return {"status": "ok", "value": OPERATIONS[request["op"]](**request.get("input") or {})}
    except Unsupported as e:
        return {"status": "unsupported", "reason": str(e)}
    except Refused as e:
        return e.answer


def main():
    for line in sys.stdin:
        request = json.loads(line)
        print(json.dumps({"id": request["id"], **answer(request)}), flush=True)


if __name__ == "__main__":
    main()
