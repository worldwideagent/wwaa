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
KEY = ("issuer", "role", "capability", "audience")
RENAMED = {"operations": "required"}
OPTIONS = ("effect", "proof", "terms", "release", "asset_id", "rail_id", "exponent",
           "proof_policy", "finality", "issuers", "settlers", "include_sponsored", "operations", "paid")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SUBJECT_FIELDS = {"issuer", "role", "capability", "release", "basis"}
ROW_FIELDS = {
    "subject", "observer", "scope", "authority", "operation", "unit", "series",
    "revision", "corrects", "observed", "mature", "expires", "outcome", "independent",
    "disputed", "payment_disputed", "funding", "funder", "net", "final",
}


class Refused(Exception):
    def __init__(self, kind, reason, status="refused"):
        super().__init__(reason)
        self.answer = {"status": status, "class": kind, "reason": str(reason)}


class Unsupported(Exception):
    pass


class Trust:
    """The authentication profile EXAM-ED25519/0.1 of the suite."""

    def __init__(self, entries):
        if type(entries) is not list:
            raise ValueError("trust must be a list")
        self.entries = entries
        for entry in entries:
            if (type(entry) is not dict
                    or not {"issuer", "public_key", "roles", "audiences"} <= entry.keys()
                    or not entry.keys() <= {"issuer", "public_key", "roles", "audiences", "capabilities"}):
                raise ValueError("invalid trust entry")
            services._name(entry["issuer"])
            if type(entry["public_key"]) is not str or not re.fullmatch(r"[0-9A-Fa-f]{64}", entry["public_key"]):
                raise ValueError("invalid trust public key")
            for field in ("roles", "audiences", "capabilities"):
                if field not in entry:
                    continue
                values = entry[field]
                if type(values) is not list:
                    raise ValueError("trust scopes must be lists")
                for value in values:
                    services._name(value)
            if any(role not in services.ROLES for role in entry["roles"]):
                raise ValueError("invalid trust role")

    def allowed(self):
        """Every (issuer, key, role, audience, capability) that may sign. None stands for all capabilities."""
        return {(e["issuer"], e["public_key"].lower(), role, audience, capability) for e in self.entries
                for role in e["roles"] for audience in e["audiences"] for capability in e.get("capabilities", [None])}

    def __call__(self, issuer, message, signature):
        body = json.loads(message.split(b"\0", 1)[1])
        for e in self.entries:
            if (e["issuer"] == issuer and body.get("role") in e["roles"]
                    and body.get("audience") in e["audiences"]
                    and ("capabilities" not in e or body.get("capability") in e["capabilities"])):
                try:
                    if re.fullmatch(r"[0-9a-f]{128}", signature):
                        raw = bytes.fromhex(signature)
                        Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["public_key"])).verify(raw, message)
                        return True
                except (InvalidSignature, ValueError, TypeError):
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
    data = parsed(bounded(raw))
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
    except (TypeError, ValueError) as e:
        raise Refused("MALFORMED", e) from None
    body = checked(raw)
    try:
        record = services.publish(body, lambda message: key.sign(message).hex())
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise Refused("MALFORMED", e) from None
    return {"record": record.decode()}


def bounded(record):
    if type(record) is not str:
        raise Refused("MALFORMED", "record must be JSON text")
    try:
        raw = record.encode("utf-8")
    except UnicodeError as e:
        raise Refused("MALFORMED", e) from None
    if len(raw) > services.RECORD_LIMIT:
        raise Refused("MALFORMED", "record text too long")
    return raw


def offer_verify(record, trust):
    raw = bounded(record)
    try:
        services.Directory(Trust(trust)).ingest(raw)
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise refusal(parsed(record), e, signed=True) from None
    body = {k: v for k, v in parsed(record).items() if k != "signature"}
    return {"kind": kind_of(body), "body": body}


def played(now, trust, steps):
    services._nat(now)
    authenticator = Trust(trust)
    directory = services.Directory(authenticator)
    if type(steps) is not list:
        raise ValueError("steps must be a list")
    for place, step in enumerate(steps):
        if type(step) is not dict:
            raise ValueError("each step must be an object")
        if set(step) == {"now"}:
            services._nat(step["now"])
            now = step["now"]
        elif set(step) == {"restart"} and step["restart"] is True:
            directory = services.Directory.restore(directory.snapshot(), authenticator, incomplete=directory.incomplete,
                                                   dropped=directory.dropped, unreadable=directory.unreadable)
        elif set(step) == {"handover"} and place == 0:
            directory = successor(step["handover"], authenticator)
        elif set(step) == {"all_sources"}:
            reread(directory, step["all_sources"])
        elif set(step) == {"trust"}:
            before, authenticator.entries = authenticator.allowed(), Trust(step["trust"]).entries
            if any(one not in before and (*one[:4], None) not in before for one in authenticator.allowed()):
                directory.key_accepted()
        elif set(step) == {"ingest", "source"}:
            services._name(step["source"])
            if type(step["ingest"]) is not str:
                raise ValueError("a record is JSON text")
            keep(directory, step["ingest"].encode())
        else:
            raise ValueError("unknown or malformed directory step")
    return directory, now


def successor(state, authenticator):
    if type(state) is not dict or set(state) != {"records", "refused", "dropped", "floors", "unreadable"}:
        raise ValueError("a state has exactly five members")
    if type(state["records"]) is not list or any(type(r) is not str for r in state["records"]):
        raise ValueError("records are JSON texts")
    missing = []
    for name in ("dropped", "floors"):
        if type(state[name]) is not list:
            raise ValueError(f"{name} is a list")
        for entry in state[name]:
            if type(entry) is not dict or set(entry) != {*KEY, "sequence"} or entry["role"] not in services.ROLES:
                raise ValueError(f"an entry of {name} names a key and a sequence")
            missing.append((name, tuple(entry[part] for part in KEY), entry["sequence"]))
    held = services.Directory.restore([r.encode() for r in state["records"]], authenticator).snapshot()
    top = {}
    for raw in held:
        body = json.loads(raw)
        top[tuple(body[part] for part in KEY)] = body["sequence"]
    # The library has one list. A floor whose record is there is none any more.
    kept = [(key, sequence) for name, key, sequence in missing
            if name == "dropped" or type(sequence) is not int or sequence != top.get(key)]
    return services.Directory.restore([r.encode() for r in state["records"]], authenticator,
                                      incomplete=state["refused"], dropped=kept, unreadable=state["unreadable"])


def reread(directory, records):
    if type(records) is not list or any(type(r) is not str for r in records):
        raise ValueError("all_sources is a list of JSON texts")
    pages = [records[n:n + services.MAX_CATALOG] for n in range(0, max(len(records), 1), services.MAX_CATALOG)]
    if len(pages) > services.MAX_ORIGINS:
        raise Unsupported("more records than the library reads at once")
    manifests = {f"https://source-{n}.example": page for n, page in enumerate(pages)}
    directory.refresh(tuple(manifests), lambda url: services.canonical_bytes(
        {"service_catalog": [json.loads(r) for r in manifests[url.removesuffix("/wwap/manifest")]]}),
        max_contacts=len(manifests), all_sources=True)


def keep(directory, raw):
    try:
        directory.ingest(raw)
    except (KeyError, TypeError, ValueError, UnicodeError):
        pass  # A refused record does not end the run.


def directory_run(now, trust, steps, query):
    try:
        directory, now = played(now, trust, steps)
        if type(query) is not dict or not {"role", "capability", "audience"} <= query.keys():
            raise ValueError("query needs role, capability and audience")
        query = dict(query)
        options = {RENAMED.get(k, k): query.pop(k) for k in OPTIONS if k in query}
        role, capability, audience = (query.pop(k) for k in ("role", "capability", "audience"))
        missing = sorted(query) + [k for k in options if k not in SEARCH]
        result = directory.search(capability, audience=audience, now=now, scope="exam", observer="exam",
                                  role=role, trials=True, limit=256,
                                  **{k: v for k, v in options.items() if k in SEARCH})
    except services.OverBudget as e:
        raise Unsupported(e) from None
    except (KeyError, TypeError, ValueError) as e:
        raise Refused("MALFORMED", e) from None
    if missing:  # A malformed need is refused first.
        raise Unsupported("search has no option for " + ", ".join(missing))
    if result.truncated:
        raise Unsupported("more candidates than one page of the library")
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
    try:
        directory, _ = played(now, trust, steps)
    except (KeyError, TypeError, ValueError) as e:
        raise Refused("MALFORMED", e) from None
    held = {services._key(body): body["sequence"] for body in map(json.loads, directory.snapshot())}
    state = {"records": [raw.decode() for raw in directory.snapshot()], "refused": directory.incomplete,
             "dropped": [], "floors": [], "unreadable": directory.unreadable}
    for key, sequence in directory.dropped:
        state["dropped" if held.get(key) == sequence else "floors"].append(dict(zip(KEY, key)) | {"sequence": sequence})
    return state


def validate_row(r):
    if type(r) is not dict or set(r) != ROW_FIELDS:
        raise ValueError("evidence row has missing or unknown members")
    subject = r["subject"]
    if type(subject) is not dict or set(subject) != SUBJECT_FIELDS:
        raise ValueError("evidence subject has missing or unknown members")
    for field in SUBJECT_FIELDS:
        services._name(subject[field])
    if subject["role"] not in services.ROLES:
        raise ValueError("invalid evidence role")
    for field in ("observer", "scope", "authority", "operation", "unit", "series", "revision"):
        services._name(r[field])
    for field in ("corrects", "funder"):
        if r[field] is not None:
            services._name(r[field])
    for field in ("observed", "mature", "expires"):
        services._nat(r[field])
    for field in ("independent", "disputed", "payment_disputed", "final"):
        if type(r[field]) is not bool:
            raise ValueError("evidence flags must be booleans")
    if r["outcome"] not in ("useful", "adverse", "unknown", "censored"):
        raise ValueError("invalid evidence outcome")
    if r["funding"] not in ("independent_knc", "sponsored", "related", "free", "other"):
        raise ValueError("invalid evidence funding")
    amount(r["net"])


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


def evidence_assess(observer, scope, now, rows=None, raw=None):
    if (rows is None) == (raw is None):
        raise Refused("MALFORMED", "supply exactly one of rows and raw")
    if raw is not None:
        rows = parsed(raw)
    try:
        services._name(observer)
        services._name(scope)
        services._nat(now)
        if type(rows) is not list:
            raise ValueError("rows must be a list")
        for r in rows:
            validate_row(r)
        # A row from a later time is not used. Its name must not catch a correction that means another row.
        later = [r for r in rows if r["observed"] > now]
        linked_rows = linked([r for r in rows if not r["observed"] > now]) + linked(later)
        tracks = assess(linked_rows, observer=observer, scope=scope, now=now)
    except Refused:
        raise
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise Refused("MALFORMED", e) from None
    return [{"subject": {"issuer": s.issuer, "role": s.role, "capability": s.capability, "release": s.release,
                         "basis": s.binding},
             "useful": t.useful, "adverse": t.adverse, "unknown": t.unknown, "expired": t.expired,
             "funders": t.knc_backers, "net": str(t.knc_micro)} for s, t in tracks.items()]


def known_case(slug):
    if type(slug) is not str:
        raise Refused("MALFORMED", "case slug must be text")
    if slug not in verticals.PROFILES:
        raise Refused("UNSUPPORTED", f"unknown case {slug}")


def case_evaluate(slug, facts=None, raw=None):
    if (facts is None) == (raw is None):
        raise Refused("MALFORMED", "supply exactly one of facts and raw")
    if raw is not None:
        facts = parsed(raw)
    try:
        return {"result": verticals.evaluate(slug, facts)["status"]}
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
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
        if type(request) is not dict:
            raise Refused("MALFORMED", "request must be an object")
        operation = request.get("op")
        if type(operation) is not str:
            raise Refused("MALFORMED", "operation name must be text")
        if operation not in OPERATIONS:
            raise Unsupported("unknown operation")
        inputs = {} if operation == "capabilities" else request.get("input")
        if type(inputs) is not dict or any(type(k) is not str for k in inputs):
            raise Refused("MALFORMED", "input must be an object")
        if operation == "case.evaluate":  # Names come before everything else in the request.
            known_case(inputs.get("slug"))
        if type(request.get("id")) is not str or not request.keys() <= {"id", "op", "input"}:
            raise Refused("MALFORMED", "a request has the members id, op and input, and its id is text")
        parameters = inspect.signature(OPERATIONS[operation]).parameters
        unknown = sorted(set(inputs) - set(parameters))
        missing = sorted(name for name, parameter in parameters.items()
                         if parameter.default is inspect.Parameter.empty and name not in inputs)
        if unknown or missing:
            detail = []
            if unknown:
                detail.append("unknown input members: " + ", ".join(unknown))
            if missing:
                detail.append("missing input members: " + ", ".join(missing))
            raise Refused("MALFORMED", "; ".join(detail))
        return {"status": "ok", "value": OPERATIONS[operation](**inputs)}
    except Unsupported as e:
        return {"status": "unsupported", "reason": str(e)}
    except Refused as e:
        return e.answer


def main():
    for line in sys.stdin:
        request = None
        try:
            request = json.loads(line, object_pairs_hook=services._pairs,
                                 parse_int=lambda text: -0.0 if text == "-0" else int(text))
        except (TypeError, ValueError, UnicodeError, RecursionError) as e:
            response = Refused("MALFORMED", e).answer
        else:
            response = answer(request)
        identifier = request.get("id") if type(request) is dict else None
        print(json.dumps({"id": identifier if type(identifier) is str else "", **response}), flush=True)


if __name__ == "__main__":
    main()
