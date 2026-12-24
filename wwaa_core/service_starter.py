"""Generate and check an offline integration example for the CORE-104 proposal."""

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import time

from .canonical import strict_loads
from .services import Directory, KEY, PROFILE, publish, validate

_MAX_BYTES = 65536
_MAX_ADVERTS = 16

_EXAMPLE = '''"""Offline exercise. Review every edit before running this file."""
import json
from pathlib import Path
import time

from wwaa_core.service_starter import demo_callbacks, inspect_folder


# Local fixtures only. Replace both callbacks for an isolated integration test.
# Never attach a live key to an arbitrary folder of advertisements.
pin, recognize = demo_callbacks()


def sign(issuer, statement):
    # Sandbox signer must authorize both this issuer and this exact statement.
    return pin(issuer, statement)


def verify(issuer, statement, signature):
    # Supply an independent, scoped trust policy here in your integration.
    return recognize(issuer, statement, signature)


def map_native(row):
    """Adapt one synthetic report. Replace field names and mapping by agreement."""
    def scoped_id(item):
        if type(item) is not str or not 0 < len(item) <= 128 or not item.strip():
            raise ValueError("missing or invalid scoped ID")
        return item

    # A missing list means the outcome was not reported. An empty list means
    # the operator reports no effects. Neither establishes independent absence.
    ids = row.get("effectIds")
    if ids is not None:
        if type(ids) is not list or len(ids) > 32:
            raise ValueError("invalid effect references")
        ids = [scoped_id(value) for value in ids]
    decision = row.get("decision")
    if decision not in ("eligible", "refused", "held", None):
        raise ValueError("unknown receiver decision")
    return {
        "action_id": scoped_id(row.get("actionId")),
        "attempt_id": scoped_id(row.get("attemptId")),
        "reported_decision": decision,
        "reported_effect_ids": ids,
        "basis": "operator_report_only",
        "independently_verified": False,
    }


if __name__ == "__main__":
    result = inspect_folder(Path(__file__).parent, int(time.time()), sign, verify)
    result["sample_report"] = map_native({
        "actionId": "demo-1", "attemptId": "try-1", "decision": "held",
    })
    print(json.dumps(result, indent=2))
'''

_PAID_NOTE = (
    "\n# Synthetic paid example only: the settlement function declared in\n"
    "# settlement.json is not implemented in this kit.\n"
)

_GUIDE = """# Offline service integration

From a trusted working directory with the SDK installed, run
`python -m wwaa_core.service_starter check <DIR>`. Supply `--now SECONDS`
for a synthetic Unix time. Exit 0 means the local offers matched in trial mode.
The checker treats every top-level `.json` file as an offer and does not
execute files from that directory. Put non-offer terms and observations in a
subdirectory such as `examination/`. After reviewing the source, run
`python <DIR>/integration.py` to exercise the editable callbacks.

## Checklist for the developer or coding agent

1. Edit one JSON file per current offer. Remove roles you do not provide or
   simulate. Keep provider, translator and settlement operator distinct. Set
   your issuer, role, capability, release, scope of disclosure (audience),
   endpoint, transport, effect, terms, proof policy, sequence and expiry.
   Use active offers only. Keep withdrawals and earlier revisions outside
   this offline snapshot. This checker does not maintain a live directory.
2. For a free service use `rails: []`. For a paid service include a compatible
   settlement offer for this local test. Pin allowed issuers, asset, exponent,
   finality, proof policy and required operations. Never send money in this test.
3. Run the checker. Change a settlement asset or audience, confirm it fails,
   then restore it. A standalone settlement offer can be inspected by itself.
4. The demo signs nothing real. It remembers random tokens for exact local
   statements. Replace both callbacks only for authorized sandbox fixtures.
   Independently verify issuer authority, freshness and audience before use.
5. Edit `map_native` for your own synthetic report. Keep the original bytes.
   Preserve unknown outcomes. Never treat a report as a verified use.
   Map the chosen offer to the existing API in a separately authorized client.
   Enforce current standing at the receiver. Test refusal, hold, successful
   execution, lost acknowledgement and retry against actual business records.
6. Agree who may retain, examine, correct and challenge evidence. Record the
   original unit, active contributors, decision and actual outcome separately.
   Keep private traces outside this folder. Reconcile fees, refunds and subsidy
   before claiming funded utility. Never publish private evidence by default.

The offline check neither qualifies a provider nor certifies compliance. It
does not verify release or terms immutability, compare the offer with the
implementation, publish, contact endpoints, call the service, settle,
authorize, establish ownership or award reputation. An execute offer therefore
needs a separate implementation test. Respect existing disclosure rules and
mandates for any subsequent use.
"""

_PAID_GUIDE_NOTE = (
    "\n## Synthetic paid example\n\n"
    "`settlement.json` is a synthetic placeholder only. The settlement function "
    "(`settle`, `reserve`, `status`, `reconcile`, `refund`) is not implemented "
    "in this kit. Replace it with a separately authorized settlement operator's "
    "verified offer before any paid test.\n"
)


def demo_callbacks():
    """Opaque in-memory pins for one run. No authentication outside the fixture."""
    pins = {}

    def sign(issuer, statement):
        token = secrets.token_hex(16)
        pins[token] = (issuer, statement)
        return token

    def verify(issuer, statement, token):
        return token in pins and pins[token] == (issuer, statement)

    return sign, verify


def template(role, capability, *, paid=False):
    """Build an illustrative offer. Free (`rails: []`) by default except settlement."""
    if role == "settlement":
        rails = [dict(
            rail_id="clearing", asset_id="KNC-GENESIS", exponent=6, proof_policy="book-v1",
            finality="booked", operations=["reserve", "status", "reconcile", "refund"],
            allowed_issuers=[],
        )]
        return dict(
            profile=PROFILE, issuer="demo:settlement", role="settlement",
            capability=capability, release="settlement-not-implemented-v1", sequence=1,
            expires=2000000000, audience="demo", transport="HTTPS",
            endpoint="https://settlement.example/api",
            terms="settlement-not-implemented-v1", effect="settle",
            proof="proof-v1", sponsored=False, rails=rails,
        )
    rails = []
    if paid:
        rails = [dict(
            rail_id="clearing", asset_id="KNC-GENESIS", exponent=6, proof_policy="book-v1",
            finality="booked", operations=["reserve", "status", "reconcile", "refund"],
            allowed_issuers=["demo:settlement"],
        )]
    return dict(
        profile=PROFILE, issuer=f"demo:{role}", role=role,
        capability=capability, release="v1", sequence=1, expires=2000000000,
        audience="demo", transport="HTTPS", endpoint=f"https://{role}.example/api",
        terms="settlement-not-implemented-v1" if paid else "terms-v1", effect="observe",
        proof="proof-v1", sponsored=False, rails=rails,
    )


def _reject_links(folder):
    if any(p.is_symlink() for p in (folder, *folder.parents)):
        raise ValueError("choose a directory without symlinks")


def _offer(body):
    ad = validate(body)
    if ad.get("withdrawn"):
        raise ValueError("use active offers only, not withdrawals")
    return ad


def initialize(folder, adverts=None, *, paid_example=False, integration=None):
    """Create a new folder with a free observing service by default.

    Pass paid_example=True for the synthetic three-role paid example whose
    settlement function is not implemented.
    """
    _reject_links(folder)
    capabilities = {
        "service": "temporal-standing.examine",
        "adapter": "record.translate",
        "settlement": "payment.settle",
    }
    if adverts is None:
        if paid_example:
            adverts = {role: template(role, cap, paid=True)
                       for role, cap in capabilities.items()}
        else:
            adverts = {"service": template("service", capabilities["service"], paid=False)}
    if not adverts or not set(adverts).issubset(capabilities):
        raise ValueError("expected service, adapter or settlement templates")
    has_settlement = paid_example or "settlement" in adverts
    guide = _GUIDE + (_PAID_GUIDE_NOTE if has_settlement else "")
    script = integration if integration is not None else (
        _EXAMPLE.replace("\npin,", _PAID_NOTE + "\npin,", 1) if has_settlement else _EXAMPLE
    )
    files = {"README.md": guide, "integration.py": script}
    for role, ad in adverts.items():
        if _offer(ad)["role"] != role:
            raise ValueError("template role mismatch")
        files[f"{role}.json"] = json.dumps(ad, indent=2) + "\n"
    folder.mkdir(mode=0o700)  # Reject even an existing empty directory.
    for name, content in files.items():
        with (folder / name).open("x", encoding="utf-8") as handle:
            handle.write(content)


def _read(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"{path.name}: expected a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError(f"{path.name}: expected a regular file")
        data = handle.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError(f"{path.name}: maximum size is {_MAX_BYTES} bytes")
    try:
        body = strict_loads(data)
        if not isinstance(body, dict):
            raise ValueError("expected JSON object")
        return _offer(body)
    except (ValueError, TypeError, KeyError) as error:
        raise ValueError(f"{path.name}: invalid advertisement ({error})") from error


def inspect_folder(folder, now, sign, verify):
    """Probe direct JSON files as a single offline snapshot, without active history."""
    _reject_links(folder)
    if type(now) is not int or not 0 <= now < 2**53:
        raise ValueError("expected nonnegative Unix seconds in the safe integer range")
    names = []
    with os.scandir(folder) as entries:
        for i, entry in enumerate(entries):
            if i >= 64:
                raise ValueError("maximum 64 directory entries")
            if entry.is_symlink():
                raise ValueError(f"{entry.name}: symlinks are not supported")
            if entry.name.endswith(".json"):
                names.append(entry.name)
    if not 1 <= len(names) <= _MAX_ADVERTS:
        raise ValueError(f"expected 1 to {_MAX_ADVERTS} JSON offers")
    ads = {name: _read(folder / name) for name in sorted(names)}
    directory = Directory(verify)
    seen = set()
    for name, ad in ads.items():
        key = tuple(ad[field] for field in KEY)
        if key in seen:
            raise ValueError(f"{name}: duplicate offer for this audience")
        seen.add(key)
        if ad["expires"] <= now:
            raise ValueError(f"{name}: expired advertisement")
        directory.ingest(publish(ad, lambda msg, who=ad["issuer"]: sign(who, msg)))
    results = []
    for name, ad in ads.items():
        candidates = directory.find(
            ad["capability"], role=ad["role"], audience=ad["audience"], now=now,
            observer="local:tester", scope="local:test", trials=True,
            issuers=[ad["issuer"]], limit=256, include_sponsored=True,
        )
        matches = [m for m in candidates if m.provider.issuer == ad["issuer"]
                   and m.provider.release == ad["release"]]
        if not matches:
            raise ValueError(f"{name}: no compatible active offer or settlement")
        routes = [
            dict(
                settler=m.settler.issuer if m.settler else None,
                rail=list(m.rail) if m.rail else None,
                sponsored=m.sponsored,
            )
            for m in matches
        ]
        results.append(dict(
            file=name,
            role=ad["role"],
            capability=ad["capability"],
            issuer=ad["issuer"],
            state=matches[0].state,
            offer_sponsored=ad["sponsored"],
            sponsored=any(m.sponsored for m in matches),
            settlers=sorted({m.settler.issuer for m in matches if m.settler}),
            routes=routes,
        ))
    return dict(
        profile=PROFILE,
        offline_ready=True,
        active=len(results),
        now=now,
        offers=results,
        mode="local_trial_only",
        implementation_verified=False,
        terms_resolved=False,
        independently_verified=False,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    init = commands.add_parser("init")
    init.add_argument("directory", type=Path)
    init.add_argument("--paid-example", action="store_true",
                      help="include synthetic adapter and unimplemented settlement offers")
    check = commands.add_parser("check")
    check.add_argument("directory", type=Path)
    check.add_argument("--now", type=int, help="Unix seconds for this check")
    args = parser.parse_args(argv)
    try:
        if args.action == "init":
            initialize(args.directory, paid_example=args.paid_example)
            print(json.dumps(dict(created=str(args.directory), profile=PROFILE,
                                  paid_example=args.paid_example)))
        else:
            now = args.now if args.now is not None else int(time.time())
            print(json.dumps(inspect_folder(args.directory, now, *demo_callbacks())))
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps(dict(offline_ready=False, error=str(error))))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
