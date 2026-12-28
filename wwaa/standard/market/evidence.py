"""Local observations under an explicit policy and at an explicit time (MKT-021 to 025)."""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from operator import itemgetter

from .. import bodies, records, trade
from ..data.schema import strictly_sorted
from ..encoding import canonical, digest, parse, raw_digest
from ..errors import Refused
from ..records import Record, seconds_between
from .calls import bind, form

PPM = 1_000_000


def _policy(record: Record) -> None:
    form(strictly_sorted(record["criteria"]), "criteria")
    form(strictly_sorted(list(map(itemgetter("identity"), record["observers"]))), "observers")
    bind(record["prior_passes"] < record["prior_owners"], "prior_passes")


def read_observations(raw: bytes) -> tuple[list[Record], dict[str, Record]]:
    """Read the Submit body. Authenticate the response and its records before relying on them."""
    try:
        reply = bodies.read_reply("submit", parse(raw))
    except bodies.Unreadable as exc:
        raise Refused("MALFORMED", "observations reply") from exc
    observed, jobs = [], {}
    for record in reply["records"]:
        kind = record["type"]
        if kind not in ("wwap.observation", "wwap.acceptance", "wwap.order"):
            continue
        records.check(record, kind)
        if kind == "wwap.observation":
            observed.append(record)
        else:
            workers = (
                [record["audience"]]
                if kind == "wwap.acceptance"
                else sorted({s["payee"] for s in record["slices"]})
            )
            jobs[digest(record)] = {
                "workers": workers,
                "caller": record["caller"],
                "issued_at": record["issued_at"],
            }
    return observed, jobs


def score(
    policy: Record,
    worker: str,
    as_of: str,
    setup_since: str | None,
    reports: Sequence[tuple[str, Record]],
    jobs: Mapping[str, Record],
) -> Record:
    """Pair each verified observation with the identity that supplied it. Keep the latest per job."""
    records.check(policy, "wwap.evidence-policy")
    owners = {o["identity"]: o["owner"] for o in policy["observers"]}
    latest = {}
    for sender, row in reports:
        issuer = row["issuer"]
        if sender != issuer or issuer not in owners or row["subject"] != worker:
            continue
        if row["criterion"] not in policy["criteria"] or row["issued_at"] > as_of:
            continue
        name = trade.job_of(row)
        job = jobs.get(name)
        if not job or job["caller"] != issuer or worker not in job["workers"]:
            continue
        key = (row["issued_at"], digest(row))
        if name not in latest or key > latest[name][0]:
            latest[name] = key, row

    window = policy["window_seconds"]
    groups = defaultdict(list)
    used = []
    for name, ((_, fingerprint), row) in latest.items():
        started = jobs[name]["issued_at"]
        age = seconds_between(started, as_of)
        if not 0 <= age < window or row["result"] == "unresolved":
            continue
        if {"same-owner", "related-person", "paid-by-subject"}.intersection(row["relations"]):
            continue
        passed = row["result"] == "pass"
        if passed and setup_since and started < setup_since:
            continue
        groups[owners[row["issuer"]]].append((window - age, passed))
        used.append(fingerprint)

    known = len(groups) >= policy["min_owners"]
    total = policy["prior_owners"] * window
    passed = policy["prior_passes"] * window
    if known:
        for facts in groups.values():
            top = max(w for w, _ in facts)
            total += top
            passed += top * sum(w for w, ok in facts if ok) // sum(w for w, _ in facts)
    return {
        "known": known,
        "owners": len(groups),
        "score_ppm": PPM * passed // total,
        "evidence_digest": raw_digest(canonical(sorted(used))),
    }


def counts(shown: object) -> bool:
    """A score cannot be interpreted without the policy and instant to which it belongs."""
    return (
        isinstance(shown, dict)
        and bool(shown.get("policy_digest") and shown.get("as_of"))
        and "score_ppm" in shown
    )
