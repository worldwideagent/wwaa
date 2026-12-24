"""Optional private archive of canonical reports, separate from asset storage."""

import os
import tempfile
from collections import defaultdict
from pathlib import Path

from wwaa_core.canonical import canonical_bytes, digest, strict_loads
from wwaa_core.liquidity import PROFILE, SCHEMAS, evidence_pin


class ObservationDisagreement(ValueError):
    """Two reports of the same inputs differ. Both files stay in the archive."""


def _content(report):
    record = report.copy()
    key = record.pop("report_digest")
    if key != digest(PROFILE + "/report", record) or record["profile"] != PROFILE:
        raise ValueError("invalid observation digest")
    return key, record


def _check(root, inputs):
    """Compare decisions, ignoring observer-specific names and linked receipts.

    A new report schema can decide differently on the same inputs by design, so
    reports are compared with others of their own schema.
    """
    results = defaultdict(set)
    for path in root.glob(inputs + ".*.json"):
        key, record = _content(strict_loads(path.read_bytes()))
        if path.name != f"{inputs}.{key}.json":
            raise ValueError("corrupt observation archive")
        for field in ("observer", "evidence_digest", "previous", "corrects"):
            record.pop(field, None)
        if record.get("schema") not in SCHEMAS:
            raise ValueError("unknown observation schema")
        results[record["schema"]].add(canonical_bytes(record))
    if not results or any(len(reports) > 1 for reports in results.values()):
        raise ObservationDisagreement(
            "observation disagreement retained, pause experiment"
        )


def append(directory, manifest, report):
    """Archive outputs of observe(). The caller retains evidence and latest pins."""
    key, record = _content(report)
    root = Path(directory)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = None
    if prior := record.get("previous"):
        if len(prior) != 64 or any(c not in "0123456789abcdef" for c in prior):
            raise ValueError("invalid prior digest")
        matches = list(root.glob("*." + prior + ".json"))
        if len(matches) != 1:
            raise ValueError("missing or ambiguous predecessor")
        parent = matches[0].name.split(".")[0]
        _check(root, parent)
    if manifest is None:
        inputs = digest(PROFILE + "/balance", record["book"]["book_digest"])
    else:
        if (
            record["evidence_digest"] != evidence_pin(manifest)
            or "UNPINNED_EVIDENCE" in record["stop_reasons"]
        ):
            raise ValueError("journal requires a pinned daily cut")
        # Compare observers of the same input history. A correction retains a
        # parent link even when the two reporters used different receipt IDs.
        inputs = evidence_pin(
            dict(
                manifest,
                observer="0" * 64,
                previous=parent,
                corrects=parent if record["corrects"] else None,
            )
        )
    target = root / f"{inputs}.{key}.json"
    data = canonical_bytes(report)
    with tempfile.NamedTemporaryFile(dir=root) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, target)
        except FileExistsError:
            if target.read_bytes() != data:
                raise ValueError("existing observation differs")
    descriptor = os.open(root, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _check(root, inputs)
    return target
