"""Offline dispatch only. No implicit state directory, discovery or signer."""

import json
import sqlite3
import sys

from wwaa_core.canonical import strict_loads
from wwaa_core.liquidity import observe
from wwaa_core.liquidity_book import Lot, read_book

from .observation_journal import ObservationDisagreement, append

DISAGREEMENT_EXIT = 3


def _load(path):
    data = strict_loads(path.read_bytes())
    if not isinstance(data, dict):
        raise TypeError("expected a JSON object")
    return data


def _pause():
    """Tell the operator that this is a safety pause and not a malformed input.

    The archive's file names are digests that can link private reports, so
    neither stream shows them.
    """
    report = {"state": "UNKNOWN", "stop_reasons": ["OBSERVER_DISAGREEMENT"]}
    print(json.dumps(report, sort_keys=True), flush=True)
    print(
        "Observers disagree. Both reports were kept. Pause and review them.",
        file=sys.stderr,
    )
    raise SystemExit(DISAGREEMENT_EXIT)


def inspect_local(args):
    try:
        scope = _load(args.scope) if args.scope else {}
        manifest = _load(args.manifest) if args.manifest else None
        previous = _load(args.previous) if args.previous else None
        if set(scope) - {
            "operating",
            "excluded",
            "lots",
            "genesis_stamp",
            "as_of_stamp",
            "clock_checkpoints",
        }:
            raise ValueError("unknown scope field")
        scope["lots"] = [Lot(**item) for item in scope.get("lots", [])]
        if manifest is not None:
            scope.setdefault("as_of_stamp", manifest["end"])
        report = observe(
            read_book(args.book, **scope),
            manifest,
            expected_digest=args.expected_digest,
            previous=previous,
        )
        if args.journal:
            append(args.journal, manifest, report)
        return report
    except ObservationDisagreement:
        _pause()
    except (
        sqlite3.Error,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        AttributeError,
    ):
        # Never print participant identifiers, SQL rows or private validation inputs.
        raise ValueError("Invalid liquidity snapshot, evidence or checkpoint") from None
