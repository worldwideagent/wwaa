"""Offline dispatch only. No implicit state directory, discovery or signer."""

import sqlite3

from wwaa_core.canonical import strict_loads
from wwaa_core.liquidity import observe
from wwaa_core.liquidity_book import Lot, read_book


def _load(path):
    data = strict_loads(path.read_bytes())
    if not isinstance(data, dict):
        raise TypeError("expected a JSON object")
    return data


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
            from .observation_journal import append

            append(args.journal, manifest, report)
        return report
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
