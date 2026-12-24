"""SPINE ingress and explicit revision promotion (WWAA v5.6 pp. 100–102)."""

from __future__ import annotations

import json
import warnings
from dataclasses import dataclass, field

from .canonical import canonical_bytes, digest
from .spine_journal import StaleRevision

_UNSET = object()


@dataclass(frozen=True)
class Episode:
    revision: str
    source: str
    content: bytes
    believed: bool = field(default=False, init=False)

    @property
    def payload(self):
        return json.loads(self.content)


class Spine:
    """A local authority in memory. The ingress interface has no promotion capability.

    Everything is lost when the process ends. Use StateJournal in spine_journal for
    State that must persist, with dependencies and evidence that can be withdrawn.
    """

    def __init__(self, adjudicator: object, releaser: object):
        if adjudicator is None or releaser is None or adjudicator is releaser:
            raise ValueError("distinct authority capabilities required")
        self._adjudicator = adjudicator
        self._releaser = releaser
        self._episodes: dict[str, Episode] = {}
        self._heads: dict[tuple[str, str], str] = {}
        self._history: list[dict] = []

    def ingest(self, source: str, payload) -> Episode:
        if not source:
            raise ValueError("source required")
        revision = digest("spine.episode", [source, payload, len(self._episodes)])
        event = Episode(revision, source, canonical_bytes(payload))
        self._episodes[revision] = event
        return event

    def promote(
        self,
        revision: str,
        name: str,
        capability: object,
        *,
        kind: str = "State",
        stage: str = "approved",
        expected: str | None | object = _UNSET,
    ) -> None:
        """Move one revision to the next stage.

        Pass expected=head(name, kind) as it was when the promotion was decided, or
        None for a name without a head. A changed head raises StaleRevision.
        """
        if revision not in self._episodes or not name:
            raise ValueError("unknown episode or empty name")
        if kind == "State" and stage == "approved":
            if capability is not self._adjudicator:
                raise PermissionError("adjudicator required")
        elif kind == "Procedures":
            if capability is not self._releaser:
                raise PermissionError("release authority required")
            previous = next(
                (
                    r["stage"]
                    for r in reversed(self._history)
                    if r["kind"] == kind
                    and r["name"] == name
                    and r["revision"] == revision
                ),
                None,
            )
            if stage is None or stage != {
                None: "candidate",
                "candidate": "canary",
                "canary": "stable",
            }.get(previous):
                raise ValueError("invalid release order")
        else:
            raise ValueError("unsupported promotion")
        current, moves = self.head(name, kind), stage in {"approved", "stable"}
        if expected is not _UNSET and expected != current:
            raise StaleRevision("the head changed since this promotion was decided")
        if expected is _UNSET and moves and current is not None:
            warnings.warn(
                f"promote() replaces the head of {name!r} without a check. Pass "
                "expected=. A later release requires it.",
                DeprecationWarning,
                stacklevel=2,
            )
        self._note(kind, name, revision, stage)
        if moves:
            self._heads[kind, name] = revision

    def _note(self, kind, name, revision, stage):
        self._history.append(
            {"kind": kind, "name": name, "revision": revision, "stage": stage}
        )

    def retract(self, revision: str, capability: object) -> None:
        """Withdraw a revision that is State now. The history keeps both decisions."""
        if capability is not self._adjudicator:
            raise PermissionError("adjudicator required")
        names = [n for (kind, n), r in self._heads.items() if (kind, r) == ("State", revision)]
        if not names:
            raise StaleRevision("only a current head can be retracted")
        for name in names:
            del self._heads["State", name]
            self._note("State", name, revision, "retracted")

    def rollback(self, name: str, to_revision: str, capability: object) -> None:
        """Return a procedure to a revision that was stable before."""
        if capability is not self._releaser:
            raise PermissionError("release authority required")
        stable = {"kind": "Procedures", "name": name, "revision": to_revision, "stage": "stable"}
        if stable not in self._history or self.head(name, "Procedures") == to_revision:
            raise ValueError("roll back only to an earlier stable revision")
        self._note("Procedures", name, to_revision, "rolled_back")
        self._heads["Procedures", name] = to_revision

    def head(self, name: str, kind: str = "State") -> str | None:
        return self._heads.get((kind, name))

    @property
    def history(self) -> tuple[dict, ...]:
        """Every promotion, retraction and rollback, oldest first."""
        return tuple(dict(row) for row in self._history)

    def read(self, name: str, kind: str = "State"):
        revision = self._heads.get((kind, name))
        return None if revision is None else self._episodes[revision].payload

    @property
    def episodes(self) -> tuple[Episode, ...]:
        return tuple(self._episodes.values())


SPINE = Spine
