"""SPINE ingress and explicit revision promotion (WWAA v5.6 pp. 100–102)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .canonical import canonical_bytes, digest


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
    """A local authority. The ingress interface has no promotion capability."""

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
    ) -> None:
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
        self._history.append(
            {"kind": kind, "name": name, "revision": revision, "stage": stage}
        )
        if stage in {"approved", "stable"}:
            self._heads[kind, name] = revision

    def read(self, name: str, kind: str = "State"):
        revision = self._heads.get((kind, name))
        return None if revision is None else self._episodes[revision].payload

    @property
    def episodes(self) -> tuple[Episode, ...]:
        return tuple(self._episodes.values())


SPINE = Spine
