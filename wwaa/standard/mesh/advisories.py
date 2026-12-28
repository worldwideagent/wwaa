"""Operator-selected feeds and advisory decisions (MSH-071).

Supply verified notices with the feed in which they were found. The caller
displays each returned notice and keeps its own history of uses for review.
These decisions concern new work only. They never cancel an existing duty.
"""
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..encoding import canonical, digest, format_time, parse_time, raw_digest
from ..records import Record, check_start, require
from . import rules

_BASE = {"wwap:verify/1", "wwap:caller/1", "wwap:provider/1", "wwap:mesh-reader/1", "wwap:mesh-node/1"}
_TARGETS = ("document", "rule", "program", "profile", "suite")
_ACTION = {"profile": "stop-feature", "suite": "retire-suite"}
Key = tuple[str, str, str]


def fits(notice: Mapping[str, Any]) -> bool:
    """An ill-fitting advisory is an ordinary dispute. A critical one is malformed."""
    if notice.get("type") != "wwap.notice":
        return False
    require("advisory/1" not in notice.get("critical_extensions", ()), "MALFORMED", "A critical advisory")
    value = notice.get("extensions", {}).get("advisory/1")
    if (notice.get("kind") != "disputed" or not isinstance(value, dict)
            or set(value) != {"target", "name", "effect"}):
        return False
    target, name, effect = value["target"], value["name"], value["effect"]
    return (target in _TARGETS and isinstance(name, str) and 1 <= len(name) <= 200
            and (effect == "warn" or target in _ACTION and effect == _ACTION[target])
            and notice["subject"] == raw_digest(canonical(value)))


@dataclass(frozen=True)
class _Choice:
    key: Key
    issued: datetime
    begins: datetime
    record: str
    delegation: str | None


def _effect(key: Key) -> Record:
    target, name, effect = key
    return {"target": target, "name": name, "effect": effect}


class Advisories:
    """One operator. Start without issuers. Feed names are scoped to the issuer."""

    def __init__(self, suites: Iterable[str]):
        self.suites = set(suites)
        self.feeds: dict[str, str] = {}
        self.number: int | None = None
        self.protected: set[tuple[str, str]] = set()
        self._latest: dict[Key, _Choice] = {}
        self._ended: dict[tuple[str, str], datetime] = {}
        self._dropped: Counter[str] = Counter()
        self._since: dict[Key, datetime] = {}
        self._blocked: dict[Key, list[str]] = {}
        self._at: datetime | None = None

    def follow(self, issuer: str, feed: str | None, at: datetime) -> None:
        self._advance(at)
        if self.feeds.get(issuer) != feed:
            self._latest = {k: v for k, v in self._latest.items() if k[0] != issuer}
            self.feeds.pop(issuer, None)
            if feed is not None:
                self.feeds[issuer] = feed
            self._decide(at)

    def choose(self, number: int, at: datetime) -> None:
        if type(number) is not int or number < 1:
            raise ValueError("An effect needs at least one issuer")
        self._advance(at)
        self.number = number
        self._decide(at)

    def keep(self, target: str, name: str, at: datetime) -> None:
        self._advance(at)
        self.protected.add((target, name))
        self._decide(at)

    def end(self, issuer: str, delegation: str, effective_at: datetime, at: datetime) -> None:
        self._advance(at)
        key = issuer, delegation
        self._ended[key] = min(self._ended.get(key, effective_at), effective_at)
        self._decide(at)

    def receive(self, notice: Record, at: datetime, *, feed: str | None = None,
                by: str | None = None) -> Record | None:
        """Return what to display, even for a copy that has not yet been found in the chosen feed."""
        self._advance(at)
        if not fits(notice) or notice["issuer"] not in self.feeds:
            return None
        issuer = notice["issuer"]
        check_start(notice["issued_at"], at)
        require(not self._revoked(issuer, by, at), "NOT_AUTHORIZED", "The signing delegation ended")
        value = notice["extensions"]["advisory/1"]
        key = value["target"], value["name"], value["effect"]
        if self.feeds[issuer] == feed:
            slot = issuer, key[0], key[1]
            old = self._latest.get(slot)
            issued = parse_time(notice["issued_at"])
            if old is None or old.issued < issued:
                applies = notice["applies_from"]
                begins = max(at, parse_time(applies)) if applies else at
                self._latest[slot] = _Choice(key, issued, begins, digest(notice), by)
            elif issued == old.issued and old.record != digest(notice):
                # Remember the tie. A repeat of either notice cannot break it.
                self._latest[slot] = _Choice(key, issued, at, "", None)
            self._decide(at)
            self._bound(issuer, at)
        return {"issuer": issuer, **_effect(key), "reason": notice["reason"], "issued_at": notice["issued_at"]}

    def _revoked(self, issuer: str, delegation: str | None, at: datetime) -> bool:
        if delegation is None:
            return False
        ends = self._ended.get((issuer, delegation))
        return ends is not None and ends <= at

    def _advance(self, at: datetime) -> None:
        """Visit the instants when an effect could change, even between two observations."""
        if self._at is not None:
            if at < self._at:
                raise ValueError("Supply advisory decisions in local time order")
            events = {v.begins for v in self._latest.values() if self._at < v.begins <= at}
            events.update(when for when in self._ended.values() if self._at < when <= at)
            for when in sorted(events):
                self._decide(when)
        self._at = at

    def _decide(self, at: datetime) -> None:
        voters: dict[Key, list[str]] = defaultdict(list)
        for slot, choice in list(self._latest.items()):
            issuer = slot[0]
            if self._revoked(issuer, choice.delegation, at):
                # Keep the latest instant. Replaying a replaced advisory
                # cannot give it effect again when this authority ends.
                self._latest[slot] = _Choice(choice.key, choice.issued, at, "", None)
            elif choice.record and choice.begins <= at and choice.key[:2] not in self.protected:
                voters[choice.key].append(issuer)
        threshold = self.number or (1 if len(self.feeds) == 1 else 2)
        enough = {key: self._since.get(key, at) for key, votes in voters.items() if len(votes) >= threshold}
        blocked = {k for k in enough if k[2] == "stop-feature" and k[1] in _BASE}
        retire = defaultdict(set)
        for key, since in enough.items():
            if key[2] == "retire-suite" and key[1] in self.suites:
                retire[since].add(key)
        available = self.suites.copy()
        for when in sorted(retire):
            names = {k[1] for k in retire[when]}
            if available - names:
                available -= names
            else:
                blocked.update(retire[when])
        self._blocked = {key: sorted(voters[key]) for key in blocked}
        self._since = {k: t for k, t in enough.items() if k not in blocked}

    def _bound(self, issuer: str, at: datetime) -> None:
        keys = [k for k, item in self._latest.items() if k[0] == issuer and item.record]
        if len(keys) <= rules.MAX_ADVISORIES:
            return
        def priority(k: Key):
            item = self._latest[k]
            return bool(item.record and item.key in self._since), item.issued, k
        for slot in sorted(keys, key=priority, reverse=True)[rules.MAX_ADVISORIES:]:
            del self._latest[slot]
            self._dropped[issuer] += 1
        self._decide(at)

    def state(self, at: datetime) -> Record:
        """Current effects, usable suites and explanations for the operator."""
        self._advance(at)
        retired = {name for target, name, effect in self._since if effect == "retire-suite"}
        return {"effects": [{**_effect(key), "since": format_time(self._since[key])} for key in sorted(self._since)],
                "suites": sorted(self.suites - retired),
                "kept": [{"issuer": slot[0], **_effect(item.key)} for slot, item in sorted(self._latest.items())
                         if item.record],
                "told": [{"about": "no-effect", **_effect(k), "issuers": self._blocked[k]} for k in sorted(self._blocked)]
                        + [{"about": "limit", "issuer": i, "dropped": n} for i, n in sorted(self._dropped.items())]}
