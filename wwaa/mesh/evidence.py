"""The key histories of strangers, as far as this node needs them (MSH-001, MSH-021 to MSH-023).

The agent keeps the evidence of its partners in its own store (`wwaa.store.EvidenceStore`). Those
of the thousands of nodes and agents that a node of the mesh hears of stay apart from it, so
that strangers cannot fill the memory of the agent.
"""
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime
from itertools import islice
from typing import Any

from ..standard import identity
from ..standard.encoding import canonical, digest, parse_time
from ..standard.errors import Refused
from ..standard.identity import Evidence, Known
from ..standard.mesh import signing
from ..standard.records import Record

__all__ = ["PARTS", "TYPES", "PublicEvidence", "joined", "parts_of"]

TYPES = ("wwap.identity", "wwap.delegation", "wwap.revocation")
PARTS = ("identity_records", "delegations", "revocations")


def joined(*many: Evidence) -> Evidence:
    """All evidence of several messages or identities, each record once."""
    parts = []
    for part in PARTS:
        parts.append(tuple({digest(record): record for item in many for record in getattr(item, part)}.values()))
    return Evidence(*parts)


def parts_of(evidence: Evidence) -> dict[str, Evidence]:
    """The evidence of each identity alone. Raises `Refused` for a record that does not say to whom it belongs."""
    groups: dict[str, dict[str, list[Record]]] = {}
    for part in PARTS:
        for record in getattr(evidence, part):
            # The first identity record has its own digest as the name of the identity.
            name = signing._owner(record) or digest(record)
            groups.setdefault(name, {part: [] for part in PARTS})[part].append(record)
    return {name: Evidence(*(tuple(there[part]) for part in PARTS)) for name, there in groups.items()}


class PublicEvidence:
    """What was verified about each identity. It never goes back to an earlier state (WIR-020)."""

    MOST = 65_536
    MOST_DELEGATIONS = 64
    """For one identity. The newest ones stay."""

    def __init__(self, needed: Callable[[str], bool] = lambda name: False,
                 changed: Callable[[str], Any] = lambda name: None):
        """`needed` says which identities have to stay, and `changed` hears of each one with other keys."""
        self._by: OrderedDict[str, Known] = OrderedDict()
        self._sizes: dict[str, dict[str, int]] = {}
        self.needed, self.changed = needed, changed

    def __len__(self) -> int:
        return len(self._by)

    def __contains__(self, name: str) -> bool:
        return name in self._by

    def known(self, *names: str) -> Known:
        """What is verified about these identities, for the functions of the standard."""
        there = [self._by[name] for name in dict.fromkeys(names) if name in self._by]
        if len(there) == 1:
            return there[0]
        return Known({name: state for item in there for name, state in item.states.items()},
                     tuple(record for item in there for record in item.delegations),
                     tuple(record for item in there for record in item.revocations))

    def of(self, names: Iterable[str]) -> Evidence:
        """What a receiver needs to check signatures of these identities. Two histories of one are both in it."""
        known = self.known(*names)
        records = [record for state in known.states.values()
                   for record in (*state.records, *([state.ended_by] if state.ended_by else []),
                                  *(item for item in state.fork or () if item not in state.records))]
        return Evidence(tuple(records), known.delegations, known.revocations)

    def sizes(self, name: str) -> Mapping[str, int]:
        """The names and the canonical bytes of the evidence of one identity."""
        if name not in self._sizes:
            every = self.of([name])
            self._sizes[name] = {digest(record): len(canonical(record))
                                 for part in PARTS for record in getattr(every, part)}
        return self._sizes[name]

    def _has(self, name: str, record: Record, part: str) -> bool:
        known = self._by.get(name)
        if known is None:
            return False
        return record in (known.states[name].records if part == "identity_records" else getattr(known, part))

    def learn(self, evidence: Evidence) -> dict[str, Refused]:
        """Verify evidence of many identities, each alone. Returns the refusal for each one with a fault.

        Raises `Refused` when a part does not say to whom it belongs, or when there is too much.
        """
        names: dict[str, None] = {}
        new: dict[str, list[Record]] = {part: [] for part in PARTS}
        for part in PARTS:
            for record in getattr(evidence, part):
                # The first identity record has its own digest as the name of the identity.
                name = signing._owner(record) or digest(record)
                if not self._has(name, record, part):
                    names[name] = None
                    new[part].append(record)
        if not names:
            return {}
        known, faults = signing.gather_each(Evidence(*(tuple(new[part]) for part in PARTS)), self.known(*names))
        for name in names:
            if name in known.states and name not in faults:
                self._keep(name, known)
        return faults

    def _keep(self, name: str, known: Known) -> None:
        delegations = tuple(item for item in known.delegations if item["identity"] == name)
        part = Known({name: known.states[name]}, delegations[-self.MOST_DELEGATIONS:],
                     tuple(item for item in known.revocations if item["identity"] == name))
        before = self._by.pop(name, None)
        self._by[name] = part
        self._sizes.pop(name, None)
        self._make_room(name)
        if before is not None and before.states != part.states:
            self.changed(name)

    def _make_room(self, new: str) -> None:
        """Forget identities that nobody needs, the oldest first, or else the new one."""
        if len(self._by) <= self.MOST:
            return
        # Not all at once: a stranger with one more identity must not cost a look at every other.
        for name in list(islice(self._by, max(1, self.MOST // 100))):
            if name == new:
                continue
            if self.needed(name):
                self._by.move_to_end(name)
            else:
                self.forget(name)
        if len(self._by) > self.MOST:
            self.forget(new)

    def forget(self, name: str) -> None:
        self._by.pop(name, None)
        self._sizes.pop(name, None)

    def tidy(self, at: datetime) -> None:
        """Drop delegations that have ended."""
        for name, known in list(self._by.items()):
            left = tuple(item for item in known.delegations if at < parse_time(item["expires_at"]))
            if len(left) < len(known.delegations):
                self._by[name] = Known(known.states, left, known.revocations)
                self._sizes.pop(name, None)

    def restore(self, records: Iterable[Record]) -> None:
        """Take back what this node had verified and stored itself. Never pass records from a message."""
        groups: dict[str, dict[str, list[Record]]] = {}
        for record in records:
            name = record["identity"] or digest(record)
            groups.setdefault(name, {kind: [] for kind in TYPES})[record["type"]].append(record)
        for name, there in groups.items():
            history: dict[int, Record] = {}
            fork = None
            for record in sorted(there["wwap.identity"], key=lambda record: int(record["sequence"])):
                place = int(record["sequence"])
                if place in history:
                    fork = history[place], record
                history.setdefault(place, record)
            if history:
                self._by[name] = Known({name: identity.remembered(history.values(), fork)},
                                       tuple(there["wwap.delegation"]), tuple(there["wwap.revocation"]))
