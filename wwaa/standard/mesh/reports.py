"""A private inbox for the local operator (MSH-067 and MSH-068).

Do not advertise a report, pass it along, or include it in a record. Only the
sender with the same report can ask again for its answer.
"""
from collections import Counter
from collections.abc import Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..encoding import canonical, format_time, parse_time, raw_digest
from ..records import Record
from . import rules
from .bundled import require
from .choices import Choices, Scope, scope
from .forms import check_question


def destinations(kind: str, returned: Iterable[str], answers: Mapping[str, str | None]) -> list[str]:
    """Select the recipients before opening separate, pinned connections."""
    if kind == "objection":
        return [node for node, code in answers.items() if code == "NOT_WANTED"]
    return list(dict.fromkeys(returned))


@dataclass
class _Pending:
    report: Record
    group: str
    received: datetime


@dataclass(frozen=True)
class _Answer:
    binding: str
    at: datetime
    refused: bool
    text: str | None


def _reply(key: str, state: str, at: datetime, text: str | None = None) -> Record:
    return {"report_id": key, "state": state, "at": format_time(at), "text": text}


class Inbox:
    """A bounded number of undecided reports. Smaller rooms are for simulations."""

    def __init__(self, choices: Choices, *, room: int = rules.REPORT_ROOM, acts_on: Iterable[str] = ()):
        self.choices, self.room, self.acts_on = choices, room, frozenset(acts_on)
        self._pending: dict[str, _Pending] = {}
        self._groups: Counter[str] = Counter()
        self._answers: dict[str, _Answer] = {}
        self._acted: set[Scope] = set()
        self._proofs: dict[tuple[str, str], datetime] = {}
        self.changed = False

    def signed(self, issuer: str, nonce: str, at: datetime) -> None:
        """Call only after a fresh question has been verified."""
        self._expire(at)
        self.changed = True
        self._proofs[issuer, nonce] = at

    def _expire(self, at: datetime) -> None:
        for key, answer in list(self._answers.items()):
            if (at - answer.at).total_seconds() >= rules.REPORT_LIFE:
                self.changed = True
                del self._answers[key]
        for pair, began in list(self._proofs.items()):
            if (at - began).total_seconds() > rules.OBJECTION_WINDOW:
                self.changed = True
                del self._proofs[pair]

    def pending(self, about: Record | None = None) -> list[Record]:
        """For the operator only. The return value has no network information."""
        return [deepcopy(row.report) for row in self._pending.values()
                if about is None or row.report["about"] == about]

    def receive(self, report: Record, group: str, at: datetime) -> Record:
        """The caller gives an address group, never the sender's address."""
        check_question("report", report)
        self._expire(at)
        key, about = report["report_id"], report["about"]
        answer = self._answers.get(key)
        if answer:
            require(answer.binding == raw_digest(canonical(report)), "BINDING_MISMATCH", "The report has changed")
            return _reply(key, "refused" if answer.refused else "kept", answer.at, answer.text)
        pending = self._pending.get(key)
        if pending:
            require(pending.report == report, "BINDING_MISMATCH", "The report has changed")
            return _reply(key, "received", pending.received)

        held, refusal, issuer = self.choices.status(about, at)
        objection = report["class"] == "objection"
        if refusal:
            proof = self._proofs.get((issuer, key)) if issuer and objection else None
            if refusal.private and (proof is None or proof > at):
                return _reply(key, "not-held", at)
            if not objection:
                return _reply(key, "refused", at)
        elif not held:
            return _reply(key, "not-held", at)
        elif objection:
            return _reply(key, "kept", at)
        require(len(self._pending) < self.room and self._groups[group] < self.room // 4,
                "BUSY", "No room for reports from this group")
        self.changed = True
        self._pending[key] = _Pending(deepcopy(report), group, at)
        self._groups[group] += 1
        subject = scope(about)
        if not objection and report["class"] in self.acts_on and subject not in self._acted:
            self._acted.add(subject)
            self.choices.decide(about, True, at, reason=report["class"],
                                until=at + timedelta(seconds=rules.REPORT_REFUSAL))
        return _reply(key, "received", at)

    def decide(self, about: Record, refuse: bool, at: datetime, *, reason: str | None = None,
               text: str | None = None, until: datetime | None = None) -> None:
        require(text is None or len(text) <= 1000, "MALFORMED", "The reply is too long")
        self.choices.decide(about, refuse, at, reason=reason, until=until)
        for key, row in list(self._pending.items()):
            if row.report["about"] == about:
                self.changed = True
                self._answers[key] = _Answer(raw_digest(canonical(row.report)), at, refuse, text)
                del self._pending[key]
                self._groups[row.group] -= 1
                if not self._groups[row.group]:
                    del self._groups[row.group]

    def state(self) -> Record:
        """Private operator data. After a decision retain only a binding and the answer."""
        return {
            "acts_on": sorted(self.acts_on),
            "acted": [list(key) for key in sorted(self._acted)],
            "pending": [[deepcopy(row.report), row.group, format_time(row.received)] for row in self._pending.values()],
            "answers": [[key, row.binding, format_time(row.at), row.refused, row.text]
                        for key, row in self._answers.items()],
            "proofs": [[issuer, nonce, format_time(at)] for (issuer, nonce), at in self._proofs.items()],
        }

    def restore(self, state: Record, at: datetime) -> None:
        self.acts_on = frozenset(state["acts_on"])
        self._acted = {tuple(key) for key in state["acted"]}
        self._pending = {body["report_id"]: _Pending(deepcopy(body), group, parse_time(when))
                         for body, group, when in state["pending"]}
        self._groups = Counter(item.group for item in self._pending.values())
        self._answers = {key: _Answer(binding, parse_time(when), refused, text)
                         for key, binding, when, refused, text in state["answers"]}
        self._proofs = {(who, nonce): parse_time(when) for who, nonce, when in state["proofs"]}
        self._expire(at)
