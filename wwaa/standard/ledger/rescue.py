"""Decisions for one halted term (LDG-060 and LDG-061).

The caller authenticates senders, checks the term and supplies current
signature evidence. Approval is the digest of one exact record confirmed
by a person after reviewing LDG-060. There is no automatic approval.
These functions do not sign. Keep the decision and its evidence durably,
then publish the note under LDG-011 before releasing a signature.
"""
from collections.abc import Collection, Iterable, Mapping, Sequence
from copy import deepcopy
from datetime import datetime, timedelta

from ..encoding import digest, parse_time
from ..errors import Refused
from ..records import Record, build, require
from . import certificates, groups
from .book import Book
from .forms import check
from .groups import CheckSignature, authorized, bound
from .member import Behind, Member, _current, _ended, _fresh, _point
from .submit import extends, history, missing


def review(halted: Record, record: Record, at: datetime, *, book: Book, entries: Sequence[Record],
           last_covered: str | None, taking_part: Collection[str], contacts: Mapping[str, str]) -> Record:
    """Prepare the six items a person must see before approval (LDG-060).

    Supply the checked history and its replayed book, the newest coverage,
    the old members taking part and any contacts made outside the protocol.
    The result is local display data. Preparing it grants no approval.
    """
    check(halted, "wwap.book")
    authorized(halted["standby"] is not None)
    if "signatures" in record:
        check(record, "wwap.book")
    else:
        bound(record["type"] == "wwap.book")
        build("wwap.book", **record)
    groups.successor(halted, record)
    start = history(entries)
    bound(book.name == record["book"] and _point(book.summary()) == start)
    present, members = set(taking_part), set(halted["members"])
    authorized(present <= members)
    absent = members - present
    bound(set(contacts) <= absent)
    change = entries[-1] if entries and entries[-1]["kind"] == "members" else None
    if change and change["records"] == [digest(halted)]:
        change = None
    if record["rescue"]:
        bound(change is None and start == record["rescue"]["from"]
              and record["rescue"]["last_covered"] == last_covered
              and certificates.old_members(halted, record) == present)
    else:
        bound(change is not None)
        groups.check_entry(record, change)
    n, q = len(members), halted["quorum"]
    since = last_covered or halted["issued_at"]
    return deepcopy({"book": book.name, "halted": halted, "record": record, "digest": digest(record),
                     "issuer": record["issuer"], "outside": book.outside(), "since": since,
                     "elapsed_seconds": int((at - parse_time(since)).total_seconds()),
                     "rescue_seconds": halted["rescue_seconds"], "from": start, "change": change,
                     "taking_part": sorted(present), "absent": sorted(absent), "contacts": dict(contacts),
                     "ordinary_threshold": 2 * q - n, **groups.after_rescue(n, q, len(present))})


class LaterRound(Refused):
    """A refusal includes the latest round the standby has recorded."""

    def __init__(self, number: int):
        super().__init__("EPOCH_ENDED", "A later round or another proposal in this round")
        self.round = str(number)


def _time(voter: Member, record: Record, at: datetime, reported: str | None = None) -> None:
    last = max(voter.covered or "", reported or "") or voter.term["issued_at"]
    _fresh(at - parse_time(last) >= timedelta(seconds=voter.term["rescue_seconds"]))
    _fresh(parse_time(record["issued_at"]) <= at + timedelta(seconds=300))


def _history(voter: Member, record: Record, start: Record, entries: Iterable[Record],
             papers: Record | None, proof: Iterable[Record] = (), *,
             change: tuple[list[Record], list[Record], list[Record]] | None = None) -> list[Record]:
    size = int(start["size"])
    if (size < max(voter.confirmed, int(voter.final["size"])) or
            size == voter.confirmed and not extends(voter.entries, start)):
        raise Behind(voter.reply())
    voter.received.receive(papers or {})
    line = voter.received.collect(start, voter.entries, entries)
    if not extends(line, history(voter.entries[:voter.confirmed])) or not extends(line, voter.final):
        raise Behind(voter.reply())
    if voter._stopped and voter.epoch <= voter._stop_epoch and not extends(line, voter._stopped):
        raise Behind(voter.reply())
    if voter._role == "members" and size > voter.confirmed and start != voter.final:
        missing(voter._proved(start, voter._evidence(proof)))
    groups.successor(voter.term, record)
    if size > voter.begin and line[-1]["kind"] == "members":
        bound(record["rescue"] is None)
        groups.check_entry(record, line[-1])
        if change is not None:
            consents, ready, incoming = change
            before = history(line[:-1])
            bound(all(_point(s) == before for s in incoming))
            voter.received.for_change(digest(record), consents, [s for s in ready if _point(s) == before])
    else:
        rescue = record["rescue"]
        bound(rescue is not None and rescue["from"] == start
              and (rescue["last_covered"] or "") >= (voter.covered or ""))
        certificates.old_members(voter.term, record)
    try:
        local = voter._replay(line, voter.confirmed)
    except groups.MissingConsent as error:
        raise Refused("EVIDENCE_MISSING", "The membership change needs its consents") from error
    for item in (papers or {}).values():
        if (isinstance(item, dict) and item.get("type") == "wwap.checkpoint" and
                item["book"] == voter.book and item["term"] == voter.term["term"] and _point(item) == start):
            bound(local.summary()["state"] == item["state"])
    return line


def _approved(voter: Member, kind: str, record: Record, approval: str | None) -> str:
    subject = digest(record)
    require(approval == subject or (kind, subject) in voter._voted, "BUSY",
            "A person must confirm this exact book record")
    return voter._say(kind, record)


def stop(voter: Member, record: Record, start: Record, at: datetime, *, approval: str | None = None,
         entries: Iterable[Record] = (), papers: Record | None = None, proof: Iterable[Record] = ()) -> str:
    """An old member stops ordinary voting. Use its highest valid epoch on the stop."""
    authorized(voter._role == "members" and voter.term["standby"] is not None)
    _ended(voter._rescued is not None)
    check(record, "wwap.book")
    if ("stop", digest(record)) in voter._voted:
        bound(voter._stopped == start)
        return voter._say("stop", record)
    _time(voter, record, at)
    _history(voter, record, start, entries, papers, proof)
    if record["rescue"]:
        bound(voter.identity in record["rescue"]["old_members"])
        issuer = voter.verify(record)
        authorized(issuer is not None and issuer.current and issuer.identity_key)
    result = _approved(voter, "stop", record, approval)
    voter._stopped, voter._stop_epoch = deepcopy(start), voter.epoch
    return result


def accept(voter: Member, record: Record, consents: list[Record], proof: Record, *,
           entries: Iterable[Record] = ()) -> int:
    """Accept a completed rescue, including one that completed a planned change."""
    check(record, "wwap.book")
    groups.successor(voter.term, record)
    groups.consent(record, consents, voter.term, voter.verify)
    size, _ = certificates.check_rescue(voter.book, voter.term, record, proof, voter.verify)
    start = _point(proof["old_cosigns"][0])
    subject = digest(record)
    require(voter._rescued in (None, subject) and size >= int(voter.final["size"]),
            "BOOK_CONFLICT", "Two rescues or a rescue behind a covered history")
    line = voter.received.collect(start, voter.entries, entries)
    require(extends(line, voter.final), "BOOK_CONFLICT", "The rescue contradicts a covered checkpoint")
    voter.entries = line
    voter._rescued, voter._stopped = subject, start
    return size


class Standby(Member):
    """A standby can vote in rescue rounds only. Give it its last covered history."""

    _role = "standby"

    def __init__(self, identity: str, term: Record, *, verify: CheckSignature,
                 held: Sequence[Record] = (), covered: str | None = None):
        super().__init__(identity, term, verify=verify, held=held, covered=covered)
        self.begin = max((i + 1 for i, e in enumerate(held) if e["kind"] == "members"), default=0)
        self._round: int | None = None
        self._seen: str | None = None
        self._start: Record | None = None
        self._locked: Record | None = None
        self._proposals: dict[tuple[int, str, str, str], dict[str, list[Record]]] = {}
        self._votes: list[Record] = []
        self._evidence_for_lock: Record | None = None

    def note(self) -> Record:
        return dict(super().note(), rescue_round=None if self._round is None else str(self._round),
                    rescue_seen=self._seen, rescue_locked=deepcopy(self._locked))

    @property
    def lock_proof(self) -> Record | None:
        """Save this proof with the decision. A later refusal must include it."""
        return deepcopy(self._evidence_for_lock)

    @classmethod
    def from_note(cls, identity: str, term: Record, note: Record | None, *, verify: CheckSignature,
                  held: Sequence[Record] = (), covered: str | None = None,
                  proof: Record | None = None) -> "Standby":
        """Resume a rescue from this standby's confirmed LDG-011 note.

        First follow notes.may_sign and make any required replacement.
        Supply the checked history, latest coverage and proof of the lock.
        Recover voting restrictions only. A new vote needs a new review.
        """
        missing(note is not None)
        bound(note["term"] == term["term"])
        _ended(note["stopped"] is not None)
        voter = cls(identity, term, verify=verify, held=held, covered=covered)
        missing(extends(held, note["confirmed"]) and extends(held, note["seen"]))
        number, locked = note["rescue_round"], note["rescue_locked"]
        bound((number is None) == (note["rescue_seen"] is None))
        if number is not None:
            voter._round, voter._seen = int(number), note["rescue_seen"]
            voter._subject = note["subject"]
        if locked is not None:
            bound(number is not None and int(locked["round"]) <= int(number))
            missing(proof is not None and bool(proof["cosigns"]))
            record = check(proof["record"], "wwap.book")
            groups.successor(term, record)
            bound(digest(record) == locked["book_record"])
            votes = proof["cosigns"]
            start = _point(check(votes[0], "wwap.cosign"))
            if record["rescue"]:
                bound(record["rescue"]["from"] == start)
            if locked["round"] == number:
                bound(locked["book_record"] == voter._seen)
                voter._start = start
            voter._remember_lock(record, int(locked["round"]), start, votes)
            voter._votes = []
        return voter

    def _begun(self, record: Record, number: int, at: datetime) -> None:
        _ended(self._rescued is not None)
        check(record, "wwap.book")
        require(type(number) is int and number >= 0, "MALFORMED", "Invalid rescue round")
        _fresh(number * self.term["silent_seconds"] <= (at - parse_time(self.term["issued_at"])).total_seconds())
        if self._round is not None and (number < self._round or number == self._round and self._seen != digest(record)):
            raise LaterRound(self._round)

    def _collect(self, record: Record, start: Record, key: tuple[int, str, str, str],
                 **sent: Iterable[Record]) -> dict[str, list[Record]]:
        """LDG-036. Keep rechecked statements across copies of this request, never approval."""
        name = key[1]
        saved = self._proposals.get(key, {})
        parts = {}
        for kind, incoming in sent.items():
            items = [*saved.get(kind, ()), *incoming]
            parts[kind] = list({digest(s): s for s in items if _current(self.verify, s)}.values())

        # A bad statement must not prevent another copy from completing the proposal.
        for stop in groups.checked_votes("stop", record, start, self.term, parts["stops"], self.verify):
            if record["rescue"]:
                bound(stop["issuer"] in record["rescue"]["old_members"])
        for item in parts["ready"]:
            before = start if record["rescue"] else _point(item)
            groups.check_statement(item, "ready", record, before, record, name)
        try:
            groups.consent(record, parts["consents"], self.term, self.verify)
        except groups.MissingConsent:
            pass

        locked = self._locked
        if locked and locked["book_record"] != name:
            later = [s for s in parts["seen"] if int(s["epoch"]) > int(locked["round"])]
            votes = groups.votes("rescue-seen", record, start, self.term, later, self.verify)
            if not any(len(v) >= self.term["standby_quorum"] for v in votes.values()):
                self._proposals[key] = deepcopy(parts)
                raise Behind(self.lock_proof)
        self._proposals[key] = deepcopy(parts)
        return parts

    def propose(self, record: Record, number: int, proposer: str, start: Record, at: datetime, *,
                approval: str | None = None, stops: list[Record], consents: list[Record], ready: list[Record],
                entries: Iterable[Record] = (), papers: Record | None = None, seen: Iterable[Record] = ()) -> str:
        """Check the proposer, lock, history and every required statement before rescue-seen."""
        self._begun(record, number, at)
        if self._round == number:
            if self._start is None:
                # Only an explicit rescue binds its history in the signed book.
                missing(record["rescue"] is not None)
            else:
                bound(start == self._start)
        standby = self.term["standby"]
        authorized(proposer == standby[number % len(standby)])
        _time(self, record, at, record["rescue"] and record["rescue"]["last_covered"])
        name = digest(record)
        key = number, name, start["size"], start["root"]
        parts = self._collect(record, start, key, stops=stops, consents=consents, ready=ready, seen=seen)
        change = None if record["rescue"] else (parts["consents"], parts["ready"], ready)
        line = _history(self, record, start, entries, papers, change=change)
        certificates.check_stops(self.term, record, start, parts["stops"], self.verify, pending=True)
        try:
            promoted = groups.consent(record, parts["consents"], self.term, self.verify)
        except groups.MissingConsent as error:
            raise Refused("EVIDENCE_MISSING", "The proposed term needs its consents") from error
        before = start if record["rescue"] else history(line[:-1])
        applicable = [s for s in parts["ready"] if _point(s) == before]
        groups.check_ready(record, before, applicable, self.verify, promoted)
        result = _approved(self, "rescue-seen", record, approval)
        if self._round != number:
            self._votes = []  # The earlier lock keeps its own proof.
            self._proposals = {k: v for k, v in self._proposals.items() if k[0] > number or k == key}
        self._round, self._seen, self._start = number, name, deepcopy(start)
        return result

    def lock(self, record: Record, number: int, start: Record, at: datetime, seen: list[Record]) -> str:
        """Give rescue only for the history seen by this standby in this round."""
        self._begun(record, number, at)
        missing(self._round == number and ("rescue-seen", digest(record)) in self._voted)
        bound(start == self._start)
        self._remember_lock(record, number, start, seen)
        return self._say("rescue", record)

    def _remember_lock(self, record: Record, number: int, start: Record, seen: list[Record]) -> None:
        # A later copy can complete the proof. Recheck saved votes too, since
        # an authority may have ended between messages (LDG-036, LDG-061).
        valid = groups.checked_votes("rescue-seen", record, start, self.term, [*self._votes, *seen], self.verify)
        current = {s["issuer"]: s for s in valid if s["epoch"] == str(number)}
        self._votes = deepcopy(list(current.values()))
        missing(self.identity in current and len(current) >= self.term["standby_quorum"])
        self._locked = {"round": str(number), "book_record": digest(record)}
        self._evidence_for_lock = {"record": deepcopy(record), "cosigns": self._votes}
