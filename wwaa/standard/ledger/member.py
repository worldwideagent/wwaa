"""In-memory decisions for one term of a book (LDG-010, 012, 016, 036 and 040).

Use a trusted term, a checked starting history and authenticated requests.
This reader never signs. Serialize calls and durably save each decision
and its note before sending a statement. Restore both before resuming.
"""
from collections.abc import Collection, Iterable, Sequence
from copy import deepcopy
from datetime import datetime, timedelta

from ..encoding import digest, parse_time
from ..errors import Refused
from ..records import Record, require
from . import groups, pauses
from .book import Book
from .forms import check
from .groups import CheckSignature, authorized, bound
from .submit import Submissions, extends, history, missing


class Behind(Refused):
    """A rejected turn needs a reply with the member's evidence."""

    def __init__(self, reply: Record):
        super().__init__("NOT_CURRENT", "The proposed history or coverage is behind")
        self.reply = reply


def _current(verify: CheckSignature, item: Record) -> bool:
    result = verify(item)
    return result is not None and result.current


def _point(head: Record) -> Record:
    return {"size": head["size"], "root": head["root"]}


def _ended(condition: bool) -> None:
    require(not condition, "EPOCH_ENDED", "The member cannot vote for this term or epoch")


def _fresh(condition: bool) -> None:
    require(condition, "NOT_CURRENT", "The member has advanced beyond that point or time")


class Member:
    """Check one proposal at a time. Supply a verifier using the member's current knowledge."""

    _role = "members"

    def __init__(self, identity: str, term: Record, *, verify: CheckSignature,
                 held: Sequence[Record] = (), covered: str | None = None,
                 made: Iterable[Record] = (), forked: Iterable[str] = (), halted: Record | None = None):
        self.identity = identity
        self.term = deepcopy(check(term, "wwap.book"))
        authorized(identity in (term[self._role] or ()))
        self.verify = verify
        self.book = term["book"] or digest(term)
        self.received = Submissions(self.book)
        self.entries = deepcopy(list(held))
        self.begin = self.confirmed = len(self.entries)
        self.final = history(self.entries)
        self.epoch = self.promised = 0
        self.writer = term["writers"][0]
        self._anchor = self.writer
        self._since = term["issued_at"]
        self._ending = {covered} if held and held[-1]["kind"] == "members" and covered else set()
        self._initial = None
        if halted:
            self._initial = halted["issued_at"] if term["rescue"] else held[-1]["recorded_at"]
        self.covered = term["rescue"]["last_covered"] if term["rescue"] else covered
        self._before: str | None = None
        self._head: Record | None = None
        self._turn: Record | None = None
        self._shown: Record | None = None
        self._voted: set[tuple[str, str]] = set()
        self._subject: str | None = None
        self._made = {digest(item) for item in made}
        self._granted: dict[tuple, list[datetime]] = {}
        self._proofs: dict[str, dict[str, Record]] = {}
        self.forked = set(forked)
        self._stopped: Record | None = None
        self._stop_epoch = 0
        self._rescued: str | None = None

    def _open(self) -> None:
        # Also applies to repeated requests for an earlier statement.
        _ended(self._stopped is not None)
        authorized(self._role == "members")

    def _term(self, record: Record) -> None:
        bound(record["book"] == self.book)
        _ended(int(record["term"]) < int(self.term["term"]))
        missing(record["term"] == self.term["term"])

    def _present(self, head: Record) -> None:
        self._term(head)
        _ended(int(head["epoch"]) < self.promised)
        missing(int(head["epoch"]) == self.epoch)
        authorized(head["writer"] == self.writer and _current(self.verify, head))

    def _past_end(self, start: Record) -> bool:
        n = int(self.final["size"])
        return (self.begin < n and int(start["size"]) < n and
                (n > len(self.entries) or self.entries[n - 1]["kind"] == "members"))

    def _say(self, kind: str, item: Record) -> str:
        self._subject = digest(item)
        self._voted.add((kind, self._subject))
        return kind

    def note(self) -> Record:
        """Snapshot for LDG-011. Save the decision locally before publishing this note."""
        return {"term": self.term["term"], "epoch": str(self.epoch), "promised": str(self.promised),
                "confirmed": history(self.entries[:self.confirmed]), "seen": history(self.entries),
                "subject": self._subject, "stopped": deepcopy(self._stopped), "rescue_round": None, "rescue_seen": None,
                "rescue_locked": None}

    def _times(self, paused: str) -> list[datetime | None]:
        clocks = []
        for t in (self.covered, self._before):
            if t is None:
                t = self._initial
            if t is not None:
                begin = self.entries[self.begin - 1]["recorded_at"] if t in self._ending else t
                clocks.append(parse_time(max(begin, paused)) if begin or paused else None)
        return clocks

    def _replay(self, line: list[Record], known: int, head: Record | None = None) -> Book:
        local = Book.from_term(self.term) if self.term["term"] == "0" else Book(self.book)
        turn = self._turn and self._turn["record"]
        first = int(turn["start"]["size"]) if turn else None
        pulse, paused = self.term["pulse_seconds"], ""
        for i, entry in enumerate(line):
            prior = line[i - 1] if i and line[i - 1]["kind"] == "members" else None
            if i < known:
                local.enter(entry, next_term=prior["records"][0] if prior else None)
            else:
                _ended(prior is not None and i > self.begin)
                binding = head is None or i < int(self.final["size"])
                evidence = None
                if entry["kind"] == "members":
                    self.received.change(self.term, entry, history(line[:i]), self.verify)
                elif entry["kind"] != "turn":
                    evidence = self.received.evidence(entry, self.term, self.verify, binding=binding)
                if head and (i == first or entry["kind"] == "turn"):
                    bound(i == first and entry["kind"] == "turn" and entry["records"] == [digest(turn)])
                local.enter(entry, next_term=digest(self.term) if prior else None,
                            rules=self.term["rules"], evidence=evidence)
                if not binding:
                    pauses.check_entry(entry, self._times(paused), pulse)
                    _fresh((self.covered or "") <= entry["recorded_at"] <= head["issued_at"])
                    for name in entry["records"]:
                        item = self.received.records.get(name, {})
                        require(self.forked.isdisjoint((item.get("issuer"), item.get("caller"))),
                                "IDENTITY_FORKED", "The member knows of a fork of the signer")
            if entry["since"]:
                paused = entry["recorded_at"]
        terminal = len(line) > self.begin and line[-1]["kind"] == "members"
        if head and not terminal:
            bound(len(line) != first)
            last = max((t for t in self._times(paused) if t is not None), default=None)
            if last:
                _fresh(parse_time(head["issued_at"]) - last <= timedelta(seconds=pulse + 300))
        return local

    def see(self, head: Record, at: datetime, *, entries: Iterable[Record] = (), papers: Record | None = None) -> str:
        """Check the proposed state against every new entry before giving seen."""
        self._open()
        check(head, "wwap.checkpoint")
        if ("seen", digest(head)) in self._voted and not self._past_end(head):
            return self._say("seen", head)
        self._present(head)
        size, seen = int(head["size"]), len(self.entries)
        if size <= seen:
            require(extends(self.entries, head), "BOOK_CONFLICT", "The writer changed an earlier history")
        _fresh(size >= max(seen, int(self.final["size"])))
        self.received.receive(papers or {})
        line = self.received.collect(head, self.entries, entries)
        require(extends(line, history(self.entries)) and extends(line, self.final),
                "BOOK_CONFLICT", "A checkpoint contradicts this member's history")
        local = self._replay(line, seen, head)
        age = (at - parse_time(head["issued_at"])).total_seconds()
        limit = 300
        if self.term["standby"] and self._head and digest(self._head["checkpoint"]) == digest(head):
            limit = max(limit, self.term["replace_seconds"])
        _fresh(-300 <= age <= limit)
        bound(head["state"] == local.summary()["state"])
        bound(head.get("extensions", {}).get("outside/1", []) == local.outside())
        self.entries = line
        return self._say("seen", head)

    def confirm(self, head: Record, seen: Iterable[Record], *, issued_at: str | None = None) -> str:
        """Check this member's own vote and a quorum on this exact checkpoint."""
        self._open()
        check(head, "wwap.checkpoint")
        name = digest(head)
        if ("checkpoint", name) in self._voted and not self._past_end(head):
            return self._say("checkpoint", head)
        self._present(head)
        missing(("seen", name) in self._voted)
        _fresh(not self._past_end(head))
        votes = [s for s in seen if s["statement"] == "seen" and s["subject"] == name
                 and s["issuer"] in self.term["members"] and s["epoch"] == head["epoch"]
                 and _current(self.verify, s)]
        members = groups.votes("seen", head, head, self.term, votes, self.verify)[head["epoch"]]
        missing(len(members) >= self.term["quorum"] and self.identity in members)
        if int(head["size"]) >= self.confirmed:
            self.confirmed = int(head["size"])
            self._shown = deepcopy({"checkpoint": head, "cosigns": votes})
        # Retain the exact statement, including its original issue time, for LDG-021.
        statement = {k: head[k] for k in ("book", "term", "epoch", "size", "root")}
        statement.update(type="wwap.cosign", version=1, issuer=self.identity, statement="checkpoint",
                         subject=name, ready_from=None, issued_at=issued_at or head["issued_at"])
        self._made.add(digest(statement))
        return self._say("checkpoint", head)

    def resign(self, statement: Record) -> str:
        """Digest eligible for a repeat with identity keys alone (LDG-021)."""
        authorized(self._role == "members")
        check(statement, "wwap.cosign")
        bound(statement["issuer"] == self.identity and statement["statement"] == "checkpoint"
              and statement["book"] == self.book and digest(statement) in self._made)
        return digest(statement)

    def _quorum(self, kind: str, subject: Record, statements: Iterable[Record], term: Record) -> list[Record]:
        # Following a turn requires currently accepted cosigns even when the
        # signature of its writer has since expired (LDG-009).
        accepted = [s for s in statements if _current(self.verify, s)]
        start = subject["start"] if kind == "turn" else subject
        voters = groups.votes(kind, subject, start, term, accepted, self.verify)
        authorized(len(voters[subject["epoch"]]) >= term["quorum"])
        return accepted

    def cover(self, head: Record, confirmations: Iterable[Record], *, previous: Record | None = None) -> None:
        """Remember proven coverage. A certificate does not stand in for local replay."""
        check(head, "wwap.checkpoint")
        term = self.term
        if previous is None:
            self._term(head)
        else:
            term = check(previous, "wwap.book")
            groups.successor(term, self.term)
            bound(bool(self._ending) and head["book"] == self.book and head["term"] == term["term"]
                  and _point(head) == history(self.entries[:self.begin]))
        writers = term["writers"] if head["epoch"] != "0" else term["writers"][:1]
        authorized(head["writer"] in writers and self.verify(head) is not None)
        votes = self._quorum("checkpoint", head, confirmations, term)
        if self._rescued:
            require(extends(self.entries, head), "BOOK_CONFLICT", "A rescue left out a covered history")
            raise Refused("EPOCH_ENDED", "A rescue ended this term")
        if previous:
            self._ending.add(head["issued_at"])
        if head["issued_at"] > (self.covered or ""):
            self._before = self.covered or ""
            self.covered = head["issued_at"]
            self.final = _point(head)
            self._head = deepcopy({"checkpoint": head, "cosigns": votes})

    def reply(self) -> Record:
        """The evidence a writer can use after a refusal due to coverage or history."""
        first = int(self._head["checkpoint"]["size"]) if self._head else self.begin
        suffix = self.entries[first:self.confirmed]
        return deepcopy({"covered": self._head, "turn": self._turn, "confirmed": self._shown,
                         "entries": suffix, "papers": self.received.supporting(suffix)})

    def _evidence(self, proof: Iterable[Record]) -> list[Record]:
        return [s for s in proof if s["statement"] in ("seen", "checkpoint", "turn")
                and check(s, "wwap.cosign")["issuer"] in self.term["members"]
                and s["book"] == self.book and s["term"] == self.term["term"] and _current(self.verify, s)]

    @property
    def _minimum(self) -> int:
        return 2 * self.term["quorum"] - len(self.term["members"])

    def _proved(self, start: Record, proof: Sequence[Record]) -> bool:
        return len({s["issuer"] for s in proof if _point(s) == start
                    and s["statement"] in ("seen", "checkpoint", "turn")}) >= self._minimum

    def _newer(self, when: str, line: list[Record], proof: Sequence[Record]) -> bool:
        for name in {v["subject"] for v in proof if v["statement"] == "checkpoint"}:
            head = self.received.records.get(name)
            if not head or head["type"] != "wwap.checkpoint" or head["issued_at"] != when:
                continue
            check(head, "wwap.checkpoint")
            writers = self.term["writers"] if head["epoch"] != "0" else self.term["writers"][:1]
            if (head["writer"] not in writers or head["book"] != self.book or head["term"] != self.term["term"]
                    or not extends(line, head) or self.verify(head) is None):
                continue
            voters = {s["issuer"] for s in proof if s["statement"] == "checkpoint" and s["subject"] == name
                      and s["epoch"] == head["epoch"] and _point(s) == _point(head)}
            if len(voters) >= self._minimum:
                return True
        return False

    def _silence(self, at: datetime, pending: datetime | None) -> datetime:
        pulse = timedelta(seconds=self.term["pulse_seconds"])
        wait = timedelta(seconds=self.term["silent_seconds"])
        due = parse_time(max(self._since, self.covered or "")) + pulse + wait
        if pending:
            due = min(due, pending + wait)
        start = max(self._since, self.entries[self.begin - 1]["recorded_at"] if self.begin else "")
        total = timedelta()
        for e in self.entries[self.begin:]:
            if not e["since"] or e["since"] <= start:
                continue
            end = parse_time(e["recorded_at"])
            gap = end - parse_time(e["since"])
            if gap > pulse and at - timedelta(days=1) < end <= at:
                total += gap
                if total > timedelta(hours=6):
                    return min(due, end)
        return due

    def _reason(self, turn: Record, at: datetime, signers: Collection[str], pending: datetime | None,
                fault: datetime | None, ended: datetime | None) -> None:
        candidate, reason = turn["writer"], turn["reason"]
        silent = self._silence(at, pending)
        if ended and self.writer == self.identity and not (reason == "planned" and candidate == self.writer):
            silent = min(silent, ended)
        if reason == "planned":
            authorized({self.writer, candidate}.issubset(signers)
                       and silent > at and (fault is None or fault > at))
            return
        writers = self.term["writers"]
        offset = (writers.index(candidate) - writers.index(self._anchor) - 1) % len(writers)
        since = silent if reason == "silent" else fault
        authorized(since is not None and since + timedelta(seconds=offset * self.term["silent_seconds"] / 4) <= at)

    def promise(self, turn: Record, at: datetime, *, proof: Iterable[Record] = (),
                entries: Iterable[Record] = (), papers: Record | None = None,
                pending: datetime | None = None, fault: datetime | None = None, ended: datetime | None = None) -> str:
        """Check a proposed turn. For a planned change the verifier must check both writers.

        pending dates the still-unentered record passed to the writer. fault
        dates the contradiction. ended dates a writer's own EPOCH_ENDED.
        """
        self._open()
        check(turn, "wwap.turn")
        start = turn["start"]
        if ("turn", digest(turn)) in self._voted and not self._past_end(start):
            return self._say("turn", turn)
        self._term(turn)
        epoch = int(turn["epoch"])
        _ended(epoch <= self.promised)
        checked = self.verify(turn)
        authorized(turn["writer"] in self.term["writers"] and checked is not None and checked.current)
        _fresh(abs(at - parse_time(turn["issued_at"])) <= timedelta(seconds=300) and epoch <= at.timestamp())
        covered = turn["last_covered"]
        size = int(start["size"])
        if ((covered or "") < (self.covered or "") or size < self.confirmed or
                size == self.confirmed and not extends(self.entries, start)):
            raise Behind(self.reply())
        # The statements proving a start can arrive before its entries.
        # Recheck their authority at each attempt, even for a repeated copy.
        subject = digest(turn)
        saved = self._proofs.setdefault(subject, {})
        accepted = self._evidence(saved.values())
        for item in self._evidence(proof):
            saved[digest(item)] = deepcopy(item)
            accepted.append(item)
        self.received.receive(papers or {})
        line = self.received.collect(start, self.entries, entries)
        if not extends(line, history(self.entries[:self.confirmed])):
            raise Behind(self.reply())
        if covered != self.covered:
            missing(self._newer(covered, line, accepted))
        if size > self.confirmed and start != self.final:
            missing(self._proved(start, accepted))
        self._replay(line, self.confirmed)
        self._reason(turn, at, checked.signers, pending, fault, ended)
        key = (turn["writer"], size, start["root"], covered)
        cutoff = at - timedelta(seconds=self.term["silent_seconds"] / 4)
        recent = [date for date in self._granted.get(key, ()) if date > cutoff]
        require(len(recent) < 3, "BUSY", "This writer has already received three such promises")
        self._granted[key] = recent + [at]
        self.promised = epoch
        del self._proofs[subject]
        return self._say("turn", turn)

    def follow(self, turn: Record, votes: Iterable[Record], *, entries: Iterable[Record] = (),
               papers: Record | None = None) -> None:
        """Adopt a proven turn. Preserve a promise made to a still higher epoch."""
        _ended(self._rescued is not None)
        check(turn, "wwap.turn")
        self._term(turn)
        authorized(turn["writer"] in self.term["writers"] and self.verify(turn) is not None)
        agreed = self._quorum("turn", turn, votes, self.term)
        epoch = int(turn["epoch"])
        _ended(epoch < self.epoch)
        if epoch == self.epoch:
            require(self._turn is not None and digest(self._turn["record"]) == digest(turn),
                    "BOOK_CONFLICT", "Two different turns in one epoch")
            return
        self.received.receive(papers or {})
        self.entries = self.received.collect(turn["start"], self.entries, entries)
        self.confirmed = len(self.entries)
        self.final = _point(turn["start"])
        self._turn = deepcopy({"record": turn, "cosigns": agreed})
        self._shown = self._before = None
        self._granted.clear()
        self.writer, self.epoch = turn["writer"], epoch
        self.promised = max(epoch, self.promised)
        self.covered = turn["last_covered"]
        if turn["reason"] != "planned":
            self._anchor, self._since = self.writer, turn["issued_at"]
