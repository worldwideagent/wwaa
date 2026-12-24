"""Local adjudication of current State, separate from ingress and cached reads.

One trusted file per tenant. Connections at the adjudicator share an authority
capability. Never restore that file as a second writer or accept it from a peer.

An outside claim enters with observe(). It stays an episode, which is evidence and
not State. A candidate names the episodes that support it, and withdrawing an
episode withdraws every State that rests on it.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .canonical import canonical_bytes, digest

DDL = """
CREATE TABLE IF NOT EXISTS domain(tenant TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS revision(
  revision TEXT PRIMARY KEY, name TEXT NOT NULL, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS edge(
  child TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(parent, child));
CREATE TABLE IF NOT EXISTS head(
  name TEXT PRIMARY KEY, revision TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS decision(
  seq INTEGER PRIMARY KEY, op TEXT UNIQUE NOT NULL, fingerprint TEXT NOT NULL,
  revision TEXT NOT NULL, action TEXT NOT NULL, withdrawn BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS revision_by_name ON revision(name, revision);
CREATE INDEX IF NOT EXISTS decision_by_revision ON decision(revision);
"""

# The first observe() adds these. Until then the file stays as earlier releases
# wrote it. A writer that does not know evidence would keep State alive after its
# source was withdrawn, so the trigger stops every decision without a writer mark.
FORMAT = 2
EVIDENCE_DDL = (
    """CREATE TABLE episode(
         episode TEXT PRIMARY KEY, source TEXT NOT NULL, content BLOB NOT NULL,
         withdrawn_by TEXT, notice TEXT)""",
    "CREATE INDEX episode_by_source ON episode(source)",
    """CREATE TABLE evidence(
         child TEXT NOT NULL, episode TEXT NOT NULL, PRIMARY KEY(episode, child))""",
    "ALTER TABLE decision ADD COLUMN writer INTEGER",
    """CREATE TRIGGER decision_needs_current_writer BEFORE INSERT ON decision
       WHEN NEW.writer IS NULL
       BEGIN SELECT RAISE(ABORT, 'this journal holds evidence; upgrade this writer'); END""",
    f"PRAGMA user_version={FORMAT}",
)


class StaleRevision(ValueError):
    """Re-evaluate against authoritative heads. A stale candidate has no effect."""


@contextmanager
def connection(path: Path, *, write=False) -> Iterator[sqlite3.Connection]:
    """One transaction. A committed write survives a power cut."""
    # Observing a missing cache or journal must never create a new file.
    target = path if write else Path(path).resolve().as_uri() + "?mode=ro"
    db = sqlite3.connect(target, timeout=5, isolation_level=None, uri=not write)
    try:
        if write:
            # EXTRA also syncs the folder after the rollback journal is removed.
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("PRAGMA fullfsync=ON")
            if db.execute("PRAGMA synchronous").fetchone() != (3,):
                raise RuntimeError("this SQLite cannot keep a commit through a power cut")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    finally:
        db.close()


class StateJournal:
    """All methods run behind the same trusted, tenant-scoped service boundary."""

    def __init__(self, path: Path, tenant: str, adjudicator: object):
        if not tenant or adjudicator is None:
            raise ValueError("tenant and adjudicator required")
        self.path, self.tenant, self._adjudicator = path, tenant, adjudicator
        with sqlite3.connect(path) as db:
            db.executescript(DDL)
        db.close()
        with connection(path, write=True) as db:
            db.execute("INSERT INTO domain SELECT ? WHERE NOT EXISTS (SELECT 1 FROM domain)", (tenant,))
            if db.execute("SELECT tenant FROM domain").fetchall() != [(tenant,)]:
                raise PermissionError("different tenant")
            self._format(db)

    @staticmethod
    def _format(db):
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, FORMAT):
            raise ValueError("a newer SDK wrote this journal; upgrade before using it")
        return version

    @staticmethod
    def _live(db, episode):
        return db.execute(
            "SELECT 1 FROM episode WHERE episode=? AND withdrawn_by IS NULL", (episode,)
        ).fetchone()

    def _record(self, db, op, stamp, subject, action, withdrawn):
        values = [op, stamp, subject, action, canonical_bytes(withdrawn)]
        columns = "op,fingerprint,revision,action,withdrawn"
        if self._format(db) == FORMAT:
            values.append(FORMAT)
            columns += ",writer"
        marks = ",".join("?" * len(values))
        return db.execute(f"INSERT INTO decision({columns}) VALUES({marks})", values).lastrowid

    @staticmethod
    def _dependents(db, roots):
        """Current heads among these revisions and everything built on them."""
        found = set()
        for root in roots:
            rows = db.execute(
                """
                    WITH RECURSIVE affected(id) AS (
                      VALUES (?) UNION SELECT child FROM edge JOIN affected ON parent=affected.id
                    ) SELECT revision FROM head JOIN affected ON revision=id
                """,
                (root,),
            )
            found.update(row[0] for row in rows)
        return sorted(found)

    @staticmethod
    def _head(db, name):
        row = db.execute("SELECT revision FROM head WHERE name=?", (name,)).fetchone()
        return row[0] if row else None

    @staticmethod
    def _last_promotion(db, name):
        # Every create/withdraw cycle has a unique promotion, even if another
        # name's retraction removed this head by cascading through dependencies.
        row = db.execute(
            """SELECT revision FROM revision JOIN decision USING(revision)
               WHERE name=? AND action='promote' ORDER BY seq DESC LIMIT 1""",
            (name,),
        ).fetchone()
        return row[0] if row else None

    def observe(self, source: str, payload) -> str:
        """Keep an outside claim as an episode and return its identity.

        This approves nothing. The same claim from the same source returns the same
        identity while it is live, and a new one after a withdrawal.
        """
        if not isinstance(source, str) or not source:
            raise ValueError("source required")
        content = canonical_bytes(payload)
        with connection(self.path, write=True) as db:
            if self._format(db) != FORMAT:
                for statement in EVIDENCE_DDL:
                    db.execute(statement)
            rows = db.execute(
                "SELECT episode,withdrawn_by FROM episode WHERE source=? AND content=?",
                (source, content),
            ).fetchall()
            for episode, withdrawn_by in rows:
                if withdrawn_by is None:
                    return episode
            episode = digest("spine.state.episode", [self.tenant, source, payload, len(rows)])
            db.execute(
                "INSERT INTO episode(episode,source,content) VALUES(?,?,?)",
                (episode, source, content),
            )
        return episode

    def evidence(self, revision: str):
        """The episodes named by one revision, as (episode, source, payload, notice).

        The notice is None while the episode is live.
        """
        with connection(self.path) as db:
            if self._format(db) != FORMAT:
                return []
            row = db.execute("SELECT body FROM revision WHERE revision=?", (revision,)).fetchone()
            found = []
            for episode in json.loads(row[0]).get("evidence", []) if row else []:
                source, content, notice = db.execute(
                    "SELECT source,content,notice FROM episode WHERE episode=?", (episode,)
                ).fetchone()
                found.append((episode, source, json.loads(content), notice))
            return found

    def stage(self, name: str, payload, *, depends=(), expected=None, evidence=()) -> str:
        """Require this exact head, or absence when expected is None."""
        parents, episodes = sorted(depends), sorted(evidence)
        if (
            not isinstance(name, str)
            or not name
            or len(parents) != len(set(parents))
            or len(episodes) != len(set(episodes))
        ):
            raise ValueError("missing name or duplicate dependency")
        body = {"name": name, "payload": payload, "parents": parents, "expected": expected}
        if episodes:  # An absent field keeps the identity of candidates without evidence.
            body["evidence"] = episodes
        with connection(self.path, write=True) as db:
            if self._head(db, name) != expected:
                raise StaleRevision("expected head changed")
            if expected is None:
                after = self._last_promotion(db, name)
                if after is not None:
                    body["absent_after"] = after
            for parent in parents:
                if db.execute("SELECT 1 FROM head WHERE revision=?", (parent,)).fetchone() is None:
                    raise StaleRevision(parent)
            for episode in episodes:
                if self._format(db) != FORMAT or not self._live(db, episode):
                    raise StaleRevision(f"evidence {episode} is unknown or withdrawn")
            revision = digest("spine.state.candidate", [self.tenant, body])
            db.execute(
                "INSERT OR IGNORE INTO revision VALUES(?,?,?)", (revision, name, canonical_bytes(body))
            )
        return revision

    @classmethod
    def _check(cls, db, rev, retract):
        row = db.execute("SELECT name,body FROM revision WHERE revision=?", (rev,)).fetchone()
        if not row:
            raise ValueError("unknown revision")
        name, raw = row
        candidate = json.loads(raw)
        prior = cls._head(db, name)
        if retract:
            if prior != rev:
                raise StaleRevision("retraction requires the exact head")
        else:
            if (
                prior != candidate["expected"]
                or (prior is None and candidate.get("absent_after") != cls._last_promotion(db, name))
                or db.execute("SELECT 1 FROM decision WHERE revision=?", (rev,)).fetchone()
            ):
                raise StaleRevision("head changed or revision already decided")
            for parent in candidate["parents"]:
                if not db.execute("SELECT 1 FROM head WHERE revision=?", (parent,)).fetchone():
                    raise StaleRevision("dependency withdrawn")
            for episode in candidate.get("evidence", ()):
                if not cls._live(db, episode):
                    raise StaleRevision("evidence withdrawn")
        return name, prior, candidate["parents"], candidate.get("evidence", ())

    def evaluate(self, rev: str):
        """A preliminary read confers no authority on a subsequent call."""
        with connection(self.path) as db:
            self._check(db, rev, False)

    def decide(self, op: str, rev: str, capability: object, *, retract=False) -> int:
        if capability is not self._adjudicator:
            raise PermissionError("adjudicator required")
        if not op:
            raise ValueError("missing operation identity")
        action = "retract" if retract else "promote"
        stamp = digest("spine.decision", [self.tenant, action, rev])
        with connection(self.path, write=True) as db:
            saved = db.execute("SELECT seq,fingerprint FROM decision WHERE op=?", (op,)).fetchone()
            if saved:
                if stamp != saved[1]:
                    raise ValueError("operation identity reused")
                return saved[0]
            name, prior, parents, episodes = self._check(db, rev, retract)
            withdrawn = []
            if prior:
                withdrawn = self._dependents(db, [prior])
                if set(parents).intersection(withdrawn) and not retract:
                    raise StaleRevision("replacement invalidates its own support")
                db.executemany("DELETE FROM head WHERE revision=?", ((r,) for r in withdrawn))
            if not retract:
                db.execute("INSERT INTO head VALUES(?,?)", (name, rev))
                db.executemany("INSERT INTO edge VALUES(?,?)", ((rev, p) for p in parents))
                if episodes:
                    db.executemany("INSERT INTO evidence VALUES(?,?)", ((rev, e) for e in episodes))
            return self._record(db, op, stamp, rev, action, withdrawn)

    def withdraw_evidence(self, op: str, episode: str, notice: str, capability: object) -> int:
        """Withdraw one episode and, in the same transaction, all State built on it.

        The notice says why, for example the message in which the source corrected
        itself. Repeating the same operation returns its original sequence number.
        """
        if capability is not self._adjudicator:
            raise PermissionError("adjudicator required")
        if not op or not isinstance(notice, str) or not notice:
            raise ValueError("missing operation identity or notice")
        action = "withdraw_evidence"
        stamp = digest("spine.decision", [self.tenant, action, episode, notice])
        with connection(self.path, write=True) as db:
            saved = db.execute("SELECT seq,fingerprint FROM decision WHERE op=?", (op,)).fetchone()
            if saved:
                if stamp != saved[1]:
                    raise ValueError("operation identity reused")
                return saved[0]
            if self._format(db) != FORMAT or not self._live(db, episode):
                raise StaleRevision("evidence is unknown or already withdrawn")
            supported = db.execute("SELECT child FROM evidence WHERE episode=?", (episode,))
            withdrawn = self._dependents(db, [row[0] for row in supported.fetchall()])
            db.executemany("DELETE FROM head WHERE revision=?", ((r,) for r in withdrawn))
            db.execute(
                "UPDATE episode SET withdrawn_by=?, notice=? WHERE episode=?", (op, notice, episode)
            )
            return self._record(db, op, stamp, episode, action, withdrawn)

    def history(self):
        with connection(self.path) as db:
            return [
                (s, op, rev, action, json.loads(w))
                for s, op, rev, action, w in db.execute(
                    "SELECT seq,op,revision,action,withdrawn FROM decision ORDER BY seq"
                )
            ]

    def read_head(self, name: str):
        """Read (revision, payload) atomically. Only an absent head returns None."""
        with connection(self.path) as db:
            row = db.execute(
                "SELECT revision,body FROM head JOIN revision USING(revision) WHERE head.name=?", (name,)
            ).fetchone()
            return None if not row else (row[0], json.loads(row[1])["payload"])

    def read(self, name: str):
        """Payload only. Use read_head to distinguish JSON null from absence."""
        row = self.read_head(name)
        return None if row is None else row[1]

    def advance(self, replica: Path, seq: int) -> int:
        """Pull the exact local outbox row. Never ingest a supplied event body."""
        if type(seq) is not int or seq < 0:
            raise ValueError("nonnegative integer sequence required")
        if Path(replica).resolve() == Path(self.path).resolve():
            raise ValueError("replica must use a separate file")
        with connection(self.path) as source, connection(replica, write=True) as cache:
            cache.execute("CREATE TABLE IF NOT EXISTS cursor(tenant TEXT PRIMARY KEY, seq INTEGER)")
            cache.execute("CREATE TABLE IF NOT EXISTS projection(name TEXT PRIMARY KEY, revision TEXT)")
            row = cache.execute("SELECT tenant,seq FROM cursor").fetchone()
            if row and row[0] != self.tenant:
                raise PermissionError("different tenant")
            if row is None:
                if cache.execute("SELECT 1 FROM projection LIMIT 1").fetchone():
                    raise StaleRevision("projection has no watermark")
                cache.execute("INSERT INTO cursor VALUES(?,0)", (self.tenant,))
            watermark = row[1] if row else 0
            if seq <= watermark:
                return watermark
            item = source.execute(
                "SELECT name,revision,action,withdrawn FROM decision LEFT JOIN revision USING(revision) WHERE seq=?",
                (seq,),
            ).fetchone()
            if seq != watermark + 1 or not item:
                raise StaleRevision("non-contiguous watermark")
            name, rev, action, withdrawn = item
            cache.executemany(
                "DELETE FROM projection WHERE revision=?", ((r,) for r in json.loads(withdrawn))
            )
            if action == "promote":
                cache.execute("INSERT OR REPLACE INTO projection VALUES(?,?)", (name, rev))
            cache.execute("INSERT OR REPLACE INTO cursor VALUES(?,?)", (self.tenant, seq))
            return seq

    def projected(self, replica: Path, name: str):
        """Return only a checked observation. Approval always checks again at commit."""
        if not Path(replica).is_file() or not Path(self.path).is_file():
            return "UNCERTAIN", None
        with connection(replica) as cache, connection(self.path) as source:
            tables = cache.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('cursor','projection')"
            ).fetchone()[0]
            if tables != 2:
                return "UNCERTAIN", None
            row = cache.execute("SELECT tenant,seq FROM cursor").fetchone()
            if row is None:
                return "UNCERTAIN", None
            tenant, seq = row
            if tenant != self.tenant:
                raise PermissionError("different tenant")
            cached = cache.execute("SELECT revision FROM projection WHERE name=?", (name,)).fetchone()
            actual = source.execute("SELECT revision FROM head WHERE name=?", (name,)).fetchone()
            tip = source.execute("SELECT COALESCE(MAX(seq),0) FROM decision").fetchone()[0]
            if seq != tip or cached != actual:
                return "UNCERTAIN", None
            return ("CURRENT", actual[0]) if actual else ("ABSENT", None)
