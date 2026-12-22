"""Local adjudication of current State, separate from ingress and cached reads.

One trusted file per tenant. Connections at the adjudicator share an authority
capability. Never restore that file as a second writer or accept it from a peer.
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
"""


class StaleRevision(ValueError):
    """Re-evaluate against authoritative heads. A stale candidate has no effect."""


@contextmanager
def connection(path: Path, *, write=False) -> Iterator[sqlite3.Connection]:
    db = sqlite3.connect(path, timeout=5, isolation_level=None)
    try:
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

    def stage(self, name: str, payload, *, depends=(), expected=None) -> str:
        """Ingress has no power to make a candidate current."""
        parents = sorted(depends)
        if not name or len(parents) != len(set(parents)):
            raise ValueError("missing name or duplicate dependency")
        body = {"name": name, "payload": payload, "parents": parents, "expected": expected}
        revision = digest("spine.state.candidate", [self.tenant, body])
        with connection(self.path, write=True) as db:
            for parent in parents:
                if db.execute("SELECT 1 FROM head WHERE revision=?", (parent,)).fetchone() is None:
                    raise StaleRevision(parent)
            db.execute(
                "INSERT OR IGNORE INTO revision VALUES(?,?,?)", (revision, name, canonical_bytes(body))
            )
        return revision

    @staticmethod
    def _check(db, rev, retract):
        row = db.execute("SELECT name,body FROM revision WHERE revision=?", (rev,)).fetchone()
        if not row:
            raise ValueError("unknown revision")
        name, raw = row
        candidate = json.loads(raw)
        current = db.execute("SELECT revision FROM head WHERE name=?", (name,)).fetchone()
        prior = current[0] if current else None
        if retract:
            if prior != rev:
                raise StaleRevision("retraction requires the exact head")
        else:
            if (
                prior != candidate["expected"]
                or db.execute("SELECT 1 FROM decision WHERE revision=?", (rev,)).fetchone()
            ):
                raise StaleRevision("head changed or revision already decided")
            for parent in candidate["parents"]:
                if not db.execute("SELECT 1 FROM head WHERE revision=?", (parent,)).fetchone():
                    raise StaleRevision("dependency withdrawn")
        return name, prior, candidate["parents"]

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
            name, prior, parents = self._check(db, rev, retract)
            withdrawn = []
            if prior:
                withdrawn = [
                    r[0]
                    for r in db.execute(
                        """
                    WITH RECURSIVE affected(id) AS (
                      VALUES (?) UNION SELECT child FROM edge JOIN affected ON parent=affected.id
                    ) SELECT revision FROM head JOIN affected ON revision=id ORDER BY revision
                """,
                        (prior,),
                    )
                ]
                if set(parents).intersection(withdrawn) and not retract:
                    raise StaleRevision("replacement invalidates its own support")
                db.executemany("DELETE FROM head WHERE revision=?", ((r,) for r in withdrawn))
            if not retract:
                db.execute("INSERT INTO head VALUES(?,?)", (name, rev))
                db.executemany("INSERT INTO edge VALUES(?,?)", ((rev, p) for p in parents))
            return db.execute(
                "INSERT INTO decision(op,fingerprint,revision,action,withdrawn) VALUES(?,?,?,?,?)",
                (op, stamp, rev, action, canonical_bytes(withdrawn)),
            ).lastrowid

    def history(self):
        with connection(self.path) as db:
            return [
                (s, op, rev, action, json.loads(w))
                for s, op, rev, action, w in db.execute(
                    "SELECT seq,op,revision,action,withdrawn FROM decision ORDER BY seq"
                )
            ]

    def read(self, name: str):
        with connection(self.path) as db:
            row = db.execute(
                "SELECT body FROM head JOIN revision USING(revision) WHERE head.name=?", (name,)
            ).fetchone()
            return None if not row else json.loads(row[0])["payload"]

    def advance(self, replica: Path, seq: int) -> int:
        """Pull the exact local outbox row. Never ingest a supplied event body."""
        if Path(replica).resolve() == Path(self.path).resolve():
            raise ValueError("replica must use a separate file")
        with connection(self.path) as source, connection(replica, write=True) as cache:
            cache.execute("CREATE TABLE IF NOT EXISTS cursor(tenant TEXT PRIMARY KEY, seq INTEGER)")
            cache.execute("CREATE TABLE IF NOT EXISTS projection(name TEXT PRIMARY KEY, revision TEXT)")
            row = cache.execute("SELECT tenant,seq FROM cursor").fetchone()
            if row and row[0] != self.tenant:
                raise PermissionError("different tenant")
            watermark = row[1] if row else 0
            if seq <= watermark:
                return watermark
            item = source.execute(
                "SELECT name,revision,action,withdrawn FROM decision JOIN revision USING(revision) WHERE seq=?",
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
        with connection(replica) as cache, connection(self.path) as source:
            tenant, seq = cache.execute("SELECT tenant,seq FROM cursor").fetchone()
            if tenant != self.tenant:
                raise PermissionError("different tenant")
            cached = cache.execute("SELECT revision FROM projection WHERE name=?", (name,)).fetchone()
            actual = source.execute("SELECT revision FROM head WHERE name=?", (name,)).fetchone()
            tip = source.execute("SELECT COALESCE(MAX(seq),0) FROM decision").fetchone()[0]
            if seq != tip or cached != actual:
                return "UNCERTAIN", None
            return ("CURRENT", actual[0]) if actual else ("ABSENT", None)
