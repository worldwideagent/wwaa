"""Keep the previous rows of one unconfirmed decision (WIR-053).

SQLite commits these rows with the decision. Replacing the external note
confirms it. Only then can the store forget the rows and return to its
caller. On a mismatch restore them in reverse order, in one transaction.
Use data and bound parameters, never executable SQL from a journal.
"""
import json
import sqlite3
from base64 import b64decode, b64encode
from typing import Any

TABLE = """CREATE TABLE pending_change (
    step INTEGER PRIMARY KEY, relation TEXT NOT NULL, new_key TEXT, old_row TEXT) STRICT"""


def _pack(*values: Any) -> str:
    # SQLite values are scalars, so a single-item list unambiguously marks a blob.
    return json.dumps(values, default=lambda data: [b64encode(data).decode("ascii")])


def _unpack(text: str) -> tuple:
    return tuple(b64decode(v[0], validate=True) if isinstance(v, list) else v for v in json.loads(text))


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _tables(db: sqlite3.Connection):
    for table in db.execute("PRAGMA main.table_list"):
        name = table["name"]
        if table["type"] != "table" or name == "pending_change" or name.startswith("sqlite_"):
            continue
        info = db.execute(f"PRAGMA main.table_info({_quote(name)})").fetchall()
        columns = [_quote(c["name"]) for c in info]
        if table["wr"]:
            keys = [_quote(c["name"]) for c in info if c["pk"]]
        else:
            # Preserve the internal row number, including for tables without a primary key.
            used = {c["name"].lower() for c in info}
            keys = [next(n for n in ("rowid", "_rowid_", "oid") if n not in used)]
            columns = keys + columns
        yield name, columns, keys


def watch(db: sqlite3.Connection) -> None:
    """Install connection-local triggers after the store has set up its tables."""
    db.create_function("wwaa_row", -1, _pack)
    db.execute("PRAGMA recursive_triggers = ON")  # Include the delete in INSERT OR REPLACE.
    for name, columns, keys in _tables(db):
        new = "wwaa_row(" + ", ".join("NEW." + c for c in keys) + ")"
        old = "wwaa_row(" + ", ".join("OLD." + c for c in columns) + ")"
        literal = "'" + name.replace("'", "''") + "'"
        for action, key, row in (("INSERT", new, "NULL"), ("UPDATE", new, old), ("DELETE", "NULL", old)):
            trigger = _quote(f"wwaa_pending_{action}_{name}")
            db.execute(f"CREATE TEMP TRIGGER {trigger} AFTER {action} ON main.{_quote(name)} "
                       f"BEGIN INSERT INTO pending_change VALUES (NULL, {literal}, {key}, {row}); END")


def unwatch(db: sqlite3.Connection) -> None:
    names = db.execute("SELECT name FROM sqlite_temp_schema WHERE type='trigger' AND name GLOB 'wwaa_pending_*'")
    for row in names.fetchall():
        db.execute(f"DROP TRIGGER temp.{_quote(row[0])}")


def exists(db: sqlite3.Connection) -> bool:
    """Older databases and a store under construction have no journal yet."""
    row = db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='pending_change'").fetchone()
    return row is not None and db.execute("SELECT 1 FROM pending_change LIMIT 1").fetchone() is not None


def confirm(db: sqlite3.Connection) -> None:
    db.execute("DELETE FROM pending_change")


def undo(db: sqlite3.Connection) -> None:
    """Called before installing triggers at startup or after removing them on a conflict."""
    # The journal already includes the changes made by application triggers
    # and foreign-key actions. Replaying those actions could change other rows.
    triggers = db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone()
    if triggers:
        if not hasattr(db, "setconfig"):
            raise sqlite3.OperationalError("Recovery with application triggers requires Python 3.12 or newer")
        db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
    try:
        db.execute("PRAGMA foreign_keys = OFF")
        db.execute("BEGIN IMMEDIATE")
        _restore_rows(db)
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise sqlite3.IntegrityError("The last confirmed records do not fit together")
        confirm(db)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.execute("PRAGMA foreign_keys = ON")
        if triggers:
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, True)


def _restore_rows(db: sqlite3.Connection) -> None:
    tables = {name: (columns, keys) for name, columns, keys in _tables(db)}
    for name, new, old in db.execute("SELECT relation, new_key, old_row FROM pending_change ORDER BY step DESC"):
        columns, keys = tables[name]
        table = _quote(name)
        if new is not None:
            where = " AND ".join(c + " IS ?" for c in keys)
            db.execute(f"DELETE FROM {table} WHERE {where}", _unpack(new))
        if old is not None:
            values = ", ".join("?" for _ in columns)
            db.execute(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({values})", _unpack(old))
