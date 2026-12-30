"""What a node of the mesh keeps across restarts, in the store of its agent (MSH-029, MSH-037).

Everything lies in one table, because a node reads all of it when it starts and changes single
entries afterwards. Each entry has a kind and a name. Its value is JSON.
"""
import json
from collections.abc import Mapping
from typing import Any, Protocol

from ..standard.encoding import canonical
from ..store import Store

__all__ = ["CONTACT", "COPIED", "FORMER", "MAILBOX", "MARK", "OWN", "PUBLISHED", "PARCEL", "PERSON", "RECORD", "STATE", "Changes", "Memory",
           "StoreMemory"]

PUBLISHED = "published"
MAILBOX = "mailbox"
STATE, CONTACT, FORMER, PERSON = "state", "contact", "former", "person"
OWN, RECORD, MARK, COPIED, PARCEL = "own", "record", "mark", "copied", "parcel"

Changes = Mapping[tuple[str, str], Any]
"""New values by kind and name. None takes the entry out."""

_TABLES = ((
    """CREATE TABLE mesh_entries (
        number INTEGER PRIMARY KEY, mesh TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
        value BLOB NOT NULL, UNIQUE (mesh, kind, name)) STRICT""",
),)


class Memory(Protocol):
    """Where a node keeps its entries."""

    def read(self, kind: str) -> list[tuple[str, Any]]:
        """All entries of one kind, those that came first at the beginning."""
        ...

    def change(self, changes: Changes) -> None:
        """Write all of these or none. They are durable afterwards."""
        ...


class StoreMemory:
    """The entries in the SQLite file of an agent. Each mesh has its own."""

    def __init__(self, store: Store, mesh: str):
        self._store, self._mesh = store, mesh
        store.component("mesh", _TABLES)

    def read(self, kind: str) -> list[tuple[str, Any]]:
        return [(row["name"], json.loads(row["value"])) for row in self._store.rows(
            "SELECT name, value FROM mesh_entries WHERE mesh = ? AND kind = ? ORDER BY number", (self._mesh, kind))]

    def change(self, changes: Changes) -> None:
        if not changes:
            return
        with self._store.transaction() as tx:
            for (kind, name), value in changes.items():
                if value is None:
                    tx.execute("DELETE FROM mesh_entries WHERE mesh = ? AND kind = ? AND name = ?",
                               (self._mesh, kind, name))
                else:
                    tx.execute("INSERT INTO mesh_entries (mesh, kind, name, value) VALUES (?, ?, ?, ?) "
                               "ON CONFLICT (mesh, kind, name) DO UPDATE SET value = excluded.value",
                               (self._mesh, kind, name, canonical(value)))
