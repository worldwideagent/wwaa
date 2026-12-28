"""One SQLite file for each agent, and an order of steps that survives a crash.

The store keeps what an agent must not forget: what it is about to send, what it knows
about the keys of others, and every operation and amount (`wwaa.wallet` works on
those). Three rules shape it.

- Persist, then send. A message goes into the outbox in the same transaction as the
  decision behind it. It leaves the process only after that transaction is durable.
- One writer. A second process that opens the same folder is refused.
- A copy is not the original. After each change the store writes a restart note outside
  the database file. A file that is older than its note still opens, but the agent does
  not buy until it has asked its partners, and it answers BUSY where a record can be
  missing (WIR-053, WIR-055).
- A failure here costs nobody else a deadline. Whoever decides by its own clock for others
  uses `KeeperClock` for it (WIR-057).

The file holds no private key. It does hold prices, partners and answers, so it is
readable only by its owner.
"""
import errno
import hashlib
import json
import os
import re
import sqlite3
import threading
import warnings
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, TypeVar
from urllib.parse import quote as url_quote

from . import _pending
from .standard import data, encoding, exchange, identity, records, suites
from .standard.errors import Contradiction, Refused

if os.name == "nt":  # pragma: no cover
    import msvcrt
    fcntl = None
else:
    import fcntl

T = TypeVar("T")

DATABASE, LOCK, NOTE = "agent.db", "agent.lock", "restart-note.json"
BUYING, SELLING = "buying", "selling"
_APPLICATION = 0x57574150  # The ASCII letters WWAP
_KEPT_CHANGES = 1000
_COMPONENT = re.compile(r"[a-z][a-z0-9]{1,30}")
_LOCKED_BYTE = 2**31 - 2  # Windows locks a part of the file. Nobody reads or writes this one.
_NO_FILE_LOCKS = {errno.EINVAL, errno.ENOLCK, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}
_of_the_parent: list[sqlite3.Connection] = []
"""Connections that a child process has from its parent. Nothing may use or close them there."""

# Each entry is one version of the tables. Add an entry, and never change an old one.
_TABLES: tuple[tuple[str, ...], ...] = ((
    """CREATE TABLE state (
        one INTEGER PRIMARY KEY CHECK (one = 1), store_id TEXT NOT NULL,
        number INTEGER NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL,
        losses INTEGER NOT NULL DEFAULT 0, lost_why TEXT, lost_at TEXT,
        lost_note TEXT, lost_parts TEXT NOT NULL DEFAULT '[]') STRICT""",
    "CREATE TABLE changes (number INTEGER PRIMARY KEY, digest TEXT NOT NULL) STRICT",
    "CREATE TABLE components (name TEXT PRIMARY KEY, version INTEGER NOT NULL) STRICT",
    "CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT",
    "CREATE TABLE files (digest TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT",
    """CREATE TABLE faults (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, party TEXT NOT NULL, about TEXT NOT NULL,
        first BLOB NOT NULL, second BLOB NOT NULL, noticed_at TEXT NOT NULL, told_at TEXT,
        UNIQUE (kind, party, about)) STRICT""",
    """CREATE TABLE outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, recipient TEXT NOT NULL,
        operation TEXT NOT NULL, digest TEXT NOT NULL, body BLOB, about TEXT,
        after INTEGER REFERENCES outbox (id), log_entry TEXT, logged_at TEXT,
        attempts INTEGER NOT NULL DEFAULT 0, last_sent_at TEXT, not_before TEXT,
        finished_at TEXT, result TEXT) STRICT""",
    "CREATE INDEX outbox_waiting ON outbox (id) WHERE finished_at IS NULL",
    "CREATE INDEX outbox_about ON outbox (about)",
    """CREATE TABLE identities (
        identity TEXT PRIMARY KEY, sequence INTEGER NOT NULL, ended_by BLOB, fork_first BLOB,
        fork_second BLOB, seen_at TEXT NOT NULL, checked_losses INTEGER NOT NULL) STRICT""",
    """CREATE TABLE identity_records (
        identity TEXT NOT NULL REFERENCES identities (identity), sequence INTEGER NOT NULL,
        record BLOB NOT NULL, PRIMARY KEY (identity, sequence)) STRICT""",
    """CREATE TABLE delegations (
        digest TEXT PRIMARY KEY, identity TEXT NOT NULL REFERENCES identities (identity),
        expires_at TEXT NOT NULL, record BLOB NOT NULL) STRICT""",
    "CREATE INDEX delegations_of ON delegations (identity)",
    """CREATE TABLE revocations (
        digest TEXT PRIMARY KEY, identity TEXT NOT NULL REFERENCES identities (identity),
        record BLOB NOT NULL, first_held_at TEXT NOT NULL) STRICT""",
    "CREATE INDEX revocations_of ON revocations (identity)",
    """CREATE TABLE statements (
        digest TEXT PRIMARY KEY, type TEXT NOT NULL, identity TEXT NOT NULL,
        sequence INTEGER NOT NULL, verified_at TEXT NOT NULL) STRICT""",
    """CREATE TABLE manifests (
        issuer TEXT PRIMARY KEY, revision INTEGER NOT NULL, record BLOB NOT NULL,
        contradicted INTEGER NOT NULL DEFAULT 0) STRICT""",
    """CREATE TABLE operations (
        id INTEGER PRIMARY KEY, provider TEXT, operation_key TEXT NOT NULL, record_keeper TEXT,
        service_id TEXT, need TEXT, created_at TEXT NOT NULL, state TEXT, code TEXT,
        settled INTEGER NOT NULL DEFAULT 0, closing INTEGER NOT NULL DEFAULT 0,
        written_off INTEGER NOT NULL DEFAULT 0, adopted INTEGER NOT NULL DEFAULT 0,
        UNIQUE (provider, operation_key)) STRICT""",
    "CREATE INDEX operations_open ON operations (id) WHERE settled = 0",
    "CREATE INDEX operations_need ON operations (need)",
    """CREATE TABLE acceptances (
        digest TEXT PRIMARY KEY, operation INTEGER NOT NULL REFERENCES operations (id),
        record BLOB, quote BLOB, request BLOB) STRICT""",
    "CREATE INDEX acceptances_of ON acceptances (operation)",
    """CREATE TABLE replies (
        id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
        acceptance TEXT NOT NULL REFERENCES acceptances (digest), type TEXT NOT NULL,
        issuer TEXT NOT NULL, record BLOB NOT NULL, received_at TEXT NOT NULL) STRICT""",
    "CREATE INDEX replies_to ON replies (acceptance)",
    """CREATE TABLE listed (
        acceptance TEXT NOT NULL REFERENCES acceptances (digest), issuer TEXT NOT NULL,
        still_chargeable TEXT NOT NULL, PRIMARY KEY (acceptance, issuer)) STRICT""",
    """CREATE TABLE partners (
        identity TEXT PRIMARY KEY, first_used_at TEXT NOT NULL,
        answered_losses INTEGER NOT NULL, listed_to TEXT) STRICT""",
    """CREATE TABLE funds (
        id INTEGER PRIMARY KEY, party TEXT NOT NULL, name TEXT NOT NULL, record_keeper TEXT NOT NULL,
        asset_id TEXT NOT NULL, exponent INTEGER NOT NULL, amount TEXT NOT NULL, note TEXT NOT NULL,
        recorded_at TEXT NOT NULL, UNIQUE (party, name)) STRICT""",
    """CREATE TABLE limits (
        party TEXT NOT NULL, asset_id TEXT NOT NULL, exponent INTEGER NOT NULL,
        record_keeper TEXT NOT NULL, per_operation TEXT NOT NULL, in_total TEXT NOT NULL,
        without_end TEXT NOT NULL, losses INTEGER NOT NULL,
        PRIMARY KEY (party, asset_id, exponent, record_keeper)) STRICT""",
    """CREATE TABLE commitments (
        id INTEGER PRIMARY KEY, party TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
        record_keeper TEXT NOT NULL, pool TEXT NOT NULL, working_key TEXT NOT NULL,
        asset_id TEXT NOT NULL, exponent INTEGER NOT NULL, set_aside TEXT NOT NULL,
        held TEXT NOT NULL, spent TEXT NOT NULL, created_at TEXT NOT NULL,
        UNIQUE (party, name)) STRICT""",
    """CREATE TABLE totals (
        party TEXT NOT NULL, asset_id TEXT NOT NULL, exponent INTEGER NOT NULL,
        pool TEXT NOT NULL, record_keeper TEXT NOT NULL, working_key TEXT NOT NULL,
        funded TEXT NOT NULL, held TEXT NOT NULL, spent TEXT NOT NULL,
        PRIMARY KEY (party, asset_id, exponent, pool, record_keeper, working_key)) STRICT""",
), (
    "ALTER TABLE state ADD COLUMN changed_at TEXT",
    "ALTER TABLE state ADD COLUMN lost_from TEXT",
    "CREATE TABLE keeper_note (one INTEGER PRIMARY KEY CHECK (one = 1), noted_at TEXT NOT NULL) STRICT",
    "CREATE TABLE keeper_pauses (number INTEGER PRIMARY KEY, begins TEXT NOT NULL, ends TEXT NOT NULL) STRICT",
    "CREATE TABLE keeper_parts (name TEXT PRIMARY KEY, pause INTEGER NOT NULL) STRICT",
    "ALTER TABLE partners ADD COLUMN addresses TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE listed ADD COLUMN record_keeper TEXT NOT NULL DEFAULT ''",
    """CREATE TABLE payments (
        digest TEXT PRIMARY KEY, issuer TEXT NOT NULL, payment_id TEXT NOT NULL, record BLOB NOT NULL,
        result BLOB, stored_at TEXT NOT NULL, UNIQUE (issuer, payment_id)) STRICT""",
    """CREATE TABLE allowances (
        digest TEXT PRIMARY KEY, record BLOB NOT NULL, present_by TEXT NOT NULL,
        losses INTEGER NOT NULL, ended INTEGER NOT NULL DEFAULT 0) STRICT""",
    """CREATE TABLE offline_payments (
        id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
        allowance TEXT NOT NULL REFERENCES allowances (digest),
        operation INTEGER REFERENCES operations (id), amount TEXT NOT NULL, record BLOB NOT NULL,
        presented BLOB, settled BLOB) STRICT""",
    "CREATE INDEX offline_payments_under ON offline_payments (allowance)",
    "CREATE INDEX offline_payments_for ON offline_payments (operation)",
), (
    "ALTER TABLE identities ADD COLUMN full_at INTEGER",
), (
    _pending.TABLE,
),)


class StoreError(Exception):
    """The store cannot do this now. `what_to_do` says how to go on."""

    def __init__(self, what_happened: str, what_to_do: str = ""):
        super().__init__(what_happened, what_to_do)
        self.what_happened = what_happened
        self.what_to_do = what_to_do

    def __str__(self) -> str:
        return f"{self.what_happened} {self.what_to_do}".strip()


class StoreInUse(StoreError):
    """Another process has this store open."""


class StoreMissing(StoreError):
    """There is no store in this folder."""


class NoteNotWritten(StoreError):
    """The change is durable, but its restart note is not. Nothing may be sent for it yet."""


class OwnerLogFailed(StoreError):
    """The owner's log did not take the entry, so the acceptance was not sent."""


class OwnerLogMissing(UserWarning):
    """This agent runs on a host that its owner does not control, and has no owner's log."""


class Clock(Protocol):
    """Gives the present time with a time zone. The store has no other source of time."""

    def now(self) -> datetime: ...


class RestartNote(Protocol):
    """A small text that the store can replace, kept where a backup of the store does not reach.

    `write` returns only after the text is durable. `read` returns None when there is no
    text yet. A place that can compare and replace in one step may also define
    `replace(expected: str | None, text: str) -> bool`, which writes `text` and returns
    True only when the place still holds `expected`, and returns False otherwise. Without
    `replace`, the store reads, compares and writes in separate steps, so two copies that
    write at the same instant can both read the old note before either writes and miss
    each other once. This compatibility path is for ordinary stores. A keeper
    must use a place with atomic compare and replace (WIR-053).
    """

    def read(self) -> str | None: ...

    def write(self, text: str) -> None: ...


class OwnerLog(Protocol):
    """A list outside a host that the owner does not control (WIR-032).

    `write` returns only after the owner could read the entry without that host. The same
    entry can arrive twice after a crash. `entries` is what the owner reads after a loss.
    An entry names the operation key, the acceptance, the amount, and the provider and the
    record keeper with the addresses of both, so the owner needs nothing else to ask them.
    Several threads can call `write` at once.
    """

    def write(self, entry: Mapping[str, Any]) -> None: ...

    def entries(self) -> list[dict[str, Any]]: ...


def _private_folder(path: Path) -> None:
    if not path.is_dir():
        path.mkdir(parents=True, mode=0o700)


def _sync_folder(path: Path) -> None:
    if os.name != "nt":
        handle = os.open(path, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)


def _flush_disk(handle: int) -> None:
    """Wait until the bytes are on the disk itself. On macOS, fsync stops at the cache of the drive."""
    if hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(handle, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass  # A network folder has no such call.
    os.fsync(handle)


def _write_all(handle: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(handle, view):]


def _lock_file(handle: int) -> bool:
    """Wait until no other process and no other object writes. False in a place without file locks."""
    if os.name == "nt":  # pragma: no cover
        os.lseek(handle, _LOCKED_BYTE, os.SEEK_SET)
        msvcrt.locking(handle, msvcrt.LK_LOCK, 1)
        return True
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
    except OSError as error:
        if error.errno not in _NO_FILE_LOCKS:
            raise
        return False
    return True


def _unlock_file(handle: int) -> None:
    # Closing is not enough: a child process that was made meanwhile holds the same open file.
    if os.name == "nt":  # pragma: no cover
        os.lseek(handle, _LOCKED_BYTE, os.SEEK_SET)
        msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(handle, fcntl.LOCK_UN)


class FileNote:
    """A restart note in a file. Put it on another disk than the store.

    `replace` locks a side file, so two processes that share one note cannot overwrite
    each other's note. If the file system has no file locks, the change must wait.
    Keep `flush_disk` on when using this file as evidence for a decision.
    """

    def __init__(self, path: str | os.PathLike[str], *, flush_disk: bool = True):
        self.path = Path(path)
        self._flush = flush_disk
        self._turn = threading.RLock()
        self._locked = False

    def read(self) -> str | None:
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None
        # A replacement can be visible even if the directory sync failed.
        # A reader may rely on this answer to release a signed statement.
        if self._flush:
            _sync_folder(self.path.parent)
        return text

    def write(self, text: str) -> None:
        _private_folder(self.path.parent)
        fresh = self.path.with_name(self.path.name + ".new")
        handle = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(handle, text.encode("utf-8"))
            if self._flush:
                _flush_disk(handle)
        finally:
            os.close(handle)
        os.replace(fresh, self.path)
        if self._flush:
            _sync_folder(self.path.parent)

    def replace(self, expected: str | None, text: str) -> bool:
        """Write `text` and return True only when the file still holds `expected`."""
        _private_folder(self.path.parent)
        lock = self.path.with_name(self.path.name + ".lock")
        with self._turn:
            handle = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                locked = not self._locked
                if locked:
                    if not _lock_file(handle):
                        raise OSError("The restart note requires file locks")
                    self._locked = True
                try:
                    if self.read() != expected:
                        return False
                    self.write(text)
                    return True
                finally:
                    if locked:
                        self._locked = False
                        _unlock_file(handle)
            finally:
                os.close(handle)


class FileOwnerLog:
    """An owner's log in a file, one JSON object on each line.

    It meets WIR-032 only when the file is on storage that the owner can read without the
    host of the agent, for example a network folder of their own.
    Several agents can write into one file when its place supports file locks. In a place
    without them, give each process a file of its own.
    """

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        self._turn = threading.RLock()
        self._locked = False

    def write(self, entry: Mapping[str, Any]) -> None:
        _private_folder(self.path.parent)
        # Without O_BINARY, Windows changes the bytes on their way to the file and back.
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
        with self._turn:
            handle = os.open(self.path, flags, 0o600)
            try:
                with self._alone(handle):
                    self._cut_unfinished_line(handle)
                    _write_all(handle, encoding.canonical(entry) + b"\n")
                    _flush_disk(handle)
            finally:
                os.close(handle)
        _sync_folder(self.path.parent)

    @contextmanager
    def _alone(self, handle: int) -> Iterator[None]:
        """Keep out every other writer. The line that it has not finished yet would be cut off."""
        if self._locked:  # This thread came back, for example in a signal handler. It would wait for itself.
            yield
            return
        locked = self._locked = _lock_file(handle)
        try:
            yield
        finally:
            self._locked = False
            if locked:
                _unlock_file(handle)

    @staticmethod
    def _cut_unfinished_line(handle: int) -> None:
        # A crash can leave half a line. Its acceptance was never sent, because `write`
        # did not return.
        end = os.lseek(handle, 0, os.SEEK_END)
        start = end
        while start > 0:
            step = min(4096, start)
            os.lseek(handle, start - step, os.SEEK_SET)
            place = os.read(handle, step).rfind(b"\n")
            if place >= 0:
                start = start - step + place + 1
                break
            start -= step
        if start != end:
            os.ftruncate(handle, start)

    def entries(self) -> list[dict[str, Any]]:
        try:
            lines = self.path.read_bytes().split(b"\n")
        except FileNotFoundError:
            return []
        found = [encoding.parse(line) for line in lines[:-1] if line]
        return list({entry["acceptance_digest"]: entry for entry in found}.values())


@dataclass(frozen=True)
class Restart:
    """What the store knows about records that it lost.

    `why` is None when nothing is missing. Otherwise `since` is the moment of the restart.
    While `pending(SELLING)` holds, a provider refuses acceptances of quotes that it issued
    before `since` with `QUOTE_EXPIRED`. It answers `BUSY` for an operation that it does not
    find and to every question for open operations. New quotes go on when they are free or
    another party keeps the payment record (WIR-053).
    """

    why: str | None = None
    since: datetime | None = None
    parts: frozenset[str] = frozenset()
    last_change: datetime | None = None
    """The last change that this store still has. What came later is missing. None when nobody knows it."""

    def pending(self, part: str) -> bool:
        """Whether records of this part, `BUYING` or `SELLING`, can still be missing."""
        return part in self.parts


@dataclass(frozen=True)
class Fault:
    """Two signed records in which one party contradicts itself. Show it to the owner."""

    id: int
    kind: str
    party: str
    about: str
    first: dict[str, Any] = field(repr=False)
    second: dict[str, Any] = field(repr=False)
    noticed_at: datetime


def _packed(value: Any) -> bytes:
    if value is None:
        data, kind = b"", "null"
    elif isinstance(value, (bytes, bytearray, memoryview)):
        data, kind = bytes(value), "bytes"
    elif isinstance(value, str):
        data, kind = value.encode("utf-8"), "text"
    elif isinstance(value, int):
        data, kind = str(int(value)).encode("ascii"), "integer"
    else:
        raise TypeError(f"The store does not keep a value of type {type(value).__name__}")
    return f"{kind} {len(data)}:".encode("ascii") + data


class Transaction:
    """The only way to change the store. It ends with the `with` block of `Store.transaction`.

    Every statement becomes part of the digest that the restart note names.
    """

    def __init__(self, database: sqlite3.Connection):
        self._database: sqlite3.Connection | None = database
        self._hash = hashlib.shake_256()
        self._process = os.getpid()

    def execute(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Cursor:
        """Run one statement. Values are text, whole numbers, bytes or None."""
        self._require_running()
        for value in (sql, *parameters):
            self._hash.update(_packed(value))
        try:
            return self._database.execute(sql, tuple(parameters))
        except sqlite3.OperationalError as error:
            # With a trigger SQLite can roll back just the statement on a full disk.
            # No caller can safely complete the rest of a partially stored decision.
            if (getattr(error, "sqlite_errorcode", 0) & 255) == sqlite3.SQLITE_FULL:
                self._undo("ROLLBACK")
            raise

    def _require_running(self) -> None:
        """SQLite undoes a whole transaction by itself, for example when the disk is full.

        Every later statement would then be stored alone and at once. A child process that is
        made inside the block has the connection of its parent, and leaves it alone.
        """
        if self._database is None:
            raise StoreError("This transaction has ended.", "Start a new one with store.transaction().")
        if self._process != os.getpid():
            raise StoreError("This transaction belongs to the parent process.", "Open the store again in this process.")
        if not self._database.in_transaction:
            raise StoreError("The database has undone this transaction after an error, for example because the disk is "
                             "full.", "Leave the `with` block, make room, and do all of it again.")

    def _undo(self, *statements: str) -> None:
        # In a child process this would remove the journal that the transaction of the parent needs.
        if self._process == os.getpid() and self._database.in_transaction:
            for sql in statements:
                self._database.execute(sql)

    def _digest(self, number: int, previous: str) -> str:
        return encoding.raw_digest(
            encoding.canonical([number, previous, self._hash.hexdigest(64), encoding.new_identifier()]))


class Store:
    """The durable memory of one agent. Make one with `create`, `open` or `look`.

    Threads can share a store. They take turns. A child process has to open its own.
    """

    def __init__(self, folder: Path, clock: Clock, note: RestartNote | None = None,
                 owner_log: OwnerLog | None = None, *, read_only: bool = False, flush_disk: bool = True):
        self.folder = folder
        self.clock = clock
        self.owner_log = owner_log
        self.keeper_parts: dict[str, Move] = {}
        """What `KeeperClock.part` has registered in this process."""
        self.read_only = read_only
        self._flush = flush_disk
        self._own_note = note is None
        self._note: RestartNote = FileNote(folder / NOTE, flush_disk=flush_disk) if note is None else note
        self._watching = False
        self._conflict = False
        self._note_expected: str | None = None
        self._note_owed: str | None = None
        self._note_tried = False
        self._found = Restart()
        self._found_note: str | None = None
        self._turn = threading.RLock()
        self._running: Transaction | None = None
        self._thread: int | None = None
        self._process = os.getpid()
        self._lock_handle: int | None = None
        self._database: sqlite3.Connection | None = None
        self.outbox = Outbox(self)
        self.evidence = EvidenceStore(self)

    # Opening and closing

    @classmethod
    def create(cls, folder: str | os.PathLike[str], *, clock: Clock, note: RestartNote | None = None,
               owner_log: OwnerLog | None = None, own_host: bool = True, after_loss: bool = False,
               flush_disk: bool = True) -> "Store":
        """Make a new, empty store.

        `own_host=False` says that the owner does not control this computer. Give an
        `owner_log` then. Without one you get the warning `OwnerLogMissing`, which has to
        reach the owner before the first purchase (WIR-032).
        `after_loss=True` says that this identity has bought before and its records are
        lost. The agent then asks its partners what is open before it buys (WIR-055). A
        restart note of an earlier store says the same, also when it is damaged.
        `flush_disk=False` is for tests and demos only. It is much faster, and the last changes
        are lost when the power fails. A crash of the process alone still does no harm.
        """
        store = cls(Path(folder).absolute(), clock, note, owner_log, flush_disk=flush_disk)
        _private_folder(store.folder)
        _tell_about_host(own_host, owner_log)
        with store._closed_on_failure():
            store._take_lock()
            store._connect()
            if store._names():
                raise StoreError(f"There is a store in {store.folder} already.", "Use Store.open.")
            store._set_up(after_loss)
        return store

    @classmethod
    def open(cls, folder: str | os.PathLike[str], *, clock: Clock, note: RestartNote | None = None,
             owner_log: OwnerLog | None = None, own_host: bool = True, flush_disk: bool = True) -> "Store":
        """Open the store in this folder for writing. Only one process can hold it.

        Look at `restart` afterwards. When it is pending, the file is older than its
        restart note, or the note is missing. If you have the newer file, close the store
        and put that file back before anything is written. The other arguments are those of
        `create`.
        """
        store = cls(Path(folder).absolute(), clock, note, owner_log, flush_disk=flush_disk)
        store._must_exist()
        _tell_about_host(own_host, owner_log)
        with store._closed_on_failure():
            store._take_lock()
            store._connect()
            store._version()
            store._compare_note()
            store._migrate()
        return store

    @classmethod
    def look(cls, folder: str | os.PathLike[str], *, clock: Clock) -> "Store":
        """Read a store, also while another process writes to it. Every change is refused."""
        store = cls(Path(folder).absolute(), clock, read_only=True)
        store._must_exist()
        with store._closed_on_failure():
            store._connect()
            if store._version() < len(_TABLES):
                raise StoreError("An older version of this package wrote the store.",
                                 "Open it once with Store.open, which brings it up to date.")
        return store

    def _must_exist(self) -> None:
        if not (self.folder / DATABASE).is_file():
            raise StoreMissing(f"There is no store in {self.folder}.",
                               "Check the path. If the file is lost, use Store.create with after_loss=True.")

    @contextmanager
    def _closed_on_failure(self) -> Iterator[None]:
        try:
            yield
        except sqlite3.DatabaseError as error:
            self.close()
            raise StoreError(f"The file {self.folder / DATABASE} cannot be read: {error}.",
                             "Put back the last good copy, open it and let the agent recover.") from error
        except BaseException:
            self.close()
            raise

    def _take_lock(self) -> None:
        handle = os.open(self.folder / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name == "nt":  # pragma: no cover
                msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(handle)
            raise StoreInUse(f"Another process uses the store in {self.folder}.",
                             "Stop it first, or read with Store.look.") from None
        self._lock_handle = handle

    def _connect(self) -> None:
        path = self.folder / DATABASE
        if sqlite3.sqlite_version_info < (3, 37):
            raise StoreError(f"SQLite {sqlite3.sqlite_version} is too old.", "Use a Python with SQLite 3.37 or newer.")
        if not self.read_only:
            # Only a new file is opened by hand. Closing any handle of a file ends all locks of this process on
            # it, also those of a reader here, and then another program can remove the journal.
            try:
                os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
            except FileExistsError:
                pass
        mode = "ro" if self.read_only else "rw"
        database = sqlite3.connect(f"file:{url_quote(str(path))}?mode={mode}", uri=True,
                                   isolation_level=None, check_same_thread=False, timeout=5)
        self._database = database
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        database.execute("PRAGMA trusted_schema = OFF")
        if not self.read_only:
            wal = database.execute("PRAGMA journal_mode = WAL").fetchone()[0] == "wal"
            # Some file systems have no WAL. The other journal is durable with EXTRA only.
            level = "OFF" if not self._flush else "FULL" if wal else "EXTRA"
            database.execute(f"PRAGMA synchronous = {level}")
            database.execute(f"PRAGMA fullfsync = {'ON' if self._flush else 'OFF'}")

    def close(self) -> None:
        """Close the file and let another process open it. Closing twice does no harm."""
        with self._turn:
            if self._database is not None:
                if self._process == os.getpid():
                    self._database.close()
                else:
                    # SQLite does not support any use of a connection after a fork, and that includes closing
                    # it. The locks of the parent do not depend on this process.
                    _of_the_parent.append(self._database)
                self._database = None
            if self._lock_handle is not None:
                os.close(self._lock_handle)
                self._lock_handle = None

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<Store {self.folder}>"

    # Tables

    def _version(self) -> int:
        found = self._db.execute("PRAGMA user_version").fetchone()[0]
        ours = self._db.execute("PRAGMA application_id").fetchone()[0] == _APPLICATION
        if not self._names():
            raise StoreMissing(f"The store in {self.folder} was never finished.", "Use Store.create.")
        if not ours or found == 0:
            raise StoreError(f"The file {self.folder / DATABASE} is not the store of an agent.", "Check the path.")
        if found > len(_TABLES):
            raise StoreError("A newer version of this package wrote the store.", "Update the package.")
        return found

    def _set_up(self, after_loss: bool) -> None:
        now = self.clock.now()
        raw, earlier = _read_note(self._note)
        self._note_expected = raw
        lost = after_loss or (earlier is not None and (not earlier or earlier["number"] > 1))
        store_id = encoding.new_identifier()
        first = encoding.raw_digest(store_id.encode("ascii"))
        # The note comes first. A crash in between leaves a note about a store without
        # content, and the next `create` ignores it.
        if not lost:
            self._write_note(store_id, 1, first)
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        for statements in _TABLES:
            for sql in statements:
                db.execute(sql)
        db.execute("INSERT INTO state (one, store_id, number, digest, created_at, changed_at) "
                   "VALUES (1, ?, 1, ?, ?, ?)", (store_id, first, *[encoding.format_time(now)] * 2))
        db.execute("INSERT INTO changes VALUES (1, ?)", (first,))
        if lost:
            self._found = Restart("lost", now, frozenset((BUYING, SELLING)))
            self._found_note = earlier["digest"] if earlier else None
            self._mark_loss(db)
        db.execute(f"PRAGMA application_id = {_APPLICATION}")
        db.execute(f"PRAGMA user_version = {len(_TABLES)}")
        db.execute("COMMIT")
        if lost:
            self._found, self._found_note = Restart(), None
            self._write_note(store_id, 1, first)

    def _migrate(self) -> None:
        for version in range(self._version(), len(_TABLES)):
            with self._change(of_tables=True) as tx:
                for sql in _TABLES[version]:
                    tx.execute(sql)
                tx.execute(f"PRAGMA user_version = {version + 1}")
                tx.execute("UPDATE state SET one = 1")

    def component(self, name: str, versions: Sequence[Sequence[str]]) -> None:
        """Create or update the tables of one part of the agent.

        `versions` has one list of SQL statements for each version, the oldest first. Add a
        list to change the tables, and never edit an old one. Every table, index and trigger
        has a name that begins with `name` and an underscore. Call this each time the part
        starts. It does nothing when the tables are up to date. A component with its
        own SQL triggers needs Python 3.12 or newer to undo a competing decision.
        """
        if not _COMPONENT.fullmatch(name):
            raise ValueError("A component name has 2 to 31 small letters and digits")
        row = self.row("SELECT version FROM components WHERE name = ?", (name,))
        done = row["version"] if row else 0
        if done > len(versions):
            raise StoreError(f"A newer version of this package wrote the tables of {name}.", "Update the package.")
        for number, statements in enumerate(versions[done:], done + 1):
            with self._change(of_tables=True) as tx:
                before = self._names()
                for sql in statements:
                    tx.execute(sql)
                strange = sorted(n for n in self._names() ^ before if not n.startswith((f"{name}_", "sqlite_")))
                if strange:
                    raise ValueError(f"The tables of {name} have to begin with {name}_: {', '.join(strange)}")
                tx.execute("INSERT INTO components VALUES (?, ?) ON CONFLICT (name) DO UPDATE "
                           "SET version = excluded.version", (name, number))

    def _names(self) -> set[str]:
        return {row["name"] for row in self.rows("SELECT name FROM sqlite_schema")}

    # Reading and changing

    @property
    def _db(self) -> sqlite3.Connection:
        if self._database is None:
            raise StoreError("The store is closed.", "Open it again.")
        if self._process != os.getpid():
            raise StoreError("The store was opened by the parent process.", "Open it again in this process.")
        return self._database

    def rows(self, sql: str, parameters: Sequence[Any] = ()) -> list[sqlite3.Row]:
        """Read. Inside a transaction of this thread you see its changes."""
        with self._turn:
            return self._db.execute(sql, tuple(parameters)).fetchall()

    def row(self, sql: str, parameters: Sequence[Any] = ()) -> sqlite3.Row | None:
        """The first row that `rows` would give."""
        with self._turn:
            return self._db.execute(sql, tuple(parameters)).fetchone()

    @property
    def in_transaction(self) -> bool:
        """Whether this thread is inside a transaction. Nothing may be sent then."""
        return self._thread == threading.get_ident()

    def transaction(self) -> AbstractContextManager[Transaction]:
        """All changes in the `with` block become durable together, or none does.

        When the block ends without an exception, the changes and the restart note are
        durable and you may send what you put into the outbox. A competing note undoes
        the change. An I/O error can leave it pending until retry, so never send on an
        exception. Make schema changes separately with component(). Do not wait for a network,
        a model or a person inside the block. Using it inside itself is an error.
        """
        return self._change()

    @contextmanager
    def _change(self, *, of_tables: bool = False) -> Iterator[Transaction]:
        """A transaction. An update of tables gets no number while a loss is found and not written.

        The owner can then still put the newer file in place, which gets the same update.
        """
        if self.read_only:
            raise StoreError("The store is open for reading only.", "Use Store.open.")
        if self.in_transaction:
            raise StoreError("A transaction is running in this thread already.",
                             "Use store.within() to join it.")
        with self._turn:
            db = self._db
            self._pay_note()
            # Schema migrations run on their own, never as part of a payment.
            if of_tables and self._watching:
                _pending.unwatch(db)
                self._watching = False
            if not of_tables and not self._watching:
                _pending.watch(db)
                self._watching = True
            tx, before = Transaction(db), db.total_changes
            db.execute("BEGIN IMMEDIATE")
            self._running, self._thread = tx, threading.get_ident()
            try:
                yield tx
                tx._require_running()
                numbered = db.total_changes != before and not (of_tables and self._found.why is not None)
                if numbered:
                    self._check_conflict()
                change = self._number_change(tx) if numbered else None
                db.execute("COMMIT")
            except BaseException:
                tx._undo("ROLLBACK")
                raise
            finally:
                self._running = self._thread = tx._database = None
            if change is not None:
                self._found, self._found_note = Restart(), None
                self._write_note(*change)

    @contextmanager
    def within(self) -> Iterator[Transaction]:
        """Join the transaction of this thread, or start one.

        When the block raises, only its own changes are undone, so the caller can handle
        the exception and go on with the rest. After an error of the disk there is no rest:
        the whole transaction is undone, and every further change in it is refused.
        """
        tx = self._running if self.in_transaction else None
        if tx is None:
            with self.transaction() as tx:
                yield tx
            return
        db = self._db
        tx._require_running()  # Otherwise the savepoint would begin a new transaction
        db.execute("SAVEPOINT part")
        try:
            yield tx
        except BaseException:
            tx._undo("ROLLBACK TO part", "RELEASE part")
            raise
        db.execute("RELEASE part")

    def _number_change(self, tx: Transaction) -> tuple[str, int, str]:
        db = self._db
        if self._found.why is not None:
            self._mark_loss(db)
        state = db.execute("SELECT store_id, number, digest FROM state").fetchone()
        number = state["number"] + 1
        digest = tx._digest(number, state["digest"])
        db.execute("UPDATE state SET number = ?, digest = ?, changed_at = ?", (number, digest, self._now()))
        db.execute("INSERT INTO changes VALUES (?, ?)", (number, digest))
        db.execute("DELETE FROM changes WHERE number <= ?", (number - _KEPT_CHANGES,))
        return state["store_id"], number, digest

    # The restart note (WIR-053)

    def _write_note(self, store_id: str, number: int, digest: str) -> None:
        self._note_owed = _note_text(store_id, number, digest)
        self._note_tried = False
        self._pay_note()

    def _check_conflict(self) -> None:
        if self._conflict:
            raise NoteNotWritten("Another copy of this store has moved the restart note on.",
                                 "Do not send anything. Stop this copy and compare it with the other one before "
                                 "going on.")

    def _pay_note(self) -> None:
        if self._note_owed is None:
            return
        wanted, expected, retrying = self._note_owed, self._note_expected, self._note_tried
        self._note_tried = True
        try:
            replaced, found = self._replace_note(expected, wanted, retrying)
        except Exception as error:
            raise NoteNotWritten(f"The restart note was not written: {error}.",
                                 "Do not send anything. Make its place writable and try again. The change is "
                                 "stored.") from error
        if not replaced and not (retrying and found == wanted):
            self._note_owed = None
            self._note_tried = False
            self._conflict = True
            try:
                if self._watching:
                    _pending.unwatch(self._db)
                    self._watching = False
                if _pending.exists(self._db):
                    _pending.undo(self._db)
            except BaseException:
                self.close()  # Do not expose unconfirmed rows. Opening the file will retry the undo.
                raise
            self._lose("different", None, None)
            self._check_conflict()
        if self._watching or _pending.exists(self._db):
            _pending.confirm(self._db)
        self._note_expected = wanted
        self._note_owed = None
        self._note_tried = False

    def _replace_note(self, expected: str | None, text: str, retrying: bool) -> tuple[bool, str | None]:
        replace = getattr(self._note, "replace", None)
        if replace is not None:
            if replace(expected, text):
                return True, None
            return False, self._note.read() if retrying else None
        current = self._note.read()
        if current != expected:
            return False, current
        self._note.write(text)
        return True, None

    def _compare_note(self) -> None:
        state = self.row("SELECT * FROM state")
        raw, note = _read_note(self._note)
        self._note_expected = raw
        if not note:
            why = "missing"
        elif note["digest"] == state["lost_note"]:
            # A crash came between the record of a loss and the new note. It is still one loss.
            self._write_note(state["store_id"], state["number"], state["digest"])
            return
        elif note["store"] == state["store_id"] and note["number"] > state["number"]:
            why = "older"
        elif note["store"] != state["store_id"] or not self.row(
                "SELECT 1 FROM changes WHERE number = ? AND digest = ?", (note["number"], note["digest"])):
            why = "different"
        else:
            if note["number"] < state["number"]:
                self._write_note(state["store_id"], state["number"], state["digest"])
            elif _pending.exists(self._db):
                _pending.confirm(self._db)  # The note was written, but the process might have died before cleanup.
            return
        if _pending.exists(self._db):
            _pending.undo(self._db)
            state = self.row("SELECT * FROM state")
        # No loss is recorded yet, so the owner can still put a newer file in place. Two histories that
        # went on apart can have parted at any time, so nobody knows since when records are missing.
        known = None if why == "different" or "changed_at" not in state.keys() else state["changed_at"]
        self._lose(why, _instant(known), note["digest"] if note else None)

    def _lose(self, why: str, last_change: datetime | None, note: str | None) -> None:
        """Keep in mind that records are missing. The first change writes it into the file.

        While an earlier loss is not repaired, what it took is missing too. So the earlier
        date counts from now on, and not only after the first change (WIR-055).
        """
        if last_change is not None and (earlier := self.restart).parts:
            last_change = earlier.last_change and min(last_change, earlier.last_change)
        self._found = Restart(why, self.clock.now(), frozenset((BUYING, SELLING)), last_change)
        self._found_note = note

    def _mark_loss(self, db: sqlite3.Connection) -> None:
        found = self._found
        known = None if found.last_change is None else encoding.format_time(found.last_change)
        db.execute("UPDATE state SET losses = losses + 1, lost_why = ?, lost_at = ?, lost_note = ?, lost_parts = ?, "
                   "lost_from = ?", (found.why, encoding.format_time(found.since), self._found_note,
                                     json.dumps(sorted(found.parts)), known))
        db.execute("UPDATE partners SET listed_to = NULL")

    @property
    def restart(self) -> Restart:
        """Whether records are missing since the last start, and what still has to be rebuilt."""
        if self._found.why is not None:
            return self._found
        row = self.row("SELECT lost_why, lost_at, lost_parts, lost_from FROM state")
        parts = frozenset(json.loads(row["lost_parts"]))
        return Restart(row["lost_why"], _instant(row["lost_at"]), parts, _instant(row["lost_from"])) if parts else \
            Restart()

    @property
    def losses(self) -> int:
        """How often this store has lost records. It goes up with each new restart from a copy."""
        return self.row("SELECT losses FROM state")["losses"] + (self._found.why is not None)

    @property
    def last_loss(self) -> datetime | None:
        """When the store last found that records are missing, also after they were rebuilt."""
        if self._found.since is not None:
            return self._found.since
        return _instant(self.row("SELECT lost_at FROM state")["lost_at"])

    def declare_loss(self, copied_at: datetime | None = None) -> None:
        """Say that this store is a copy or lacks records, when the store cannot see it.

        The store sees a copy only when its restart note is newer. When the note went back
        with the same backup, the person who restored it has to say so. `copied_at` is an
        instant before the first record that can be missing, such as the time of the backup.
        Without it the agent asks for everything since its identity began.
        """
        self._lose("declared", copied_at, self._found_note)
        self.record_loss()

    def record_loss(self) -> None:
        """Write a loss that `open` found into the store. The first change does it as well.

        From then on this file is the one that counts, and a newer copy that turns up later
        cannot take its place.
        """
        if self._found.why is not None:
            with self.transaction() as tx:
                tx.execute("UPDATE state SET one = 1")

    def finish_rebuild(self, part: str) -> None:
        """Say that the missing records of one part are back.

        A provider calls it with `SELLING` after it has rebuilt every missing decision from
        its payment records (WIR-053). For `BUYING` use `Wallet.finish_recovery`.
        """
        self.record_loss()
        with self.within() as tx:
            left = sorted(self.restart.parts - {part})
            tx.execute("UPDATE state SET lost_parts = ?", (json.dumps(left),))

    def note_is_atomic(self) -> bool:
        """A keeper needs a note that can compare and replace in one step (WIR-053)."""
        return callable(getattr(self._note, "replace", None))

    def note_is_separate(self) -> bool:
        """Whether the restart note is on other storage than the store.

        WIR-053 requires that of everyone who keeps payment records for others. The store
        can see it only for a `FileNote`, and takes your word for another kind of note.
        """
        if self._own_note:
            return False
        if isinstance(self._note, FileNote):
            place = next(p for p in (self._note.path.absolute(), *self._note.path.absolute().parents) if p.exists())
            return place.stat().st_dev != self.folder.stat().st_dev
        return True

    # Small things that every part needs

    def setting(self, name: str, default: Any = None) -> Any:
        """What `set_setting` kept under this name."""
        row = self.row("SELECT value FROM settings WHERE name = ?", (name,))
        return default if row is None else json.loads(row["value"])

    def set_setting(self, name: str, value: Any) -> None:
        """Keep a small JSON value. Never a secret: the file is not encrypted."""
        with self.within() as tx:
            tx.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                       (name, encoding.canonical(value).decode("utf-8")))

    def keep_file(self, data: bytes) -> str:
        """Keep exact bytes, such as an input, a document or an answer. Returns their digest."""
        digest = encoding.raw_digest(data)
        with self.within() as tx:
            tx.execute("INSERT INTO files VALUES (?, ?) ON CONFLICT DO NOTHING", (digest, bytes(data)))
        return digest

    def file(self, digest: str) -> bytes | None:
        """The bytes with this digest, or None when they are not here."""
        row = self.row("SELECT data FROM files WHERE digest = ?", (digest,))
        return None if row is None else row["data"]

    def report_fault(self, kind: str, party: str, about: str, first: Mapping[str, Any],
                     second: Mapping[str, Any]) -> None:
        """Keep two records with which a party contradicts itself. The first pair is kept."""
        with self.within() as tx:
            tx.execute("INSERT INTO faults (kind, party, about, first, second, noticed_at) VALUES (?, ?, ?, ?, ?, ?) "
                       "ON CONFLICT DO NOTHING", (kind, party, about, encoding.canonical(first),
                                                  encoding.canonical(second), self._now()))

    def faults(self, *, untold: bool = False) -> list[Fault]:
        """What to show to the owner. `untold=True` leaves out what `mark_told` has marked."""
        rows = self.rows("SELECT * FROM faults" + (" WHERE told_at IS NULL" if untold else "") + " ORDER BY id")
        return [Fault(r["id"], r["kind"], r["party"], r["about"], _read(r["first"]), _read(r["second"]),
                      encoding.parse_time(r["noticed_at"])) for r in rows]

    def mark_told(self, fault_id: int) -> None:
        """The owner has seen this fault. It stays in the store as evidence."""
        with self.within() as tx:
            tx.execute("UPDATE faults SET told_at = ? WHERE id = ? AND told_at IS NULL", (self._now(), fault_id))

    def _now(self) -> str:
        return encoding.format_time(self.clock.now())

    def copy_to(self, path: str | os.PathLike[str]) -> None:
        """Write a complete copy of the database, for an export or a backup.

        The copy is older than this store from the next change on. An agent that starts
        from it asks its partners first, if its restart note did not come along.
        """
        if self.in_transaction:
            raise StoreError("A transaction is running.", "Copy after it has ended.")
        os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        with self._turn:
            target = sqlite3.connect(path)
            try:
                self._db.backup(target)
                target.execute("PRAGMA journal_mode = DELETE")
            finally:
                target.close()

    def problems(self) -> list[str]:
        """Check the whole file. An empty list means that it is sound. This can take a while."""
        found = [row[0] for row in self.rows("PRAGMA integrity_check") if row[0] != "ok"]
        found += [f"{row['table']} has a row that names a missing row of {row['parent']}"
                  for row in self.rows("PRAGMA foreign_key_check")]
        return found


def _tell_about_host(own_host: bool, owner_log: OwnerLog | None) -> None:
    if not own_host and owner_log is None:
        warnings.warn("This agent runs on a host that its owner does not control, and it has no owner's log. If the "
                      "host disappears, the owner cannot see what the agent bought there or which money is still "
                      "set aside. Pass owner_log=... with a place that the owner can read without this host.",
                      OwnerLogMissing, stacklevel=3)


def _note_text(store_id: str, number: int, digest: str) -> str:
    return json.dumps({"store": store_id, "number": number, "digest": digest})


def _read_note(note: RestartNote) -> tuple[str | None, dict[str, Any] | None]:
    """The raw text and parsed note. Parsed is None when absent, and {} when unreadable."""
    try:
        text = note.read()
    except OSError:
        return None, {}
    if text is None:
        return None, None
    try:
        value = json.loads(text)
        if isinstance(value["store"], str) and type(value["number"]) is int and isinstance(value["digest"], str):
            return text, value
    except (ValueError, TypeError, KeyError):
        pass
    return text, {}


def _read(raw: bytes) -> dict[str, Any]:
    return encoding.parse(raw, max_depth=encoding.MAX_MESSAGE_DEPTH)


def _instant(text: str | None) -> datetime | None:
    return None if text is None else encoding.parse_time(text)


# The clock of a party that decides for others (WIR-057)

@dataclass(frozen=True)
class Pause:
    """A time in which, as far as this party knows, nobody could reach it."""

    number: int
    begins: datetime
    ends: datetime

    def move(self, date: datetime) -> datetime:
        """The date that counts after this pause. One that had passed when the pause began stays."""
        return exchange.after_pauses(date, [(self.begins, self.ends)])


Move = Callable[[Transaction, Pause], None]


class KeeperClock:
    """The clock by which a party decides whether somebody else met a date (WIR-057).

    `now` is the instant of the last note, and a note says that others could reach this party
    at that moment. So the clock stands still while it is cut off, and no deadline of somebody
    else passes in that time. Give this object to every part that decides whether such a date
    has passed. The end of a quote, an offer or an acceptance is no such date: decide it, and
    write the instants of new records, by the usual clock. Every object that is made for the
    same store is the same clock.

    Call `note` first for each message that arrives from outside the own network, before the
    message is looked at. When it is quiet, the service calls its own public address as soon as
    `test_due` says so, and calls `note` when that call comes back. A test inside the own
    network proves nothing.

    A part that stores such dates registers with `part` when it starts, and before it decides
    anything. After a pause of more than 300 seconds its dates move in the transaction of the
    note. They move for a part that starts later as well, when it registers.
    """

    TEST_AFTER = timedelta(seconds=30)

    def __init__(self, store: Store, *, last_note: datetime | None = None):
        """`last_note` is only for a store that lost records, and with them its last notes. Give an
        instant at which this party could still be reached, such as `recorded_at` of its newest
        record that somebody has brought back. The dates of the others move by the time since then,
        so an instant that is too early costs nobody a date. Until `Store.finish_rebuild` a later
        one can be given with a new object. An earlier one than the store holds changes nothing.
        """
        self._store = store
        last, lost = self._last(), store.restart.pending(SELLING)
        if last is None and last_note is None and lost:
            raise StoreError("The records are lost, and with them the time of the last note.",
                             "Pass last_note=... with the last instant at which others could reach this party.")
        if last is None or lost and last_note is not None and last_note > last:
            with store.within() as tx:
                self._write(tx, last_note or store.clock.now())

    def _last(self) -> datetime | None:
        row = self._store.row("SELECT noted_at FROM keeper_note")
        return None if row is None else _instant(row["noted_at"])

    @staticmethod
    def _write(tx: Transaction, at: datetime) -> None:
        tx.execute("INSERT INTO keeper_note VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET noted_at = "
                   "excluded.noted_at", (encoding.format_time(at),))

    def now(self) -> datetime:
        """The instant of the last note. A date has passed when it is not later than this."""
        return self._last()

    @property
    def test_due(self) -> bool:
        """Whether to call the own public address now. Look at least every 20 seconds.

        A note has to be made at least every 60 seconds, and the call takes a while.
        """
        return self._store.clock.now() - self.now() >= self.TEST_AFTER

    def note(self) -> Pause | None:
        """Record that others can reach this party now. Returns the pause that ends with it.

        It writes nothing when the last note is less than a second old, or while records are
        missing and this party answers BUSY (WIR-053). The clock then stands still until the
        first note after `Store.finish_rebuild`.
        """
        store = self._store
        if store.restart.pending(SELLING):
            return None
        with store.within() as tx:
            last, now = self.now(), store.clock.now().replace(microsecond=0)
            if last - now > records.CLOCK_DIFFERENCE:
                raise StoreError(f"The clock of this computer shows {encoding.format_time(now)}, and the last note is "
                                 f"from {encoding.format_time(last)}.", "Set the clock before anything is decided.")
            if now <= last:
                return None
            pause = None
            if exchange.pause_extension(last, now):
                number = tx.execute("INSERT INTO keeper_pauses (begins, ends) VALUES (?, ?)",
                                    (encoding.format_time(last), encoding.format_time(now))).lastrowid
                pause = Pause(number, last, now)
                for name, move in store.keeper_parts.items():
                    self._catch_up(tx, name, move)
            self._write(tx, now)
            return pause

    def part(self, name: str, move: Move) -> None:
        """Register a part that stores dates which others have to meet, each time that it starts.

        `move` gets the running transaction and a `Pause`, and replaces every such date with
        `pause.move(date)`. It leaves out what is decided already. Note there which records have
        to state a new date, and sign them after the transaction. The end of a quote, an offer
        or an acceptance does not move, nor does `confirm_by` of an order.
        """
        if not _COMPONENT.fullmatch(name):
            raise ValueError("The name of a part has 2 to 31 small letters and digits")
        with self._store.within() as tx:
            tx.execute("INSERT INTO keeper_parts VALUES (?, (SELECT COALESCE(MAX(number), 0) FROM keeper_pauses)) "
                       "ON CONFLICT DO NOTHING", (name,))
            self._catch_up(tx, name, move)
        self._store.keeper_parts[name] = move

    def _catch_up(self, tx: Transaction, name: str, move: Move) -> None:
        done = self._store.row("SELECT pause FROM keeper_parts WHERE name = ?", (name,))["pause"]
        for pause in self._pauses("number > ?", done):
            move(tx, pause)
            tx.execute("UPDATE keeper_parts SET pause = ? WHERE name = ?", (pause.number, name))

    def _pauses(self, where: str, value: Any) -> list[Pause]:
        return [Pause(row["number"], _instant(row["begins"]), _instant(row["ends"])) for row in
                self._store.rows(f"SELECT * FROM keeper_pauses WHERE {where} ORDER BY number", (value,))]

    def pauses_after(self, at: datetime) -> list[Pause]:
        """The pauses that ended after this instant, for a date that is calculated and not stored."""
        return self._pauses("ends > ?", encoding.format_time(at))


# The outbox

@dataclass(frozen=True)
class Message:
    """One message that the agent has decided to send. `attempts` 0 means that it never left."""

    id: int
    name: str
    recipient: str
    operation: str
    body: dict[str, Any] | None = field(repr=False)
    about: str | None
    attempts: int
    last_sent_at: datetime | None
    finished: bool
    result: str | None


class Outbox:
    """Messages with an effect at another party, stored before they leave (WIR-032).

    Put a message in with `add`, inside the transaction that decides it. After the
    transaction, `send` it. After a restart, `waiting` lists what is still open. The bytes
    never change between two attempts. Only a message that has never left takes a new body.

    A message has no date after which it is dropped. The receiver decides whether a date was
    met, and its dates move after a pause that the sender cannot see (WIR-057).
    """

    def __init__(self, store: Store):
        self._store = store

    def add(self, name: str, recipient: str, operation: str, body: Mapping[str, Any], *,
            about: str | None = None, after: int | None = None,
            log_entry: Mapping[str, Any] | None = None) -> int:
        """Store one message and return its number. Only inside a transaction.

        `name` names the effect. The same name with the same body is the same message, and
        with another body it is an error. `about` is the digest of the acceptance or other
        record that the message belongs to. `after` is the number of a message that has to
        be finished first. `log_entry` goes to the owner's log before the message leaves.
        """
        store = self._store
        if not store.in_transaction:
            raise StoreError("A message goes into the outbox inside a transaction.",
                             "Put it into the transaction of the decision that it belongs to.")
        raw = _message_bytes(body)
        digest = encoding.raw_digest(raw)
        with store.within() as tx:
            earlier = store.row("SELECT * FROM outbox WHERE name = ?", (name,))
            if earlier is not None:
                if (earlier["digest"], earlier["recipient"], earlier["operation"]) != (digest, recipient, operation):
                    raise StoreError(f"Another message has the name {name} already.",
                                     "Send the first one again, or use another name for another effect.")
                return earlier["id"]
            log = None if log_entry is None else encoding.canonical(log_entry).decode("utf-8")
            return tx.execute(
                "INSERT INTO outbox (name, recipient, operation, digest, body, about, after, log_entry) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, recipient, operation, digest, raw, about, after, log)).lastrowid

    def replace(self, number: int, body: Mapping[str, Any]) -> bool:
        """Give a message that has never left another body, for example with a record that came later.

        False when it has left or is finished. It then stays as it is, because the receiver can
        have it already. For `add`, the first body still says which message this is.
        """
        raw = _message_bytes(body)
        with self._store.within() as tx:
            return tx.execute("UPDATE outbox SET body = ? WHERE id = ? AND attempts = 0 AND finished_at IS NULL",
                              (raw, number)).rowcount == 1

    def get(self, number: int) -> Message:
        """The message with this number, also a finished one."""
        row = self._store.row("SELECT * FROM outbox WHERE id = ?", (number,))
        if row is None:
            raise StoreError(f"There is no message {number}.")
        return _message(row)

    def about(self, digest: str) -> list[Message]:
        """Every message that belongs to one record, the oldest first."""
        return [_message(row) for row in
                self._store.rows("SELECT * FROM outbox WHERE about = ? ORDER BY id", (digest,))]

    def waiting(self, limit: int = 100) -> list[Message]:
        """What can be sent now, the oldest first. After a crash, start here."""
        rows = self._store.rows(
            "SELECT m.* FROM outbox m LEFT JOIN outbox earlier ON earlier.id = m.after "
            "WHERE m.finished_at IS NULL AND (m.after IS NULL OR earlier.finished_at IS NOT NULL) "
            "AND (m.not_before IS NULL OR m.not_before <= ?) ORDER BY m.id LIMIT ?", (self._store._now(), limit))
        return [_message(row) for row in rows]

    def claim(self, number: int) -> Message:
        """Record durably that the message is about to leave, and return it.

        The owner's log gets its entry first. Send the message right after this. `send`
        does both steps.
        """
        store = self._store
        if store.in_transaction:
            raise StoreError("Nothing leaves the process inside a transaction.", "Send after the `with` block.")
        with store._turn:
            store._check_conflict()
            store._pay_note()  # No owner log entry for an unconfirmed decision.
            row = self._sendable(number)
        logged_at = row["logged_at"]
        if row["log_entry"] is not None and logged_at is None and store.owner_log is not None:
            try:
                store.owner_log.write(json.loads(row["log_entry"]))
            except Exception as error:
                raise OwnerLogFailed(f"The owner's log did not take the entry: {error}.",
                                     "The acceptance was not sent. Repair the log and send again.") from error
            logged_at = store._now()
        with store.transaction() as tx:
            self._sendable(number)
            tx.execute("UPDATE outbox SET attempts = attempts + 1, last_sent_at = ?, logged_at = ?, "
                       "not_before = NULL WHERE id = ?", (store._now(), logged_at, number))
        return self.get(number)

    def _sendable(self, number: int) -> sqlite3.Row:
        row = self._store.row("SELECT * FROM outbox WHERE id = ?", (number,))
        if row is None or row["finished_at"] is not None:
            raise StoreError(f"Message {number} is finished or does not exist.", "Do not send it again.")
        if row["after"] is not None and not self.get(row["after"]).finished:
            raise StoreError(f"Message {row['after']} has to be finished before message {number} leaves.",
                             "Send that one first.")
        return row

    def send(self, number: int, deliver: Callable[[Message], T]) -> T:
        """Claim the message, then call `deliver` with it and return what that returns.

        An exception from `deliver` changes nothing in the store. The outcome is then
        unknown, and the message stays open (WIR-037).
        """
        return deliver(self.claim(number))

    def postpone(self, number: int, until: datetime) -> None:
        """Do not list the message in `waiting` before this instant, for example after BUSY."""
        with self._store.within() as tx:
            tx.execute("UPDATE outbox SET not_before = ? WHERE id = ?", (encoding.format_time(until), number))

    def finish(self, number: int, result: str = "answered") -> None:
        """The message has done its work. Its body is dropped, and its name stays taken."""
        with self._store.within() as tx:
            tx.execute("UPDATE outbox SET finished_at = ?, result = ?, body = NULL "
                       "WHERE id = ? AND finished_at IS NULL", (self._store._now(), result, number))

    def finish_about(self, digest: str, result: str) -> None:
        """Finish every open message that belongs to this record. None of them leaves later."""
        with self._store.within():
            for message in self.about(digest):
                self.finish(message.id, result)


def _message_bytes(body: Mapping[str, Any]) -> bytes:
    raw = encoding.canonical(body)
    if len(raw) > encoding.MAX_MESSAGE_BYTES:
        raise Refused("TOO_LARGE", f"The limit is {encoding.MAX_MESSAGE_BYTES} bytes")
    return raw


def _message(row: sqlite3.Row) -> Message:
    return Message(row["id"], row["name"], row["recipient"], row["operation"],
                   None if row["body"] is None else _read(row["body"]), row["about"], row["attempts"],
                   None if row["last_sent_at"] is None else encoding.parse_time(row["last_sent_at"]),
                   row["finished_at"] is not None, row["result"])


# What is known about the keys of others

_SEAL = object()


@dataclass(frozen=True)
class Verified:
    """A record whose form, signer and authority `EvidenceStore` has checked.

    Everything that moves money takes this and not a dict, so a claim that nobody checked
    cannot get there by mistake. `delegation` is None when the identity keys signed.
    """

    type: str
    digest: str
    signer: str
    sequence: int
    delegation: identity.Delegation | None = field(repr=False)
    verified_at: datetime
    raw: bytes = field(repr=False)
    seal: Any = field(repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        if self.seal is not _SEAL:
            raise TypeError("Only EvidenceStore makes a verified record")

    @property
    def record(self) -> dict[str, Any]:
        """A copy of the record. Changing it does not change what was verified."""
        return _read(self.raw)


class EvidenceStore:
    """The key history of every identity that the agent has met (WIR-020 to WIR-024).

    What was verified once is durable and is used from then on, also when a sender leaves
    it out. The store never goes back to an earlier key set, and never forgets a fork or
    the effect of a revocation.
    """

    MAX_IDENTITIES = 100_000
    MAX_DELEGATIONS = 256
    MAX_REVOCATIONS = 1024

    def __init__(self, store: Store):
        self._store = store
        self._learning = threading.Lock()

    def known(self, identities: Iterable[str]) -> identity.Known:
        """Everything that is stored about these identities, for the functions of the standard."""
        states, delegations, revocations = {}, [], []
        for name in dict.fromkeys(identities):
            state = self.state(name)
            if state is None:
                continue
            states[name] = state
            delegations += self._records("delegations", name)
            revocations += self._records("revocations", name)
        return identity.Known(states, tuple(delegations), tuple(revocations))

    def _records(self, table: str, name: str) -> list[dict[str, Any]]:
        return [_read(row["record"]) for row in
                self._store.rows(f"SELECT record FROM {table} WHERE identity = ? ORDER BY rowid", (name,))]

    def state(self, name: str) -> identity.IdentityState | None:
        """The key history of one identity, or None when it is not known here."""
        row = self._store.row("SELECT * FROM identities WHERE identity = ?", (name,))
        if row is None:
            return None
        stored = [_read(r["record"]) for r in self._store.rows(
            "SELECT record FROM identity_records WHERE identity = ? ORDER BY sequence", (name,))]
        if row["ended_by"] is not None:
            stored.append(_read(row["ended_by"]))
        fork = None if row["fork_first"] is None else (_read(row["fork_first"]), _read(row["fork_second"]))
        return identity.remembered(stored, fork)

    def evidence_of(self, *identities: str) -> identity.Evidence:
        """What a receiver needs to check signatures of these identities (WIR-024)."""
        known = self.known(identities)
        return identity.Evidence(tuple(record for state in known.states.values() for record in state.records),
                                 known.delegations, known.revocations)

    def learn(self, evidence: identity.Evidence | Mapping[str, Any]) -> identity.Known:
        """Verify the evidence of a message and keep what is new. Refuses all of it when a part is wrong.

        A fork is not a refusal of the message. It is kept, `Store.faults` shows it, and
        every later statement of that identity is refused. Call this before a transaction:
        the checks are slow, and what was learnt must stay when the transaction fails.
        """
        return self._learn(evidence)

    def _learn(self, evidence: identity.Evidence | Mapping[str, Any], also: Iterable[str] = ()) -> identity.Known:
        """What counts for the parties of this message: its evidence, and what is stored about them and `also`.

        Check the message with the result. A reader stores nothing, and a store does not keep everything.
        """
        if self._store.in_transaction:
            raise StoreError("Evidence is checked before a transaction and not inside it.",
                             "Verify the message first, then decide.")
        if not isinstance(evidence, identity.Evidence):
            evidence = identity.Evidence.from_body(evidence)
        names = [name for name in (_identity_named(record) for record in
                 (*evidence.identity_records, *evidence.delegations, *evidence.revocations)) if name]
        with self._learning:
            held = self.known([*names, *also])
            known = identity.gather(evidence, held)
            if not self._store.read_only:
                self._keep(held, known)
        return known

    def _keep(self, held: identity.Known, known: identity.Known) -> None:
        states = [(name, held.states.get(name), state) for name, state in known.states.items()]
        states = [(name, before, state) for name, before, state in states if before is None or _news(before, state)]
        # What was held stands first and in its old order.
        delegations = known.delegations[len(held.delegations):]
        revocations = known.revocations[len(held.revocations):]
        if not (states or delegations or revocations):
            return
        now = self._store._now()
        with self._store.transaction() as tx:
            for name, before, state in states:
                if before is None:
                    self._make_room(tx, known.states)
                self._keep_state(tx, name, before, state, now)
            for record in revocations:
                tx.execute("INSERT INTO revocations VALUES (?, ?, ?, ?)",
                           (encoding.digest(record), record["identity"], encoding.canonical(record), now))
            for name in {record["identity"] for record in revocations}:
                self._bound_revocations(tx, name, known)
            for name in {record["identity"] for record in delegations}:
                self._drop_old_delegations(tx, name, known)
            for record in delegations:
                self._keep_delegation(tx, record)
            for name in {record["identity"] for record in delegations}:
                tx.execute("DELETE FROM delegations WHERE identity = ? AND rowid NOT IN (SELECT rowid FROM delegations "
                           "WHERE identity = ? ORDER BY rowid DESC LIMIT ?)", (name, name, self.MAX_DELEGATIONS))

    def _keep_state(self, tx: Transaction, name: str, before: identity.IdentityState | None,
                    state: identity.IdentityState, now: str) -> None:
        ended = None if state.ended_by is None else encoding.canonical(state.ended_by)
        first, second = (None, None) if state.fork is None else map(encoding.canonical, state.fork)
        # `seen_at` stays: what somebody sends makes nothing that is known more recent (WIR-023). After a loss
        # nobody knows whether this identity was here before, whatever its records say (WIR-021).
        tx.execute("INSERT INTO identities (identity, sequence, ended_by, fork_first, fork_second, seen_at, "
                   "checked_losses) VALUES (?, ?, ?, ?, ?, ?, 0) ON CONFLICT (identity) DO UPDATE SET "
                   "sequence = excluded.sequence, ended_by = excluded.ended_by, fork_first = excluded.fork_first, "
                   "fork_second = excluded.fork_second", (name, state.sequence, ended, first, second, now))
        for place in range(0 if before is None else len(before.records), len(state.records)):
            record = state.records[place]
            tx.execute("INSERT INTO identity_records VALUES (?, ?, ?)", (name, place, encoding.canonical(record)))
        if state.fork is not None and (before is None or before.fork is None):
            self._store.report_fault("identity-fork", name, state.fork[0]["sequence"], *state.fork)

    def _make_room(self, tx: Transaction, parties: Collection[str]) -> None:
        """Forget identities that carry no information, when strangers have filled the table.

        An identity with one record and no revocation cannot be rolled back: its name is
        the digest of that record. The `parties` of the message that is checked stay. When
        nobody else can go, the table grows beyond its limit by one message at most.
        """
        count = self._store.row("SELECT COUNT(*) AS n FROM identities")["n"]
        if count < self.MAX_IDENTITIES:
            return
        most = max(1, self.MAX_IDENTITIES // 100)
        found = [row["identity"] for row in self._store.rows(
            "SELECT identity FROM identities i WHERE sequence = 0 AND ended_by IS NULL AND fork_first IS NULL "
            "AND full_at IS NULL "
            "AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.identity = i.identity) "
            "AND NOT EXISTS (SELECT 1 FROM partners p WHERE p.identity = i.identity) "
            "AND NOT EXISTS (SELECT 1 FROM limits l WHERE l.party = i.identity) "
            "ORDER BY seen_at LIMIT ?", (most + len(parties),))]
        empty = [name for name in found if name not in parties][:most]
        if not empty and (not found or count >= self.MAX_IDENTITIES + identity.MAX_EVIDENCE):
            raise Refused("BUSY", "There is no room for another identity")
        for name in empty:
            for table in ("delegations", "identity_records", "identities"):
                tx.execute(f"DELETE FROM {table} WHERE identity = ?", (name,))

    def _bound_revocations(self, tx: Transaction, name: str, known: identity.Known) -> None:
        """Keep a bounded number of revocations of one identity, and lose the effect of none (WIR-021).

        Those that can stop nothing any more go first. When there is still no room, the store
        accepts none of the working keys that a dropped one could name, even if a later identity
        record keeps them. The oldest key set goes first, so that somebody with replaced keys
        cannot stop the later ones (WIR-023).
        """
        rows = self._store.rows("SELECT digest, record FROM revocations WHERE identity = ? ORDER BY rowid", (name,))
        if len(rows) <= self.MAX_REVOCATIONS:
            return
        held: dict[str, dict[str, Any]] = {}
        for record in known.delegations:
            if record["identity"] == name:
                held.setdefault(record["delegation_id"], {})[encoding.digest(record)] = record
        found = [(row["digest"], _read(row["record"])) for row in rows]
        over = _over_since(self._store.clock.now())
        # When making room, consider effective revocations before future ones.
        # A later stop cannot stand in for one that applies right now (WIR-023).
        now = self._store._now()
        covered: dict[str, int] = {}
        needed = []
        for digest, record in sorted(found, key=lambda item: max(now, item[1]["effective_at"])):
            if _still_needed(record, known.states[name], held, over) and identity.adds_stop(record, covered):
                needed.append((int(record["identity_sequence"]), digest))
        # Among effective stops on one key set, prefer the first to arrive.
        dropped = sorted(reversed(needed), key=lambda item: item[0])[:max(0, len(needed) - self.MAX_REVOCATIONS)]
        kept = {digest for _, digest in needed} - {digest for _, digest in dropped}
        for digest, _ in found:
            if digest not in kept:
                tx.execute("DELETE FROM revocations WHERE digest = ?", (digest,))
        if dropped:
            tx.execute("UPDATE identities SET full_at = MAX(COALESCE(full_at, 0), ?) WHERE identity = ?",
                       (dropped[-1][0], name))

    @staticmethod
    def _keep_delegation(tx: Transaction, record: Mapping[str, Any]) -> None:
        tx.execute("INSERT INTO delegations VALUES (?, ?, ?, ?)", (encoding.digest(record), record["identity"],
                                                                   record["expires_at"], encoding.canonical(record)))

    def _drop_old_delegations(self, tx: Transaction, name: str, known: identity.Known) -> None:
        """Forget what has expired. It does no harm: the next message of a key brings its delegation again.

        A revoked one stays, because its end says how long the revocation still matters.
        """
        revoked = {item for record in known.revocations for item in record["delegation_ids"]}
        over = _over_since(self._store.clock.now())
        for record in known.delegations:
            if record["identity"] == name and record["expires_at"] < over and record["delegation_id"] not in revoked:
                tx.execute("DELETE FROM delegations WHERE digest = ?", (encoding.digest(record),))

    def verify(self, record: Mapping[str, Any], expected_type: str, *,
               evidence: identity.Evidence | Mapping[str, Any] | None = None,
               known_extensions: Iterable[str] = ()) -> Verified:
        """Check the form, the signatures and the authority of one received record (WIR-016).

        `evidence` came with it in the same message and is learnt first. The period of the
        record and its place in the exchange are the next checks of the caller.
        """
        known_extensions = tuple(known_extensions)
        records.check(record, expected_type, known_extensions)
        signer = self._signer(record, expected_type)
        known, now = self._known_with(evidence, (signer,)), self._store.clock.now()
        delegation = identity.check_statement(record, expected_type, known, now, known_extensions=known_extensions)
        self._require_current(signer, delegation, self._purpose(expected_type))
        return Verified(expected_type, encoding.digest(record), signer, known.state(signer).sequence, delegation,
                        now, encoding.canonical(record), _SEAL)

    def verify_all(self, record: Mapping[str, Any], expected_type: str, purposes: Mapping[str, str], *,
                   evidence: identity.Evidence | Mapping[str, Any] | None = None,
                   known_extensions: Iterable[str] = ()) -> Verified:
        """Check a record that several parties sign, each for itself (WIR-016).

        `purposes` names the members whose identities have to sign, each with the purpose that
        its working key needs. For an allowance (TRD-024) that is `{"owner": "spend", "issuer":
        "record-payment"}`, or the owner alone before the record keeper has signed. The first
        one is the `signer` of the result.
        """
        records.check(record, expected_type, known_extensions)
        names = [record[member] for member in purposes]
        known, now = self._known_with(evidence, names), self._store.clock.now()
        left = list(record["signatures"])
        found = []
        for name, purpose in zip(names, purposes.values()):
            keys = {*known.state(name).key_ids, *(item["key"]["key_id"] for item in known.delegations
                                                  if item["identity"] == name)}
            own = [item for item in left if item["key_id"] in keys]
            left = [item for item in left if item["key_id"] not in keys]
            found.append(identity.check_signers({**record, "signatures": own}, [name], purpose, known, now)[name])
            self._require_current(name, found[-1], purpose)
        if any(suites.supports(item["suite"]) for item in left):
            raise Refused("SIGNATURE_INVALID", "A signature belongs to none of the signers")
        return Verified(expected_type, encoding.digest(record), names[0], known.state(names[0]).sequence, found[0],
                        now, encoding.canonical(record), _SEAL)

    def _known_with(self, evidence: identity.Evidence | Mapping[str, Any] | None,
                    names: Sequence[str]) -> identity.Known:
        return self.known(names) if evidence is None else self._learn(evidence, names)

    @staticmethod
    def _signer(record: Mapping[str, Any], expected_type: str) -> str:
        member = data.registry("record-types")[expected_type]["signer"]
        if member not in record:
            raise ValueError(f"{expected_type} is not signed by the identity in one member. Use verify_all")
        return record[member]

    @staticmethod
    def _purpose(expected_type: str) -> str | None:
        return data.registry("record-types")[expected_type]["purpose"]

    def _require_current(self, name: str, delegation: identity.Delegation | None, purpose: str | None) -> None:
        """Refuse a working key that a revocation can have stopped which this store does not have (WIR-021)."""
        if delegation is None:
            return
        row = self._store.row("SELECT checked_losses, full_at FROM identities WHERE identity = ?", (name,))
        if row is None:
            # A reader keeps nothing. Elsewhere another thread has just made room, and the sender can try again.
            checked, full_at = 0 if self._store.read_only else -1, None
        else:
            checked, full_at = row["checked_losses"], row["full_at"]
        if full_at is not None and all(int(item["identity_sequence"]) <= full_at for item in delegation.records):
            raise Refused("NOT_AUTHORIZED" if purpose == "spend" else "NOT_CURRENT",
                          "A revocation of this delegation may be missing. Use a delegation from a newer key set")
        if purpose == "spend" and checked < self._store.losses:
            raise Refused("BUSY", "Records were lost here. The working keys of this identity have to be "
                                  "checked again with the identity before they can spend", retry_after_seconds=60)

    def confirm(self, name: str, *, asked_at: datetime | None = None) -> None:
        """Say that the identity itself has answered a question about its present keys and revocations.

        After a loss of records a revocation can be missing. Working keys then cannot spend
        until this is called (WIR-021). It also makes the information recent for `verdict`
        (WIR-023). Only an answer to your own question counts, one with a new nonce that you
        asked after the loss. A record that somebody sent without being asked is not enough,
        because a thief leaves the revocation out. `asked_at` is the time of the question by
        the clock of this store. Without it, the time of this call counts.
        """
        lost_at, now = self._store.last_loss, self._store.clock.now()
        if asked_at is not None and lost_at is not None and asked_at < lost_at:
            raise StoreError("Records were lost after this question.", "Ask the identity again.")
        asked = encoding.format_time(min(asked_at or now, now))
        with self._store.within() as tx:
            # An answer to an older question can arrive late. A date in the future came from a clock that was wrong.
            changed = tx.execute("UPDATE identities SET checked_losses = ?, seen_at = MAX(MIN(seen_at, ?), ?) "
                                 "WHERE identity = ?", (self._store.losses, encoding.format_time(now), asked,
                                                        name)).rowcount
        if not changed:
            raise StoreError("This identity is not known here.", "Learn its evidence first.")

    # Manifests

    def take_manifest(self, manifest: Mapping[str, Any], *, expected: str | None = None,
                      known_extensions: Iterable[str] = ()) -> dict[str, Any]:
        """Verify a received manifest, learn the keys in it, keep it and return it (WIR-025).

        `expected` is the identity that the agent means to reach, when it knows the name. An
        older revision is refused. Two manifests with one revision are kept as a fault, and
        `contradicted` then stops new purchases there until a higher revision arrives.
        """
        if self._store.in_transaction:
            raise StoreError("A manifest is checked before a transaction and not inside it.", "Take it first.")
        known_extensions = tuple(known_extensions)
        records.check(manifest, "wwap.manifest", known_extensions)
        issuer = manifest["issuer"]
        try:
            with self._learning:
                held, now = self.known((issuer,)), self._store.clock.now()
                known = exchange.check_manifest(manifest, now, self.manifest(issuer), held,
                                                identity=expected, known_extensions=known_extensions)
                self._keep(held, known)
            self._require_current(issuer, identity.check_statement(
                manifest, "wwap.manifest", known, now, known_extensions=known_extensions), "offer")
        except Refused as error:
            # A revocation or a fork in it has to last, also when the manifest is no good.
            self.learn(identity.Evidence(manifest["identity_records"], manifest["delegations"],
                                         manifest["revocations"]))
            if isinstance(error, Contradiction) and error.records[0]["type"] == "wwap.manifest":
                with self._store.transaction() as tx:
                    tx.execute("UPDATE manifests SET contradicted = 1 WHERE issuer = ?", (issuer,))
                    self._store.report_fault("two-manifests", issuer, manifest["revision"], *error.records)
            raise
        raw = encoding.canonical(manifest)
        with self._store.transaction() as tx:
            tx.execute("INSERT INTO manifests (issuer, revision, record) VALUES (?, ?, ?) ON CONFLICT (issuer) "
                       "DO UPDATE SET revision = excluded.revision, record = excluded.record, contradicted = 0 "
                       "WHERE excluded.revision > manifests.revision", (issuer, int(manifest["revision"]), raw))
        return _read(raw)

    def manifest(self, issuer: str) -> dict[str, Any] | None:
        """The newest manifest of this party that was verified here. It can have expired."""
        row = self._store.row("SELECT record FROM manifests WHERE issuer = ?", (issuer,))
        return None if row is None else _read(row["record"])

    def contradicted(self, issuer: str) -> bool:
        """Whether this party signed two manifests with its newest revision."""
        row = self._store.row("SELECT contradicted FROM manifests WHERE issuer = ?", (issuer,))
        return row is not None and bool(row["contradicted"])

    # Statements that have to last

    def remember(self, verified: Verified) -> None:
        """Record that this statement was good when it was checked (WIR-021).

        It then stays good for this agent after its signer has changed the keys.
        """
        with self._store.within() as tx:
            tx.execute("INSERT INTO statements VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                       (verified.digest, verified.type, verified.signer, verified.sequence,
                        encoding.format_time(verified.verified_at)))

    def verify_remembered(self, record: Mapping[str, Any], expected_type: str, *,
                          known_extensions: Iterable[str] = ()) -> datetime:
        """Recheck a previously recorded statement at our own verification time (WIR-021).

        Only for recovering an existing decision. This neither verifies new
        authority nor changes the newest keys held for the signer.
        """
        records.check(record, expected_type, known_extensions)
        signer = self._signer(record, expected_type)
        held = self._store.row("SELECT sequence, verified_at FROM statements WHERE digest = ? "
                               "AND type = ? AND identity = ?", (encoding.digest(record), expected_type, signer))
        if held is None:
            raise Refused("EVIDENCE_MISSING", "No earlier verification of this statement")
        known = self.known((signer,))
        state = known.state(signer)
        if state.sequence < held["sequence"]:
            raise Refused("EVIDENCE_MISSING", "The earlier check needs more identity records")
        at = encoding.parse_time(held["verified_at"])
        # The digest excludes signatures. Recheck them with the keys that were current then.
        identity.check_signer(record, state.at_sequence(held["sequence"]), at,
                              known.delegations, known.revocations)
        return at

    def verdict(self, record: Mapping[str, Any], expected_type: str, *, max_age: timedelta,
                known_extensions: Iterable[str] = ()) -> identity.Verdict:
        """Check a stored record: `current`, `as-of` with a time, or `refused` with a code (WIR-023).

        `max_age` says how old the information about its signer can be to count as current.
        """
        now = self._store.clock.now()
        signer = record.get(data.registry("record-types")[expected_type]["signer"])
        row = self._store.row("SELECT seen_at, checked_losses FROM identities WHERE identity = ?", (signer,))
        seen = encoding.parse_time(row["seen_at"]) if row else now
        found = identity.verdict(lambda: self.verify(record, expected_type, known_extensions=known_extensions),
                                 seen, now, max_age)
        # verify already checked the specific delegation against full_at.
        if found.result == "current" and row is not None and row["checked_losses"] < self._store.losses:
            return identity.Verdict("as-of", seen)
        if found.result != "refused":
            return found
        kept = self._store.row("SELECT verified_at FROM statements WHERE digest = ? AND type = ?",
                               (encoding.digest(record), expected_type))
        return found if kept is None else identity.Verdict("as-of", encoding.parse_time(kept["verified_at"]))


def _news(before: identity.IdentityState, after: identity.IdentityState) -> bool:
    return (before.sequence, before.ended_by is None, before.fork is None) != \
        (after.sequence, after.ended_by is None, after.fork is None)


def _over_since(now: datetime) -> str:
    """A delegation that ended before this instant is over, also when the clock is set back a little."""
    return encoding.format_time(now - timedelta(days=1))


def _still_needed(revocation: Mapping[str, Any], state: identity.IdentityState,
                  held: Mapping[str, Mapping[str, Mapping[str, Any]]], over: str) -> bool:
    """Whether a delegation can still count that this revocation stops (WIR-021).

    None can when all that it names are here and over, or when a newer identity record has
    ended them. A newer record can keep some, and names them by digest (WIR-023). `held` has
    the delegations that are here by their `delegation_id` and then by digest.
    """
    place = int(revocation["identity_sequence"])
    later = [set(record.get("extensions", {}).get("keep-delegations/1", ())) for record in state.records[place + 1:]]
    kept = set.intersection(*later) if later else None
    if kept and not kept <= {digest for named in held.values() for digest in named}:
        return True  # One of these is not here, so nobody knows its name
    for name in revocation["delegation_ids"]:
        named = {digest: record for digest, record in held.get(name, {}).items()
                 if int(record["identity_sequence"]) <= place and (kept is None or digest in kept)}
        if kept is None and not named or any(record["expires_at"] >= over for record in named.values()):
            return True
    return False


def _identity_named(record: Any) -> str | None:
    """The identity that a record claims to belong to, before anything is checked."""
    if not isinstance(record, dict):
        return None
    name = record.get("identity")
    if name is None and record.get("type") == "wwap.identity":
        try:
            return encoding.digest(record)
        except Refused:
            return None
    return name if isinstance(name, str) else None
