"""The store of one agent: transactions, the restart note, the outbox, evidence and crashes.

The first part is also used by `test_wallet.py`: a clock, parties with keys, one small
purchase, and a child process that is killed at a chosen step.
"""
import errno
import gc
import importlib.util
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
import warnings
from datetime import datetime, timedelta, timezone
from functools import cache
from hashlib import shake_256
from pathlib import Path
from types import SimpleNamespace

import pytest

from wwaa import store as store_module
from wwaa.standard import encoding, identity, records, suites
from wwaa.standard.encoding import digest, format_time, parse_time, raw_digest
from wwaa.standard.errors import Contradiction, Refused
from wwaa.store import (BUYING, DATABASE, NOTE, SELLING, EvidenceStore, FileNote, FileOwnerLog, KeeperClock,
                        NoteNotWritten, OwnerLogFailed, OwnerLogMissing, Pause, Restart, Store, StoreError,
                        StoreInUse, StoreMissing, Verified)

VECTORS = Path(__file__).resolve().parent / "vectors" / "core"
START = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)
SUITE, PUBLIC, SIGNATURE = "ml-dsa-65", 1952, 3309  # Its records are the smallest
ALL = ("ask", "decide", "observe", "offer", "record-payment", "serve", "spend")
REPOSITORY = Path(__file__).resolve().parents[1]


class FakeClock:
    def __init__(self, now=START):
        self.time = now

    def now(self):
        return self.time

    def tick(self, seconds=0, **parts):
        self.time += timedelta(seconds=seconds, **parts)


def at(seconds=0, **parts):
    return format_time(START + timedelta(seconds=seconds, **parts))


# Signatures. A real one takes a second in pure Python, and `standard` has its own tests.
# Records that are made here carry a hash in its place. Published records keep the real check.

def _mark(public, message):
    return shake_256(b"only for tests" + public + message).digest(SIGNATURE)


_real_verify = cache(suites.verify)


@pytest.fixture(autouse=True)
def quick_signatures(monkeypatch):
    monkeypatch.setattr(suites, "sign", lambda suite, secret, message: _mark(secret[-PUBLIC:], message))
    monkeypatch.setattr(suites, "verify", lambda suite, public, message, signature:
                        signature == _mark(public, message) or _real_verify(suite, public, message, signature))
    # A process that is killed loses nothing that it gave to the system, so no test waits for the drive.
    monkeypatch.setattr(store_module, "_flush_disk", lambda handle: None)


@cache
def key(name):
    public = shake_256(name.encode()).digest(PUBLIC)
    return suites.KeyPair(SUITE, public, public)


def sign(record, *names):
    return identity.attach({k: v for k, v in record.items() if k != "signatures"}, *map(key, names))


# Parties

class Party:
    """Somebody with an identity key, a next key and one working key."""

    def __init__(self, name, limits=(), purposes=ALL):
        self.name = name
        following = {"keys_digest": identity.key_set_digest([identity.key_object(key(f"{name}-next"))], 1),
                     "threshold": 1}
        self.first = sign(records.build(
            "wwap.identity", identity=None, sequence="0", previous=None, threshold=1, next=following,
            keys=[identity.key_object(key(f"{name}-first"))], issued_at=at(days=-10), nonce=f"nonce-{name}"),
            f"{name}-first")
        self.id = digest(self.first)
        self.records = [self.first]
        self.worker = f"{name}-worker"
        self.delegations = [self.delegate(self.worker, purposes, limits)]
        self.revocations = []

    def delegate(self, worker, purposes=ALL, limits=(), signer=None, **members):
        return sign(records.build("wwap.delegation", **{
            "delegation_id": f"delegation-{worker}", "identity": self.id, "identity_sequence": "0",
            "key": identity.key_object(key(worker)), "purposes": sorted(purposes),
            "limits": sorted(limits, key=lambda item: (item["asset_id"], item["record_keeper"] or "")),
            "not_before": at(days=-5), "expires_at": at(days=30), **members}), signer or f"{self.name}-first")

    def revoke(self, *delegations, effective_at=at(hours=-1)):
        return sign(records.build(
            "wwap.revocation", identity=self.id, identity_sequence="0", reason="The computer was lost",
            delegation_ids=sorted(item["delegation_id"] for item in delegations), effective_at=effective_at),
            f"{self.name}-first")

    def replace_keys(self, key_name=None, **members):
        key_name = key_name or f"{self.name}-next"
        return sign(records.build("wwap.identity", **{
            "identity": self.id, "sequence": "1", "previous": self.id, "threshold": 1, "next": None,
            "keys": [identity.key_object(key(key_name))], "issued_at": at(days=-1), "nonce": "nonce-second",
            **members}), f"{self.name}-first", key_name)

    def evidence(self):
        return identity.Evidence(tuple(self.records), tuple(self.delegations), tuple(self.revocations))

    def sign(self, type_name, *, by=None, **members):
        return sign(records.build(type_name, **members), by or self.worker)

    def manifest(self, revision=1, **members):
        return self.sign("wwap.manifest", **{
            "issuer": self.id, "revision": str(revision), "issued_at": at(-60), "expires_at": at(days=1),
            "services": [], "payment": [{"rail": "prepaid", "record_keeper": self.id}], **MANIFEST,
            **self.evidence().body(), **members})


def limit(per_operation=1000, total=10000, keeper=None):
    return {"asset_id": "test:credit", "exponent": 2, "record_keeper": keeper,
            "max_per_operation": str(per_operation), "max_total": str(total)}


MANIFEST = {
    "profiles": ["wwap:provider/1"], "endpoints": {"https": ["https://provider.example"]}, "suites": [SUITE],
    "limits": {"max_body_bytes": "4194304", "max_operation_seconds": 3600},
    "assets": [{"asset_id": "test:credit", "exponent": 2}]}


# Processes that die

class Dying:
    """Counts durable steps, and kills its own process before the chosen one."""

    def __init__(self, at_step):
        self.left = at_step

    def step(self, *_):
        self.left -= 1
        if self.left == 0:
            os.kill(os.getpid(), signal.SIGKILL)

    def statement(self, sql):
        if sql == "COMMIT":
            self.step()


class DyingNote(FileNote):
    """Can die before the note is written and after it."""

    def __init__(self, path, dying):
        super().__init__(path, flush_disk=False)
        self.dying = dying

    def write(self, text):
        self.dying.step()
        super().write(text)
        self.dying.step()


class DyingLog(FileOwnerLog):
    def __init__(self, path, dying):
        super().__init__(path)
        self.dying = dying

    def write(self, entry):
        self.dying.step()
        super().write(entry)
        self.dying.step()


class DyingStore(Store):
    """Can die before every COMMIT. The step after a COMMIT is the note."""

    dying = None

    def _connect(self):
        super()._connect()
        self._database.set_trace_callback(self.dying.statement)


def dying_store(dying):
    return type("DyingStore", (DyingStore,), {"dying": dying})


def in_child(run):
    """Run in a real child process. True when it finished, and False when it was killed."""
    child = os.fork()
    if child == 0:
        try:
            run()
            os._exit(0)
        except BaseException:
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(child, 0)
    if os.WIFSIGNALED(status):
        assert os.WTERMSIG(status) == signal.SIGKILL
        return False
    assert os.WEXITSTATUS(status) == 0, "The child process failed. Its traceback is above."
    return True


def crash_everywhere(prepared, folder, run, check):
    """Kill `run` before step 1, 2, 3 and so on, each time on a fresh copy, and `check` the rest.

    Returns how many steps there were.
    """
    for number in range(1, 200):
        place = folder / f"crash-{number}"
        if prepared is None:
            place.mkdir()
        else:
            shutil.copytree(prepared, place)
        finished = in_child(lambda: run(place, Dying(number)))
        check(place)
        shutil.rmtree(place)
        if finished:
            return number - 1
    raise AssertionError("The scenario does not end")


needs_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="This system cannot copy a process")


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def folder(tmp_path):
    return tmp_path / "agent"


@pytest.fixture
def store(folder, clock):
    with Store.create(folder, clock=clock, flush_disk=False) as made:
        yield made


def reopened(store, **options):
    store.close()
    return Store.open(store.folder, clock=store.clock, flush_disk=False, **options)


def put(store, name, value=1):
    with store.transaction() as tx:
        tx.execute("INSERT INTO settings VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                   (name, json.dumps(value)))


def refused(code, run, *arguments, **options):
    with pytest.raises(Refused) as caught:
        run(*arguments, **options)
    assert caught.value.code == code, str(caught.value)
    return caught.value


# Opening

def test_files_belong_to_the_owner_only(store):
    put(store, "a")
    assert store.folder.stat().st_mode & 0o777 == 0o700
    names = {path.name for path in store.folder.iterdir()}
    assert {DATABASE, NOTE} <= names
    for path in store.folder.iterdir():
        assert path.stat().st_mode & 0o077 == 0, path.name


def test_the_database_waits_for_the_disk(folder, clock):
    with Store.create(folder, clock=clock) as store:
        assert store.row("PRAGMA synchronous")[0] == 2
        assert store.row("PRAGMA journal_mode")[0] == "wal"
        assert store.row("PRAGMA foreign_keys")[0] == 1
        assert store.row("PRAGMA fullfsync")[0] == 1


def test_the_note_and_the_log_wait_for_the_disk(tmp_path, monkeypatch):
    done, replace = [], os.replace
    monkeypatch.setattr(store_module.os, "fsync", lambda handle: done.append("wait"))
    monkeypatch.setattr(store_module.os, "replace", lambda *paths: (done.append("replace"), replace(*paths)))
    monkeypatch.setattr(store_module, "_flush_disk", lambda handle: done.append("wait for the drive"))
    FileNote(tmp_path / "note").write("a")
    assert done == ["wait for the drive", "replace", "wait"] and (tmp_path / "note").stat().st_mode & 0o777 == 0o600
    assert FileNote(tmp_path / "note").read() == "a"
    assert done == ["wait for the drive", "replace", "wait", "wait"]
    done.clear()
    FileOwnerLog(tmp_path / "log").write(ENTRY)
    assert done == ["wait for the drive", "wait"]


def test_open_needs_a_store_and_create_needs_none(store, folder, clock, tmp_path):
    with pytest.raises(StoreMissing):
        Store.open(tmp_path / "elsewhere", clock=clock)
    assert not (tmp_path / "elsewhere").exists()
    put(store, "kept", 7)
    store.close()
    with pytest.raises(StoreError, match="already"):
        Store.create(folder, clock=clock)
    with Store.open(folder, clock=clock) as again:
        assert again.setting("kept") == 7


def test_another_process_cannot_write(store):
    code = ("import sys\nfrom wwaa.store import Store, StoreInUse\n"
            "try: Store.open(sys.argv[1], clock=None)\nexcept StoreInUse as error: print(error)")
    done = subprocess.run([sys.executable, "-B", "-c", code, str(store.folder)], capture_output=True, text=True,
                          cwd=REPOSITORY, timeout=30)
    assert "Another process uses the store" in done.stdout, done.stderr
    with pytest.raises(StoreInUse):
        Store.open(store.folder, clock=store.clock)
    put(store, "a")
    reopened(store).close()


def test_another_process_can_look(store):
    put(store, "seen", "yes")
    with Store.look(store.folder, clock=store.clock) as other:
        assert other.setting("seen") == "yes"
        put(store, "seen", "again")
        assert other.setting("seen") == "again"
        with pytest.raises(StoreError, match="reading only"):
            put(other, "seen", "no")
        with pytest.raises(sqlite3.OperationalError):
            other._db.execute("DELETE FROM settings")
    store.close()
    with Store.look(store.folder, clock=store.clock) as other:
        assert other.setting("seen") == "again" and other.restart == Restart()


@needs_fork
def test_a_child_process_has_to_open_its_own(store):
    def run():
        with pytest.raises(StoreError, match="parent process"):
            store.setting("a")
        store.close()
    put(store, "a")
    assert in_child(run)
    put(store, "a", 2)
    with pytest.raises(StoreInUse):
        Store.open(store.folder, clock=store.clock)
    assert store.problems() == []


READ = """import sqlite3, sys
file = sqlite3.connect(sys.argv[1])
file.execute("SELECT * FROM settings").fetchall()
file.close()"""


@needs_fork
def test_a_change_beside_a_reader_is_durable(store, clock):
    """Closing any handle of a file ends the locks of the process on it. Another program then removes the journal."""
    put(store, "a")
    store.close()

    def run():
        reader = Store.look(store.folder, clock=clock)
        assert reader.setting("a") == 1
        again = Store.open(store.folder, clock=clock, flush_disk=False)
        subprocess.run([sys.executable, "-c", READ, str(store.folder / DATABASE)], check=True, timeout=30)
        put(again, "b", 7)
        os._exit(0)  # The process ends without a close, as in a crash
    assert in_child(run)
    with Store.open(store.folder, clock=clock) as again:
        assert (again.setting("b"), again.restart) == (7, Restart())


class WithoutWal(sqlite3.Connection):
    """As on a file system without shared memory. SQLite keeps its other journal there."""

    def execute(self, sql, *rest):
        return super().execute(sql.replace("journal_mode = WAL", "journal_mode = DELETE"), *rest)


@needs_fork
@pytest.mark.parametrize("wal", [True, False])
def test_a_child_does_not_undo_a_transaction_of_its_parent(store, clock, monkeypatch, wal):
    """It leaves the block with an exception. A rollback there would take the journal away from the parent."""
    store.close()
    if not wal:
        connect = sqlite3.connect
        monkeypatch.setattr(sqlite3, "connect", lambda *rest, **more: connect(*rest, factory=WithoutWal, **more))

    def leave(parent, whole):
        with parent.transaction() if whole else parent.within() as tx:
            parent.set_setting("first", 1)
            if os.fork():
                assert os.wait()[1] == 0
            else:
                with pytest.raises(StoreError, match="belongs to the parent"):
                    tx.execute("INSERT INTO settings VALUES ('child', '1')")
                raise ValueError
            parent.set_setting("second", 1)

    def run():
        with Store.open(store.folder, clock=clock, flush_disk=False) as parent:
            try:
                leave(parent, True)
                with parent.transaction():
                    leave(parent, False)
            except ValueError:
                os._exit(0)  # The child
            put(parent, "third")
            os._exit(0)  # Without a close, as in a crash
    assert in_child(run)
    with Store.open(store.folder, clock=clock) as again:
        assert (again.setting("first"), again.setting("second"), again.setting("third")) == (1, 1, 1)
        assert again.restart == Restart() and again.problems() == []


@needs_fork
@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="Only Linux lists the open files here")
def test_a_child_does_not_close_the_connection_of_its_parent(store):
    """The collector would close it as soon as nothing names it any more."""
    def held():
        names = [f"/proc/self/fd/{name}" for name in os.listdir("/proc/self/fd")]
        return DATABASE in [os.path.basename(os.readlink(name)) for name in names if os.path.islink(name)]

    def run():
        assert held()
        store.close()
        gc.collect()
        assert held()
    put(store, "a")
    assert in_child(run)


def test_a_file_that_is_no_store_is_left_alone(folder, clock):
    folder.mkdir()
    other = sqlite3.connect(folder / DATABASE)
    other.execute("CREATE TABLE mine (a)")
    other.commit()
    other.close()
    for way in (Store.open, Store.create, Store.look):
        with pytest.raises(StoreError):
            way(folder, clock=clock)
    (folder / DATABASE).write_bytes(b"not a database at all" * 100)
    with pytest.raises(StoreError, match="cannot be read"):
        Store.open(folder, clock=clock)
    assert (folder / DATABASE).read_bytes().startswith(b"not a database")


def test_a_newer_file_is_refused(store):
    store.close()
    file = sqlite3.connect(store.folder / DATABASE)
    file.execute("PRAGMA user_version = 99")
    file.close()
    with pytest.raises(StoreError, match="newer version"):
        Store.open(store.folder, clock=store.clock)


def test_an_older_file_is_brought_up_to_date(store, monkeypatch):
    put(store, "kept", 3)
    monkeypatch.setattr(store_module, "_TABLES", (*store_module._TABLES, ("CREATE TABLE later (a TEXT) STRICT",)))
    with reopened(store) as again:
        assert again.setting("kept") == 3 and again.rows("SELECT * FROM later") == []
        assert again.row("PRAGMA user_version")[0] == len(store_module._TABLES)
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart == Restart()


def test_a_store_of_the_first_version_goes_on(tmp_path, clock):
    first = raw_digest(b"first")
    (tmp_path / "agent").mkdir(mode=0o700)
    file = sqlite3.connect(tmp_path / "agent" / DATABASE)
    for statement in (*store_module._TABLES[0], "PRAGMA user_version = 1",
                      f"PRAGMA application_id = {store_module._APPLICATION}"):
        file.execute(statement)
    file.execute("INSERT INTO state (one, store_id, number, digest, created_at) VALUES (1, 'a', 1, ?, ?)",
                 (first, at()))
    file.execute("INSERT INTO changes VALUES (1, ?)", (first,))
    file.execute("INSERT INTO partners VALUES ('a partner', ?, 0, NULL)", (at(),))
    file.commit(), file.close()
    (tmp_path / "agent" / NOTE).write_text(json.dumps({"store": "a", "number": 1, "digest": first}))
    with pytest.raises(StoreError, match="older version"):
        Store.look(tmp_path / "agent", clock=clock)
    for _ in range(2):
        with Store.open(tmp_path / "agent", clock=clock, flush_disk=False) as store:
            assert store.restart == Restart() and store.row("SELECT addresses FROM partners")["addresses"] == "{}"
            assert KeeperClock(store).now() == START
    with Store.look(tmp_path / "agent", clock=clock) as reader:
        assert reader.rows("SELECT * FROM payments") == []


def test_an_update_of_an_older_copy_does_not_hide_the_loss(store, monkeypatch):
    store.copy_to(store.folder.parent / "copy.db")
    put(store, "lost")
    restore(store, store.folder.parent / "copy.db")
    monkeypatch.setattr(store_module, "_TABLES", (*store_module._TABLES, ("CREATE TABLE later (a TEXT) STRICT",)))
    for _ in range(2):
        with Store.open(store.folder, clock=store.clock) as again:
            assert again.restart.pending(BUYING) and again.losses == 1


@pytest.mark.parametrize("part", [False, True])
def test_an_update_of_tables_waits_for_the_owner_too(store, tmp_path, monkeypatch, part):
    """After a loss the owner can still put the newer file in place, also after a new package has opened the older."""
    store.copy_to(tmp_path / "old.db")
    put(store, "b")
    store.copy_to(tmp_path / "new.db")
    restore(store, tmp_path / "old.db")
    if not part:
        monkeypatch.setattr(store_module, "_TABLES", (*store_module._TABLES, ("CREATE TABLE later (a TEXT) STRICT",)))

    def start():
        again = Store.open(store.folder, clock=store.clock)
        if part:
            again.component("shop", [["CREATE TABLE shop_offers (name TEXT) STRICT"]])
        return again
    for _ in range(2):
        with start() as again:
            assert again.rows("SELECT * FROM " + ("shop_offers" if part else "later")) == []
            assert again.restart.why == "older" and again.losses == 1
    restore(store, tmp_path / "new.db")
    with start() as again:
        assert again.restart == Restart() and again.setting("b") == 1


# Transactions

def test_a_transaction_is_all_or_nothing(store):
    with pytest.raises(ValueError):
        with store.transaction() as tx:
            tx.execute("INSERT INTO settings VALUES ('a', '1')")
            raise ValueError
    assert store.setting("a") is None
    with pytest.raises(StoreError, match="has ended"):
        tx.execute("INSERT INTO settings VALUES ('a', '1')")
    assert not store.in_transaction


def test_a_transaction_inside_another_is_an_error(store):
    with store.transaction() as tx:
        tx.execute("INSERT INTO settings VALUES ('a', '1')")
        with pytest.raises(StoreError, match="already"):
            with store.transaction():
                pass
    assert store.setting("a") == 1


def test_within_undoes_only_its_own_part(store):
    with store.transaction() as tx:
        tx.execute("INSERT INTO settings VALUES ('a', '1')")
        with pytest.raises(ValueError):
            with store.within() as part:
                part.execute("INSERT INTO settings VALUES ('b', '1')")
                with store.within() as deeper:
                    deeper.execute("INSERT INTO settings VALUES ('c', '1')")
                raise ValueError
        with store.within() as part:
            part.execute("INSERT INTO settings VALUES ('d', '1')")
    assert [store.setting(name) for name in "abcd"] == [1, None, None, 1]
    with store.within() as tx:
        tx.execute("INSERT INTO settings VALUES ('e', '1')")
    assert store.setting("e") == 1


@pytest.mark.parametrize("nested", [False, True])
def test_after_a_full_disk_nothing_of_a_transaction_is_stored(store, nested):
    """SQLite has undone the transaction itself. What follows in the block must not be stored alone."""
    note = note_of(store)
    store._db.execute("PRAGMA max_page_count = 1")
    with pytest.raises(StoreError, match="has undone this transaction"):
        with store.transaction() as tx:
            store.set_setting("early", 1)
            with pytest.raises(sqlite3.OperationalError, match="full"):
                if nested:
                    store.set_setting("large", "x" * 100_000)
                else:
                    tx.execute("INSERT INTO settings VALUES ('large', ?)", ("x" * 100_000,))
            store._db.execute("PRAGMA max_page_count = 100000")  # Now there is room again
            for change in (lambda: store.set_setting("late", 1), lambda: store.outbox.add("a", "b", "accept", {}),
                           lambda: tx.execute("INSERT INTO settings VALUES ('late', '1')")):
                with pytest.raises(StoreError, match="has undone this transaction"):
                    change()
    assert (store.setting("early"), store.setting("late"), store.outbox.waiting()) == (None, None, [])
    assert note_of(store) == note and store.row("SELECT number FROM state")["number"] == note["number"]
    put(store, "a")
    assert store.setting("a") == 1 and store.problems() == []


def test_threads_take_turns(store):
    store.set_setting("count", 0)

    def add():
        for _ in range(10):
            with store.transaction() as tx:
                now = store.setting("count")
                tx.execute("UPDATE settings SET value = ? WHERE name = 'count'", (json.dumps(now + 1),))
    threads = [threading.Thread(target=add) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert store.setting("count") == 40 and store.problems() == []


def test_parts_of_the_agent_keep_their_own_tables(store):
    first = ["CREATE TABLE shop_offers (name TEXT) STRICT"]
    second = ["ALTER TABLE shop_offers ADD COLUMN price TEXT", "CREATE INDEX shop_by_name ON shop_offers (name)"]
    store.component("shop", [first])
    store.component("shop", [first])
    store.component("shop", [first, second])
    assert store.rows("SELECT name, price FROM shop_offers") == []
    with pytest.raises(StoreError, match="newer version"):
        store.component("shop", [first])
    with pytest.raises(ValueError, match="begin with bank_"):
        store.component("bank", [["CREATE TABLE accounts (a TEXT) STRICT"]])
    assert store.rows("SELECT * FROM sqlite_schema WHERE name = 'accounts'") == []
    with pytest.raises(ValueError):
        store.component("Bank; DROP", [])


def test_values_that_cannot_be_kept_are_refused(store):
    with pytest.raises(TypeError, match="float"):
        with store.transaction() as tx:
            tx.execute("INSERT INTO settings VALUES (?, ?)", ("a", 1.5))
    assert store.setting("a") is None


# The restart note (WIR-053)

def restore(store, copy):
    """Put an older database file in place, as a backup program does."""
    store.close()
    for name in (DATABASE, DATABASE + "-wal", DATABASE + "-shm"):
        (store.folder / name).unlink(missing_ok=True)
    shutil.copyfile(copy, store.folder / DATABASE)


def note_of(store):
    return json.loads((store.folder / NOTE).read_text())


def test_every_change_is_noted_and_reading_is_not(store):
    before = note_of(store)
    store.setting("a")
    with store.transaction():
        pass
    assert note_of(store) == before
    put(store, "a")
    after = note_of(store)
    assert after["number"] == before["number"] + 1 and after["digest"] != before["digest"]
    state = store.row("SELECT * FROM state")
    assert (state["store_id"], state["number"], state["digest"]) == (after["store"], after["number"], after["digest"])


def test_a_normal_start_finds_no_loss(store):
    put(store, "a")
    with reopened(store) as again:
        assert again.restart == Restart() and again.losses == 0
        assert not again.restart.pending(BUYING) and not again.restart.pending(SELLING)


def test_a_note_that_lags_behind_is_brought_up_to_date(store):
    earlier = (store.folder / NOTE).read_text()
    put(store, "a")
    put(store, "a", 2)
    store.close()
    latest = (store.folder / NOTE).read_text()
    (store.folder / NOTE).write_text(earlier)
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart == Restart()
        assert (store.folder / NOTE).read_text() == latest


def test_an_older_copy_is_found(store, tmp_path, clock):
    put(store, "a")
    store.copy_to(tmp_path / "copy.db")
    put(store, "b")
    restore(store, tmp_path / "copy.db")
    clock.tick(60)
    with Store.open(store.folder, clock=clock) as again:
        assert (again.restart.why, again.restart.since) == ("older", clock.now())
        assert again.restart.pending(BUYING) and again.restart.pending(SELLING) and again.losses == 1


@pytest.mark.parametrize("damage, why", [
    (lambda path: path.unlink(), "missing"),
    (lambda path: path.write_text("half a no"), "missing"),
    (lambda path: path.write_text(json.dumps({**json.loads(path.read_text()), "digest": raw_digest(b"x")})),
     "different"),
    (lambda path: path.write_text(json.dumps({**json.loads(path.read_text()), "store": "another"})), "different"),
])
def test_a_note_that_does_not_fit_is_a_loss(store, damage, why):
    put(store, "a")
    store.close()
    damage(store.folder / NOTE)
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart.why == why and again.restart.pending(SELLING)


def test_two_copies_that_went_on_separately_are_told_apart(store, tmp_path):
    store.copy_to(tmp_path / "copy.db")
    put(store, "this", 1)
    restore(store, tmp_path / "copy.db")
    shutil.copyfile(store.folder / NOTE, tmp_path / NOTE)
    note = json.loads((tmp_path / NOTE).read_text())
    # The copy makes another change with the same number.
    (store.folder / NOTE).write_text(json.dumps({**note, "number": note["number"] - 1, "digest": "x"}))
    with Store.open(store.folder, clock=store.clock) as copy:
        put(copy, "that", 1)
    shutil.copyfile(tmp_path / NOTE, store.folder / NOTE)
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart.why == "different"


def test_a_loss_stays_until_both_parts_are_rebuilt(store, tmp_path, clock):
    store.copy_to(tmp_path / "copy.db")
    put(store, "b")
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=clock) as again:
        since = again.restart.since
        put(again, "c")
    clock.tick(3600)
    with Store.open(store.folder, clock=clock) as again:
        assert again.restart == Restart("older", since, frozenset((BUYING, SELLING)), START) and again.losses == 1
        again.finish_rebuild(SELLING)
        assert again.restart.parts == {BUYING}
    with Store.open(store.folder, clock=clock) as again:
        assert again.restart.parts == {BUYING}
        again.finish_rebuild(BUYING)
        assert again.restart == Restart() and again.losses == 1 and again.last_loss == since
    with Store.open(store.folder, clock=clock) as again:
        assert again.restart == Restart() and again.losses == 1


def test_the_store_knows_since_when_records_are_missing(store, tmp_path, clock):
    """The question of WIR-055 goes back to the last change that the older copy still has."""
    clock.tick(100)
    put(store, "a")
    clock.tick(100)
    store.copy_to(tmp_path / "copy.db")
    clock.tick(100)
    put(store, "b")
    clock.tick(100)
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        assert again.restart.last_change == parse_time(at(100))
        put(again, "c")
        again.declare_loss(copied_at=parse_time(at(150)))
        assert again.restart.last_change == parse_time(at(100)), "The first loss is not repaired yet"
        again.finish_rebuild(SELLING)
        again.finish_rebuild(BUYING)
        again.declare_loss(copied_at=parse_time(at(150)))
        again.finish_rebuild(SELLING)
        assert again.restart.last_change == parse_time(at(150))
        again.declare_loss()
        again.finish_rebuild(SELLING)
        assert again.restart.last_change is None, "Nobody knows how old the copy is"


def test_a_second_loss_reaches_back_before_the_first_one_at_once(store, tmp_path, clock):
    """Partners are asked before anything is written, so the date has to be right before that (WIR-055)."""
    clock.tick(100)
    put(store, "a")
    store.declare_loss(copied_at=parse_time(at(100)))
    for number in (1, 2):
        clock.tick(3600)
        put(store, "b", number)
        store.copy_to(tmp_path / f"copy-{number}.db")
        put(store, "last")
        restore(store, tmp_path / f"copy-{number}.db")
        store = Store.open(store.folder, clock=clock, flush_disk=False)
        assert (store.restart.why, store.restart.last_change) == ("older", parse_time(at(100)))
        assert (store.restart.since, store.losses) == (clock.now(), number + 1)
    store.close()


def test_a_loss_that_is_declared_joins_the_one_that_was_found(store, tmp_path, clock):
    """Nothing is written yet, and the later date must not take the place of the earlier one."""
    put(store, "a")
    store.copy_to(tmp_path / "copy.db")
    clock.tick(100)
    put(store, "b")
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        again.declare_loss(copied_at=parse_time(at(50)))
        assert (again.restart.last_change, again.losses) == (parse_time(at()), 1)


def test_one_part_can_be_rebuilt_before_anything_else_is_written(store, tmp_path):
    store.copy_to(tmp_path / "copy.db")
    put(store, "b")
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=store.clock) as again:
        again.finish_rebuild(SELLING)
        assert again.restart.parts == {BUYING} and again.losses == 1


def test_nothing_is_written_until_the_owner_goes_on(store, tmp_path):
    store.copy_to(tmp_path / "old.db")
    put(store, "b")
    store.copy_to(tmp_path / "new.db")
    restore(store, tmp_path / "old.db")
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart.pending(BUYING)
    restore(store, tmp_path / "new.db")
    with Store.open(store.folder, clock=store.clock) as again:
        assert again.restart == Restart() and again.setting("b") == 1


def test_a_store_that_is_made_again_beside_its_note_is_a_loss(store, clock):
    put(store, "a")
    store.close()
    for path in store.folder.glob(DATABASE + "*"):
        path.unlink()
    with pytest.raises(StoreMissing, match="after_loss"):
        Store.open(store.folder, clock=clock)
    with Store.create(store.folder, clock=clock) as again:
        assert again.restart.why == "lost" and again.restart.pending(BUYING) and again.losses == 1
        put(again, "a")
        assert again.losses == 1


@pytest.mark.parametrize("damage", [
    b"half a no", b"", b"\xff\xfe\x00", b'{"store": null, "number": 99, "digest": "x"}'])
def test_a_damaged_note_says_too_that_there_was_a_store(store, clock, damage):
    put(store, "a")
    store.close()
    for path in store.folder.glob(DATABASE + "*"):
        path.unlink()
    (store.folder / NOTE).write_bytes(damage)
    with Store.create(store.folder, clock=clock, flush_disk=False) as again:
        assert again.restart.why == "lost" and again.restart.pending(BUYING) and again.losses == 1
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        assert again.restart.why == "lost" and again.losses == 1


def test_the_owner_can_say_that_records_are_missing(tmp_path, store, clock):
    with Store.create(tmp_path / "new", clock=clock, after_loss=True) as new:
        assert new.restart.pending(BUYING) and new.losses == 1
    # The whole folder went back, with its note. Only the owner can know.
    store.declare_loss()
    assert store.restart.why == "declared" and store.losses == 1
    with reopened(store) as again:
        assert again.restart.why == "declared" and again.losses == 1


class Notice:
    """A note somewhere else, such as a table of another machine. It can fail."""

    def __init__(self):
        self.text, self.fails = None, False

    def read(self):
        return self.text

    def write(self, text):
        if self.fails:
            raise OSError("no route")
        self.text = text


def test_nothing_is_sent_while_the_note_cannot_be_written(folder, clock):
    note, sent = Notice(), []
    with Store.create(folder, clock=clock, note=note) as store:
        note.fails = True
        with pytest.raises(NoteNotWritten, match="not send anything"):
            with store.transaction():
                number = store.outbox.add("a", "b", "accept", {})
        assert [message.id for message in store.outbox.waiting()] == [number]
        with pytest.raises(NoteNotWritten):
            store.outbox.send(number, sent.append)
        assert sent == [] and store.outbox.get(number).attempts == 0
        note.fails = False
        store.outbox.send(number, sent.append)
        assert len(sent) == 1 and json.loads(note.text)["number"] == store.row("SELECT number FROM state")["number"]
        assert store.note_is_separate()


def _fail_after_rename(patch, note):
    before, sync = note.path.read_bytes(), store_module._sync_folder

    def fail(folder):
        if folder == note.path.parent and note.path.read_bytes() != before:
            raise OSError("the directory did not confirm the new name")
        sync(folder)

    patch.setattr(store_module, "_sync_folder", fail)


def test_no_statement_while_the_visible_note_is_not_durable(tmp_path, monkeypatch):
    from wwaa.standard.ledger import notes

    cases = json.loads((VECTORS.parent / "ledger" / "restarts.json").read_bytes())["cases"]
    case = next(c for c in cases if c["id"] == "stop-stored-before-note")
    prior, stop = case["accepted"], case["stored"]
    note = FileNote(tmp_path / "outside" / "voter")
    assert notes.publish(note, None, prior)
    with monkeypatch.context() as patch:
        _fail_after_rename(patch, note)
        released = notes.publish(note, prior, stop)
        assert json.loads(note.path.read_bytes()) == stop
        assert not released
        assert not notes.publish(FileNote(note.path), prior, stop)
    assert notes.publish(FileNote(note.path), prior, stop)


def test_no_delivery_while_the_visible_note_is_not_durable(tmp_path, clock, monkeypatch):
    note, sent = FileNote(tmp_path / "outside" / "buyer"), []
    with Store.create(tmp_path / "buyer", clock=clock, note=note) as store:
        with monkeypatch.context() as patch:
            _fail_after_rename(patch, note)
            with pytest.raises(NoteNotWritten):
                with store.transaction():
                    number = store.outbox.add("a", "b", "accept", {})
            with pytest.raises(NoteNotWritten):
                store.outbox.send(number, sent.append)
            assert not sent
        store.outbox.send(number, sent.append)
        assert len(sent) == 1


def test_a_note_beside_the_store_is_not_separate(store, folder, clock, tmp_path):
    assert not store.note_is_separate()
    with Store.create(tmp_path / "b", clock=clock, note=FileNote(tmp_path / "notes" / "b.json")) as other:
        assert not other.note_is_separate()  # Another folder of the same disk
        assert json.loads((tmp_path / "notes" / "b.json").read_text())["number"] == 1


# The outbox (WIR-032)

def test_a_message_is_stored_with_its_decision(store):
    with pytest.raises(StoreError, match="inside a transaction"):
        store.outbox.add("a", "b", "accept", {})
    with pytest.raises(ValueError):
        with store.transaction():
            store.outbox.add("a", "b", "accept", {})
            raise ValueError
    assert store.outbox.waiting() == []
    with store.transaction():
        number = store.outbox.add("a", "somebody", "accept", {"record": {"x": "1"}}, about="d")
        assert store.outbox.add("a", "somebody", "accept", {"record": {"x": "1"}}) == number
        with pytest.raises(StoreError, match="Another message"):
            store.outbox.add("a", "somebody", "accept", {"record": {"x": "2"}})
        with pytest.raises(StoreError, match="Another message"):
            store.outbox.add("a", "somebody else", "accept", {"record": {"x": "1"}})
        with pytest.raises(StoreError, match="inside a transaction"):
            store.outbox.send(number, print)
    message, = store.outbox.waiting()
    assert (message.recipient, message.operation, message.body) == ("somebody", "accept", {"record": {"x": "1"}})
    assert store.outbox.about("d") == [message]


def test_a_message_that_is_too_large_is_refused(store, monkeypatch):
    monkeypatch.setattr(encoding, "MAX_MESSAGE_BYTES", 50)
    with store.transaction():
        refused("TOO_LARGE", store.outbox.add, "a", "b", "accept", {"text": "x" * 60})


def test_only_a_message_that_never_left_takes_a_new_body(store, monkeypatch):
    with store.transaction():
        first = store.outbox.add("a", "b", "accept", {"n": "1"})
        ended = store.outbox.add("c", "b", "accept", {"n": "1"})
    assert store.outbox.replace(first, {"n": "2"}) and store.outbox.get(first).body == {"n": "2"}
    with store.transaction():
        assert store.outbox.add("a", "b", "accept", {"n": "1"}) == first, "It is still the same message"
        with pytest.raises(StoreError, match="Another message"):
            store.outbox.add("a", "b", "accept", {"n": "2"})
    assert store.outbox.send(first, lambda message: message.body) == {"n": "2"}
    store.outbox.finish(ended)
    for number in (first, ended):
        assert not store.outbox.replace(number, {"n": "3"})
    assert store.outbox.get(first).body == {"n": "2"} and store.outbox.get(ended).body is None
    monkeypatch.setattr(encoding, "MAX_MESSAGE_BYTES", 50)
    refused("TOO_LARGE", store.outbox.replace, first, {"text": "x" * 60})


def test_an_attempt_is_durable_before_the_message_leaves(store):
    with store.transaction():
        number = store.outbox.add("a", "b", "accept", {"n": "1"})
    seen = []

    def deliver(message):
        with Store.look(store.folder, clock=store.clock) as other:
            seen.append(other.outbox.get(number).attempts)
        assert not store.in_transaction
        raise ConnectionError("gone")
    for _ in range(2):
        with pytest.raises(ConnectionError):
            store.outbox.send(number, deliver)
    assert seen == [1, 2]
    message, = store.outbox.waiting()
    assert message.attempts == 2 and message.last_sent_at == store.clock.now() and message.body == {"n": "1"}


def test_messages_wait_for_the_one_before(store, clock):
    with store.transaction():
        first = store.outbox.add("a", "keeper", "submit", {})
        second = store.outbox.add("b", "provider", "accept", {}, after=first)
    assert [message.id for message in store.outbox.waiting()] == [first]
    with pytest.raises(StoreError, match="has to be finished before"):
        store.outbox.send(second, print)
    store.outbox.postpone(first, clock.now() + timedelta(seconds=5))
    assert store.outbox.waiting() == []
    clock.tick(5)
    assert [message.id for message in store.outbox.waiting()] == [first]
    store.outbox.finish(first)
    assert [message.id for message in store.outbox.waiting()] == [second]
    assert store.outbox.get(first).body is None and store.outbox.get(first).result == "answered"
    with pytest.raises(StoreError, match="finished"):
        store.outbox.send(first, print)


def test_a_message_leaves_also_after_the_date_that_its_sender_knows(store, clock):
    """The date can have moved at the receiver, and only the receiver decides (WIR-057)."""
    with store.transaction():
        number = store.outbox.add("close", "keeper", "submit", {"expires_at": at(300)})
    clock.tick(days=300)
    message, = store.outbox.waiting()
    sent = []
    assert message.id == number and store.outbox.send(number, sent.append) is None and len(sent) == 1
    assert [item.id for item in store.outbox.waiting()] == [number]


def test_everything_about_a_record_can_end_together(store):
    with store.transaction():
        for name in "abc":
            store.outbox.add(name, "x", "close", {}, about="one" if name != "c" else "two")
    store.outbox.finish_about("one", "settled")
    assert [message.name for message in store.outbox.waiting()] == ["c"]
    assert store.outbox.about("one")[0].result == "settled"


ENTRY = {"acceptance_digest": "d1", "operation_key": "k1", "provider": "p"}


def test_the_owner_can_read_the_entry_before_the_message_leaves(folder, clock, tmp_path):
    log, order = FileOwnerLog(tmp_path / "owner" / "log"), []
    with Store.create(folder, clock=clock, owner_log=log, own_host=False) as store:
        with store.transaction():
            number = store.outbox.add("a", "b", "accept", {}, log_entry=ENTRY)
        assert log.entries() == []
        store.outbox.send(number, lambda message: order.append(log.entries()))
        store.outbox.send(number, lambda message: order.append(log.entries()))
    assert order == [[ENTRY], [ENTRY]]
    assert len((tmp_path / "owner" / "log").read_text().splitlines()) == 1
    assert (tmp_path / "owner" / "log").stat().st_mode & 0o777 == 0o600


def test_without_the_entry_the_message_stays(folder, clock):
    class Broken:
        def write(self, entry):
            raise OSError("disk is full")

        def entries(self):
            return []
    with Store.create(folder, clock=clock, owner_log=Broken()) as store:
        with store.transaction():
            number = store.outbox.add("a", "b", "accept", {}, log_entry=ENTRY)
            other = store.outbox.add("c", "b", "close", {})
        with pytest.raises(OwnerLogFailed, match="was not sent"):
            store.outbox.send(number, pytest.fail)
        assert store.outbox.get(number).attempts == 0
        store.outbox.send(other, lambda message: None)


def test_half_a_line_in_the_log_of_the_owner_does_no_harm(tmp_path):
    log = FileOwnerLog(tmp_path / "log")
    assert log.entries() == []
    log.write(ENTRY)
    with open(tmp_path / "log", "ab") as file:
        file.write(b'{"acceptance_digest": "d2", ' + b"x" * 5000)
    assert log.entries() == [ENTRY]
    log.write({**ENTRY, "acceptance_digest": "d3"})
    log.write({**ENTRY, "acceptance_digest": "d3"})
    assert [entry["acceptance_digest"] for entry in log.entries()] == ["d1", "d3"]


def entries_named(log):
    return [entry["acceptance_digest"] for entry in log.entries()]


@pytest.mark.parametrize("other", ["thread", "object", pytest.param("process", marks=needs_fork)])
def test_a_line_that_is_not_finished_yet_is_not_cut_off(tmp_path, monkeypatch, other):
    """Somebody else writes into the log while the first line is half on its way (WIR-032)."""
    log, write_all, others = FileOwnerLog(tmp_path / "log"), store_module._write_all, []

    def slowly(handle, data):
        monkeypatch.setattr(store_module, "_write_all", write_all)
        write_all(handle, data[:20])
        if other == "process":
            others.append(os.fork())
            if others[0] == 0:
                FileOwnerLog(log.path).write({**ENTRY, "acceptance_digest": "d2"})
                os._exit(0)
            time.sleep(0.05)
        else:
            writer = log if other == "thread" else FileOwnerLog(log.path)
            others.append(threading.Thread(target=writer.write, args=({**ENTRY, "acceptance_digest": "d2"},)))
            others[0].start()
            others[0].join(0.05)
        write_all(handle, data[20:])
    monkeypatch.setattr(store_module, "_write_all", slowly)
    log.write(ENTRY)
    if other == "process":
        assert os.waitpid(others[0], 0)[1] == 0
    else:
        others[0].join()
    assert entries_named(log) == ["d1", "d2"]


def test_two_threads_lose_no_entry_for_the_owner(tmp_path):
    log = FileOwnerLog(tmp_path / "log")

    def write(name):
        for number in range(500):
            log.write({**ENTRY, "acceptance_digest": f"{name}-{number}", "provider": "p" * 1000})
    threads = [threading.Thread(target=write, args=(name,)) for name in "ab"]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(log.entries()) == 1000


def test_a_thread_that_comes_back_to_the_log_does_not_wait_for_itself(tmp_path, monkeypatch):
    """A signal handler can write an entry while this thread writes another one."""
    log, read = FileOwnerLog(tmp_path / "log"), os.read
    log.write(ENTRY)

    def interrupted(handle, size):
        monkeypatch.setattr(store_module.os, "read", read)
        log.write({**ENTRY, "acceptance_digest": "d2"})
        return read(handle, size)
    monkeypatch.setattr(store_module.os, "read", interrupted)
    thread = threading.Thread(target=log.write, args=({**ENTRY, "acceptance_digest": "d3"},), daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive() and entries_named(log) == ["d1", "d2", "d3"]


@needs_fork
def test_a_child_that_is_made_during_an_entry_does_not_stop_the_next_one(tmp_path, monkeypatch):
    """It keeps the open file, and with it the lock that its parent has not given back."""
    log, write_all, children = FileOwnerLog(tmp_path / "log"), store_module._write_all, []

    def fork(handle, data):
        monkeypatch.setattr(store_module, "_write_all", write_all)
        children.append(os.fork())
        if children[0] == 0:
            time.sleep(60)
            os._exit(0)
        write_all(handle, data)
    monkeypatch.setattr(store_module, "_write_all", fork)
    try:
        log.write(ENTRY)
        thread = threading.Thread(target=log.write, args=({**ENTRY, "acceptance_digest": "d2"},), daemon=True)
        thread.start()
        thread.join(5)
        assert not thread.is_alive() and entries_named(log) == ["d1", "d2"]
    finally:
        os.kill(children[0], signal.SIGKILL)
        os.waitpid(children[0], 0)


@pytest.mark.parametrize("number, works", [(errno.EOPNOTSUPP, True), (errno.EIO, False)])
@pytest.mark.skipif(store_module.fcntl is None, reason="This system has other locks")
def test_a_place_without_file_locks_takes_the_entry(tmp_path, monkeypatch, number, works):
    """A network folder can lack them. Every other error means that the entry is not there."""
    log = FileOwnerLog(tmp_path / "log")

    def refuse(handle, what):
        raise OSError(number, "no")
    monkeypatch.setattr(store_module.fcntl, "flock", refuse)
    if works:
        log.write(ENTRY)
    else:
        with pytest.raises(OSError):
            log.write(ENTRY)
    assert entries_named(log) == (["d1"] if works else [])


class Windows:
    """A stand-in for `os`. There, a file that is opened without O_BINARY is text, and \\n becomes \\r\\n in it."""
    name, O_BINARY = "nt", 1 << 40

    def __init__(self):
        self.text = set()

    def __getattr__(self, name):
        return getattr(os, name)

    def open(self, path, flags, *rest):
        if os.path.isdir(path):
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        handle = os.open(path, flags & ~self.O_BINARY, *rest)
        (self.text.discard if flags & self.O_BINARY else self.text.add)(handle)
        return handle

    def write(self, handle, data):
        os.write(handle, bytes(data).replace(b"\n", b"\r\n") if handle in self.text else data)
        return len(data)

    def read(self, handle, size):
        found = os.read(handle, size)
        return found.replace(b"\r\n", b"\n") if handle in self.text else found


@pytest.mark.skipif(store_module.fcntl is None, reason="The stand-in needs the locks of this system")
def test_the_log_of_the_owner_on_windows(tmp_path, monkeypatch):
    lock, name = store_module.fcntl, "wwaa.store_on_windows"
    spec = importlib.util.spec_from_file_location(name, store_module.__file__)
    module = importlib.util.module_from_spec(spec)
    modes = {1: lock.LOCK_EX, 2: lock.LOCK_EX | lock.LOCK_NB, 0: lock.LOCK_UN}
    system = SimpleNamespace(LK_LOCK=1, LK_NBLCK=2, LK_UNLCK=0,
                             locking=lambda handle, mode, size: lock.flock(handle, modes[mode]))
    with monkeypatch.context() as patch:
        for part, other in (("os", Windows()), ("fcntl", None), ("msvcrt", system), (name, module)):
            patch.setitem(sys.modules, part, other)
        spec.loader.exec_module(module)
        log = module.FileOwnerLog(tmp_path / "log")
        for digest_name in ("d1", "d2", "d3"):
            log.write({**ENTRY, "acceptance_digest": digest_name})
        assert entries_named(log) == ["d1", "d2", "d3"]


def test_a_host_of_somebody_else_needs_a_log(folder, clock, tmp_path):
    with pytest.warns(OwnerLogMissing, match="does not control") as caught:
        Store.create(folder, clock=clock, own_host=False).close()
    assert caught[0].filename == __file__
    with pytest.warns(OwnerLogMissing):
        Store.open(folder, clock=clock, own_host=False).close()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        Store.open(folder, clock=clock, own_host=False, owner_log=FileOwnerLog(tmp_path / "log")).close()
        Store.open(folder, clock=clock).close()


# Evidence

@pytest.fixture
def anna():
    return Party("anna", [limit()])


def acceptance_of(party, by=None, **members):
    return party.sign("wwap.acceptance", by=by, **{
        "operation_key": "operation-1", "caller": party.id, "audience": raw_digest(b"provider"),
        "quote_digest": raw_digest(b"quote"), "max_total": records.money("test:credit", 2, 100), "issued_at": at(),
        "expires_at": at(300), **members})


def test_what_was_verified_is_remembered(store, anna):
    record = acceptance_of(anna)
    refused("BINDING_MISMATCH", store.evidence.verify, record, "wwap.acceptance")
    found = store.evidence.verify(record, "wwap.acceptance", evidence=anna.evidence().body())
    assert (found.signer, found.sequence, found.digest, found.record) == (anna.id, 0, digest(record), record)
    assert found.delegation.key_id == identity.key_object(key(anna.worker))["key_id"]
    with reopened(store) as again:
        assert again.evidence.verify(record, "wwap.acceptance").digest == digest(record)
        assert again.evidence.state(anna.id).records == (anna.first,)
        evidence = again.evidence.evidence_of(anna.id)
        assert evidence == anna.evidence()


def test_earlier_verification_is_only_for_the_record_seen_then(store, anna, clock):
    first = acceptance_of(anna)
    other = acceptance_of(anna, operation_key="operation-2")
    kind = "wwap.acceptance"
    seen = store.evidence.verify(first, kind, evidence=anna.evidence())
    refused("EVIDENCE_MISSING", store.evidence.verify_remembered, first, kind)
    store.evidence.remember(seen)
    clock.tick(10)
    anna.records.append(anna.replace_keys(issued_at=at(5)))
    store.evidence.learn(anna.evidence())

    with reopened(store) as again:
        history = again.evidence
        assert history.verify_remembered(first, kind) == seen.verified_at
        refused("EVIDENCE_MISSING", history.verify_remembered, other, kind)
        # Same digest, but this signature is for the other statement.
        changed = {**first, "signatures": other["signatures"]}
        assert digest(changed) == seen.digest
        refused("SIGNATURE_INVALID", history.verify_remembered, changed, kind)
        assert history.state(anna.id).sequence == 1
        with pytest.raises(Refused):
            history.verify(first, kind)


def test_a_verified_record_cannot_be_made_or_changed(store, anna):
    found = store.evidence.verify(acceptance_of(anna), "wwap.acceptance", evidence=anna.evidence())
    found.record["max_total"]["amount"] = "999"
    assert found.record["max_total"]["amount"] == "100"
    with pytest.raises(TypeError, match="Only EvidenceStore"):
        Verified("wwap.acceptance", found.digest, anna.id, 0, None, START, b"{}")
    refused("SIGNATURE_INVALID", store.evidence.verify, {**acceptance_of(anna), "operation_key": "operation-2"},
            "wwap.acceptance")


BOTH = {"owner": "spend", "issuer": "record-payment"}


def allowance_of(owner, bank):
    return {"type": "wwap.allowance", "version": 1, "allowance_id": "allowance-1", "issuer": bank.id,
            "owner": owner.id, "holder": identity.key_object(key("device")), "payee": None,
            "ceiling": records.money("test:credit", 2, 100), "not_before": at(), "expires_at": at(600),
            "present_by": at(900), "overflow": "share", "issued_at": at()}


def test_a_record_of_two_parties_needs_the_authority_of_both(store, anna):
    """An allowance is signed by its owner and by the record keeper, each for itself (TRD-024)."""
    bank = Party("bank", purposes=["record-payment"])
    store.evidence.learn(bank.evidence())
    store.evidence.learn(anna.evidence())
    record, both = allowance_of(anna, bank), BOTH
    verify = store.evidence.verify_all
    found = verify(sign(record, anna.worker, bank.worker), "wwap.allowance", both)
    assert (found.signer, found.delegation.key_id) == (anna.id, identity.key_object(key(anna.worker))["key_id"])
    assert verify(sign(record, anna.worker), "wwap.allowance", {"owner": "spend"}).digest == found.digest
    for names in ((anna.worker,), (bank.worker,), (anna.worker, bank.worker, "stranger"), ("stranger", bank.worker)):
        refused("SIGNATURE_INVALID", verify, sign(record, *names), "wwap.allowance", both)
    refused("NOT_AUTHORIZED", verify, sign(record, anna.worker, bank.worker), "wwap.allowance",
            {"owner": "spend", "issuer": "decide"})
    with pytest.raises(ValueError, match="verify_all"):
        store.evidence.verify(sign(record, anna.worker), "wwap.allowance")
    store.declare_loss()
    refused("BUSY", verify, sign(record, anna.worker, bank.worker), "wwap.allowance", both)


def test_a_reader_uses_the_evidence_of_the_message(store, anna):
    """It keeps nothing, and the message still brings what its check needs (WIR-024)."""
    with Store.look(store.folder, clock=store.clock) as reader:
        assert reader.evidence.verify(acceptance_of(anna), "wwap.acceptance", evidence=anna.evidence())
    store.declare_loss()
    with Store.look(store.folder, clock=store.clock) as reader:
        refused("BUSY", reader.evidence.verify, acceptance_of(anna), "wwap.acceptance",
                evidence=anna.evidence())


def test_a_reader_sees_the_revocation_that_came_with_the_message(store, anna):
    """WIR-021, WIR-024: the key was revoked, and the message itself says so."""
    bank = Party("bank", purposes=["record-payment"])
    store.evidence.learn(anna.evidence()), store.evidence.learn(bank.evidence())
    revoked = identity.Evidence((), (), (anna.revoke(*anna.delegations),))
    both = sign(allowance_of(anna, bank), anna.worker, bank.worker)
    with Store.look(store.folder, clock=store.clock) as reader:
        assert reader.evidence.verify_all(both, "wwap.allowance", BOTH)
        refused("NOT_AUTHORIZED", reader.evidence.verify, acceptance_of(anna), "wwap.acceptance", evidence=revoked)
        refused("NOT_AUTHORIZED", reader.evidence.verify_all, both, "wwap.allowance", BOTH, evidence=revoked)


def test_a_key_whose_time_is_over_is_not_current(store, anna, clock):
    """Also when its delegation, which came with the message, is too old to be kept (WIR-022)."""
    short, record = anna.delegate("short", expires_at=at(60)), acceptance_of(anna, by="short")
    clock.tick(days=2)
    refused("NOT_CURRENT", store.evidence.verify, record, "wwap.acceptance",
            evidence=identity.Evidence((anna.first,), (short,)))
    # Others learn first and look at the store afterwards.
    refused("NOT_CURRENT", store.evidence.verify, record, "wwap.acceptance")


def test_names_of_extensions_can_come_from_a_generator(store, anna):
    new = {"extensions": {"urn:example:new/1": "x"}, "critical_extensions": ["urn:example:new/1"]}
    record, manifest = acceptance_of(anna, **new), anna.manifest(**new)
    for name in ([], ["urn:example:new/1"]):
        for use in (lambda: store.evidence.take_manifest(manifest, known_extensions=(item for item in name)),
                    lambda: store.evidence.verify(record, "wwap.acceptance", evidence=anna.evidence(),
                                                  known_extensions=(item for item in name))):
            if name:
                assert use()
            else:
                refused("UNSUPPORTED_CRITICAL", use)


def test_known_evidence_is_not_written_again(store, anna):
    store.evidence.learn(anna.evidence())
    before = note_of(store)["number"]
    store.evidence.learn(anna.evidence())
    store.evidence.verify(acceptance_of(anna), "wwap.acceptance", evidence=anna.evidence())
    assert note_of(store)["number"] == before


def test_evidence_is_checked_outside_a_transaction(store, anna):
    with store.transaction():
        with pytest.raises(StoreError, match="before a transaction"):
            store.evidence.learn(anna.evidence())
        with pytest.raises(StoreError, match="before a transaction"):
            store.evidence.take_manifest(anna.manifest())


def test_bad_evidence_changes_nothing(store, anna):
    bruno = Party("bruno")
    forged = {**bruno.delegations[0], "expires_at": at(days=31)}
    refused("SIGNATURE_INVALID", store.evidence.learn,
            identity.Evidence((anna.first, bruno.first), (*anna.delegations, forged)))
    assert store.evidence.state(anna.id) is None
    refused("MALFORMED", store.evidence.learn, {"identity_records": ["x"], "delegations": [], "revocations": []})


def test_the_store_never_goes_back_to_old_keys(store, anna):
    second = anna.replace_keys()
    store.evidence.learn(identity.Evidence((anna.first, second), tuple(anna.delegations)))
    # The sender leaves out the newer record. The old working key has ended with it.
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna), "wwap.acceptance", evidence=anna.evidence())
    with reopened(store) as again:
        assert again.evidence.state(anna.id).sequence == 1
        refused("NOT_AUTHORIZED", again.evidence.verify, acceptance_of(anna), "wwap.acceptance",
                evidence=anna.evidence())
        assert again.evidence.verify(acceptance_of(anna, by="anna-next"), "wwap.acceptance").delegation is None


def test_a_revocation_is_never_forgotten(store, anna):
    store.evidence.learn(anna.evidence())
    store.evidence.learn(identity.Evidence((anna.first,), (), (anna.revoke(*anna.delegations),)))
    with reopened(store) as again:
        refused("NOT_AUTHORIZED", again.evidence.verify, acceptance_of(anna), "wwap.acceptance",
                evidence=anna.evidence())


def test_a_fork_is_kept_and_reported(store, anna):
    one, two = anna.replace_keys(), anna.replace_keys(nonce="nonce-of-a-thief")
    store.evidence.learn(identity.Evidence((anna.first, one)))
    for _ in range(2):
        store.evidence.learn(identity.Evidence((anna.first, two)))
    with reopened(store) as again:
        refused("IDENTITY_FORKED", again.evidence.verify, acceptance_of(anna, by="anna-next"), "wwap.acceptance")
        fault, = again.faults()
        assert (fault.kind, fault.party) == ("identity-fork", anna.id)
        assert {digest(fault.first), digest(fault.second)} == {digest(one), digest(two)}
        assert again.faults(untold=True) == [fault]
        again.mark_told(fault.id)
        assert again.faults(untold=True) == [] and again.faults() == [fault]


@cache
def published(group):
    return json.loads((VECTORS / f"{group}.json").read_text(encoding="utf-8"))


def test_every_published_case_with_an_earlier_state_is_tried():
    """The store has no setting for a retired digest, so tests/standard tries the case that needs one."""
    found = [case for case in published("identities")["cases"] if case.get("confirmed")]
    assert [case["id"] for case in found if not case.get("retired")] == HISTORIES
    assert [case["id"] for case in found if case.get("retired")] == ["retired-digest-and-the-identity-was-confirmed-before"]


def test_an_identity_without_room_is_refused_before_one_that_has_to_wait(store, anna, tmp_path, monkeypatch):
    """Waiting does not help here, so `BUSY` would send the caller round in circles (WIR-021)."""
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    lost = [anna.revoke(anna.delegate(f"many-{number}")) for number in range(2)]
    with lose(store, tmp_path) as again:
        again.evidence.learn(anna.evidence())
        refused("BUSY", again.evidence.verify, acceptance_of(anna), "wwap.acceptance")
        again.evidence.learn(identity.Evidence((), (), tuple(lost)))
        refused("NOT_AUTHORIZED", again.evidence.verify, acceptance_of(anna), "wwap.acceptance")


HISTORIES = [
    "fork", "other-signers-are-no-fork", "older-than-confirmed", "same-as-confirmed", "only-the-new-record",
    "nothing-new", "starts-with-a-confirmed-record",
    "starts-two-above-the-confirmed"]


@pytest.mark.parametrize("name", HISTORIES)
def test_published_key_histories_after_a_restart(store, name):
    group = published("identities")
    case = next(case for case in group["cases"] if case["id"] == name)
    confirmed, received = (tuple(group["records"][item] for item in case[part])
                           for part in ("confirmed", "identity_records"))
    name = digest(confirmed[0])
    store.evidence.learn(identity.Evidence(confirmed))
    with reopened(store) as again:
        if "error" in case["expect"]:
            def use():
                again.evidence.learn(identity.Evidence(received))
                again.evidence.state(name).require_usable()
            refused(case["expect"]["error"], use)
        else:
            again.evidence.learn(identity.Evidence(received))
            state = again.evidence.state(name)
            assert (state.identity, str(state.sequence), sorted(state.key_ids)) == \
                (case["expect"]["identity"], case["expect"]["sequence"], sorted(case["expect"]["key_ids"]))


def lose(store, tmp_path):
    """Bring the store back from a copy that lacks its last change."""
    store.copy_to(tmp_path / "copy.db")
    put(store, "last")
    restore(store, tmp_path / "copy.db")
    return Store.open(store.folder, clock=store.clock, flush_disk=False)


def test_after_a_loss_working_keys_cannot_spend_until_they_are_checked(store, anna, tmp_path, clock):
    store.evidence.learn(anna.evidence())
    with lose(store, tmp_path) as again:
        evidence = again.evidence
        refused("BUSY", evidence.verify, acceptance_of(anna), "wwap.acceptance", evidence=anna.evidence())
        by_identity = acceptance_of(anna, by="anna-first")
        assert evidence.verify(by_identity, "wwap.acceptance").delegation is None
        # Asking for a price does not spend.
        lookup = anna.sign("wwap.lookup", caller=anna.id, audience=raw_digest(b"provider"), nonce="lookup-1",
                           operation_key="operation-1", acceptance_digest=raw_digest(b"a"), issued_at=at())
        assert evidence.verify(lookup, "wwap.lookup").delegation is not None
        # Somebody whom the lost records could have known is not better off.
        bruno = Party("bruno", [limit()])
        refused("BUSY", evidence.verify, acceptance_of(bruno), "wwap.acceptance", evidence=bruno.evidence())
        evidence.confirm(anna.id)
        assert evidence.verify(acceptance_of(anna), "wwap.acceptance").delegation is not None
        again.finish_rebuild(BUYING), again.finish_rebuild(SELLING)
        refused("BUSY", evidence.verify, acceptance_of(bruno), "wwap.acceptance")
        with pytest.raises(StoreError, match="not known"):
            evidence.confirm(raw_digest(b"nobody"))


def test_no_date_in_a_record_shows_that_an_identity_was_never_forgotten(store, tmp_path, clock):
    """The clock here can be wrong when the loss is found. Only the answer to an own question counts (WIR-021)."""
    clock.tick(days=-20)
    with lose(store, tmp_path) as again:
        clock.tick(days=20)
        carla = Party("carla", [limit()])
        refused("BUSY", again.evidence.verify, acceptance_of(carla), "wwap.acceptance",
                evidence=carla.evidence())
        again.evidence.confirm(carla.id, asked_at=clock.now())
        assert again.evidence.verify(acceptance_of(carla), "wwap.acceptance")


def test_an_identity_whose_clock_was_ahead_is_checked_again_after_a_loss(store, tmp_path, clock):
    """Its first record has a later date than the loss, and the revocation that was lost was here before."""
    carla = Party("carla", [limit()])
    clock.tick(days=-10, hours=-1)  # Her clock is one hour ahead
    stolen = carla.delegate("stolen", limits=[limit()], not_before=at(days=-10))
    store.copy_to(tmp_path / "copy.db")
    store.evidence.learn(identity.Evidence((carla.first,), (stolen,),
                                           (carla.revoke(stolen, effective_at=at(days=-10)),)))
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        clock.tick(days=10, hours=1)
        refused("BUSY", again.evidence.verify, acceptance_of(carla, by="stolen"), "wwap.acceptance",
                evidence=identity.Evidence((carla.first,), (stolen,)))


def test_a_question_from_before_the_loss_confirms_nothing(store, anna, clock):
    store.evidence.learn(anna.evidence())
    asked = clock.now()
    clock.tick(5)
    store.declare_loss()
    with pytest.raises(StoreError, match="Ask the identity again"):
        store.evidence.confirm(anna.id, asked_at=asked)
    refused("BUSY", store.evidence.verify, acceptance_of(anna), "wwap.acceptance")
    store.evidence.confirm(anna.id, asked_at=clock.now())
    assert store.evidence.verify(acceptance_of(anna), "wwap.acceptance")


def test_strangers_cannot_fill_the_store(store, monkeypatch, clock):
    monkeypatch.setattr(EvidenceStore, "MAX_IDENTITIES", 3)
    people = [Party(f"person-{number}") for number in range(5)]
    store.evidence.learn(identity.Evidence((people[0].first,), tuple(people[0].delegations),
                                           (people[0].revoke(*people[0].delegations),)))
    for person in people[1:]:
        clock.tick(1)
        store.evidence.learn(person.evidence())
    known = [store.evidence.state(person.id) is not None for person in people]
    assert known == [True, False, False, True, True], "The one with a revocation stays"


@pytest.mark.parametrize("fresh", [False, True])
def test_a_full_store_keeps_the_parties_of_the_message(store, anna, monkeypatch, fresh):
    """It makes room for one party of the message, and the other one is the signer (WIR-024)."""
    store.evidence.learn(anna.evidence())
    monkeypatch.setattr(EvidenceStore, "MAX_IDENTITIES", 1)
    bruno, carla = Party("bruno"), Party("carla")
    delegations = [*anna.delegations, *bruno.delegations] + ([anna.delegate("fresh")] if fresh else [])
    for evidence in (identity.Evidence((anna.first, bruno.first), tuple(delegations)), bruno.evidence()):
        assert store.evidence.verify(acceptance_of(anna), "wwap.acceptance", evidence=evidence)
        assert store.evidence.state(anna.id) and store.evidence.state(bruno.id)
    store.evidence.learn(carla.evidence())
    assert store.evidence.state(carla.id) and len(store.rows("SELECT * FROM identities")) <= 2


def test_a_full_store_does_not_grow_without_end(store, anna, monkeypatch):
    """Each stranger comes with a known party, and with a revocation, so that nobody can go."""
    monkeypatch.setattr(EvidenceStore, "MAX_IDENTITIES", 1)
    monkeypatch.setattr(identity, "MAX_EVIDENCE", 4)
    store.evidence.learn(anna.evidence())

    def stranger(number):
        party = Party(f"stranger-{number}")
        return identity.Evidence((anna.first, party.first), (), (party.revoke(*party.delegations),))
    for number in range(4):
        store.evidence.learn(stranger(number))
    refused("BUSY", store.evidence.learn, stranger(4))
    assert store.evidence.state(anna.id)


def test_strangers_do_not_push_out_the_owner_of_the_wallet(store, anna, monkeypatch):
    monkeypatch.setattr(EvidenceStore, "MAX_IDENTITIES", 1)
    store.evidence.learn(anna.evidence())
    with store.transaction() as tx:
        tx.execute("INSERT INTO limits VALUES (?, 'test:credit', 2, '', '1', '1', '1', 0)", (anna.id,))
    refused("BUSY", store.evidence.learn, Party("bruno").evidence())
    assert store.evidence.state(anna.id)


def test_delegations_are_bounded_and_old_ones_go(store, anna, monkeypatch, clock):
    monkeypatch.setattr(EvidenceStore, "MAX_DELEGATIONS", 3)
    short = anna.delegate("short", expires_at=at(60))
    revoked = anna.delegate("revoked", expires_at=at(60))
    store.evidence.learn(identity.Evidence((anna.first,), (short, revoked), (anna.revoke(revoked),)))
    clock.tick(days=2)
    store.evidence.learn(identity.Evidence((anna.first,), (anna.delegate("later"),)))
    held = [item["delegation_id"] for item in store.evidence.known([anna.id]).delegations]
    assert held == ["delegation-revoked", "delegation-later"]
    for number in range(5):
        store.evidence.learn(identity.Evidence((anna.first,), (anna.delegate(f"many-{number}"),)))
    held = [item["delegation_id"] for item in store.evidence.known([anna.id]).delegations]
    assert held == ["delegation-many-2", "delegation-many-3", "delegation-many-4"]


def second_keys(party, *kept):
    """The next identity record. It keeps the delegations with these digests (WIR-023)."""
    more = {"extensions": {"keep-delegations/1": sorted(kept)}, "critical_extensions": ["keep-delegations/1"]}
    return party.replace_keys(**(more if kept else {}))


def by_second_keys(record):
    """The same delegation or revocation under the second key set of anna."""
    return sign({**record, "identity_sequence": "1"}, "anna-next")


def test_without_room_for_a_revocation_no_working_key_counts(store, anna, monkeypatch):
    """The store cannot say any more which of them is revoked (WIR-021). A change of the keys ends that."""
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 2)
    several = [anna.revoke(anna.delegate(f"many-{number}")) for number in range(4)]
    store.evidence.learn(identity.Evidence((anna.first,), tuple(anna.delegations), tuple(several[:2])))
    assert store.evidence.verify(acceptance_of(anna), "wwap.acceptance")
    lookup = anna.sign("wwap.lookup", caller=anna.id, audience=raw_digest(b"provider"), nonce="lookup-1",
                       operation_key="operation-1", acceptance_digest=raw_digest(b"a"), issued_at=at())
    for revocation in several[2:]:
        store.evidence.learn(identity.Evidence((), (), (revocation,)))
        with reopened(store) as again, Store.look(store.folder, clock=store.clock) as reader:
            for evidence in (again.evidence, reader.evidence):
                for evidence_sent in (None, anna.evidence()):
                    refused("NOT_AUTHORIZED", evidence.verify, acceptance_of(anna), "wwap.acceptance",
                            evidence=evidence_sent)
                refused("NOT_CURRENT", evidence.verify, lookup, "wwap.lookup")
                assert evidence.verify(acceptance_of(anna, by="anna-first"), "wwap.acceptance").delegation is None
                assert evidence.known([anna.id]).revocations == tuple(several[:2]), "What is here stays"
            refused("NOT_CURRENT", again.evidence.take_manifest, anna.manifest())
        store = Store.open(store.folder, clock=store.clock, flush_disk=False)
    store.evidence.learn(identity.Evidence((anna.first, second_keys(anna)),
                                           (by_second_keys(anna.delegate("new", limits=[limit()])),)))
    assert store.evidence.verify(acceptance_of(anna, by="new"), "wwap.acceptance")
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna), "wwap.acceptance")
    store.close()


def test_a_newer_delegation_does_not_inherit_an_earlier_lack_of_room(store, anna, monkeypatch):
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    gone = [anna.revoke(anna.delegate(name)) for name in ("one", "two")]
    store.evidence.learn(identity.Evidence((anna.first,), tuple(anna.delegations), tuple(gone)))
    kept = anna.delegations[0]
    new = by_second_keys(anna.delegate("new", limits=[limit()]))
    store.evidence.learn(identity.Evidence((second_keys(anna, digest(kept)),), (new,)))
    with reopened(store) as again:
        refused("NOT_AUTHORIZED", again.evidence.verify, acceptance_of(anna), "wwap.acceptance")
        verdict = again.evidence.verdict(acceptance_of(anna, by="new"), "wwap.acceptance", max_age=timedelta(days=1))
        assert verdict.result == "current"


def test_repeat_revocations_leave_room_for_another_key(store, anna, monkeypatch):
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 2)
    one, two = anna.delegate("one"), anna.delegate("two")
    first = anna.revoke(one)
    duplicate = anna.revoke(one, effective_at=at(hours=-2))
    last = anna.revoke(two)
    store.evidence.learn(identity.Evidence((anna.first,), (*anna.delegations, one, two), (first, duplicate, last)))
    with reopened(store) as again:
        assert again.evidence.known([anna.id]).revocations == (first, last)
        assert again.evidence.verify(acceptance_of(anna), "wwap.acceptance")


def test_a_future_stop_cannot_replace_an_effective_one(store, anna, monkeypatch):
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    later, now = anna.revoke(*anna.delegations, effective_at=at(120)), anna.revoke(*anna.delegations)
    store.evidence.learn(identity.Evidence((anna.first,), tuple(anna.delegations), (later, now)))
    with reopened(store) as again:
        assert again.evidence.known([anna.id]).revocations == (now,)
        refused("NOT_AUTHORIZED", again.evidence.verify, acceptance_of(anna), "wwap.acceptance")


def test_a_revocation_goes_when_all_its_keys_are_over(store, anna, clock, monkeypatch):
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    over = anna.delegate("over", expires_at=at(60))
    store.evidence.learn(identity.Evidence((anna.first,), (*anna.delegations, over), (anna.revoke(over),)))
    clock.tick(days=2)
    latest = anna.revoke(*anna.delegations)
    store.evidence.learn(identity.Evidence((), (), (latest,)))
    assert store.evidence.known([anna.id]).revocations == (latest,)
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna), "wwap.acceptance")
    assert store.evidence.verify(acceptance_of(anna, by="other"), "wwap.acceptance", evidence=identity.Evidence(
        (), (anna.delegate("other", limits=[limit()]),))), "There is room, so another key counts"


def test_strangers_do_not_push_out_an_identity_without_room(store, anna, clock, monkeypatch):
    """No revocation of it is left here, and one that was dropped still counts."""
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    over, later = anna.delegate("over", expires_at=at(60)), anna.delegate("later", expires_at=at(60))
    stolen = anna.delegate("stolen", limits=[limit()])
    for revoked in (over, stolen):
        store.evidence.learn(identity.Evidence((anna.first,), (over, later), (anna.revoke(revoked),)))
    clock.tick(days=2)
    store.evidence.learn(identity.Evidence((), (), (anna.revoke(later),)))
    assert store.evidence.known([anna.id]).revocations == ()
    monkeypatch.setattr(EvidenceStore, "MAX_IDENTITIES", 1)
    refused("BUSY", store.evidence.learn, Party("bruno").evidence())
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna, by="stolen"), "wwap.acceptance",
            evidence=identity.Evidence((anna.first,), (stolen,)))


@pytest.mark.parametrize("missing", ["one is not here", "one is not over"])
def test_a_revocation_stays_while_one_of_its_keys_can_count(store, anna, clock, monkeypatch, missing):
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    over, other = anna.delegate("over", expires_at=at(60)), anna.delegate("other", limits=[limit()])
    sent = (over,) if missing == "one is not here" else (over, other)
    first = anna.revoke(over, other)
    store.evidence.learn(identity.Evidence((anna.first,), (*anna.delegations, *sent), (first,)))
    clock.tick(days=2)
    store.evidence.learn(identity.Evidence((), (), (anna.revoke(anna.delegate("third")),)))
    assert store.evidence.known([anna.id]).revocations == (first,)
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna, by="other"), "wwap.acceptance",
            evidence=identity.Evidence((), (other,)))
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna), "wwap.acceptance")


def test_a_change_of_keys_makes_room_for_revocations(store, anna, monkeypatch):
    """What the newer record has ended needs no revocation. What it keeps needs one (WIR-023)."""
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 1)
    stolen, kept = anna.delegate("stolen", limits=[limit()]), anna.delegate("kept", limits=[limit()])
    new, later = (by_second_keys(anna.delegate(name, limits=[limit()])) for name in ("new", "later"))
    store.evidence.learn(identity.Evidence((anna.first,), (stolen, kept), (anna.revoke(stolen),)))
    store.evidence.learn(identity.Evidence((second_keys(anna, digest(kept)),), (new, later)))
    ends_new = by_second_keys(anna.revoke(new))
    store.evidence.learn(identity.Evidence((), (), (ends_new,)))
    assert store.evidence.known([anna.id]).revocations == (ends_new,)
    for name, code in (("stolen", "NOT_AUTHORIZED"), ("new", "NOT_AUTHORIZED"), ("kept", None), ("later", None)):
        if code:
            refused(code, store.evidence.verify, acceptance_of(anna, by=name), "wwap.acceptance")
        else:
            assert store.evidence.verify(acceptance_of(anna, by=name), "wwap.acceptance")


@pytest.mark.parametrize("here", [False, True])
def test_replaced_keys_cannot_stop_later_ones_by_filling_the_store(store, anna, monkeypatch, here):
    """The holder of the first keys sends revocations without end. The second keys keep one delegation (WIR-023)."""
    monkeypatch.setattr(EvidenceStore, "MAX_REVOCATIONS", 2)
    kept = anna.delegate("kept", limits=[limit()])
    new, gone = (by_second_keys(anna.delegate(name, limits=[limit()])) for name in ("new", "gone"))
    store.evidence.learn(identity.Evidence((anna.first, second_keys(anna, digest(kept))),
                                           (kept, new, gone) if here else (new, gone)))
    for number in range(5):
        store.evidence.learn(identity.Evidence((), (), (anna.revoke(kept, effective_at=at(-number)),)))
    store.evidence.learn(identity.Evidence((), (), (by_second_keys(anna.revoke(gone)),)))
    assert store.evidence.verify(acceptance_of(anna, by="new"), "wwap.acceptance")
    refused("NOT_AUTHORIZED", store.evidence.verify, acceptance_of(anna, by="gone"), "wwap.acceptance")
    with pytest.raises(Refused, match="NOT_AUTHORIZED|NOT_CURRENT"):
        store.evidence.verify(acceptance_of(anna, by="kept"), "wwap.acceptance",
                              evidence=identity.Evidence((), (kept,)))


def test_a_newer_manifest_replaces_an_older_one(store, anna):
    first, second = anna.manifest(1), anna.manifest(2)
    assert store.evidence.take_manifest(first, expected=anna.id) == first
    store.evidence.take_manifest(second)
    refused("NOT_CURRENT", store.evidence.take_manifest, first)
    refused("BINDING_MISMATCH", store.evidence.take_manifest, second, expected=raw_digest(b"another"))
    with reopened(store) as again:
        assert again.evidence.manifest(anna.id) == second and not again.evidence.contradicted(anna.id)


def test_two_manifests_with_one_revision_stop_purchases(store, anna):
    store.evidence.take_manifest(anna.manifest(1))
    with pytest.raises(Contradiction):
        store.evidence.take_manifest(anna.manifest(1, expires_at=at(days=2)))
    assert store.evidence.contradicted(anna.id)
    assert [fault.kind for fault in store.faults()] == ["two-manifests"]
    store.evidence.take_manifest(anna.manifest(1))
    assert store.evidence.contradicted(anna.id), "The first one again proves nothing"
    store.evidence.take_manifest(anna.manifest(2))
    assert not store.evidence.contradicted(anna.id)


def test_a_revocation_counts_also_when_its_manifest_is_refused(store, anna):
    revocation = anna.revoke(*anna.delegations)
    refused("NOT_AUTHORIZED", store.evidence.take_manifest, anna.manifest(1, revocations=[revocation]))
    assert store.evidence.known([anna.id]).revocations == (revocation,)


def test_a_stored_record_is_current_or_as_of_a_time(store, anna, clock):
    record = acceptance_of(anna)
    found = store.evidence.verify(record, "wwap.acceptance", evidence=anna.evidence())
    verdict = store.evidence.verdict(record, "wwap.acceptance", max_age=timedelta(hours=1))
    assert verdict.result == "current"
    clock.tick(hours=2)
    verdict = store.evidence.verdict(record, "wwap.acceptance", max_age=timedelta(hours=1))
    assert (verdict.result, verdict.as_of) == ("as-of", START)
    store.evidence.learn(identity.Evidence((anna.first, anna.replace_keys())))
    verdict = store.evidence.verdict(record, "wwap.acceptance", max_age=timedelta(hours=1))
    assert (verdict.result, verdict.refusal.code) == ("refused", "NOT_AUTHORIZED")
    store.evidence.remember(found)
    verdict = store.evidence.verdict(record, "wwap.acceptance", max_age=timedelta(hours=1))
    assert (verdict.result, verdict.as_of) == ("as-of", START), "It was good when it was first checked"


def test_only_an_own_question_makes_the_information_recent(store, anna, clock):
    """The holder of a stolen key can send an old revocation of another key, and leaves out the one of this key."""
    record, old = acceptance_of(anna, by="anna-first"), anna.delegate("old")

    def verdict():
        found = store.evidence.verdict(record, "wwap.acceptance", max_age=timedelta(hours=1))
        return found.result, found.as_of
    store.evidence.verify(record, "wwap.acceptance", evidence=anna.evidence())
    clock.tick(days=9)
    store.evidence.learn(identity.Evidence((), (old,), (anna.revoke(old),)))
    store.evidence.take_manifest(anna.manifest(expires_at=at(days=10)))
    assert verdict() == ("as-of", START)
    asked = clock.now()
    clock.tick(60)
    store.evidence.confirm(anna.id, asked_at=asked)
    assert verdict() == ("current", asked)
    store.evidence.confirm(anna.id, asked_at=START)
    assert verdict() == ("current", asked), "The answer to an older question arrived late"
    clock.tick(days=1)
    record = acceptance_of(anna, by="anna-next")
    store.evidence.learn(identity.Evidence((anna.first, anna.replace_keys())))
    assert verdict() == ("as-of", asked)


# Small things

def test_files_are_kept_by_their_digest(store):
    name = store.keep_file(b"an answer")
    assert name == raw_digest(b"an answer") and store.keep_file(b"an answer") == name
    assert store.file(name) == b"an answer" and store.file(raw_digest(b"x")) is None


def test_a_copy_is_complete_and_private(store, tmp_path):
    put(store, "a", 5)
    store.copy_to(tmp_path / "copy.db")
    assert (tmp_path / "copy.db").stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        store.copy_to(tmp_path / "copy.db")
    with store.transaction():
        with pytest.raises(StoreError, match="transaction"):
            store.copy_to(tmp_path / "other.db")
    assert not (tmp_path / "other.db").exists()
    copy = sqlite3.connect(tmp_path / "copy.db")
    assert copy.execute("SELECT value FROM settings").fetchall() == [("5",)]
    assert copy.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    copy.close()


# Crashes. A child process is killed at each step in turn.

# The clock of a party that decides for others (WIR-057)

DATES = ("CREATE TABLE holds_dates (name TEXT PRIMARY KEY, until TEXT NOT NULL, stated INTEGER NOT NULL) STRICT",)


def moves(tx, pause):
    """What a part that stores dates does after a pause."""
    for name, until in tx.execute("SELECT name, until FROM holds_dates").fetchall():
        date = format_time(pause.move(parse_time(until)))
        tx.execute("UPDATE holds_dates SET until = ?, stated = ? WHERE name = ?", (date, date == until, name))


def dated(store, **dates):
    """A part with these dates, and the clock that it decides by."""
    store.component("holds", [DATES])
    with store.transaction() as tx:
        for name, seconds in dates.items():
            tx.execute("INSERT INTO holds_dates VALUES (?, ?, 1)", (name, at(seconds)))
    keeper = KeeperClock(store)
    keeper.part("holds", moves)
    return keeper


def dates_of(store):
    return {row["name"]: row["until"] for row in store.rows("SELECT * FROM holds_dates")}


@pytest.mark.parametrize("silence, moved", [(60, 0), (300, 0), (301, 3901), (7200, 10800)])
def test_a_pause_moves_the_dates_that_had_not_passed(store, clock, silence, moved):
    keeper = dated(store, passed=-1, now=0, soon=1, later=5000)
    clock.tick(silence)
    pause = keeper.note()
    assert dates_of(store) == {"passed": at(-1), "now": at(0 + moved), "soon": at(1 + moved), "later": at(5000 + moved)}
    assert pause == (Pause(1, parse_time(at()), parse_time(at(silence))) if moved else None)
    assert keeper.pauses_after(parse_time(at(silence - 1))) == ([pause] if moved else [])
    assert keeper.pauses_after(parse_time(at(silence))) == []


def test_the_clock_stands_still_while_nobody_can_reach_this_party(store, clock):
    """A date is not over because this party looks at it before its first note after the silence."""
    keeper = dated(store, date=100)
    clock.tick(29)
    assert not keeper.test_due
    clock.tick(1)
    assert keeper.test_due and keeper.now() == parse_time(at())
    clock.tick(270)
    assert keeper.note() is None and keeper.now() == parse_time(at(300)) and not keeper.test_due
    clock.tick(900)
    assert keeper.now() == parse_time(at(300)) < parse_time(at(1200))
    keeper.note()
    assert keeper.now() == parse_time(at(1200)) and dates_of(store) == {"date": at(100)}


def test_short_silences_do_not_add_up_and_pauses_do(store, clock):
    keeper = dated(store, date=5000)
    for _ in range(5):
        clock.tick(299)
        assert keeper.note() is None
    assert dates_of(store) == {"date": at(5000)}
    for silence in (400, 1000):
        clock.tick(silence)
        keeper.note()
    assert dates_of(store) == {"date": at(5000 + 400 + 3600 + 1000 + 3600)}


def test_a_note_costs_one_change_a_second_at_most(store, clock):
    keeper = KeeperClock(store)
    before = note_of(store)["number"]
    clock.tick(0.9)
    assert keeper.note() is None and note_of(store)["number"] == before
    clock.tick(0.1)
    keeper.note()
    assert note_of(store)["number"] == before + 1


def test_the_dates_move_with_the_note_or_not_at_all(store, clock):
    keeper = dated(store, date=5000)

    def fails(tx, pause):
        raise RuntimeError("no")
    keeper.part("other", fails)
    clock.tick(400)
    with pytest.raises(RuntimeError):
        keeper.note()
    assert keeper.now() == parse_time(at()) and dates_of(store) == {"date": at(5000)}
    assert keeper.pauses_after(parse_time(at())) == []


def test_every_clock_of_a_store_is_the_same_clock(store, clock):
    """The part registers with one object, and the server makes its notes with another."""
    dated(store, date=5000)
    clock.tick(400)
    server = KeeperClock(store)
    assert server.now() == parse_time(at()) and server.note() is not None
    assert dates_of(store) == {"date": at(5000 + 4000)}


def test_a_part_that_starts_later_moves_its_dates_first(store, clock):
    dated(store, date=5000)
    with reopened(store) as again:
        keeper = KeeperClock(again)
        for silence in (400, 500):
            clock.tick(silence)
            keeper.note()
        assert dates_of(again) == {"date": at(5000)}
        for _ in range(2):
            keeper.part("holds", moves)
            assert dates_of(again) == {"date": at(5000 + 4000 + 4100)}, "Each pause moves a date once"
        keeper.part("fresh", lambda tx, pause: pytest.fail("A new part has no dates from before"))
        with pytest.raises(ValueError):
            keeper.part("No good name", moves)


def test_there_is_no_note_while_records_are_missing(store, clock):
    """The party answers BUSY then (WIR-053), so the whole time is one pause."""
    keeper = dated(store, date=5000)
    store.declare_loss()
    for _ in range(20):
        clock.tick(60)
        assert keeper.note() is None and keeper.now() == parse_time(at())
    store.finish_rebuild(SELLING)
    assert keeper.note() == Pause(1, parse_time(at()), parse_time(at(1200)))
    assert dates_of(store) == {"date": at(5000 + 1200 + 3600)}


def test_an_older_copy_brings_back_its_older_note(store, clock, tmp_path):
    keeper = dated(store, date=5000)
    store.copy_to(tmp_path / "copy.db")
    for _ in range(10):
        clock.tick(60)
        keeper.note()
    restore(store, tmp_path / "copy.db")
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        keeper = KeeperClock(again)
        keeper.part("holds", moves)
        again.finish_rebuild(SELLING)
        keeper.note()
        assert dates_of(again) == {"date": at(5000 + 600 + 3600)}


def test_a_later_note_that_is_known_makes_the_pause_shorter(store, clock, tmp_path):
    """The copy is ten days old, and a partner brought back a record from the last hour."""
    keeper = dated(store, passed=1000, date=10**6)
    store.copy_to(tmp_path / "copy.db")
    clock.tick(days=10)
    keeper.note()
    restore(store, tmp_path / "copy.db")
    clock.tick(3600)
    with Store.open(store.folder, clock=clock, flush_disk=False) as again:
        for known in (parse_time(at(days=10)), parse_time(at(days=9)), None):
            keeper = KeeperClock(again, last_note=known)
            assert keeper.now() == parse_time(at(days=10)), "The latest one counts"
        keeper.part("holds", moves)
        again.finish_rebuild(SELLING)
        KeeperClock(again, last_note=clock.now())
        assert keeper.now() == parse_time(at(days=10)), "Now only a note moves it"
        assert keeper.note() == Pause(1, parse_time(at(days=10)), clock.now())
        assert dates_of(again) == {"passed": at(1000), "date": at(10**6 + 3600 + 3600)}


def test_a_new_store_after_a_loss_needs_the_last_note(tmp_path, clock):
    clock.tick(9000)
    with Store.create(tmp_path / "new", clock=clock, after_loss=True, flush_disk=False) as new:
        with pytest.raises(StoreError, match="last_note"):
            KeeperClock(new)
        keeper = KeeperClock(new, last_note=parse_time(at(1000)))
        new.finish_rebuild(SELLING)
        assert KeeperClock(new).now() == parse_time(at(1000))
        assert keeper.note() == Pause(1, parse_time(at(1000)), parse_time(at(9000)))


def test_a_clock_that_goes_back_decides_nothing(store, clock):
    keeper = KeeperClock(store)
    clock.tick(-300)
    assert keeper.note() is None and keeper.now() == parse_time(at())
    clock.tick(-1)
    with pytest.raises(StoreError, match="Set the clock"):
        keeper.note()


@needs_fork
def test_a_crash_during_a_note_moves_each_date_once(tmp_path, clock):
    prepared = tmp_path / "prepared"
    with Store.create(prepared, clock=clock, flush_disk=False) as store:
        dated(store, date=5000)
    clock.tick(400)

    def run(place, dying):
        with dying_store(dying).open(place, clock=clock, note=DyingNote(place / NOTE, dying), flush_disk=False) as s:
            keeper = KeeperClock(s)
            keeper.part("holds", moves)
            keeper.note()

    def check(place):
        with Store.open(place, clock=clock, flush_disk=False) as store:
            keeper = KeeperClock(store)
            keeper.part("holds", moves)
            keeper.note()
            assert dates_of(store) == {"date": at(9000)} and store.restart == Restart()
    assert crash_everywhere(prepared, tmp_path, run, check) >= 2


@needs_fork
def test_a_crash_while_the_store_is_made_leaves_it_new_or_ready(tmp_path, clock):
    def run(place, dying):
        kind = dying_store(dying)
        kind.create(place / "agent", clock=clock, note=DyingNote(place / "note", dying), flush_disk=False).close()

    def check(place):
        note = FileNote(place / "note")
        try:
            store = Store.open(place / "agent", clock=clock, note=note, flush_disk=False)
        except StoreMissing:
            store = Store.create(place / "agent", clock=clock, note=note, flush_disk=False)
        with store:
            assert store.restart == Restart() and store.problems() == []
            put(store, "a")
    assert crash_everywhere(None, tmp_path, run, check) == 3


@needs_fork
def test_a_crash_after_a_loss_never_hides_the_loss(tmp_path, clock):
    prepared = tmp_path / "prepared"
    with Store.create(prepared, clock=clock, flush_disk=False) as store:
        store.copy_to(tmp_path / "copy.db")
        put(store, "last")
        restore(store, tmp_path / "copy.db")

    def run(place, dying):
        with dying_store(dying).open(place, clock=clock, note=DyingNote(place / NOTE, dying), flush_disk=False) as s:
            put(s, "a")
            s.finish_rebuild(SELLING)

    def check(place):
        with Store.open(place, clock=clock, flush_disk=False) as store:
            assert store.restart.pending(BUYING) and store.restart.why == "older"
            assert store.losses == 1
    assert crash_everywhere(prepared, tmp_path, run, check) == 6


@needs_fork
def test_a_crash_between_two_steps_never_lets_a_message_leave_early(tmp_path, clock):
    prepared = tmp_path / "prepared"
    Store.create(prepared, clock=clock, flush_disk=False).close()

    def run(place, dying):
        log = DyingLog(place / "owner.log", dying)
        with dying_store(dying).open(place, clock=clock, note=DyingNote(place / NOTE, dying), owner_log=log,
                                     flush_disk=False) as store:
            with store.transaction():
                number = store.outbox.add("a", "b", "accept", {"n": "1"}, log_entry=ENTRY)

            def deliver(message):
                dying.step()
                (place / "sent").write_text(json.dumps(message.body))
                dying.step()
            store.outbox.send(number, deliver)
            store.outbox.finish(number)

    def check(place):
        sent = (place / "sent").exists()
        log = FileOwnerLog(place / "owner.log").entries()
        with Store.open(place, clock=clock, flush_disk=False) as store:
            assert store.restart == Restart() and store.problems() == []
            messages = store.rows("SELECT * FROM outbox")
            if sent:
                assert log == [ENTRY] and messages[0]["attempts"] == 1
                assert messages[0]["finished_at"] or store.outbox.waiting()[0].body == {"n": "1"}
            else:
                # Not sent, so it either waits or was never decided.
                assert all(message.body == {"n": "1"} for message in store.outbox.waiting())
                assert len(store.outbox.waiting()) == len(messages)
    assert crash_everywhere(prepared, tmp_path, run, check) == 13
