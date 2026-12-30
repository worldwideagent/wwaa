"""Keys on disk, working keys, changes of keys, and the signers in this process and in another one."""
import copy
import io
import json
import os
import pickle
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import shake_256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from wwaa import keys as keys_module
from wwaa import signing
from wwaa.keys import (EXPORTED, NEXT, RECORDS, KeyFile, KeyFolder, KeyLimit, KeyMissing, KeyPlan, KeysInUse,
                       WrongPassphrase, save_key)
from wwaa.signing import (KeysError, Promise, RemoteSigner, SignerUnreachable, SigningServer, SpendingCount,
                          SystemClock, WorkingKeySigner, promises, standing)
from wwaa.standard import data, encoding, exchange, identity, records, suites, trade
from wwaa.standard.encoding import canonical, digest, format_time, parse_time, raw_digest
from wwaa.standard.errors import Contradiction, Refused
from wwaa.standard.identity import Evidence
from wwaa.store import NOTE, StoreError
from wwaa.wallet import Money

START = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)
PHRASE, OTHER = "correct horse battery", "another long phrase"
QUICK = "slh-dsa-shake-128f"
BUY, SELL = ("ask", "spend"), ("offer", "record-payment", "serve")
REPOSITORY = Path(__file__).resolve().parents[1]
EXAMPLES = {case["id"]: case["record"] for case in json.loads(
    (REPOSITORY / "tests/vectors/trade/forms.json").read_text())["cases"]}

needs_unix = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="This system has no local sockets")


class FakeClock:
    def __init__(self, time=START):
        self.time = time

    def now(self):
        return self.time

    def tick(self, seconds=0, **parts):
        self.time += timedelta(seconds=seconds, **parts)


# Signatures and passphrases. A real signature takes a part of a second in pure Python, and
# `standard` has its own tests. Here hashes stand in the place of signatures and of scrypt. The
# tests of one key file use the real scrypt, and those with `real` in their name use both.

def _mark(suite, public, message):
    return shake_256(b"only for tests" + public + message).digest(suites.SUITES[suite].signature_bytes)


def _pair(suite):
    sizes = suites.SUITES[suite]
    public = os.urandom(sizes.public_bytes)
    return suites.KeyPair(suite, public, os.urandom(sizes.secret_bytes - len(public)) + public)


class QuickScrypt:
    def __init__(self, salt, length, **cost):
        self._salt, self._length = canonical({"salt": encoding.b64(salt), **cost}), length

    def derive(self, phrase):
        return shake_256(self._salt + phrase).digest(self._length)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(keys_module, "Scrypt", QuickScrypt)
    monkeypatch.setattr(suites, "generate", _pair)
    monkeypatch.setattr(suites, "can_sign", suites.supports)
    monkeypatch.setattr(suites, "sign", lambda suite, secret, message: _mark(
        suite, secret[-suites.SUITES[suite].public_bytes:], message))
    monkeypatch.setattr(suites, "verify", lambda suite, public, message, signature: signature == _mark(
        suite, public, message))
    monkeypatch.setattr(keys_module, "_flush", lambda handle: None)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def folder(tmp_path):
    return tmp_path / "keys"


_MADE = {}


def made(folder, clock, name="keys", finish=lambda keys: None):
    """A new identity. Each name is made once, and every test gets its own copy of the files."""
    if name not in _MADE:
        finish(KeyFolder.create(folder, PHRASE, clock=clock, cost=10))
        _MADE[name] = [(path.relative_to(folder), raw) for path, raw in content(folder).items()]
    else:
        (folder / NEXT).mkdir(mode=0o700, parents=True)
        folder.chmod(0o700)
        for place, raw in _MADE[name]:
            with os.fdopen(os.open(folder / place, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as file:
                file.write(raw)
    return KeyFolder.open(folder, clock=clock, cost=10)


@pytest.fixture
def keys(folder, clock):
    return made(folder, clock)


def credit(amount):
    return Money.units(amount, "test:credit")


def limit(per_operation=1000, total=5000, keeper=None, asset="test:credit"):
    return KeyLimit(Money.units(per_operation, asset), Money.units(total, asset), keeper)


def party(tmp_path, clock, name, purposes=SELL, limits=()):
    folder = made(tmp_path / name, clock, name)
    folder.add_working_key(PHRASE, purposes, limits=limits)
    return folder


@pytest.fixture
def desk(tmp_path, clock):
    return party(tmp_path, clock, "desk")


@pytest.fixture
def bank(tmp_path, clock):
    return party(tmp_path, clock, "bank")


def at(clock, seconds=0):
    return format_time(clock.now() + timedelta(seconds=seconds))


def lookup(keys, **members):
    return records.build("wwap.lookup", **{
        "caller": keys.identity, "audience": raw_digest(b"desk"), "operation_key": "operation-1",
        "acceptance_digest": raw_digest(b"acceptance"), "nonce": "nonce-1", "issued_at": at(keys.clock), **members})


def receive(record, signer, clock):
    """What a stranger does with a record that arrives."""
    known = identity.gather(Evidence.from_body(encoding.parse(canonical(signer.evidence().body()), max_depth=68)))
    return identity.check_statement(record, record["type"], known, clock.now())


def refused(code, run, *arguments, **options):
    with pytest.raises(Refused) as caught:
        run(*arguments, **options)
    assert caught.value.code == code, str(caught.value)
    return caught.value


def files(folder):
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*.key"))


def content(folder):
    return {path: path.read_bytes() for path in folder.rglob("*") if path.is_file()}


# One key file

_SAVED = {}


@pytest.fixture
def saved(tmp_path, monkeypatch):
    monkeypatch.setattr(keys_module, "Scrypt", Scrypt)
    path, pair = tmp_path / "one.key", _SAVED.setdefault("pair", _pair(QUICK))
    if "raw" not in _SAVED:
        save_key(path, pair, PHRASE, cost=10)
        _SAVED["raw"] = path.read_bytes()
    path.write_bytes(_SAVED["raw"])
    path.chmod(0o600)
    return path, pair


def test_a_key_file_keeps_the_key_secret(saved):
    path, pair = saved
    path.unlink()
    save_key(path, pair, PHRASE, cost=10)
    file, raw = KeyFile.read(path), path.read_bytes()
    assert file.unlock(PHRASE) == pair
    assert file.key == identity.key_object(pair) and file.key_id in repr(file)
    assert path.stat().st_mode & 0o777 == 0o600
    private = pair.secret[:32]
    for form in (private, private.hex().encode(), encoding.b64(private).encode()[:40]):
        assert form not in raw
    assert repr(pair.secret) not in repr(file.unlock(PHRASE)) and PHRASE not in repr(file)


def test_a_key_file_opens_without_this_package(saved):
    path, pair = saved
    file = json.loads(path.read_text())
    secret, kdf = encoding.unb64(file.pop("secret")), file["kdf"]
    assert (file["cipher"], kdf["name"], kdf["cost"]) == ("aes-256-gcm", "scrypt", 10)
    key = Scrypt(salt=encoding.unb64(kdf["salt"], 16), length=32, n=1024, r=8, p=1).derive(PHRASE.encode())
    assert AESGCM(key).decrypt(encoding.unb64(file["nonce"], 12), secret, canonical(file)) == pair.secret


def test_two_files_of_one_key_have_nothing_secret_in_common(saved, tmp_path):
    path, pair = saved
    save_key(tmp_path / "two.key", pair, PHRASE, cost=10)
    one, two = (json.loads(item.read_text()) for item in (path, tmp_path / "two.key"))
    assert one["nonce"] != two["nonce"] and one["kdf"]["salt"] != two["kdf"]["salt"]
    assert one["secret"] != two["secret"]


def test_the_usual_cost_is_high():
    assert keys_module.COST == 17


@pytest.mark.parametrize("cost", [9, 21, 1000])
def test_a_cost_outside_its_range_is_refused(saved, tmp_path, cost):
    path, pair = saved
    with pytest.raises(ValueError, match="cost"):
        save_key(tmp_path / "two.key", pair, PHRASE, cost=cost)
    changed = json.loads(path.read_text())
    changed["kdf"]["cost"] = cost
    path.write_bytes(canonical(changed))
    with pytest.raises(KeysError, match="not a key file"):
        KeyFile.read(path)


def test_a_wrong_passphrase_says_nothing_about_the_key(saved):
    path, pair = saved
    with pytest.raises(WrongPassphrase) as caught:
        KeyFile.read(path).unlock(OTHER)
    assert OTHER not in str(caught.value) and caught.value.__cause__ is None and caught.value.what_to_do


@pytest.mark.parametrize("change", [
    lambda file: file["key"].update(identity.key_object(_pair(QUICK))),
    lambda file: file["kdf"].update(cost=11),
    lambda file: file.update(key_set={"type": "wwap.key-set", "version": 1, "threshold": 1, "keys": [file["key"]]}),
    lambda file: file.update(secret=file["secret"][:-4] + "AAAA"),
    lambda file: file.update(nonce=encoding.b64(bytes(12)))])
def test_a_changed_file_does_not_open(saved, change):
    path, _ = saved
    changed = json.loads(path.read_text())
    change(changed)
    path.write_bytes(canonical(changed))
    with pytest.raises(WrongPassphrase):
        KeyFile.read(path).unlock(PHRASE)


@pytest.mark.parametrize("raw", [
    b"", b"{}", b"\xff", b"[1]", b'{"format":"wwaa-key/1"}',
    b'{"cipher":1,"format":1,"kdf":1,"key":1,"key_set":1,"nonce":1,"secret":1}'])
def test_another_file_is_not_a_key(tmp_path, raw):
    (tmp_path / "one.key").write_bytes(raw)
    (tmp_path / "one.key").chmod(0o600)
    with pytest.raises(KeysError, match="not a key file"):
        KeyFile.read(tmp_path / "one.key")


@pytest.mark.parametrize("change", [
    {"format": "wwaa-key/2"}, {"cipher": "none"}, {"key": {}}, {"key_set": {"type": "wwap.key-set"}}, {"more": 1},
    {"kdf": 7}, {"kdf": {"name": "scrypt", "cost": 10}}, {"kdf": {"name": "md5", "cost": 10, "salt": "A" * 22}},
    {"kdf": {"name": "scrypt", "cost": "10", "salt": "A" * 22}}])
def test_another_format_is_not_guessed(saved, change):
    path, _ = saved
    path.write_bytes(canonical({**json.loads(path.read_text()), **change}))
    with pytest.raises(KeysError, match="not a key file"):
        KeyFile.read(path)


def test_a_key_with_a_wrong_name_is_not_read(saved):
    path, _ = saved
    changed = json.loads(path.read_text())
    changed["key"]["key_id"] = "k" + "0" * 32
    path.write_bytes(canonical(changed))
    with pytest.raises(KeysError, match="not a key file"):
        KeyFile.read(path)


def test_a_file_that_others_can_read_is_refused(saved):
    path, pair = saved
    path.chmod(0o640)
    with pytest.raises(KeysError, match="chmod 600"):
        KeyFile.read(path)
    assert KeyFile.read(path, private=False).unlock(PHRASE) == pair


def test_links_and_large_files_are_not_read(saved, tmp_path):
    path, _ = saved
    (tmp_path / "link.key").symlink_to(path)
    with pytest.raises(KeysError, match="link"):
        KeyFile.read(tmp_path / "link.key")
    with open(path, "ab") as file:
        file.write(b" " * 300_000)
    with pytest.raises(KeysError, match="larger"):
        KeyFile.read(path)


def test_a_passphrase_is_the_same_on_every_keyboard(tmp_path):
    pair = _pair(QUICK)
    save_key(tmp_path / "one.key", pair, "ma\u00f1ana y caf\u00e9", cost=10)
    file = KeyFile.read(tmp_path / "one.key")
    assert file.unlock("man\u0303ana y cafe\u0301") == pair
    assert file.unlock(lambda: "ma\u00f1ana y caf\u00e9".encode()) == pair


@pytest.mark.parametrize("phrase, error", [("", ValueError), (b"", ValueError), ("seven c", ValueError),
                                           (12345678, TypeError), (None, TypeError), ("\ud800" * 9, ValueError)])
def test_an_unusable_passphrase_is_refused_for_a_new_file(tmp_path, phrase, error):
    with pytest.raises(error):
        save_key(tmp_path / "one.key", _pair(QUICK), phrase, cost=10)
    assert not files(tmp_path)


def test_an_empty_passphrase_is_never_tried(saved):
    with pytest.raises(ValueError, match="empty"):
        KeyFile.read(saved[0]).unlock("")
    with pytest.raises(WrongPassphrase):
        KeyFile.read(saved[0]).unlock("short")


def test_too_little_memory_is_explained(saved, monkeypatch):
    class Full:
        def __init__(self, **_):
            raise MemoryError

    monkeypatch.setattr(keys_module, "Scrypt", Full)
    with pytest.raises(KeysError, match="too little memory.*1 MiB"):
        KeyFile.read(saved[0]).unlock(PHRASE)


def test_a_key_file_waits_for_the_disk(tmp_path, monkeypatch):
    done, move = [], os.replace

    def flush(handle):
        done.append("wait")
        assert os.fstat(handle).st_size > 300, "The bytes have left this process"
        if len(done) > 3:
            assert set(os.pread(handle, 10_000, 0)) == {0}

    monkeypatch.setattr(keys_module, "_flush", flush)
    monkeypatch.setattr(keys_module, "_flush_folder", lambda path: done.append("wait for the folder"))
    monkeypatch.setattr(keys_module.os, "replace", lambda *paths: (done.append("replace"), move(*paths)))
    (tmp_path / "one.key.new").write_text("left by a crash")
    save_key(tmp_path / "one.key", _pair(QUICK), PHRASE, cost=10)
    assert done == ["wait", "replace", "wait for the folder"]
    keys_module._destroy(tmp_path / "one.key")
    assert done[3:] == ["wait", "wait for the folder"]


# A new identity

def test_a_new_identity_commits_to_its_next_keys(keys, folder):
    state = identity.follow(keys.evidence().identity_records)
    assert state.identity == keys.identity and state.sequence == 0 and state.threshold == 1
    (waiting,) = (KeyFile.read(folder / name) for name in files(folder) if name.startswith(NEXT))
    assert state.current["next"] == {"threshold": 1,
                                     "keys_digest": identity.key_set_digest([waiting.key], 1)}
    public = (folder / RECORDS).read_text()
    assert waiting.key["public_key"] not in public and waiting.key_id not in public, "Only the digest is published"
    assert state.key_ids != [waiting.key_id]


def test_the_folder_belongs_to_the_owner_only(keys, folder):
    assert folder.stat().st_mode & 0o777 == 0o700 and (folder / NEXT).stat().st_mode & 0o777 == 0o700
    for path in content(folder):
        assert path.stat().st_mode & 0o077 == 0, path.name


def test_the_next_keys_can_go_to_another_place(tmp_path, folder, clock):
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, next_folder=tmp_path / "stick",
                            next_passphrase=OTHER)
    assert [name[:9] for name in files(folder)] == ["identity-"] and len(files(tmp_path / "stick")) == 1
    file = KeyFile.read(tmp_path / "stick" / files(tmp_path / "stick")[0])
    with pytest.raises(WrongPassphrase):
        file.unlock(PHRASE)
    keys.export(tmp_path / "export")
    assert file.unlock(OTHER) and keys.problems() == []


def test_create_needs_an_empty_and_private_folder(keys, folder, clock, tmp_path):
    before = content(folder)
    with pytest.raises(KeysError, match="already"):
        KeyFolder.create(folder, PHRASE, clock=clock, cost=10)
    (folder / RECORDS).rename(tmp_path / RECORDS)
    with pytest.raises(KeysError, match="take it from a copy"):
        KeyFolder.create(folder, PHRASE, clock=clock, cost=10)
    (tmp_path / RECORDS).rename(folder / RECORDS)
    assert content(folder) == before, "Keys that exist are never touched"
    for name in files(folder):
        shutil.move(folder / name, tmp_path)
    with pytest.raises(KeysError, match="already"):
        KeyFolder.create(folder, PHRASE, clock=clock, cost=10)
    (tmp_path / "open").mkdir(mode=0o755)
    with pytest.raises(KeysError, match="chmod 700"):
        KeyFolder.create(tmp_path / "open", PHRASE, clock=clock, cost=10)
    folder.chmod(0o750)
    with pytest.raises(KeysError, match="chmod 700"):
        KeyFolder.open(folder, clock=clock)


def test_a_failed_create_leaves_no_keys(folder, clock, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "attach", lambda *_: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            KeyFolder.create(folder, PHRASE, clock=clock, cost=10)
    assert files(folder) == [] and not (folder / RECORDS).exists()
    assert KeyFolder.create(folder, PHRASE, clock=clock, cost=10).identity


def test_keys_stay_once_the_records_can_name_them(folder, clock, monkeypatch):
    flush = keys_module._flush_folder

    def fail(path):
        flush(path)
        if (folder / RECORDS).exists():
            raise OSError("The disk is gone")

    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "_flush_folder", fail)
        with pytest.raises(OSError):
            KeyFolder.create(folder, PHRASE, clock=clock, cost=10)
    again = KeyFolder.open(folder, clock=clock, cost=10)
    assert again.rotate(PHRASE)["sequence"] == "1", "Both keys are there"


@pytest.mark.parametrize("arguments", [
    {"suites": ()}, {"suites": (QUICK,) * 17}, {"suites": QUICK}, {"suites": ("rsa",)},
    {"threshold": 0}, {"threshold": 2}, {"threshold": True}])
def test_an_impossible_plan_is_refused(arguments):
    with pytest.raises(ValueError):
        KeyPlan(**arguments)
    with pytest.raises(ValueError, match="Give the suite of each one"):
        KeyPlan("ml-dsa-65")


@pytest.mark.parametrize("plan, following, fits", [
    (KeyPlan(("slh-dsa-shake-256f",) * 2, 2), None, False),       # 4 signatures of 66 KB
    (KeyPlan(("slh-dsa-shake-256f",) * 2, 1), None, True),
    (KeyPlan(("ml-dsa-65",) * 9, 9), None, False),                # 18 signatures
    (KeyPlan(("ml-dsa-65",) * 8, 8), None, True),
    (KeyPlan(("slh-dsa-shake-256f", "ml-dsa-65"), 1), KeyPlan(("slh-dsa-shake-256f",) * 3, 3), False)])
def test_the_next_change_of_keys_has_to_fit_into_a_record(folder, clock, plan, following, fits):
    def create():
        return KeyFolder.create(folder, PHRASE, clock=clock, cost=10, plan=plan, next_plan=following)

    if fits:
        assert create().rotate(PHRASE)["sequence"] == "1"
    else:
        with pytest.raises(ValueError, match="signatures"):
            create()
        assert not folder.exists()


def test_the_keys_after_the_next_ones_can_be_of_another_kind(keys, folder):
    before = content(folder)
    with pytest.raises(ValueError, match="signatures"):
        keys.rotate(PHRASE, plan=KeyPlan(("slh-dsa-shake-256f",) * 4, 4))
    assert content(folder) == before
    keys.rotate(PHRASE, plan=KeyPlan(("slh-dsa-shake-128s", "ml-dsa-65"), 2))
    assert [key["suite"] for key in keys.state.keys] == [QUICK] and keys.state.current["next"]["threshold"] == 2
    keys.rotate(PHRASE)
    assert {key["suite"] for key in keys.state.keys} == {"slh-dsa-shake-128s", "ml-dsa-65"}
    assert keys.state.current["next"]["threshold"] == 2, "The next ones are again like these"


def test_two_suites_can_both_have_to_sign(folder, clock):
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, plan=KeyPlan((QUICK, "ml-dsa-65"), 2))
    record = keys.state.current
    assert {item["suite"] for item in record["signatures"]} == {QUICK, "ml-dsa-65"} and record["threshold"] == 2
    keys.add_working_key(PHRASE, BUY)
    assert len(keys.evidence().delegations[0]["signatures"]) == 2


def test_the_suite_that_everybody_can_check_signs_first(folder, clock, monkeypatch):
    plan = KeyPlan(("ml-dsa-65", QUICK, "slh-dsa-shake-128s"), 1)
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, plan=plan)
    assert [item["suite"] for item in keys.state.current["signatures"]] == ["slh-dsa-shake-128s"]
    monkeypatch.setattr(suites, "can_sign", lambda suite: suite == "ml-dsa-65")
    keys.add_working_key(PHRASE, BUY)
    assert [item["suite"] for item in keys.evidence().delegations[0]["signatures"]] == ["ml-dsa-65"]


# Opening

def test_opening_needs_no_passphrase_and_checks_the_records(keys, folder, clock, tmp_path):
    keys.add_working_key(PHRASE, BUY)
    again = KeyFolder.open(folder, clock=clock)
    assert again.identity == keys.identity and again.evidence() == keys.evidence()
    with pytest.raises(KeyMissing):
        KeyFolder.open(tmp_path / "elsewhere", clock=clock)
    assert not (tmp_path / "elsewhere").exists()

    def change(edit):
        body = json.loads(good)
        edit(body)
        (folder / RECORDS).write_bytes(canonical(body))
        with pytest.raises(KeysError, match=RECORDS):
            KeyFolder.open(folder, clock=clock)

    good = (folder / RECORDS).read_bytes()
    change(lambda body: body["delegations"][0]["purposes"].insert(0, "aaa"))
    change(lambda body: body["identity_records"][0].update(nonce="another"))
    change(lambda body: body.update(format="wwaa-identity/2"))
    change(lambda body: body.update(more=1))
    change(lambda body: body.update(identity_records=[], delegations=[]))
    (folder / RECORDS).write_bytes(good)
    (folder / RECORDS).chmod(0o644)
    with pytest.raises(KeysError, match="chmod 600"):
        KeyFolder.open(folder, clock=clock)


def test_a_change_by_another_process_is_seen(keys, folder, clock):
    worker = keys.add_working_key(PHRASE, BUY)
    signer = keys.signer(PHRASE)
    KeyFolder.open(folder, clock=clock, cost=10).revoke(PHRASE, worker.key_id)
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")
    assert signer.evidence().revocations and not signer.evidence().delegations


def test_an_older_file_takes_nothing_back(keys, folder):
    worker = keys.add_working_key(PHRASE, BUY)
    signer, older = keys.signer(PHRASE), (folder / RECORDS).read_bytes()
    keys.revoke(PHRASE, worker.key_id)
    (folder / RECORDS).write_bytes(older)
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")
    keys.add_working_key(PHRASE, BUY)
    assert keys.known().revocations and b'"revocations":[]' not in (folder / RECORDS).read_bytes()


def test_records_are_checked_once_and_not_for_every_signature(keys):
    assert keys.known() is keys.known()


def test_the_folder_has_bounds(keys, folder, monkeypatch):
    before = content(folder)
    with monkeypatch.context() as patch:
        patch.setattr(encoding, "MAX_MESSAGE_BYTES", (folder / RECORDS).stat().st_size + 100)
        with pytest.raises(KeysError, match="no longer fit"):
            keys.add_working_key(PHRASE, BUY)
    assert content(folder) == before
    keys.add_working_key(PHRASE, BUY)
    monkeypatch.setattr(keys_module, "_MAX_KEY_FILES", 1)
    with pytest.raises(KeysError, match="more than 1 key files"):
        keys.signer(PHRASE)


def test_records_that_disappear_stop_the_signer(keys, folder):
    keys.add_working_key(PHRASE, BUY)
    signer = keys.signer(PHRASE)
    (folder / RECORDS).unlink()
    with pytest.raises(KeyMissing, match=RECORDS):
        signer.sign(lookup(keys), "ask")


def test_only_one_process_changes_the_folder(keys, folder, clock):
    other = KeyFolder.open(folder, clock=clock, cost=10)
    with keys._alone():
        for change in (lambda: other.add_working_key(PHRASE, BUY), lambda: other.rotate(PHRASE),
                       lambda: other.revoke(PHRASE, ()), lambda: other.adopt(keys.evidence()),
                       other.destroy_old_keys, lambda: other.change_passphrase(PHRASE, OTHER)):
            with pytest.raises(KeysInUse):
                change()
    assert other.add_working_key(PHRASE, BUY).refusal is None, "The lock is free again"


# Working keys

def test_a_working_key_signs_what_its_delegation_allows(keys, clock):
    assert keys.add_working_key(PHRASE, "ask", days=1).purposes == ("ask",)
    assert keys.add_working_key(PHRASE, ["example:deliver", "ask"], days=1).purposes == ("ask", "example:deliver")
    worker = keys.add_working_key(PHRASE, ["spend", "ask", "ask"], limits=[limit()], days=30)
    assert worker.purposes == BUY and worker.here and worker.refusal is None
    assert worker.ends == START + timedelta(days=30)
    signer = keys.signer(PHRASE)
    signed = signer.sign(lookup(keys), "ask")
    assert receive(signed, signer, clock).key_id == worker.key_id
    assert digest(signed) == digest(lookup(keys)) and len(signed["signatures"]) == 1


def test_limits_are_in_the_order_of_the_standard(keys, desk, bank):
    names = sorted([desk.identity, bank.identity])
    keys.add_working_key(PHRASE, BUY, limits=[
        limit(keeper=names[1]), limit(keeper=names[0]), limit(asset="fiat:EUR"), limit()])
    (delegation,) = keys.evidence().delegations
    assert [(entry["asset_id"], entry["record_keeper"]) for entry in delegation["limits"]] == [
        ("fiat:EUR", None), ("test:credit", None), ("test:credit", names[0]), ("test:credit", names[1])]
    assert delegation["limits"][1] == {"asset_id": "test:credit", "exponent": 2, "record_keeper": None,
                                       "max_per_operation": "1000", "max_total": "5000"}


@pytest.mark.parametrize("arguments, error", [
    ({"purposes": ["buy"]}, ValueError), ({"purposes": ["holder key"]}, ValueError), ({"purposes": []}, Refused),
    ({"days": 401}, Refused), ({"days": 0}, Refused), ({"limits": [limit(5000, 1000)]}, ValueError),
    ({"purposes": ["ask", "recover"], "days": 31}, Refused),
    ({"limits": [limit(), limit()]}, Refused), ({"passphrase": OTHER}, WrongPassphrase),
    ({"working_passphrase": "short"}, ValueError)])
def test_a_working_key_that_makes_no_sense_is_not_made(keys, folder, arguments, error):
    before = content(folder)
    with pytest.raises(error):
        keys.add_working_key(**{"passphrase": PHRASE, "purposes": BUY, **arguments})
    assert content(folder) == before


def test_a_host_that_knows_one_passphrase_cannot_open_the_identity(keys, folder):
    worker = keys.add_working_key(PHRASE, BUY, working_passphrase=OTHER)
    assert keys.signer(OTHER).key_ids == [worker.key_id]
    with pytest.raises(WrongPassphrase):
        keys.signer(PHRASE)
    for attempt in (lambda: keys.add_working_key(OTHER, BUY), lambda: keys.identity_signer(OTHER),
                    lambda: keys.revoke(OTHER, worker.key_id), lambda: keys.rotate(OTHER)):
        with pytest.raises(WrongPassphrase):
            attempt()
    assert keys.state.sequence == 0 and not keys.known().revocations


def test_a_signer_needs_a_working_key_that_counts(keys, clock):
    with pytest.raises(KeyMissing, match="add_working_key"):
        keys.signer(PHRASE)
    first, second = (keys.add_working_key(PHRASE, BUY, days=days) for days in (1, 2))
    assert keys.signer(PHRASE).key_ids == sorted([first.key_id, second.key_id])
    assert keys.signer(PHRASE, key_ids=[first.key_id]).key_ids == [first.key_id]
    with pytest.raises(KeyMissing):
        keys.signer(PHRASE, key_ids=["k" + "0" * 32])
    clock.tick(days=1)
    assert keys.signer(PHRASE).key_ids == [second.key_id]


def _expired(keys, worker):
    keys.clock.tick(days=90)


def _revoked(keys, worker):
    keys.revoke(PHRASE, worker.key_id)


def _ended(keys, worker):
    keys.rotate(PHRASE)


def _early(keys, worker):
    keys.clock.tick(seconds=-301)


def _kept(keys, worker):
    keys.rotate(PHRASE, keep=worker.delegation_id)


def _slightly_early(keys, worker):
    keys.clock.tick(seconds=-300)


@pytest.mark.parametrize("change, code", [
    (_expired, "NOT_CURRENT"), (_early, "NOT_CURRENT"), (_revoked, "NOT_AUTHORIZED"), (_ended, "NOT_AUTHORIZED"),
    (_kept, None), (_slightly_early, None)])
def test_the_signer_refuses_what_a_receiver_would_refuse(keys, clock, change, code):
    worker = keys.add_working_key(PHRASE, BUY)
    signer = keys.signer(PHRASE)
    (pair,) = signer._pairs.values()
    delegation = keys.evidence().delegations[0]
    change(keys, worker)
    record = lookup(keys)
    by_hand, known = identity.attach(record, pair), keys.known()
    found = standing(delegation, known, clock.now())
    if code is None:
        assert found is None and keys.working_keys[0].refusal is None
        assert identity.check_statement(by_hand, "wwap.lookup", known, clock.now()).key_id == worker.key_id
        assert signer.sign(record, "ask") == by_hand
        return
    assert found.code == code == keys.working_keys[0].refusal.code
    refused(code, identity.check_statement, by_hand, "wwap.lookup", known, clock.now())
    refused(code, signer.sign, record, "ask")
    assert not keys.evidence().delegations and not signer.evidence().delegations


# Revocation

def test_a_revocation_stops_a_key_everywhere(keys, folder, clock):
    kept, lost = keys.add_working_key(PHRASE, ["serve"]), keys.add_working_key(PHRASE, BUY)
    signer = keys.signer(PHRASE)
    late, known = signer.sign(lookup(keys), "ask"), identity.gather(signer.evidence())
    (revocation,) = keys.revoke(PHRASE, lost.key_id, "The laptop was lost")
    assert revocation["reason"] == "The laptop was lost" and revocation["delegation_ids"] == [lost.delegation_id]
    assert revocation["effective_at"] == at(clock)
    known = identity.gather(keys.evidence(), known)
    refused("NOT_AUTHORIZED", identity.check_statement, late, "wwap.lookup", known, clock.now())
    assert f"working-{lost.key_id}.key" not in files(folder) and f"working-{kept.key_id}.key" in files(folder)
    assert keys.revoke(PHRASE, lost.delegation_id) == [revocation], "Once is enough"
    assert len(keys.known().revocations) == 1
    assert [item["delegation_ids"] for item in keys.revoke(PHRASE, kept.key_id)] == [[kept.delegation_id]]


def test_a_revocation_is_shown_until_its_key_has_ended(keys, clock):
    short, long = (keys.add_working_key(PHRASE, BUY, days=days) for days in (1, 5))
    keys.revoke(PHRASE, short.key_id)
    keys.revoke(PHRASE, long.key_id)
    assert len(keys.evidence().revocations) == 2
    clock.tick(days=1)
    (left,) = keys.evidence().revocations
    assert left["delegation_ids"] == [long.delegation_id]
    clock.tick(days=4)
    assert keys.evidence().revocations == ()


def test_a_revocation_can_begin_later(keys, folder, clock):
    worker, start = keys.add_working_key(PHRASE, BUY, days=90), clock.now() + timedelta(hours=1)
    assert keys.working_keys[0].ends == clock.now() + timedelta(days=90)
    (planned,) = keys.revoke(PHRASE, worker.key_id, effective_at=start)
    assert keys.working_keys[0].ends == start and worker.key_id in " ".join(keys.problems()), "The owner sees its end"
    signer = keys.signer(PHRASE)
    signed = signer.sign(lookup(keys), "ask")
    assert signer.evidence().revocations == (planned,) and signer.evidence().delegations, "Everybody hears of it early"
    assert receive(signed, signer, clock) and f"working-{worker.key_id}.key" in files(folder)
    known = identity.gather(signer.evidence())
    clock.tick(minutes=30)
    assert keys.revoke(PHRASE, worker.key_id, effective_at=start) == [planned], "The same one again"
    assert len(keys.revoke(PHRASE, worker.key_id)) == 2, "It can still begin earlier"
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")
    assert f"working-{worker.key_id}.key" not in files(folder)
    clock.tick(minutes=30)
    refused("NOT_AUTHORIZED", identity.check_statement, signed, "wwap.lookup", known, clock.now())


def test_a_key_that_ends_soon_is_not_the_first_choice(keys, clock):
    short, long = (keys.add_working_key(PHRASE, BUY, days=days) for days in (10, 20))
    keys.revoke(PHRASE, long.key_id, effective_at=clock.now() + timedelta(hours=1))
    signed = keys.signer(PHRASE).sign(lookup(keys), "ask")
    assert signed["signatures"][0]["key_id"] == short.key_id


def test_an_answer_counts_only_when_the_revocation_has_begun(keys, clock):
    worker = keys.add_working_key(PHRASE, BUY)
    (planned,) = keys.revoke(PHRASE, worker.key_id, effective_at=clock.now() + timedelta(hours=1))

    def applied(revocation, seconds):
        asked = question(keys)
        reply = {"issuer": asked["audience"], "caller": keys.identity, "nonce": asked["nonce"], "operations": [],
                 "other": [], "more": False, "identity_sequence": "0", "revocations": [digest(revocation)],
                 "recorded_at": at(clock, seconds)}
        return exchange.check_open_operations(asked, reply, revocations=[revocation]).change_applied

    assert not applied(planned, 3599) and applied(planned, 3600)
    now = [item for item in keys.revoke(PHRASE, worker.key_id) if item != planned]
    assert applied(*now, 0), "So a key that is lost is revoked at once"


def test_only_known_keys_can_be_revoked(keys):
    worker = keys.add_working_key(PHRASE, BUY)
    with pytest.raises(KeyMissing, match="unknown"):
        keys.revoke(PHRASE, [worker.key_id, "unknown"])
    assert not keys.known().revocations


def test_one_call_revokes_every_key_that_counts_now_or_later(keys, clock):
    assert keys.revoke(PHRASE) == []
    keys.add_working_key(PHRASE, BUY, days=1)
    clock.tick(days=2)
    later = keys.add_working_key(PHRASE, BUY)
    clock.tick(days=-1)
    now = keys.add_working_key(PHRASE, SELL)
    (revocation,) = keys.revoke(PHRASE, reason="The laptop was lost")
    assert revocation["delegation_ids"] == sorted([later.delegation_id, now.delegation_id])
    assert keys.revoke(PHRASE) == [] and len(keys.known().revocations) == 1


# A change of the identity keys

def test_a_change_of_keys_convinces_everybody(keys, folder, clock):
    worker = keys.add_working_key(PHRASE, BUY)
    before, old = identity.gather(keys.evidence()), keys.state.key_ids[0]
    clock.tick(days=1)
    record = keys.rotate(PHRASE)
    known = identity.gather(keys.evidence(), before)
    state = known.state(keys.identity)
    assert state.sequence == 1 and state.current == record and state.key_ids != [old]
    assert {item["key_id"] for item in record["signatures"]} == {old, *state.key_ids}
    assert "extensions" not in record and keys.working_keys[0].refusal.code == "NOT_AUTHORIZED"
    assert files(folder)[1:2] == [f"identity-{state.key_ids[0]}.key"] or f"identity-{state.key_ids[0]}.key" in files(
        folder)
    (waiting,) = (KeyFile.read(folder / name) for name in files(folder) if name.startswith(NEXT))
    assert identity.key_set_digest([waiting.key], 1) == record["next"]["keys_digest"], "The used key has moved"
    renewed = keys.add_working_key(PHRASE, BUY)
    signer = keys.signer(PHRASE)
    assert signer.key_ids == [renewed.key_id] != [worker.key_id]
    assert receive(signer.sign(lookup(keys), "ask"), signer, clock).records[0]["identity_sequence"] == "1"
    assert keys.rotate(PHRASE)["sequence"] == "2"
    assert identity.gather(keys.evidence(), known).state(keys.identity).sequence == 2


def test_a_kept_working_key_goes_on(keys, clock):
    kept, ended = (keys.add_working_key(PHRASE, BUY) for _ in range(2))
    record = keys.rotate(PHRASE, keep=[kept.key_id])
    assert record["critical_extensions"] == ["keep-delegations/1"]
    assert record["extensions"] == {"keep-delegations/1": [digest(kept.delegation)]}
    signer = keys.signer(PHRASE)
    assert signer.key_ids == [kept.key_id] and receive(signer.sign(lookup(keys), "ask"), signer, clock)
    with pytest.raises(KeyMissing):
        keys.rotate(PHRASE, keep=[ended.key_id])
    assert keys.state.sequence == 1
    keys.rotate(PHRASE)
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")


def test_the_next_keys_come_from_offline_storage(tmp_path, folder, clock):
    stick = tmp_path / "stick"
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, next_folder=stick, next_passphrase=OTHER)
    (used,) = files(stick)
    (stick / used).chmod(0o644)  # A USB stick often has no owners.
    before = content(tmp_path)
    with pytest.raises(KeyMissing, match="next_from"):
        keys.rotate(PHRASE)
    with pytest.raises(WrongPassphrase):
        keys.rotate(PHRASE, next_from=stick)
    assert content(tmp_path) == before
    keys.rotate(PHRASE, next_from=stick, next_passphrase=OTHER)
    assert len(files(stick)) == 1 and files(stick) != [used] and not (folder / NEXT).exists()
    KeyFile.read(stick / files(stick)[0]).unlock(OTHER)
    keys.add_working_key(PHRASE, BUY)  # The identity key opens with the passphrase of the folder.
    keys.rotate(PHRASE, next_from=stick, next_passphrase=OTHER, next_folder=tmp_path / "second")
    assert files(stick) == [] and len(files(tmp_path / "second")) == 1


def test_the_identity_survives_the_loss_of_one_key(tmp_path, folder, clock):
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, plan=KeyPlan((QUICK,) * 3, 2))
    for place in (folder, folder / NEXT):
        next(place.glob("*.key")).unlink()
    before = keys.state
    keys.rotate(PHRASE)
    assert keys.state.sequence == 1 and len(keys.state.keys) == 3
    assert identity.follow(keys.evidence().identity_records, before).threshold == 2
    next((folder / NEXT).glob("*.key")).unlink()
    next((folder / NEXT).glob("*.key")).unlink()
    with pytest.raises(KeyMissing, match="1 of the 2"):
        keys.rotate(PHRASE)


def test_identity_keys_can_be_in_several_places(tmp_path, folder, clock):
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, plan=KeyPlan((QUICK,) * 2, 2))
    (tmp_path / "stick").mkdir()
    moved = next(folder.glob("identity-*.key"))
    shutil.move(moved, tmp_path / "stick" / moved.name)
    with pytest.raises(KeyMissing, match="needs 2 of the identity keys, and 1"):
        keys.add_working_key(PHRASE, BUY)
    worker = keys.add_working_key(PHRASE, BUY, also_from=tmp_path / "stick")
    assert keys.revoke(PHRASE, worker.key_id, also_from=[tmp_path / "stick"])
    assert keys.identity_signer(PHRASE, also_from=tmp_path / "stick")
    assert keys.rotate(PHRASE, also_from=tmp_path / "stick")["sequence"] == "1"


@pytest.mark.parametrize("broken", ["gather", "_write_aside", "attach", "save_key"])
def test_a_failed_change_of_keys_can_be_repeated(keys, folder, monkeypatch, broken):
    before = content(folder)
    with monkeypatch.context() as patch:
        real = getattr(keys_module, broken)

        def fail(*arguments, **_):
            if broken != "_write_aside" or arguments[0].name == RECORDS:
                raise BufferError("The disk is full")
            return real(*arguments)

        patch.setattr(keys_module, broken, fail)
        with pytest.raises(BufferError):
            keys.rotate(PHRASE)
    assert content(folder) == before
    assert keys.rotate(PHRASE)["sequence"] == "1"


def test_a_failure_never_removes_the_only_copy_of_a_key(keys, folder, monkeypatch):
    keys.add_working_key(PHRASE, BUY)
    (waiting,) = (folder / NEXT).glob("*.key")
    here = folder / waiting.name.replace("next", "identity")
    waiting.rename(here)
    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "attach", lambda *_: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            keys.rotate(PHRASE, next_from=folder)
    assert keys.rotate(PHRASE, next_from=folder)["sequence"] == "1"
    assert here.exists() and keys.add_working_key(PHRASE, BUY)


def test_a_change_of_keys_that_counts_survives_a_crash(keys, folder, clock, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "_destroy", lambda path: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            keys.rotate(PHRASE)
    again = KeyFolder.open(folder, clock=clock, cost=10)
    assert again.state.sequence == 1 and len(files(folder)) == 4
    current = again.state.key_ids[0]
    assert sorted(again.destroy_old_keys())[1] == f"next-{current}.key"
    assert f"identity-{current}.key" in files(folder) and len(files(folder)) == 2
    assert again.rotate(PHRASE)["sequence"] == "2"


def test_cleaning_up_after_a_crash_never_removes_a_key_that_is_needed(keys, folder, monkeypatch, tmp_path):
    (waiting,) = (folder / NEXT).glob("*.key")
    here = folder / waiting.name.replace("next", "identity")
    shutil.copy(waiting, here)  # The computer stopped before the new record was stored.
    assert keys.destroy_old_keys() == [] and waiting.exists() and here.exists()
    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "_destroy", lambda path: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            keys.rotate(PHRASE)  # Now it stopped after that.
    shutil.move(here, tmp_path / here.name)
    keys.destroy_old_keys()
    assert waiting.exists(), "It is the only copy of the present key in this folder"
    shutil.move(tmp_path / here.name, here)
    keys.rotate(PHRASE)
    assert sorted(keys.destroy_old_keys()) == sorted([here.name, waiting.name])
    assert not waiting.exists() and keys.rotate(PHRASE)["sequence"] == "3"


def test_a_clock_that_went_back_cannot_change_keys(keys, folder, clock):
    before = content(folder)
    clock.tick(seconds=-1)
    refused("BINDING_MISMATCH", keys.rotate, PHRASE)
    assert content(folder) == before


def test_an_identity_can_have_ended_its_key_changes(folder, clock):
    pair = _pair(QUICK)
    folder.mkdir(mode=0o700)
    save_key(folder / "identity-1.key", pair, PHRASE, cost=10)
    record = identity.attach(records.build(
        "wwap.identity", sequence="0", identity=None, previous=None, keys=[identity.key_object(pair)], threshold=1,
        next=None, nonce="nonce", issued_at=at(clock)), pair)
    (folder / RECORDS).write_bytes(canonical({"format": "wwaa-identity/1", **Evidence([record]).body()}))
    (folder / RECORDS).chmod(0o600)
    keys = KeyFolder.open(folder, clock=clock, cost=10)
    with pytest.raises(KeysError, match="ended its key changes"):
        keys.rotate(PHRASE)
    assert keys.add_working_key(PHRASE, BUY).refusal is None


def test_old_keys_are_destroyed_when_you_say_so(keys, folder, clock):
    old, worker = keys.state.key_ids[0], keys.add_working_key(PHRASE, BUY)
    waiting = keys.add_working_key(PHRASE, BUY)
    kept = keys.add_working_key(PHRASE, BUY)
    assert keys.destroy_old_keys() == [], "Nothing has replaced them"
    path = folder / f"identity-{old}.key"
    keys.rotate(PHRASE, keep=[kept.key_id])
    keys.revoke(PHRASE, worker.key_id)
    assert path.exists() and "Replaced identity keys" in " ".join(keys.problems())
    stranger = folder / "identity-unknown.key"
    save_key(stranger, _pair(QUICK), PHRASE, cost=10)
    assert sorted(keys.destroy_old_keys()) == [path.name], "The revocation has removed the others"
    assert not {f"working-{key.key_id}.key" for key in (worker, waiting)} & set(files(folder))
    assert not path.exists() and stranger.exists() and f"working-{kept.key_id}.key" in files(folder)
    assert "do not delete it" in " ".join(keys.problems())
    assert keys.add_working_key(PHRASE, BUY)


def test_a_key_that_has_not_begun_is_not_destroyed(keys, folder, clock):
    worker = keys.add_working_key(PHRASE, BUY)
    clock.tick(hours=-1)
    assert keys.working_keys[0].refusal.code == "NOT_CURRENT" and keys.destroy_old_keys() == []
    clock.tick(days=91)
    assert keys.destroy_old_keys() == [f"working-{worker.key_id}.key"]


def test_a_destroyed_file_is_overwritten_first(keys, folder, monkeypatch):
    seen, unlink = [], Path.unlink
    monkeypatch.setattr(Path, "unlink", lambda self, **options: (
        self.suffix == ".key" and seen.append(self.read_bytes()), unlink(self, **options))[1])
    keys.rotate(PHRASE)
    keys.destroy_old_keys()
    assert len(seen) == 2 and all(set(raw) == {0} for raw in seen)


# The identity keys as a signer

def question(keys, **members):
    return records.build("wwap.open-operations", **{
        "caller": keys.identity, "audience": raw_digest(b"desk"), "since": None, "after": None, "nonce": "nonce-2",
        "issued_at": at(keys.clock), **members})


def test_the_identity_keys_can_ask_for_open_operations(keys, clock):
    keys.add_working_key(PHRASE, BUY)
    for purpose in (None, "ask", "recover"):
        refused("NOT_AUTHORIZED", keys.signer(PHRASE).sign, question(keys), purpose)
    with keys.identity_signer(PHRASE) as owner:
        signed = owner.sign(question(keys), "recover")
        assert receive(signed, owner, clock) is None
        assert receive(owner.sign(lookup(keys), "ask"), owner, clock) is None
        assert "needs the purpose ask" in refused("NOT_AUTHORIZED", owner.sign, lookup(keys), None).detail
        assert "needs the purpose recover" in refused("NOT_AUTHORIZED", owner.sign, question(keys), "ask").detail
        refused("BINDING_MISMATCH", owner.sign, question(keys, caller=raw_digest(b"stranger")), "recover")
    with pytest.raises(KeysError, match="closed"):
        owner.sign(question(keys), "recover")


def test_a_new_device_asks_without_the_right_to_spend(keys, desk, clock, tmp_path):
    lost = keys.add_working_key(PHRASE, BUY, limits=[limit()])
    keys.revoke(PHRASE, reason="The phone was lost")
    helper = keys.add_working_key(PHRASE, "recover", working_passphrase=OTHER)
    assert helper.ends == clock.now() + timedelta(days=30), "The longest time that the standard allows"
    device = keys.copy_for_host(tmp_path / "device", key_ids=helper.key_id)
    signer = device.signer(OTHER)
    signed = signer.sign(question(keys, since=at(clock, -86400)), "recover")
    assert receive(signed, signer, clock).key_id == helper.key_id
    (revocation,) = signer.evidence().revocations
    assert revocation["delegation_ids"] == [lost.delegation_id], "The question brings the revocation along"
    quote, acceptance = deal(keys, desk)
    refused("NOT_AUTHORIZED", signer.sign, acceptance, "spend", [quote])
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")
    assert keys.add_working_key(PHRASE, ["ask", "recover"], days=30).refusal is None
    clock.tick(days=30)
    refused("NOT_CURRENT", signer.sign, question(keys), "recover")


def test_records_about_keys_are_made_by_the_folder_only(keys):
    worker = keys.add_working_key(PHRASE, BUY)
    keys.revoke(PHRASE, worker.key_id)
    evidence = keys.known()
    with keys.identity_signer(PHRASE) as owner:
        for record in (keys.state.current, evidence.delegations[0], evidence.revocations[0]):
            error = refused("NOT_AUTHORIZED", owner.sign, record, None)
            assert "KeyFolder" in error.detail


def test_replaced_identity_keys_stop_signing(keys):
    owner = keys.identity_signer(PHRASE)
    keys.rotate(PHRASE)
    with pytest.raises(KeysError, match="changed since"):
        owner.sign(question(keys), "recover")


# Copies

def test_a_host_gets_no_identity_key(keys, tmp_path, clock):
    worker = keys.add_working_key(PHRASE, BUY, working_passphrase=OTHER)
    host = keys.copy_for_host(tmp_path / "host")
    assert files(tmp_path / "host") == [f"working-{worker.key_id}.key"]
    assert (tmp_path / "host").stat().st_mode & 0o777 == 0o700 and host.identity == keys.identity
    signer = host.signer(OTHER)
    assert receive(signer.sign(lookup(keys), "ask"), signer, clock)
    with pytest.raises(KeyMissing, match="also_from"):
        host.add_working_key(OTHER, BUY)
    with pytest.raises(KeyMissing):
        host.rotate(OTHER)


def test_new_working_keys_can_follow_to_the_host(keys, desk, tmp_path, clock):
    with pytest.raises(KeyMissing, match="add_working_key"):
        keys.copy_for_host(tmp_path / "host")
    assert not (tmp_path / "host").exists()
    first = keys.add_working_key(PHRASE, BUY)
    shutil.copytree(keys.folder, tmp_path / "backup")
    host = keys.copy_for_host(tmp_path / "host")
    keys.revoke(PHRASE, first.key_id)
    second, third = (keys.add_working_key(PHRASE, BUY) for _ in range(2))
    short = keys.add_working_key(PHRASE, BUY, days=1)
    clock.tick(days=1)
    host = keys.copy_for_host(tmp_path / "host", key_ids=[second.key_id])
    assert short.key_id not in " ".join(files(keys.copy_for_host(tmp_path / "all").folder))
    assert files(host.copy_for_host(tmp_path / "copy of a copy").folder) == [f"working-{second.key_id}.key"]
    assert host.signer(PHRASE).key_ids == [second.key_id] and host.known().revocations
    assert f"working-{third.key_id}.key" not in files(host.folder)
    KeyFolder.open(tmp_path / "backup", clock=clock, cost=10).copy_for_host(tmp_path / "host")
    assert KeyFolder.open(tmp_path / "host", clock=clock).known().revocations, "An older copy takes nothing back"
    with pytest.raises(KeysError, match="another identity"):
        keys.copy_for_host(desk.folder)
    with pytest.raises(KeyMissing):
        keys.copy_for_host(tmp_path / "host", key_ids=[first.key_id])


def test_newer_records_can_be_taken_in(keys, desk, tmp_path, clock):
    keys.add_working_key(PHRASE, BUY)
    host = keys.copy_for_host(tmp_path / "host")
    signer = host.signer(PHRASE)
    assert host.adopt(keys.evidence()) is False
    keys.rotate(PHRASE)
    mixed = keys.evidence()
    mixed = Evidence((7, *desk.evidence().identity_records, *mixed.identity_records), desk.evidence().delegations)
    assert host.adopt(mixed) is True, "Records of others in the same message do not matter"
    assert host.state.sequence == 1 and desk.identity not in host.known().states
    refused("NOT_AUTHORIZED", signer.sign, lookup(keys), "ask")
    broken = copy.deepcopy(keys.evidence().identity_records[1])
    broken["nonce"] = "changed"
    refused("SIGNATURE_INVALID", host.adopt, Evidence([broken]))


def test_nobody_else_can_revoke_a_key(keys, bank, clock):
    theirs = bank.evidence()
    worker = keys.add_working_key(PHRASE, BUY)
    foreign = identity.attach(records.build(
        "wwap.revocation", identity=bank.identity, identity_sequence="0", delegation_ids=[worker.delegation_id],
        effective_at=at(clock), reason="Mine now"), *bank._unlock_identity(PHRASE.encode(), ()))
    known = identity.gather(Evidence(theirs.identity_records, theirs.delegations, [foreign]), keys.known())
    assert known.revocations and standing(worker.delegation, known, clock.now()) is None
    assert keys.adopt(Evidence((), (), [foreign])) is False and not keys.known().revocations
    assert signing.current_evidence(known, keys.identity, clock.now()) == keys.evidence()
    assert signing.current_evidence(known, bank.identity, clock.now()).revocations == (foreign,)


def test_a_revocation_ends_no_key_that_is_newer_than_its_own_keys(keys, clock):
    old = keys._unlock_identity(PHRASE.encode(), ())
    keys.rotate(PHRASE)
    worker = keys.add_working_key(PHRASE, BUY)
    signed = keys.signer(PHRASE).sign(lookup(keys), "ask")
    known = replace(keys.known(), revocations=(identity.attach(records.build(
        "wwap.revocation", identity=keys.identity, identity_sequence="0", delegation_ids=[worker.delegation_id],
        effective_at=at(clock), reason="By a thief who has the old keys"), *old),))
    assert standing(worker.delegation, known, clock.now()) is None
    assert identity.check_statement(signed, "wwap.lookup", known, clock.now()), "A receiver reads it the same way"


def test_two_changes_with_one_number_are_shown_to_the_owner(keys, folder, clock, tmp_path):
    shutil.copytree(folder, tmp_path / "backup")
    restored = KeyFolder.open(tmp_path / "backup", clock=clock, cost=10)
    keys.rotate(PHRASE)
    restored.rotate(PHRASE)
    before = content(folder)
    with pytest.raises(Contradiction) as caught:
        keys.adopt(restored.evidence())
    assert caught.value.code == "IDENTITY_FORKED" and len(caught.value.records) == 2
    assert content(folder) == before


def test_a_restored_folder_first_takes_in_what_is_newer(keys, folder, clock, tmp_path):
    shutil.copytree(folder, tmp_path / "backup")
    keys.rotate(PHRASE)
    restored = KeyFolder.open(tmp_path / "backup", clock=clock, cost=10)
    restored.adopt(keys.evidence())
    with pytest.raises(KeyMissing, match="backup"):
        restored.rotate(PHRASE)


def test_the_export_has_what_the_owner_needs(keys, folder, clock, tmp_path):
    for days in (1, 90):
        keys.add_working_key(PHRASE, BUY, days=days)
    keys.revoke(PHRASE, keys.working_keys[1].key_id)
    assert keys.export(tmp_path / "stick") == tmp_path / "stick"
    names = files(tmp_path / "stick")
    assert names == [name for name in files(folder) if not name.startswith("working")] and len(names) == 2
    body = json.loads((tmp_path / "stick" / RECORDS).read_text())
    known = keys.known()
    assert body["identity_records"] == list(keys.state.records) and body["delegations"] == list(known.delegations)
    assert body["revocations"] == list(known.revocations) and len(known.delegations) == 2
    for path in content(tmp_path / "stick"):
        assert path.stat().st_mode & 0o077 == 0, path.name
    assert KeyFile.read(tmp_path / "stick" / names[0]).unlock(PHRASE)
    for place in (folder, folder / "copy"):
        with pytest.raises(KeysError, match="lost together"):
            keys.export(place)
    host = keys.copy_for_host(tmp_path / "host")
    with pytest.raises(KeyMissing, match="also_from"):
        host.export(tmp_path / "other")
    assert not (tmp_path / "other").exists()
    assert "export" not in " ".join(host.problems()), "A host without identity keys has nothing to export"
    assert host.export(tmp_path / "other", also_from=tmp_path / "stick")
    assert [name for name in files(tmp_path / "other")] == [name for name in names if not name.startswith(NEXT)]


def test_a_lost_computer_is_a_normal_case(folder, clock, tmp_path):
    keys = KeyFolder.create(folder, PHRASE, clock=clock, cost=10, next_folder=tmp_path / "next", next_passphrase=OTHER)
    for purposes in (BUY, SELL):
        keys.add_working_key(PHRASE, purposes)
    thief, partner = keys.signer(PHRASE), identity.gather(keys.evidence())
    keys.export(tmp_path / "stick")
    shutil.move(folder, tmp_path / "in the hands of a thief")

    restored = KeyFolder.restore(tmp_path / "new", tmp_path / "stick", clock=clock, cost=10)
    assert restored.identity == keys.identity and restored.problems() == []
    assert (tmp_path / "new").stat().st_mode & 0o777 == 0o700
    (revocation,) = restored.revoke(PHRASE, reason="The laptop was stolen")
    assert len(revocation["delegation_ids"]) == 2
    with restored.identity_signer(PHRASE) as owner:
        asked = owner.sign(question(restored, since=at(clock, -3600)), "recover")
        known = identity.gather(owner.evidence(), partner)
    assert identity.check_statement(asked, "wwap.open-operations", known, clock.now()) is None
    stolen = identity.attach(lookup(keys), next(iter(thief._pairs.values())))
    refused("NOT_AUTHORIZED", identity.check_statement, stolen, "wwap.lookup", known, clock.now())
    restored.rotate(PHRASE, next_from=tmp_path / "next", next_passphrase=OTHER)
    known = identity.gather(restored.evidence(), known)
    assert known.state(keys.identity).sequence == 1, "The thief had the identity keys as well"
    restored.add_working_key(PHRASE, BUY)
    signer = restored.signer(PHRASE)
    known = identity.gather(signer.evidence(), known)
    assert identity.check_statement(signer.sign(lookup(keys), "ask"), "wwap.lookup", known, clock.now())


def test_an_export_goes_on_with_the_folder(keys, folder, desk, clock, tmp_path):
    stick = tmp_path / "stick"
    keys.export(stick)
    assert "Use export" not in " ".join(keys.problems())
    before = files(stick)
    keys.rotate(PHRASE)
    assert "Use export" in " ".join(keys.problems())
    keys.export(stick)
    assert len(files(stick)) == 3 and set(before) - set(files(stick)) == {before[1]}, "The used next key has moved"
    keys.destroy_old_keys()
    keys.export(stick)
    assert files(stick) == files(folder), "What was destroyed here is destroyed there"
    worker = keys.add_working_key(PHRASE, BUY)
    assert "Use export" in " ".join(keys.problems()), "Nobody could revoke the new key after a loss"
    keys.export(stick)
    for path in content(stick):
        path.chmod(0o644)  # A USB stick often has no owners.
    older = KeyFolder.restore(tmp_path / "older", stick, clock=clock, cost=10)
    assert files(older.folder) == files(stick) and any(name.startswith(NEXT) for name in files(stick))
    keys.rotate(PHRASE)
    keys.export(stick)
    with pytest.raises(KeyMissing):
        older.export(stick)
    assert older.state.sequence == 2, "It has learnt from the export that its keys are replaced"
    assert KeyFolder.restore(tmp_path / "newest", stick, clock=clock, cost=10).evidence() == keys.evidence()
    assert keys.working_keys[0].delegation_id == worker.delegation_id
    with pytest.raises(KeysError, match="another identity"):
        desk.export(stick)
    (folder / EXPORTED).write_text("{}")
    assert "Use export" in " ".join(keys.problems()), "A note that cannot be read is no export"


def test_only_a_good_export_becomes_a_folder(keys, folder, clock, tmp_path):
    def restore(source, target="new"):
        return KeyFolder.restore(tmp_path / target, source, clock=clock, cost=10)

    stick = keys.export(tmp_path / "stick")
    with pytest.raises(KeysError, match="already"):
        restore(stick, "keys")
    with pytest.raises(KeyMissing, match=RECORDS):
        restore(tmp_path / "nothing")
    keys.add_working_key(PHRASE, BUY)
    with pytest.raises(KeyMissing, match="no key that is in force"):
        restore(keys.copy_for_host(tmp_path / "host").folder)
    body = json.loads((stick / RECORDS).read_text())
    body["identity_records"][0]["nonce"] = "changed"
    (stick / RECORDS).write_bytes(canonical(body))
    with pytest.raises(KeysError, match="cannot be used"):
        restore(stick)
    assert not (tmp_path / "new").exists()


def test_a_passphrase_can_change(keys, folder):
    keys.add_working_key(PHRASE, BUY)
    hosted = keys.add_working_key(PHRASE, BUY, working_passphrase="passphrase of the host")
    changed = keys.change_passphrase(PHRASE, OTHER)
    assert len(changed) == 3 and f"working-{hosted.key_id}.key" not in changed
    with pytest.raises(WrongPassphrase):
        keys.change_passphrase(PHRASE, OTHER)
    with pytest.raises(WrongPassphrase):
        keys.rotate(PHRASE)
    assert keys.rotate(OTHER)["sequence"] == "1", "The key set is still in the file of the next key"
    with pytest.raises(ValueError):
        keys.change_passphrase(OTHER, "short")


def test_a_change_of_passphrase_goes_on_after_a_crash(keys, folder, monkeypatch):
    keys.add_working_key(PHRASE, BUY)
    save, done = keys_module.save_key, []

    def once(*arguments, **options):
        if done:
            raise OSError("The disk is full")
        done.append(save(*arguments, **options))

    with monkeypatch.context() as patch:
        patch.setattr(keys_module, "save_key", once)
        with pytest.raises(OSError):
            keys.change_passphrase(PHRASE, OTHER)
    assert len(keys.change_passphrase(PHRASE, OTHER)) == 2
    assert keys.rotate(OTHER) and all(KeyFile.read(folder / name).unlock(OTHER) for name in files(folder))


def test_the_owner_hears_about_problems(keys, folder, clock, tmp_path):
    assert [text for text in keys.problems() if "offline storage" in text]
    shutil.rmtree(folder / NEXT)
    worker = keys.add_working_key(PHRASE, BUY, days=30)
    (reminder,) = keys.problems()
    assert "Use export" in reminder
    keys.export(tmp_path / "export")
    assert keys.problems() == []
    clock.tick(days=16)
    assert worker.key_id in " ".join(keys.problems())
    keys.add_working_key(PHRASE, ["ask"], days=30)
    assert worker.key_id in " ".join(keys.problems()), "The new key cannot do the same"
    renewed = keys.add_working_key(PHRASE, BUY, days=30)
    keys.export(tmp_path / "export")
    assert keys.problems() == []
    keys.revoke(PHRASE, renewed.key_id)
    assert worker.key_id in " ".join(keys.problems()), "The new key does not count any more"
    clock.tick(days=60)
    assert keys.problems() == [], "What has ended needs no renewal"


def test_a_key_change_that_needs_other_software_stops_everything(keys, folder, clock, monkeypatch):
    keys.add_working_key(PHRASE, BUY)
    signer, newer = keys.signer(PHRASE), KeyFolder.open(folder, clock=clock, cost=10)
    newer.rotate(PHRASE)  # Now with the last known suites
    for name in files(folder):
        if name.startswith(NEXT):
            (folder / name).unlink()
    later = _with_unknown_suite(newer, clock)
    assert newer.adopt(Evidence([later])) and newer.state.ended_by == later
    assert "not implemented here" in " ".join(newer.problems())
    assert KeyFolder.open(folder, clock=clock).evidence().identity_records[-1] == later
    refused("UNSUPPORTED_SUITE", signer.sign, lookup(keys), "ask")
    refused("UNSUPPORTED_SUITE", newer.add_working_key, PHRASE, BUY)
    refused("UNSUPPORTED_SUITE", newer.rotate, PHRASE)


def _with_unknown_suite(keys, clock):
    """Forge the commitment of the newest record, so that a key of an unknown suite can follow it."""
    public = {"suite": "future-suite", "public_key": "AAAA"}
    public["key_id"] = identity.key_id("future-suite", bytes(3))
    old = KeyFile.read(next(keys.folder.glob(f"identity-{keys.state.key_ids[0]}.key"))).unlock(PHRASE)
    first = KeyFile.read(keys.folder / f"identity-{keys.state.records[0]['keys'][0]['key_id']}.key").unlock(PHRASE)
    current = {name: value for name, value in keys.state.current.items() if name != "signatures"}
    current["next"] = {"threshold": 1, "keys_digest": identity.key_set_digest([public], 1)}
    current = identity.attach(current, first, old)
    path = keys.folder / RECORDS
    body = json.loads(path.read_text())
    body["identity_records"][1] = current
    path.write_bytes(canonical(body))
    keys._known, keys._seen = identity.Known(), None
    later = identity.attach(records.build(
        "wwap.identity", sequence="2", identity=keys.identity, previous=digest(current), keys=[public], threshold=1,
        next=None, nonce="nonce", issued_at=at(clock)), old)
    return {**later, "signatures": [*later["signatures"],
                                    {"suite": "future-suite", "key_id": public["key_id"], "value": "AAAA"}]}


def test_what_ended_long_ago_is_forgotten(keys, folder, clock):
    first = keys.add_working_key(PHRASE, BUY, days=1)
    second = keys.add_working_key(PHRASE, BUY, days=1)
    keys.revoke(PHRASE, first.key_id)
    clock.tick(days=30)
    keys.add_working_key(PHRASE, BUY)
    assert len(json.loads((folder / RECORDS).read_text())["delegations"]) == 3
    clock.tick(days=2)
    keys.add_working_key(PHRASE, BUY)
    body = json.loads((folder / RECORDS).read_text())
    assert first.delegation_id not in {item["delegation_id"] for item in body["delegations"]}
    assert body["revocations"] == [] and second.delegation_id in {
        item["delegation_id"] for item in body["delegations"]}, "Its key file is still here"


# What a signer refuses

@pytest.fixture
def signer(keys):
    keys.add_working_key(PHRASE, [*BUY, *SELL], limits=[limit()])
    return keys.signer(PHRASE)


def test_a_signer_checks_a_record_before_it_signs(signer, keys):
    good = lookup(keys)
    refused("NOT_AUTHORIZED", signer.sign, good, "spend")
    refused("BINDING_MISMATCH", signer.sign, {**good, "caller": raw_digest(b"stranger")}, "ask")
    refused("MALFORMED", signer.sign, {**good, "extra": 1}, "ask")
    refused("MALFORMED", signer.sign, {**good, "nonce": "not allowed!"}, "ask")
    refused("UNSUPPORTED_RECORD", signer.sign, {**good, "version": 2}, "ask")
    refused("UNSUPPORTED_RECORD", signer.sign, {**good, "type": "wwap.unknown"}, "ask")
    refused("NOT_AUTHORIZED", signer.sign, keys.state.current, None)
    with keys.identity_signer(PHRASE) as owner:
        refused("UNSUPPORTED_RECORD", owner.sign, {**good, "type": "wwap.key-set"}, None)
    refused("NOT_AUTHORIZED", signer.sign, {**EXAMPLES["decision"], "issuer": keys.identity}, "decide")
    refused("BINDING_MISMATCH", signer.sign, EXAMPLES["offline-payment"], "holder key")
    assert signer.sign(good, "ask")


def test_an_old_signature_does_not_stay(signer, keys, clock):
    receipt = {**_nothing_charged(keys, clock), "signatures": []}
    first = signer.sign(receipt, "record-payment")
    keys.rotate(PHRASE)
    keys.add_working_key(PHRASE, SELL)
    renewed = keys.signer(PHRASE)
    again = renewed.sign(first, "record-payment")
    assert digest(again) == digest(first) and len(again["signatures"]) == 1
    foreign = {**first, "signatures": [{**first["signatures"][0], "key_id": "k" + "0" * 32}]}
    assert renewed.sign(foreign, "record-payment") == again, "Only the issuer signs a receipt"
    assert receive(again, renewed, clock), "A signature by a replaced key would spoil the record"


def _nothing_charged(keys, clock):
    nothing = records.money("test:credit", 2, 0)
    return records.build(
        "wwap.receipt", receipt_id="receipt-1", revision="1", previous=None, issuer=keys.identity,
        caller=raw_digest(b"caller"), provider=raw_digest(b"desk"), operation_key="operation-1",
        acceptance_digest=raw_digest(b"acceptance"), answer_digest=None, rail="prepaid", charged=nothing,
        returned=nothing, still_chargeable=nothing, payees=[], status="booked", recorded_at=at(clock))


def test_a_critical_extension_of_the_agent_is_signed(signer, keys, clock):
    names = {"critical_extensions": ["example.com/rush/1"], "extensions": {"example.com/rush/1": True}}
    signed = signer.sign(lookup(keys, **names), "ask")
    known = identity.gather(signer.evidence())
    assert identity.check_statement(signed, "wwap.lookup", known, clock.now(), known_extensions=["example.com/rush/1"])


def test_a_wrong_signature_is_thrown_away(signer, keys, monkeypatch):
    monkeypatch.setattr(suites, "sign", lambda suite, *_: bytes(suites.SUITES[suite].signature_bytes))
    with pytest.raises(KeysError, match="thrown away"):
        signer.sign(lookup(keys), "ask")


def test_a_signer_cannot_leak_by_accident(signer, keys):
    secret = next(iter(signer._pairs.values())).secret
    assert repr(secret) not in repr(signer) and repr(secret) not in repr(vars(signer))
    assert signer.key_ids[0] in repr(signer)
    for leak in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="cannot be copied"):
            leak(signer)
    with signer:
        assert signer.sign(lookup(keys), "ask")
    assert signer.key_ids == [] and "no key" in repr(signer)
    with pytest.raises(KeysError, match="closed"):
        signer.sign(lookup(keys), "ask")


def test_the_key_that_fits_signs(keys, clock, bank, monkeypatch):
    first, second, third = sorted((_pair(QUICK) for _ in range(3)), key=lambda one: identity.key_object(one)["key_id"])
    ready = [second, first, third]  # The selling key is the first one in the list.
    monkeypatch.setattr(suites, "generate", lambda suite: ready.pop(0))
    short = keys.add_working_key(PHRASE, BUY, days=10, limits=[limit(keeper=bank.identity)])
    selling = keys.add_working_key(PHRASE, SELL, days=80)
    long = keys.add_working_key(PHRASE, BUY, days=20, limits=[limit(100)])
    signer = keys.signer(PHRASE, key_ids=[short.key_id, selling.key_id, long.key_id])

    def by(record, purpose, beside=()):
        return signer.sign(record, purpose, beside)["signatures"][0]["key_id"]

    assert by(lookup(keys), "ask") == long.key_id, "The one that lasts longest"
    assert by(_nothing_charged(keys, clock), "record-payment") == selling.key_id
    quote, acceptance = deal(keys, bank, 500)
    assert by(acceptance, "spend", [quote]) == short.key_id, "The other one has a lower limit"
    quote, acceptance = deal(keys, bank, 2000)
    error = refused("NOT_AUTHORIZED", signer.sign, acceptance, "spend", [quote])
    assert "limit" in error.detail, "The selling key is not the reason"
    assert {item["key"]["key_id"] for item in signer.evidence().delegations} == {
        short.key_id, selling.key_id, long.key_id}
    assert len(keys.signer(PHRASE, key_ids=[long.key_id]).evidence().delegations) == 1


# Promises of money

def deal(me, desk, price=200, *, keeper=None, most=None, number=1, **members):
    """A quote of the desk and an unsigned acceptance."""
    clock, keeper = me.clock, (keeper or desk).identity
    payees = [{"identity": desk.identity, "role": "provider", "amount": str(price)}] if price else []
    quote = desk.signer(PHRASE).sign(records.build(
        "wwap.quote", quote_id=f"quote-{number}", issuer=desk.identity, caller=me.identity,
        request_digest=raw_digest(b"request"), service_id="beams", price=records.money("test:credit", 2, price),
        rail="none" if not price else "prepaid" if keeper == desk.identity else "clearing", record_keeper=keeper,
        selected_profiles=[], issued_at=at(clock), expires_at=at(clock, 600),
        terms={"rights": ["read"], "deliver_within_seconds": 60, "retain_seconds": 86400,
               "refund": "full-if-undelivered", "payees": payees, "documents": []}, **members), "offer")
    return quote, records.build(
        "wwap.acceptance", operation_key=f"operation-{number}", caller=me.identity, audience=desk.identity,
        quote_digest=digest(quote), max_total=records.money("test:credit", 2, price if most is None else most),
        issued_at=at(clock), expires_at=at(clock, 300))


def test_an_acceptance_comes_with_its_quote(signer, keys, desk, clock):
    quote, acceptance = deal(keys, desk)
    error = refused("BINDING_MISMATCH", signer.sign, acceptance, "spend")
    assert "wwap.quote" in error.detail
    refused("BINDING_MISMATCH", signer.sign, acceptance, "spend", [deal(keys, desk, number=2)[0]])
    signed = signer.sign(acceptance, "spend", [quote])
    assert receive(signed, signer, clock).check_amount(acceptance["max_total"], desk.identity) is None
    refused("LIMIT_TOO_LOW", signer.sign, {**acceptance, "max_total": records.money("test:credit", 2, 199)}, "spend",
            [quote])
    clock.tick(seconds=300)
    refused("NOT_CURRENT", signer.sign, acceptance, "spend", [quote])
    with keys.identity_signer(PHRASE) as owner:
        refused("NOT_CURRENT", owner.sign, acceptance, "spend", [quote])
        refused("BINDING_MISMATCH", owner.sign, acceptance, "spend")
    refused("MALFORMED", signer.sign, acceptance, "spend", [{**quote, "extra": 1}])


def test_the_limit_of_the_record_keeper_counts(keys, desk, bank):
    keys.add_working_key(PHRASE, BUY, limits=[limit(100), limit(500, keeper=bank.identity)])
    signer = keys.signer(PHRASE)

    def sign(price, keeper=None, most=None):
        quote, acceptance = deal(keys, desk, price, keeper=keeper, most=most)
        return signer.sign(acceptance, "spend", [quote])

    assert sign(100) and sign(500, bank) and sign(0)
    refused("NOT_AUTHORIZED", sign, 101)
    refused("NOT_AUTHORIZED", sign, 50, most=101)
    refused("NOT_AUTHORIZED", sign, 501, bank)
    with keys.identity_signer(PHRASE) as owner:
        quote, acceptance = deal(keys, desk, 1_000_000)
        assert owner.sign(acceptance, "spend", [quote]), "The owner has no limit"


def euro(amount):
    return records.money("fiat:EUR", 6, amount)


def test_every_promise_of_money_counts(keys, bank):
    me, other = keys.identity, bank.identity
    order = {**EXAMPLES["order"], "record_keeper": other}
    order["slices"] = [{**order["slices"][0], "payee": me}]
    settlement = {**EXAMPLES["settlement"], "issuer": me, "order_digest": digest(order), "deadline": None}
    assert promises(settlement, me, [order]) == [Promise(euro(5), other)]
    assert promises(settlement, other, [order]) == []
    assert promises({**EXAMPLES["obligation"], "debtor": me}, me) == [Promise(euro(5), None)]
    hold = {**EXAMPLES["hold"], "issuer": other}
    pledge = {**EXAMPLES["pledge"], "issuer": me, "hold_digest": digest(hold)}
    assert promises(pledge, me, [hold]) == [Promise(euro(5), other)]
    payment = {**EXAMPLES["payment"], "issuer": me, "record_keeper": other}
    assert promises(payment, me) == [Promise(euro(5), other)] and promises(payment, other) == []
    allowance = {**EXAMPLES["allowance"], "issuer": other, "owner": me}
    assert promises(allowance, me) == [Promise(euro(5), other)] and promises(allowance, other) == []
    strange = {**order, "record_keeper": raw_digest(b"stranger")}
    trial = {**EXAMPLES["trial"], "underwriter": me, "max_loss": euro(7), "order_digest": digest(order)}
    assert promises(trial, me, [hold, strange, order]) == [Promise(euro(7), other)], "Where the work order is"
    assert promises(trial, trial["worker"], [order]) == [Promise(euro(5), None)], "A plain debt"
    assert promises({**trial, "worker": me}, me, [order]) == [Promise(euro(7), other), Promise(euro(5), None)]
    refused("BINDING_MISMATCH", promises, trial, me, [strange])
    assert promises(settlement, me, [hold, strange, order]) == [Promise(euro(5), other)]
    proposal = copy.deepcopy(EXAMPLES["clearing-proposal"])
    proposal["entries"].append({**proposal["entries"][0], "reduce": "2", "obligation_digest": raw_digest(b"second")})
    proposal["entries"].sort(key=lambda entry: entry["obligation_digest"])
    creditor = proposal["entries"][0]["creditor"]
    consent = {**EXAMPLES["clearing-consent"], "issuer": creditor, "proposal_digest": digest(proposal)}
    assert promises(consent, creditor, [proposal]) == [Promise(euro(7), None)]
    assert promises(consent, me, [proposal]) == []
    for name in ("close", "dispute", "dispute-answer", "clearing-release"):
        assert promises({**EXAMPLES.get(name, {}), "type": f"wwap.{name}"}, me) == []
    wrong = {**settlement, "order_digest": digest(hold)}
    refused("BINDING_MISMATCH", promises, wrong, me, [hold])
    refused("UNSUPPORTED_RECORD", promises, {"type": "wwap.something-new"}, me)


def test_the_signer_knows_every_record_that_spends():
    """A new record type of the standard needs a decision here before anybody can sign it."""
    def is_decided(name):
        try:
            promises({"type": name}, "")
        except KeyError:
            pass  # The type is known, and this record has no members.
        except Refused as error:
            return error.code != "UNSUPPORTED_RECORD"
        return True

    entries = data.registry("record-types")
    spending = [name for name, entry in entries.items() if "spend" in (entry["purpose"] or "")]
    # The shared registry also lists profiles outside Core, Trade and Mesh.
    # They must stay refused until the signer accounts for their commitments.
    unavailable = {"wwap.transfer", "wwap.call", "wwap.budget", "wwap.budget-use"}
    assert len(spending) > 10 and {name for name in spending if not is_decided(name)} == unavailable
    for name in unavailable:
        refused("UNSUPPORTED_RECORD", promises, {"type": name, "issuer": "buyer"}, "buyer")
    asked = ", ".join(f"{purpose} for the {member}" for member, purpose in signing._PURPOSES["wwap.allowance"].items())
    assert sorted(entries["wwap.allowance"]["purpose"].split(", ")) == sorted(asked.split(", "))


@pytest.mark.parametrize("name, member", [
    ("settlement", "issuer"), ("pledge", "issuer"), ("trial", "underwriter"), ("trial", "worker"),
    ("clearing-consent", "issuer")])
def test_a_promise_needs_the_record_that_names_the_money(keys, name, member):
    keys.add_working_key(PHRASE, BUY, limits=[limit(asset="fiat:EUR")])
    record = {**EXAMPLES[name], member: keys.identity}
    error = refused("BINDING_MISMATCH", keys.signer(PHRASE).sign, record, "spend")
    assert "Give the signer" in error.detail


def test_a_debt_needs_an_entry_for_every_record_keeper(keys, bank, clock):
    debt = {**EXAMPLES["obligation"], "debtor": keys.identity}
    keys.add_working_key(PHRASE, BUY, days=10, limits=[limit(keeper=bank.identity, asset="fiat:EUR")])
    refused("NOT_AUTHORIZED", keys.signer(PHRASE).sign, debt, "spend")
    keys.add_working_key(PHRASE, BUY, days=5, limits=[limit(asset="fiat:EUR")])
    signer = keys.signer(PHRASE)
    assert receive(signer.sign(debt, "spend"), signer, clock)


def first_job(worker, underwriter, keeper, **members):
    """A trial and the work order that it names. They keep the rules of TRD-030."""
    trial, order = EXAMPLES["trial"], EXAMPLES["order"]
    part = {**order["slices"][0], "payee": worker, "event_by": trial["evaluator"], "depends_on": []}
    order = {**order, "issuer": worker, "caller": trial["caller"], "record_keeper": keeper, "price": euro(10),
             "extensions": {"arbiter-from/1": "caller"}, "critical_extensions": ["arbiter-from/1"],
             "decide_within_seconds": 86400, "object_within_seconds": 172800, "slices": [
                 {**part, "slice_id": "rest", "event": "approved", "if_silent": "return"},
                 {**part, "slice_id": "sure", "event": "delivered", "if_silent": "release"}], **members}
    return {**trial, "worker": worker, "underwriter": underwriter, "order_digest": digest(order), "signatures": []}, \
        order


@pytest.mark.parametrize("signatures", [7, [7], [{"key_id": []}], [{"key_id": "k" + "0" * 32}]])
def test_a_trial_with_odd_signatures_is_refused(keys, bank, signatures):
    keys.add_working_key(PHRASE, BUY, limits=[limit(asset="fiat:EUR")])
    trial, order = first_job(keys.identity, bank.identity, bank.identity)
    refused("MALFORMED", keys.signer(PHRASE).sign, {**trial, "signatures": signatures}, "spend", [order])


def test_two_people_sign_a_trial(keys, bank, clock):
    for person in (keys, bank):
        person.add_working_key(PHRASE, BUY, limits=[limit(asset="fiat:EUR")])
    trial, order = first_job(keys.identity, bank.identity, bank.identity)
    mine, theirs = keys.signer(PHRASE), bank.signer(PHRASE)
    signed = mine.sign(mine.sign(trial, "spend", [order]), "spend", [order])
    signed = theirs.sign(signed, "spend", [order])
    assert len(signed["signatures"]) == 2, "The signature of the other one stays, and an own one does not repeat"
    known = identity.gather(theirs.evidence(), identity.gather(mine.evidence()))
    assert set(trade.trial_signers(signed, order, known, clock.now())) == {keys.identity, bank.identity}

    class Everybody:
        identity = keys.identity

        def known(self):
            return known

    knowing = WorkingKeySigner(Everybody(), mine._pairs.values(), clock)
    assert len(knowing.sign(signed, "spend", [order])["signatures"]) == 2, "A known key of somebody else is not own"


def test_a_trial_counts_where_its_work_order_is(keys, bank, desk):
    keys.add_working_key(PHRASE, BUY, limits=[limit(4, 4, asset="fiat:EUR"), limit(5, 5, bank.identity, "fiat:EUR")])
    signer = keys.signer(PHRASE)
    trial, order = first_job(desk.identity, keys.identity, bank.identity)
    assert signer.sign(trial, "spend", [order]), "The cover is at the bank, whose entry allows 5"
    trial, order = first_job(desk.identity, keys.identity, desk.identity)
    refused("NOT_AUTHORIZED", signer.sign, trial, "spend", [order])
    trial, order = first_job(keys.identity, bank.identity, bank.identity)
    refused("NOT_AUTHORIZED", signer.sign, trial, "spend", [order])


def test_a_work_order_that_harms_the_newcomer_is_not_signed(keys, bank, clock):
    keys.add_working_key(PHRASE, BUY, limits=[limit(asset="fiat:EUR")])
    people = keys.identity, bank.identity, bank.identity
    (trial, order), (fair, its_order) = first_job(*people, if_undecided="caller"), first_job(*people)
    with keys.identity_signer(PHRASE) as owner:
        for signer in (keys.signer(PHRASE), owner):
            refused("BINDING_MISMATCH", signer.sign, trial, "spend", [order])
            assert signer.sign(fair, "spend", [its_order])
        clock.tick(seconds=300)
        for signer in (keys.signer(PHRASE), owner):
            refused("NOT_CURRENT", signer.sign, fair, "spend", [its_order])


# What the caller of an order pays out

def ordered(caller, keeper, payee):
    """An order whose only slice waits for the caller, and the records with which the caller releases it."""
    order = {**EXAMPLES["order"], "caller": caller, "record_keeper": keeper}
    order["slices"] = [{**order["slices"][0], "payee": payee, "event_by": caller}]
    return (order, {**EXAMPLES["event"], "issuer": caller, "order_digest": digest(order)},
            {**EXAMPLES["settlement"], "issuer": caller, "order_digest": digest(order), "deadline": None})


def test_a_caller_that_pays_out_needs_an_entry_and_no_new_total(keys, bank, desk, clock, tmp_path):
    order, event, settlement = ordered(keys.identity, bank.identity, desk.identity)
    paid = [Promise(euro(5), bank.identity, False)]
    assert promises(event, keys.identity, [order]) == paid == promises(settlement, keys.identity, [order])
    assert promises({**event, "result": "not-met"}, keys.identity) == []
    assert promises({**event, "issuer": desk.identity}, desk.identity, [order]) == [], "It pays nothing out"
    wrong = {**order, "slices": [{**order["slices"][0], "slice_id": "another"}]}
    for record in (event, settlement):
        refused("BINDING_MISMATCH", promises, record, keys.identity)
        refused("BINDING_MISMATCH", promises, {**record, "order_digest": digest(wrong)}, keys.identity, [wrong])

    def sign(record, purpose, *purposes, **limits):
        worker = keys.add_working_key(PHRASE, purposes, limits=[limit(asset="fiat:EUR", **limits)] if limits else ())
        return keys.signer(PHRASE, key_ids=worker.key_id).sign(record, purpose, [order])

    assert sign({**event, "result": "not-met"}, "serve", "serve")
    refused("NOT_AUTHORIZED", sign, event, "serve", "serve", per_operation=5, total=5)
    refused("NOT_AUTHORIZED", sign, event, "serve", "serve", "spend")
    refused("NOT_AUTHORIZED", sign, event, "serve", "serve", "spend", per_operation=4, total=9)
    refused("NOT_AUTHORIZED", sign, settlement, "spend", "spend", per_operation=4, total=9)
    assert sign(event, "serve", "serve", "spend", per_operation=5, total=5)
    worker = keys.add_working_key(PHRASE, ["serve", "spend"], limits=[limit(5, 5, asset="fiat:EUR")])
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False) as count:
        signer = keys.signer(PHRASE, key_ids=worker.key_id, count=count)
        for number in range(2):
            assert signer.sign({**event, "event_id": f"event-{number}"}, "serve", [order])
            assert signer.sign({**settlement, "settlement_id": f"settlement-{number}"}, "spend", [order])
        assert signer.sign({**EXAMPLES["obligation"], "debtor": keys.identity}, "spend"), "The total is untouched"


# Payments and allowances

@pytest.fixture(scope="module")
def holder():
    """The key in the device that pays while it is offline."""
    return _pair(QUICK)


def payment(me, keeper, payee, amount=300, number=1):
    return records.build(
        "wwap.payment", payment_id=f"payment-{number}", issuer=me.identity, record_keeper=keeper.identity,
        payee=payee.identity, amount=records.money("test:credit", 2, amount), issued_at=at(me.clock),
        expires_at=at(me.clock, 300), **{"for": None})


def allowance(me, keeper, holder, ceiling=300, **members):
    clock = me.clock
    return records.build("wwap.allowance", **{
        "allowance_id": "allowance-1", "issuer": keeper.identity, "holder": identity.key_object(holder),
        "owner": me.identity, "payee": None, "ceiling": records.money("test:credit", 2, ceiling),
        "not_before": at(clock), "expires_at": at(clock, 3600), "present_by": at(clock, 7200), "overflow": "share",
        "issued_at": at(clock), **members})


def offline(given, holder, payee, amount, pays, number=1):
    """A payment by the device."""
    return identity.attach(records.build("wwap.offline-payment", **{
        "payment_id": f"offline-{number}", "allowance_digest": digest(given), "payee": payee.identity,
        "amount": {**given["ceiling"], "amount": str(amount)}, "sequence": str(number),
        "previous": None if number == 1 else raw_digest(b"previous"), "pays": pays,
        "issued_at": given["issued_at"]}), holder)


def test_the_owner_and_the_record_keeper_sign_an_allowance(keys, bank, desk, holder, clock):
    keys.add_working_key(PHRASE, BUY, limits=[limit()])
    given = allowance(keys, bank, holder)
    mine, theirs = keys.signer(PHRASE), bank.signer(PHRASE)
    assert "needs the purpose spend" in refused("NOT_AUTHORIZED", mine.sign, given, "record-payment").detail
    assert "needs the purpose record-payment" in refused("NOT_AUTHORIZED", theirs.sign, given, "spend").detail
    refused("BINDING_MISMATCH", desk.signer(PHRASE).sign, given, "record-payment")
    both = theirs.sign(mine.sign(given, "spend"), "record-payment")
    known = identity.gather(theirs.evidence(), identity.gather(mine.evidence()))
    trade.check_allowance(both, trade.allowance_signers(both, known, clock.now()))
    own = allowance(bank, bank, holder)
    refused("NOT_AUTHORIZED", theirs.sign, own, "record-payment")
    bank.add_working_key(PHRASE, ["record-payment", "spend"], limits=[limit()])
    signed = bank.signer(PHRASE).sign(own, "record-payment")
    known = identity.gather(bank.evidence())
    trade.check_allowance(signed, trade.allowance_signers(signed, known, clock.now()))


def test_a_key_that_signs_an_allowance_lasts_as_long(keys, bank, holder, clock):
    keys.add_working_key(PHRASE, BUY, limits=[limit()], days=1)
    signer = keys.signer(PHRASE)
    late, good = (allowance(keys, bank, holder, present_by=at(clock, seconds)) for seconds in (86401, 86400))
    assert "present_by" in refused("NOT_AUTHORIZED", signer.sign, late, "spend").detail
    assert signer.sign(good, "spend")
    keys.revoke(PHRASE, effective_at=clock.now() + timedelta(seconds=86399))
    refused("NOT_AUTHORIZED", signer.sign, good, "spend")
    shown = records.build("wwap.payment-presented", payment_digest=raw_digest(b"payment"), issuer=bank.identity,
                          presented_at=at(clock), present_by=at(clock, 86400 * 300), total=None, paid=None)
    assert bank.signer(PHRASE).sign(shown, "record-payment"), "This date binds the allowance and not the statement"


# The count of a separate signer

@pytest.fixture
def count(keys, clock, tmp_path):
    keys.add_working_key(PHRASE, BUY, limits=[limit(300, 500)])
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False) as made:
        yield made


def test_the_total_counts_over_everything(keys, count, desk, bank, clock, tmp_path):
    signer = keys.signer(PHRASE, count=count)
    quote, acceptance = deal(keys, desk, 300)
    first = signer.sign(acceptance, "spend", [quote])
    assert signer.sign(acceptance, "spend", [quote]) == first, "The same promise counts once"
    refused("NOT_AUTHORIZED", _buy, signer, keys, bank, 201, number=2)
    count.close()
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False) as again:
        signer = keys.signer(PHRASE, count=again)
        refused("NOT_AUTHORIZED", _buy, signer, keys, bank, 201, number=3)
        assert _buy(signer, keys, bank, 200, number=4) and _buy(signer, keys, desk, 0, number=5)
        refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, number=6)
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False):
        pass  # The block above has let go of the file.


def _buy(signer, keys, desk, price, number, most=None):
    quote, acceptance = deal(keys, desk, price, number=number, most=most)
    return quote, signer.sign(acceptance, "spend", [quote])


def test_a_debt_counts_as_well(keys, clock, tmp_path):
    keys.add_working_key(PHRASE, BUY, limits=[limit(5, 9, asset="fiat:EUR")])
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False) as made:
        signer = keys.signer(PHRASE, count=made)
        debt = {**EXAMPLES["obligation"], "debtor": keys.identity}
        assert signer.sign(debt, "spend")
        refused("NOT_AUTHORIZED", signer.sign, {**debt, "obligation_id": "second"}, "spend")


def receipt(desk, quote, acceptance, charged=0, still=0, *, revision=1, previous=None, **members):
    clock = desk.clock
    units = {name: records.money("test:credit", 2, amount) for name, amount in (
        ("charged", charged), ("returned", 0), ("still_chargeable", still))}
    payees = [{**quote["terms"]["payees"][0], "amount": str(charged)}] if charged else []
    return desk.signer(PHRASE).sign(records.build(
        "wwap.receipt", receipt_id="receipt-1", revision=str(revision), previous=previous, issuer=desk.identity,
        caller=acceptance["caller"], provider=quote["issuer"], operation_key=acceptance["operation_key"],
        acceptance_digest=digest(acceptance), answer_digest=raw_digest(b"answer") if charged else None,
        rail=quote["rail"], payees=payees, status="booked", recorded_at=at(clock), **units, **members),
        "record-payment")


def test_only_the_record_keeper_makes_a_counted_amount_free(keys, count, desk, bank):
    signer = keys.signer(PHRASE, count=count)
    quote, accepted = _buy(signer, keys, desk, 200, 1, most=300)
    waiting = receipt(desk, quote, accepted, still=200)
    signer.settle(quote, accepted, [waiting], desk.evidence())
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 301, 2)
    done = receipt(desk, quote, accepted, charged=100, revision=2, previous=digest(waiting))
    signer.settle(quote, accepted, [done], desk.evidence())
    signer.settle(quote, accepted, [waiting], desk.evidence())
    second = _buy(signer, keys, desk, 300, 3)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 101, 4)
    assert _buy(signer, keys, desk, 100, 5), "An older receipt takes nothing back"

    def settle(code, *arguments):
        refused(code, signer.settle, *arguments)

    settle("BINDING_MISMATCH", *second, [receipt(bank, *second)], bank.evidence())
    settle("BINDING_MISMATCH", *second, [done], desk.evidence())
    settle("BINDING_MISMATCH", quote, second[1], [done], desk.evidence())
    settle("SIGNATURE_INVALID", *second, [{**receipt(desk, *second), "receipt_id": "changed"}], desk.evidence())
    settle("BINDING_MISMATCH", *second, [receipt(bank, *second)], desk.evidence())
    forged = {**second[0], "record_keeper": bank.identity, "rail": "clearing"}
    settle("BINDING_MISMATCH", forged, second[1], [receipt(bank, forged, second[1])], bank.evidence())
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 6)
    with pytest.raises(StoreError):
        signer.settle(*deal(keys, desk, number=9), [], desk.evidence())


def test_a_signer_without_a_count_has_nothing_to_settle(signer, keys, desk):
    quote, acceptance = deal(keys, desk)
    assert signer.settle(quote, acceptance, [], desk.evidence()) is None
    assert signer.settle_promise(acceptance, quote, desk.evidence()) is None


def test_a_receipt_with_a_new_last_day_frees_nothing(keys, count, desk, clock):
    signer = keys.signer(PHRASE, count=count)
    quote, accepted = _buy(signer, keys, desk, 300, 1)
    waiting = receipt(desk, quote, accepted, still=300)
    moved = receipt(desk, quote, accepted, still=300, revision=2, previous=digest(waiting),
                    extensions={"charge-until/1": at(clock, 7200)})
    signer.settle(quote, accepted, [waiting, moved], desk.evidence())
    clock.tick(seconds=7201)
    signer.settle(quote, accepted, [moved], desk.evidence())
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 201, 2)
    with pytest.raises(Refused, match="never critical"):
        receipt(desk, quote, accepted, still=300, extensions={"charge-until/1": at(clock)},
                critical_extensions=["charge-until/1"])
    signer.settle(quote, accepted, [receipt(desk, quote, accepted, revision=3, previous=digest(moved))],
                  desk.evidence())
    assert _buy(signer, keys, desk, 300, 3), "Only a receipt that charges nothing makes it free"


def result_of(keeper, record, result):
    return keeper.signer(PHRASE).sign(records.build(
        "wwap.payment-result", payment_digest=digest(record), issuer=keeper.identity, result=result,
        recorded_at=at(keeper.clock)), "record-payment")


def presented(keeper, record, total=None, paid=None, after=0):
    return keeper.signer(PHRASE).sign(records.build(
        "wwap.payment-presented", payment_digest=digest(record), issuer=keeper.identity,
        presented_at=at(keeper.clock, after), present_by=at(keeper.clock, 7200),
        total=None if total is None else str(total),
        paid=None if paid is None else str(paid)), "record-payment")


def test_a_payment_counts_until_it_is_refused(keys, count, desk, bank):
    signer = keys.signer(PHRASE, count=count)
    refused("NOT_AUTHORIZED", signer.sign, payment(keys, bank, desk, 301), "spend")
    paid = signer.sign(payment(keys, bank, desk, 300), "spend")
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 201, 1)
    signer.settle_promise(paid, result_of(bank, paid, "booked"), bank.evidence())
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 201, 2)
    second = signer.sign(payment(keys, bank, desk, 200, 2), "spend")
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 3)
    good = result_of(bank, second, "refused")
    refused("BINDING_MISMATCH", signer.settle_promise, second, result_of(desk, second, "refused"), desk.evidence())
    refused("BINDING_MISMATCH", signer.settle_promise, paid, good, bank.evidence())
    changed = {**good, "signatures": result_of(desk, second, "refused")["signatures"]}
    refused("SIGNATURE_INVALID", signer.settle_promise, second, changed, bank.evidence())
    refused("UNSUPPORTED_RECORD", signer.settle_promise, {**EXAMPLES["obligation"]}, good, bank.evidence())
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 4)
    signer.settle_promise(second, good, bank.evidence())
    assert _buy(signer, keys, desk, 200, 5), "Refused is final, so the money is free"


def paying(signer, keys, desk, bank, holder, given, price=200, *, number=1, amount=None, pays=None, **members):
    """Sign an acceptance that comes with a payment from the allowance `given`."""
    quote, acceptance = deal(keys, desk, price, keeper=bank, number=number, **members)
    paid = offline(given, holder, desk, price if amount is None else amount, pays or digest(acceptance), number)
    return quote, signer.sign(acceptance, "spend", [quote, paid, given]), paid


def test_a_purchase_that_an_allowance_pays_counts_once(keys, count, desk, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 201, 9)
    quote, accepted, paid = paying(signer, keys, desk, bank, holder, given)
    assert signer.sign(accepted, "spend", [paid, given, quote]) == accepted, "The same purchase again"
    assert signer.sign(accepted, "spend", [quote]) == accepted, "And without the payment"
    refused("BINDING_MISMATCH", paying, signer, keys, desk, bank, holder, given, 301, number=2)
    error = refused("NOT_AUTHORIZED", paying, signer, keys, desk, bank, holder, given, 101, number=3)
    assert "ceiling" in error.detail
    assert paying(signer, keys, desk, bank, holder, given, 100, number=4)
    assert _buy(signer, keys, desk, 200, 5), "300 are counted for the allowance, and nothing for its purchases"
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 6)


def test_one_payment_pays_one_purchase(keys, count, desk, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    order = {"extensions": {"order/1": {"order_digest": raw_digest(b"order")}}, "critical_extensions": ["order/1"]}
    first, second = (deal(keys, desk, 100, keeper=bank, number=number) for number in (1, 2))
    paid = offline(given, holder, desk, 100, digest(first[1]))
    assert signer.sign(first[1], "spend", [first[0], paid, given])
    refused("BINDING_MISMATCH", signer.sign, second[1], "spend", [second[0], paid, given])
    held = deal(keys, desk, 100, keeper=bank, number=3, **order)
    for pays in (digest(held[1]), raw_digest(b"order")):  # An order needs a hold (TRD-025)
        refused("BINDING_MISMATCH", signer.sign, held[1], "spend",
                [held[0], offline(given, holder, desk, 100, pays, 2), given])


def test_only_a_payment_for_this_purchase_takes_the_place_of_its_charge(keys, count, desk, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    quote, acceptance = deal(keys, desk, 200, keeper=bank)
    good = offline(given, holder, desk, 200, digest(acceptance))

    def sign(code, *beside):
        refused(code, signer.sign, acceptance, "spend", [quote, *beside])

    sign("BINDING_MISMATCH", good)
    sign("BINDING_MISMATCH", given, good, offline(given, holder, desk, 1, digest(acceptance), 2))
    for payee, pays in ((desk, raw_digest(b"other")), (desk, None), (bank, digest(acceptance))):
        sign("BINDING_MISMATCH", given, offline(given, holder, payee, 200, pays))
    for amount in (199, 201):  # It is the price (TRD-026)
        sign("BINDING_MISMATCH", given, offline(given, holder, desk, amount, digest(acceptance)))
    anybody = {**given, "payee": None}
    sign("BINDING_MISMATCH", anybody, offline(anybody, holder, desk, 200, digest(acceptance)))
    sign("SIGNATURE_INVALID", given, offline(given, _pair(QUICK), desk, 200, digest(acceptance)))
    strange = signer.sign(allowance(keys, desk, holder, 200, payee=desk.identity, allowance_id="allowance-2"), "spend")
    sign("BINDING_MISMATCH", strange, offline(strange, holder, desk, 200, digest(acceptance)))
    euros = {**given, "ceiling": euro(200)}
    sign("ASSET_MISMATCH", euros, offline(euros, holder, desk, 200, digest(acceptance)))
    foreign = {**given, "owner": desk.identity}
    sign("BINDING_MISMATCH", foreign, offline(foreign, holder, desk, 200, digest(acceptance)))
    unknown = allowance(keys, bank, holder, 300, payee=desk.identity, allowance_id="allowance-3")
    unknown["signatures"] = given["signatures"]
    sign("BINDING_MISMATCH", unknown, offline(unknown, holder, desk, 200, digest(acceptance)))
    assert signer.sign(acceptance, "spend", [quote, good, given])


def test_a_settled_allowance_frees_what_nobody_took(keys, count, desk, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300), "spend")
    paid = offline(given, holder, bank, 50, None)

    def settle(code, reply, by=bank, about=paid):
        refused(code, signer.settle_promise, given, reply, by.evidence(), about)

    settle("BINDING_MISMATCH", presented(desk, paid, 50, 50), desk)
    settle("BINDING_MISMATCH", presented(bank, paid, 50, 50), about=None)
    settle("BINDING_MISMATCH", presented(bank, paid, 50, 50), about=offline(given, holder, bank, 51, None))
    other = offline({**given, "allowance_id": "another"}, holder, bank, 50, None)
    settle("BINDING_MISMATCH", presented(bank, other, 50, 50), about=other)
    signer.settle_promise(given, presented(bank, paid), bank.evidence(), paid)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 201, 1)
    signer.settle_promise(given, presented(bank, paid, 50, 50), bank.evidence(), paid)
    assert _buy(signer, keys, desk, 300, 2) and _buy(signer, keys, desk, 150, 3)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 4)
    refused("BINDING_MISMATCH", paying, signer, keys, desk, bank, holder, given, 1, number=5)


def test_an_allowance_for_everybody_pays_no_purchase(keys, count, desk, bank, holder):
    """The allowance names the provider of the purchase (TRD-026)."""
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300), "spend")
    refused("BINDING_MISMATCH", paying, signer, keys, desk, bank, holder, given, 200)


def test_a_purchase_that_was_charged_nothing_is_free(keys, count, desk, bank, holder):
    """The payment came in time, so its acceptance is never charged again. `total` still counts it."""
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    *_, paid = paying(signer, keys, desk, bank, holder, given, 40)
    signer.settle_promise(given, presented(bank, paid, 0, 0), bank.evidence(), paid)  # In time, and yet not in `total`
    assert _buy(signer, keys, desk, 300, 2)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 161, 3)
    signer.settle_promise(given, presented(bank, paid, 40, 0), bank.evidence(), paid)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 161, 4)
    assert _buy(signer, keys, desk, 160, 5), "40 count once, and not for the ceiling and the purchase"


def test_a_purchase_whose_payment_never_arrived_stays_counted(keys, count, desk, bank, holder):
    signer = keys.signer(PHRASE, count=count)
    given = signer.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    quote, hidden, _ = paying(signer, keys, desk, bank, holder, given, 200)
    *_, shown = paying(signer, keys, desk, bank, holder, given, 40, number=2)
    signer.settle_promise(given, presented(bank, shown, 40, 0, after=7200), bank.evidence(), shown)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 221, 3)  # It came too late and can still be charged
    signer.settle_promise(given, presented(bank, shown, 40, 40), bank.evidence(), shown)
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 261, 4)
    signer.settle(quote, hidden, [receipt(bank, quote, hidden, charged=10)], bank.evidence())
    signer.settle_promise(given, presented(bank, shown, 40, 40), bank.evidence(), shown)
    signer.settle_promise(given, presented(bank, shown, 0, 0, after=7200), bank.evidence(), shown)
    assert _buy(signer, keys, desk, 300, 5) and _buy(signer, keys, desk, 150, 6), "40 were paid and 10 charged"
    refused("NOT_AUTHORIZED", _buy, signer, keys, desk, 1, 7)  # The lower total freed nothing


@pytest.fixture
def buyer(keys, count):
    """A signer with a second working key and a total of 300. The key of `count` signs the allowances."""
    return keys.signer(PHRASE, key_ids=[keys.add_working_key(PHRASE, BUY, limits=[limit(300, 300)]).key_id],
                       count=count)


@pytest.fixture
def giver(keys, count):
    return keys.signer(PHRASE, count=count)


def test_a_purchase_from_an_allowance_counts_for_the_key_that_accepts_it(keys, giver, buyer, desk, bank, holder):
    """The acceptance alone lets the provider charge, and another key signed the allowance (WIR-022)."""
    given = giver.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    quote, accepted, paid = paying(buyer, keys, desk, bank, holder, given, 200)
    assert buyer.sign(accepted, "spend", [quote, paid, given]) == accepted
    refused("NOT_AUTHORIZED", _buy, buyer, keys, desk, 101, 2)
    assert _buy(giver, keys, desk, 200, 3), "It takes nothing from the key of the allowance"
    refused("NOT_AUTHORIZED", _buy, giver, keys, desk, 1, 4)
    giver.settle_promise(given, presented(bank, paid, 200, 200), bank.evidence(), paid)
    refused("NOT_AUTHORIZED", _buy, buyer, keys, desk, 101, 5)
    buyer.settle(quote, accepted, [receipt(bank, quote, accepted, charged=200)], bank.evidence())
    refused("NOT_AUTHORIZED", _buy, buyer, keys, desk, 101, 6)
    refused("NOT_AUTHORIZED", _buy, giver, keys, desk, 101, 7)
    assert _buy(buyer, keys, desk, 100, 8) and _buy(giver, keys, desk, 100, 9)


def test_a_key_stays_below_its_total_at_two_record_keepers(keys, giver, buyer, desk, bank, holder):
    """Each record keeper sees only its own part, so only this count can refuse the second one."""
    small = [giver.sign(allowance(keys, keeper, holder, 200, payee=seller.identity,
                                   allowance_id=f"allowance-{number}"), "spend")
             for number, (keeper, seller) in enumerate(((bank, desk), (desk, bank)), 1)]
    assert paying(buyer, keys, desk, bank, holder, small[0], 200)
    refused("NOT_AUTHORIZED", paying, buyer, keys, bank, desk, holder, small[1], 101, number=2)
    assert paying(buyer, keys, bank, desk, holder, small[1], 100, number=3)


def test_a_hidden_payment_costs_the_key_that_accepted(keys, giver, buyer, desk, bank, holder):
    """The provider charged in the ordinary way. The ceiling is free again, and the charge counts for its own key."""
    given = giver.sign(allowance(keys, bank, holder, 300, payee=desk.identity), "spend")
    quote, accepted, _ = paying(buyer, keys, desk, bank, holder, given, 200)
    shown = offline(given, holder, desk, 40, None, 2)
    giver.settle_promise(given, presented(bank, shown, 40, 40), bank.evidence(), shown)
    assert _buy(giver, keys, desk, 300, 2) and _buy(giver, keys, desk, 160, 3)
    refused("NOT_AUTHORIZED", _buy, giver, keys, desk, 1, 4)
    refused("NOT_AUTHORIZED", _buy, buyer, keys, desk, 101, 5)
    buyer.settle(quote, accepted, [receipt(bank, quote, accepted, charged=10)], bank.evidence())
    assert _buy(buyer, keys, desk, 290, 6)
    refused("NOT_AUTHORIZED", _buy, buyer, keys, desk, 1, 7)


def test_after_a_loss_only_a_new_key_can_spend(keys, count, desk, clock, tmp_path):
    signer = keys.signer(PHRASE, count=count)
    count.close()
    shutil.copytree(tmp_path / "count", tmp_path / "backup")
    with SpendingCount.open(tmp_path / "count", keys.identity, clock, flush_disk=False) as again:
        _buy(keys.signer(PHRASE, count=again), keys, desk, 300, 1)
    shutil.copy(tmp_path / "count" / NOTE, tmp_path / "backup" / NOTE)
    with SpendingCount.open(tmp_path / "backup", keys.identity, clock, flush_disk=False) as restored:
        signer = keys.signer(PHRASE, count=restored)
        with pytest.raises(KeysError, match="lost a part of its count"):
            _buy(signer, keys, desk, 300, 2)
        assert signer.sign(lookup(keys), "ask") and _buy(signer, keys, desk, 0, 3)
        clock.tick(seconds=1)
        fresh = keys.add_working_key(PHRASE, BUY, limits=[limit(300, 500)], days=100)
        assert _buy(keys.signer(PHRASE, count=restored, key_ids=[fresh.key_id]), keys, desk, 300, 4)


# A signer in another process

@pytest.fixture
def place():
    """A short path. The path of a local socket has at most about 100 characters."""
    with tempfile.TemporaryDirectory(prefix="wwaa") as name:
        yield Path(name) / "s"


@pytest.fixture
def served(keys, count, place):
    server = SigningServer(keys.signer(PHRASE, count=count), place)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    yield RemoteSigner(place, timeout=5)
    server.stop()
    thread.join(5)
    assert not thread.is_alive() and not place.exists()


@needs_unix
def test_an_agent_can_sign_without_a_key(served, keys, count, desk, clock, place):
    assert place.stat().st_mode & 0o777 == 0o600
    assert served.identity == keys.identity and served.evidence() == keys.evidence()
    signed = served.sign(lookup(keys), "ask")
    assert receive(signed, served, clock)
    quote, accepted = _buy(served, keys, desk, 300, 1)
    refused("NOT_AUTHORIZED", _buy, served, keys, desk, 300, 2)
    served.settle(quote, accepted, [receipt(desk, quote, accepted)], desk.evidence())
    assert _buy(served, keys, desk, 300, 2)
    paid = served.sign(payment(keys, desk, desk, 200), "spend")
    refused("NOT_AUTHORIZED", _buy, served, keys, desk, 200, 3)
    served.settle_promise(paid, result_of(desk, paid, "refused"), desk.evidence())
    assert _buy(served, keys, desk, 200, 3)
    refused("NOT_AUTHORIZED", served.sign, question(keys), "recover")
    refused("NOT_AUTHORIZED", served.sign, lookup(keys), "spend")
    with pytest.raises(KeysError, match="Nothing was set aside"):
        served.settle(*_buy(served, keys, desk, 0, 9), [], desk.evidence())
    assert not hasattr(served, "_pairs")


def ask(place, raw):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(place))
        connection.sendall(raw)
        return signing._receive(connection)


@needs_unix
def test_the_server_answers_nonsense_without_detail(served, keys, desk, place, caplog, monkeypatch):
    def send(request):
        raw = canonical(request)
        return ask(place, len(raw).to_bytes(4, "big") + raw)

    assert send({"do": "export"})["refused"]["code"] == "MALFORMED"
    assert send({"do": "sign", "record": 1, "purpose": "ask", "beside": []})["refused"]["code"] == "MALFORMED"
    assert ask(place, b"\x00\x00\x00\x02[]")["refused"]["code"] == "MALFORMED"
    assert ask(place, b"\xff\xff\xff\xff")["refused"]["code"] == "TOO_LARGE"
    for odd in ({"critical_extensions": 7}, {"critical_extensions": [{}]}, {"type": []}, {"nonce": None}):
        odd = {"do": "sign", "record": {**lookup(keys), **odd}, "purpose": "ask", "beside": []}
        assert send(odd)["refused"]["code"] == "MALFORMED"
    assert send({"do": "sign", "record": lookup(keys), "purpose": ["ask"], "beside": []})["refused"]
    assert send({"do": "sign", "record": lookup(keys), "purpose": "spend", "beside": [7]})["refused"]
    settle = {"do": "settle", "quote": {}, "acceptance": {}, "replies": [], "evidence": keys.evidence().body()}
    assert send(settle)["refused"] and send({**settle, "evidence": 7})["refused"]
    promise = {"do": "settle-promise", "record": {}, "reply": {}, "payment": None, "evidence": keys.evidence().body()}
    paid = payment(keys, desk, desk)
    for odd in ({}, {"payment": 7}, {"record": {**paid, "signatures": [1]}}, {"record": paid, "evidence": []}):
        assert send({**promise, **odd})["refused"]["code"] == "MALFORMED", odd
    good = deal(keys, desk)[0]
    assert send({**settle, "quote": good, "acceptance": {**good, "type": "wwap.acceptance"}})["refused"]
    assert not caplog.text
    with monkeypatch.context() as patch:
        patch.setattr(WorkingKeySigner, "sign", lambda self, record, *_: {}[record["nonce"]])
        answer = send({"do": "sign", "record": lookup(keys), "purpose": "ask", "beside": []})
    assert answer["stopped"][0] == "The signer could not work on this request."
    assert "KeyError" in caplog.text and "nonce-1" not in caplog.text + str(answer)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as half:
        half.connect(str(place))
        half.sendall(b"\x00\x00\x00\x09{")
    assert served.sign(lookup(keys), "ask"), "It still works"


@needs_unix
def test_nobody_waits_for_ever(served, keys, place, monkeypatch):
    monkeypatch.setattr(signing, "_READ_SECONDS", 0.02)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as silent:
        silent.connect(str(place))
        assert served.sign(lookup(keys), "ask"), "The server gives up on a caller who says nothing"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(place.with_name("silent")))
        listener.listen(1)
        with pytest.raises(SignerUnreachable):
            RemoteSigner(place.with_name("silent"), timeout=0.02)


@needs_unix
def test_other_users_get_no_answer(served, keys, monkeypatch):
    monkeypatch.setattr(signing, "_peer", lambda connection: os.geteuid() + 1)
    with pytest.raises(SignerUnreachable, match="does not answer"):
        served.sign(lookup(keys), "ask")


@needs_unix
def test_the_system_says_who_asks(place):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as caller:
        listener.bind(str(place))
        listener.listen(1)
        caller.connect(str(place))
        connection, _ = listener.accept()
        with connection:
            assert signing._peer(connection) == os.geteuid()


@needs_unix
def test_another_user_can_be_allowed(keys, signer, place, monkeypatch):
    stranger = os.geteuid() + 1
    monkeypatch.setattr(signing, "_peer", lambda connection: stranger)
    server = SigningServer(signer, place, users=[stranger])
    assert place.stat().st_mode & 0o777 == 0o666
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    assert RemoteSigner(place, timeout=5).identity == keys.identity
    server.stop()
    thread.join(5)


@needs_unix
def test_a_place_that_is_in_use_is_left_alone(served, signer, place, tmp_path):
    with pytest.raises(KeysError, match="running signer"):
        SigningServer(signer, place)
    file = place.with_name("file")
    file.write_text("mine")
    with pytest.raises(KeysError, match="something else"):
        SigningServer(signer, file)
    assert file.read_text() == "mine"
    with pytest.raises(KeysError, match="short path"):
        SigningServer(signer, place.with_name("missing") / "s")
    left = place.with_name("left")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ended:
        ended.bind(str(left))
    server = SigningServer(signer, left)
    server.stop()
    server.run()
    assert not left.exists() and server._listener.fileno() == -1


@needs_unix
def test_the_agent_checks_what_the_signer_returns(served, keys, place, monkeypatch):
    with pytest.raises(KeysError, match="another identity"):
        RemoteSigner(place, identity=raw_digest(b"somebody"), timeout=5).evidence()
    other = lookup(keys, nonce="another")
    monkeypatch.setattr(WorkingKeySigner, "sign", lambda *_: {**other, "signatures": [1]})
    with pytest.raises(KeysError, match="another record"):
        served.sign(lookup(keys), "ask")
    monkeypatch.setattr(WorkingKeySigner, "sign", lambda self, record, *_: record)
    with pytest.raises(KeysError, match="another record"):
        served.sign(lookup(keys), "ask")


@needs_unix
def test_an_answer_of_another_version_is_not_used(served, keys, monkeypatch):
    for answer in ({"signature": "AAAA"}, {"record": 7}):
        monkeypatch.setattr(SigningServer, "_answer", lambda *_, answer=answer: answer)
        with pytest.raises(KeysError, match="cannot be read|another record"):
            served.sign(lookup(keys), "ask")


def test_without_local_sockets_nothing_pretends_to_work(signer, place, monkeypatch):
    monkeypatch.delattr(socket, "AF_UNIX", raising=False)
    for attempt in (lambda: SigningServer(signer, place), lambda: RemoteSigner(place)):
        with pytest.raises(KeysError, match="no local sockets"):
            attempt()


@needs_unix
def test_a_signer_that_is_gone_says_so(place):
    with pytest.raises(SignerUnreachable) as caught:
        RemoteSigner(place, timeout=1)
    assert "Check that it runs" in caught.value.what_to_do


CHILD = """
import sys
from datetime import datetime
from wwaa import keys, signing
class Clock:
    def now(self):
        return datetime.fromisoformat(sys.argv[1])
sys.exit(signing.main(sys.argv[2:], clock=Clock()))
"""


def child(*arguments, clock, phrase):
    process = subprocess.Popen(
        [sys.executable, "-B", "-c", CHILD, clock.now().isoformat(), *map(str, arguments)], cwd=REPOSITORY, text=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdin.write(phrase + "\n")
    process.stdin.close()
    process.stdin = None
    return process


def real(folder, clock):
    """An identity with real signatures and a working key under the passphrase OTHER."""
    return made(folder, clock, "real", lambda keys: keys.add_working_key(
        PHRASE, BUY, limits=[limit()], working_passphrase=OTHER))


@needs_unix
def test_a_real_signer_runs_as_a_process_of_its_own(monkeypatch, tmp_path, clock, place):
    monkeypatch.undo()
    keys = real(tmp_path / "keys", clock)
    host, (worker,) = keys.copy_for_host(tmp_path / "host"), keys.working_keys
    process = child(host.folder, "--socket", place, clock=clock, phrase=OTHER)
    try:
        assert process.stdout.readline() == f"Signing for {keys.identity}\n", process.stderr.read()
        assert worker.key_id in process.stdout.readline() and str(place) in process.stdout.readline()
        remote = RemoteSigner(place, identity=keys.identity)
        assert receive(remote.sign(lookup(keys), "ask"), remote, clock).key_id == worker.key_id
        process.send_signal(signal.SIGTERM)
        out, err = process.communicate(timeout=20)
    finally:
        process.kill()
    assert (process.returncode, out, err) == (0, "", "") and not place.exists()


@needs_unix
def test_a_signer_with_a_wrong_passphrase_ends(keys, clock, monkeypatch, capsys):
    keys.add_working_key(PHRASE, BUY)
    monkeypatch.setattr(signing, "_harden", lambda: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(OTHER + "\n"))
    assert signing.main([str(keys.folder)], clock=clock) == 1
    out, err = capsys.readouterr()
    assert out == "" and "The passphrase does not open" in err and OTHER not in err


def test_another_user_needs_a_place_that_both_can_reach(tmp_path, capsys):
    with pytest.raises(SystemExit) as caught:
        signing.main([str(tmp_path), "--user", "root"])
    assert caught.value.code == 2 and "--socket" in capsys.readouterr().err


@needs_unix
def test_users_have_a_name_or_a_number():
    assert signing._user_number("root") == 0 and signing._user_number("1234") == 1234
    with pytest.raises(KeysError, match="no user"):
        signing._user_number("nobody-has-this-name")


def test_a_real_identity_from_the_first_key_to_the_second(monkeypatch, tmp_path, clock):
    monkeypatch.undo()
    keys = real(tmp_path / "keys", clock)
    (worker,) = keys.working_keys
    keys.rotate(PHRASE, keep=worker.key_id)
    signer = KeyFolder.open(keys.folder, clock=clock).signer(OTHER)
    assert receive(signer.sign(lookup(keys), "ask"), signer, clock).key_id == worker.key_id


def test_the_clock_of_the_computer_has_a_time_zone():
    assert SystemClock().now().tzinfo is timezone.utc and parse_time(format_time(SystemClock().now()))
