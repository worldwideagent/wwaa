"""Keys, rotation and local memory after an interruption, a retry or a second process."""

import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from test_fix_salon_identity import (  # noqa: F401  (people and salon are fixtures)
    DAY,
    client,
    people,
    replace_alice,
    salon,
    seal,
)
from test_fix_signer_grants import PHRASE, ask, certificate
from test_fix_signer_policy import (  # noqa: F401  (user is a fixture)
    CID,
    capsule,
    open_capsule,
    request,
    root_sign,
    rotate,
    sign,
    staged_public,
    user,
)
from test_fix_signer_socket import start, stop

from register_0_client.salon_client import RosterMemory
from wwaa_core import crypto
from wwaa_core import signer_daemon as daemon
from wwaa_core.active_state import StoredLease, WorkerLease
from wwaa_core.canonical import b64, canonical_bytes, root_fingerprint, strict_loads

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = b64(bytes(16))


# --- The root signer --------------------------------------------------------


def test_foreign_encryption_key_beside_the_own_signing_key_is_named(user):  # noqa: F811
    """Whoever holds that key could read every later message to this member."""
    folder, public, _ = user
    shown = []
    store = daemon.KeyStore(
        folder, "offline", approve=lambda lines, _: shown.append(lines) or True
    )
    assert ask(store, certificate(public))
    assert "NOT in" not in shown[-1][-1]
    stranger = crypto.generate_keypair("kem")[0]
    assert ask(store, certificate({**public, "kem": stranger}))
    assert "encryption key is NOT in" in shown[-1][-1]
    assert any(daemon.key_label(stranger) in line for line in shown[-1])


def test_two_protect_commands_cannot_destroy_the_root_key(tmp_path, monkeypatch):
    folder = tmp_path / "keys"
    daemon.init_keys(folder)
    secret = (folder / "128s.key").read_bytes()
    opened, original = [], daemon.open_root_key

    def second_command_in_between(data, phrase):
        result = original(data, phrase)
        if not opened:
            opened.append(1)
            with pytest.raises((RuntimeError, ValueError, OSError)):
                daemon.protect_root(folder, b"another passphrase")
        return result

    monkeypatch.setattr(daemon, "open_root_key", second_command_in_between)
    daemon.protect_root(folder, PHRASE.encode())
    assert original((folder / "128s.key").read_bytes(), PHRASE.encode()) == secret


def test_policy_command_leaves_other_directories_alone(tmp_path):
    service = tmp_path / "service"
    daemon.init_keys(service, "service")
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    for folder in (service, empty):
        result = subprocess.run(
            [sys.executable, "-m", "wwaa_core.signer_daemon", "policy"]
            + ["--key-dir", str(folder)],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        assert result.returncode == 1 and "Traceback" not in result.stderr
        assert not (folder / "policy.json").exists()
    daemon.KeyStore(service, "service")


def test_nohup_keeps_the_signer_alive():
    with tempfile.TemporaryDirectory(dir="/tmp") as name:
        keys, path = Path(name) / "keys", Path(name) / "s"
        daemon.init_keys(keys)
        process = subprocess.Popen(
            [sys.executable, "-m", "wwaa_core.signer_daemon", "serve"]
            + ["--key-dir", str(keys), "--socket", str(path)],
            cwd=ROOT, stderr=subprocess.PIPE, text=True,
            preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN),
        )  # fmt: skip
        try:
            assert "Signer ready" in process.stderr.readline()
            process.send_signal(signal.SIGHUP)
            with pytest.raises(subprocess.TimeoutExpired):
                process.wait(timeout=1)
        finally:
            process.terminate()
            assert process.wait(timeout=15) == 0
            process.stderr.close()


# --- The operational signer -------------------------------------------------


def test_unknown_compute_actions_are_not_signed_as_free(user):  # noqa: F811
    _, _, store = user
    for action in ("lease", "commit", "reveal"):
        assert sign(store, request(action))
    for action in ("transfer", ["fund"], None):
        with pytest.raises(PermissionError, match="compute action"):
            sign(store, request(action))


def test_replayed_certificate_does_not_lower_the_recorded_sequence(user):  # noqa: F811
    folder, public, store = user
    first = root_sign(folder, certificate(public, 3))
    token, _ = rotate(folder, store, 2)
    renewed = root_sign(folder, certificate(store.public, 4))
    replayed = root_sign(folder, certificate(store.public, 2))
    for cert in (renewed, replayed):
        sign(store, {"certificate": cert})
    rollback = {"op": "ROLLBACK_ROTATION", "generation": ORIGINAL, "certificate": first}
    with pytest.raises(PermissionError, match="older"):
        store.dispatch(rollback)
    assert store.public == daemon.KeyStore(folder).public != public


def test_rollback_over_the_socket_needs_the_active_certificate_on_record(user):  # noqa: F811
    """A directory from an earlier release has no record. Old certificates are public."""
    folder, public, store = user
    token, _ = rotate(folder, store, 2)
    (folder / ("hot-" + daemon.unb64(token).hex()) / "certificate.json").unlink()
    old = root_sign(folder, certificate(public, 1))
    rollback = {"op": "ROLLBACK_ROTATION", "generation": ORIGINAL, "certificate": old}
    with pytest.raises(PermissionError, match="wwaa-signer rollback"):
        daemon.KeyStore(folder).dispatch(rollback)
    # The owner can still decide with the signer stopped.
    file = folder.parent / "certificate"
    file.write_bytes(canonical_bytes(root_sign(folder, certificate(public, 3))))
    result = subprocess.run(
        [sys.executable, "-m", "wwaa_core.signer_daemon", "rollback"]
        + ["--key-dir", str(folder), "--generation", "original"]
        + ["--certificate", str(file)],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert "sequence 3" in result.stderr
    assert daemon.KeyStore(folder).public == public


def test_certificate_that_cannot_be_kept_is_not_presented(user, monkeypatch):  # noqa: F811
    """Otherwise the node knows the new keys, and the signer can never switch to them."""
    folder, _, store = user
    token = store.dispatch({"op": "STAGE_ROTATION"})
    cert = root_sign(folder, certificate(staged_public(store, token), 2))

    def full(*_):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(daemon, "_write_new", full)
        with pytest.raises(OSError):
            sign(store, {"certificate": cert}, candidate=token)
    sign(store, {"certificate": cert}, candidate=token)
    assert store.dispatch({"op": "COMMIT_ROTATION", "candidate": token}) is True


def test_interrupted_staging_does_not_hide_old_messages(user):  # noqa: F811
    folder, public, store = user
    sealed, shared = capsule(public["kem"], CID)
    rotate(folder, store, 2)
    for number, content in enumerate((None, b"", b"half a key")):
        leftover = folder / ("hot-" + f"{number + 1:032x}")
        leftover.mkdir(mode=0o700)
        if content is not None:
            daemon._write_new(leftover / "kem.key", content)
    store = daemon.KeyStore(folder)
    assert daemon.unb64(open_capsule(store, sealed)["shared_secret"]) == shared
    stranger, _ = capsule(crypto.generate_keypair("kem")[0], CID)
    assert open_capsule(store, stranger) is None


# --- The salon client -------------------------------------------------------


def member(seq, name="a"):
    return {
        "root_pk_fingerprint": name * 64,
        "delegation_seq": seq,
        "certificate": {"mark": seq} if seq else None,
    }


def test_interrupted_first_record_does_not_block_the_salon(tmp_path):
    path = tmp_path / "seen.sqlite"
    path.touch(mode=0o600)
    memory = RosterMemory(path)
    memory.check("g", [member(1)])
    memory.remember("g", [member(2)])
    with pytest.raises(ValueError, match="older roster"):
        memory.check("g", [member(1)])


def test_roster_memory_recovers_after_a_kill_inside_a_commit(tmp_path):
    path = tmp_path / "seen.sqlite"
    RosterMemory(path).remember("g", [member(2)])
    code = f"""
import os, sqlite3
db = sqlite3.connect({str(path)!r}, isolation_level=None)
db.execute("PRAGMA cache_size=1")
db.execute("BEGIN IMMEDIATE")
db.execute("DELETE FROM seen")
db.executemany("INSERT INTO seen VALUES('g',?,9,?)",
               [(str(i), "x" * 2000) for i in range(200)])
os._exit(9)
"""
    subprocess.run([sys.executable, "-c", code], timeout=60, check=False)
    assert Path(str(path) + "-journal").exists()
    memory = RosterMemory(path)
    memory.check("g", [member(2)])
    with pytest.raises(ValueError, match="older roster"):
        memory.check("g", [member(1)])


def test_roster_read_before_another_process_recorded_a_newer_one(salon):  # noqa: F811
    """Two honest programs of one member must not accuse the node."""
    bob, relay = client(salon), salon.relay
    old, answer = list(relay.roster), relay.request
    replace_alice(salon, salon.now - 5 * DAY)
    new, relay.roster = relay.roster, old

    def slow(method, url, **options):
        response = answer(method, url, **options)
        if "member_cursor" in (options.get("params") or {}):
            bob.memory.remember(bob.genesis["genesis_id"], new)
        return response

    relay.request = slow
    assert len(bob.members()) == 3
    with pytest.raises(ValueError, match="older roster"):
        bob.members()


def test_message_of_a_replaced_key_is_reported(salon):  # noqa: F811
    alice, relay = salon.people.alice, salon.relay
    old = list(relay.roster)
    relay.post(seal(salon, "sent while the root approved", alice, salon.now, old))
    replace_alice(salon, salon.now - 60)
    reader = client(salon)
    assert reader.inbox() == []
    assert [(u["seq"], u["reason"]) for u in reader.unreadable] == [
        (1, "KEY_ALREADY_REPLACED")
    ]


def test_expired_node_does_not_stop_a_revocation(salon, monkeypatch):  # noqa: F811
    from register_0_client import salon_client

    bob = client(salon)
    monkeypatch.setattr(salon_client.time, "time", lambda: salon.now + 31 * DAY)
    sent = []
    monkeypatch.setattr(
        bob, "_send", lambda route, body: sent.append(body) or {
            "root_pk_fingerprint": salon.people.bob.fp,
            "delegation_seq": body["certificate"]["delegation_seq"],
            "revoked": body["certificate"]["revoked"],
        },
    )  # fmt: skip
    with pytest.raises(PermissionError, match="expired"):
        bob.delegate()
    assert not sent
    assert bob.delegate(revoke=True)["revoked"] is True
    assert len(sent) == 1


def test_a_small_clock_difference_is_no_expired_recipient(salon, monkeypatch):  # noqa: F811
    from test_fix_salon_identity import grant, row

    alice = salon.people.alice
    cert = grant(alice.pairs["128s"], alice, 2, int(time.time()) + 20)
    salon.relay.roster[1] = row(2, alice, cert, 1)
    assert client(salon).post("hello", "SALON_RING")["shard_count"] == 1


def test_rotation_with_real_signers_survives_a_lost_reply(salon, monkeypatch):  # noqa: F811
    """The command line flow with the default policy and one approval by the root."""
    import httpx

    from wwaa_client.cli import _rotate
    from wwaa_core.signer_client import SignerClient

    relay, answer = salon.relay, salon.relay.request
    with tempfile.TemporaryDirectory(dir="/tmp") as name:
        folder = Path(name) / "keys"
        public = daemon.init_keys(folder)
        daemon.write_default_policy(folder)
        cert = root_sign(folder, certificate(public, 1))
        relay.roster[2] = roster_row(public, cert)
        lost = []

        def node(method, url, **options):
            if not url.endswith("/delegate"):
                return answer(method, url, **options)
            fresh = strict_loads(options["content"])["certificate"]
            assert fresh["delegation_seq"] == 2
            relay.roster[2] = roster_row(public, fresh)
            if not lost:
                lost.append(1)
                raise httpx.ReadTimeout("the reply is lost")
            raise AssertionError("the retry needs no second certificate")

        relay.request = node
        hot, cold = Path(name) / "s", Path(name) / "root"
        running = [
            start(folder, hot)[0],
            start(folder, cold, "--mode", "offline", "--approve-without-asking")[0],
        ]
        try:
            reader = client(salon, SignerClient(hot), root_signer=SignerClient(cold))
            with pytest.raises(httpx.ReadTimeout):
                _rotate(reader, 30)
            assert running[1].wait(timeout=60) == 0  # The root stops after one grant.
            running[1] = start(folder, cold, "--mode", "offline", "--approve-without-asking")[0]
            assert SignerClient(hot).public_keys()["128f"] == public["128f"]
            reader = client(salon, SignerClient(hot), root_signer=SignerClient(cold))
            assert _rotate(reader, 30)["rotated"] is True
            now = SignerClient(hot).public_keys()
            assert b64(now["128f"]) == relay.roster[2]["delegate_pk_128f_b64"]
            assert now["128f"] != public["128f"]
        finally:
            for process in running:
                stop(process)


def roster_row(public, cert):
    return {
        "member_seq": 2,
        "root_pk_fingerprint": root_fingerprint(public["128s"]),
        "revoked": False,
        "certificate": cert,
        **{
            key: cert[key]
            for key in (
                "root_pk_128s_b64",
                "receipt_cid",
                "delegation_seq",
                "kem_pk_640_b64",
                "delegate_pk_128f_b64",
            )
        },
    }


# --- The worker lease -------------------------------------------------------


def operation(status, amount=7):
    return {"provider": "p", "intent_cid": "i", "status": status, "amount": amount}


@pytest.fixture(params=["memory", "stored"])
def lease(request, tmp_path):
    terms = {"terms": "x"}
    options = {"budget": 10, "grants": ["g"], "recovery_ref": "r"}
    if request.param == "memory":
        return WorkerLease("job", "host-1", terms, **options)
    return StoredLease.create(tmp_path / "lease", "job", "host-1", terms, **options)


def test_recorded_dispute_accepts_the_same_results_in_another_order(lease):
    """A restarted broker may read the two results the other way round."""
    yes, no = (b"confirmed", b"one"), (b"rejected", b"two")
    lease.record("host-1", 0, {"a": operation("reserved")}, {}, [])
    disputed = {"a": operation("review")}
    lease.record("host-1", 0, disputed, {}, [], disputes={"a": (yes, no)})
    again = (no, (yes[0], b"a second signature over the same result"))
    before = lease.snapshot()["disputes"]
    lease.record("host-1", 0, disputed, {}, [], disputes={"a": again})
    assert lease.snapshot()["disputes"] == before
    with pytest.raises(ValueError, match="altered"):
        lease.record(
            "host-1", 0, disputed, {}, [], disputes={"a": (yes, (b"else", b"3"))}
        )


def test_new_work_and_a_dispute_in_one_checkpoint(lease):
    """The broker may have used the free budget before the contradiction arrived."""
    lease.record("host-1", 0, {"a": operation("reserved")}, {}, [])
    released = {"a": operation("released")}
    lease.record("host-1", 0, {**released, "b": operation("reserved", 8)}, {}, [])
    results = {"a": ((b"rejected", b"1"), (b"confirmed", b"2"))}
    both = {"a": operation("review"), "b": operation("reserved", 8)}
    with pytest.raises(ValueError, match="aggregate budget"):
        lease.record(
            "host-1", 0, {**both, "c": operation("reserved", 3)}, {}, [], disputes=results
        )
    full = {**both, "c": operation("reserved", 2)}
    lease.record("host-1", 0, full, {}, [], disputes=results)
    with pytest.raises(ValueError, match="shortfall"):
        lease.record("host-1", 0, {**full, "d": operation("reserved", 0)}, {}, [])


def test_two_processes_share_one_lease(tmp_path):
    path = tmp_path / "lease"
    options = {"budget": 100, "grants": ["g"], "recovery_ref": "r"}
    StoredLease.create(path, "job", "host-1", {"t": 1}, **options)
    failures = []

    def work(number):
        handle = StoredLease.open(path, "job")
        for step in range(5):
            try:
                handle.record("host-1", 0, {}, {}, [f"{number}-{step}"])
            except sqlite3.OperationalError as exc:
                failures.append(exc)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    state = StoredLease.open(path, "job").snapshot()
    assert not failures
    assert state["watermark"] == 20 == len(set(state["receipts"]))
    assert path.stat().st_mode & 0o777 == 0o600
