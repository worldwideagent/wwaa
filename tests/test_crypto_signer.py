"""Exercise the real native algorithms, peer-authenticated RPC, and negative paths."""

import os
import socket
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from wwaa_core import crypto
from wwaa_core import signer_client as rpc
from wwaa_core import signer_daemon as daemon
from wwaa_core.canonical import b64, canonical_bytes, unb64

ROOT = Path(__file__).resolve().parents[1]
MSG = b"WWAA test\0binary\x00\xff"


@pytest.fixture(scope="module")
def user_dir(tmp_path_factory):
    path = tmp_path_factory.mktemp("pqc") / "keys"
    daemon.init_keys(path)
    return path


@pytest.mark.parametrize("kind,size", [("128s", 7856), ("128f", 17088)])
def test_real_signature_and_oqs_wrapper(user_dir, kind, size, monkeypatch):
    pk = (user_dir / f"{kind}.pub").read_bytes()
    sk = (user_dir / f"{kind}.key").read_bytes()
    signature = crypto.sign(kind, sk, MSG)
    assert len(pk) == 32 and len(sk) == 64 and len(signature) == size
    assert crypto.verify(kind, pk, MSG, signature)
    assert not crypto.verify(kind, pk, MSG + b"!", signature)
    assert not crypto.verify(kind, pk, MSG, signature[:-1] + bytes([signature[-1] ^ 1]))
    oqs = _wrapper(monkeypatch)
    with oqs.Signature("SLH_DSA_PURE_SHAKE_" + kind.upper()) as sig:
        assert sig.verify(MSG, signature, pk)


def _wrapper(monkeypatch):
    # Avoid liboqs-python's import-time installer. Require a prebuilt shared library.
    library = Path(crypto._library_name())
    assert library.is_file(), "Install the pinned shared library first"
    monkeypatch.setenv("OQS_INSTALL_PATH", str(library.parent.parent))
    import oqs

    assert oqs.oqs_version() == crypto.VERSION
    return oqs


def test_standard_frodo_roundtrips_with_oqs_wrapper(user_dir, monkeypatch):
    pk = (user_dir / "kem.pub").read_bytes()
    sk = (user_dir / "kem.key").read_bytes()
    oqs = _wrapper(monkeypatch)
    with oqs.KeyEncapsulation("FrodoKEM-640-SHAKE") as kem:
        ct, ss = kem.encap_secret(pk)
        assert (len(pk), len(sk), len(ct), len(ss)) == (9616, 19888, 9752, 16)
        assert ss == crypto.decapsulate(sk, ct)
        assert ss != crypto.decapsulate(sk, bytes([ct[0] ^ 1]) + ct[1:])
        other_ct, other_ss = crypto.encapsulate(kem.generate_keypair())
        assert kem.decap_secret(other_ct) == other_ss


def test_length_checks_happen_before_ffi(monkeypatch):
    monkeypatch.setattr(crypto, "_lib", lambda: pytest.fail("unexpected native call"))
    for kind in ("128s", "128f"):
        assert not crypto.verify(
            kind, bytes(32), b"", bytes(crypto.SIGNATURE_BYTES[kind] - 1)
        )
        assert not crypto.verify(
            kind, bytes(31), b"", bytes(crypto.SIGNATURE_BYTES[kind])
        )
        with pytest.raises(ValueError):
            crypto.sign(kind, bytes(63), MSG)
    for malformed in [0, 9719, 9720, 9751, 9753]:
        with pytest.raises(ValueError):
            crypto.decapsulate(bytes(19888), bytes(malformed))
    with pytest.raises(ValueError):
        crypto.encapsulate(bytes(9615))
    with pytest.raises(ValueError):
        crypto.decapsulate(bytes(19887), bytes(9752))
    with pytest.raises(TypeError):
        crypto.sign("128f", bytes(64), "not bytes")


def _exchange(keys, payload):
    left, right = socket.socketpair()
    with ThreadPoolExecutor(max_workers=1) as pool, left, right:
        left.settimeout(20)
        right.settimeout(20)
        future = pool.submit(daemon.handle, right, keys)
        rpc.send(left, payload)
        result = rpc.receive(left)
        future.result()
        return result


def test_private_files_and_role_boundaries(user_dir):
    assert stat.S_IMODE(user_dir.stat().st_mode) == 0o700
    assert all(
        stat.S_IMODE(path.stat().st_mode) == 0o600 for path in user_dir.iterdir()
    )
    with pytest.raises(FileExistsError):
        daemon.init_keys(user_dir)
    user = daemon.KeyStore(user_dir, "user")
    offline = daemon.KeyStore(user_dir, "offline")
    assert set(user._secret) == {"128f", "kem"}
    assert set(offline._secret) == {"128s"}
    assert set(_exchange(user, {"op": "PUBLIC_KEYS"})["result"]) == {
        "128s",
        "128f",
        "kem",
    }
    assert "error" in _exchange(user, {"op": "SIGN_128S", "message": b64(MSG)})
    assert "error" in _exchange(offline, {"op": "SIGN_128F", "message": b64(MSG)})
    assert "error" in _exchange(offline, {"op": "EXPORT_SECRET"})
    ct, ss = crypto.encapsulate(user.public["kem"])
    assert ss == unb64(
        _exchange(user, {"op": "KEM_DECAPSULATE", "ciphertext": b64(ct)})["result"]
    )
    with pytest.raises(PermissionError):
        daemon.KeyStore(user_dir, "service")


def test_service_approved_purposes_only(tmp_path):
    directory = tmp_path / "svc"
    pk = daemon.init_keys(directory, "service")["128f"]
    keys = daemon.KeyStore(directory, "service")
    body = canonical_bytes({"purpose": "RECEIPT_MINT", "test": True})
    signature = unb64(
        _exchange(keys, {"op": "SIGN_128F", "message": b64(body)})["result"]
    )
    assert crypto.verify("128f", pk, body, signature)
    for invalid in [
        b'{"purpose":"ADMIN"}',
        b'{"purpose":"NODE_EVENT"}',
        body + b" ",
        b'{"hello":1}',
        b"{}",
        b'{"purpose":"ADMIN","purpose":"RECEIPT_MINT"}',
        b"not JSON",
    ]:
        assert "error" in _exchange(keys, {"op": "SIGN_128F", "message": b64(invalid)})
    assert "error" in _exchange(keys, {"op": "KEM_DECAPSULATE", "ciphertext": ""})
    (directory / "128f.pub").write_bytes(bytes(32))
    with pytest.raises(ValueError, match="do not match"):
        daemon.KeyStore(directory, "service")
    (directory / "128f.key").chmod(0o644)
    with pytest.raises(PermissionError):
        daemon.KeyStore(directory, "service")


def test_foreign_peer_and_frame_abuse(monkeypatch):
    left, right = socket.socketpair()
    with left, right:
        monkeypatch.setattr(os, "geteuid", lambda: -1)
        with pytest.raises(PermissionError):
            rpc.check_peer(right)
        left.sendall(rpc.SIZE.pack(rpc.MAX_FRAME + 1))
        with pytest.raises(ValueError):
            rpc.receive(right)


def test_real_signer_subprocess(user_dir):
    # Darwin sockaddr_un.sun_path is only 104 bytes.
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        path = Path(folder) / "signer.sock"
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "wwaa_core.signer_daemon",
                "serve",
                "--key-dir",
                str(user_dir),
                "--socket",
                str(path),
            ],
            cwd=ROOT,
        )
        try:
            for _ in range(500):
                if process.poll() is not None:
                    pytest.fail("Signer failed to start")
                if path.exists():
                    break
                time.sleep(0.02)
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            client = rpc.SignerClient(path)
            keys = client.public_keys()
            assert crypto.verify("128f", keys["128f"], MSG, client.sign("128f", MSG))
            ct, ss = crypto.encapsulate(keys["kem"])
            assert client.decapsulate(ct) == ss
            with pytest.raises(PermissionError):
                client.sign("128s", MSG)
        finally:
            process.terminate()
            process.wait(timeout=10)
        assert not path.exists()


def test_hot_rotation_survives_lost_ack_and_restart(tmp_path):
    folder = tmp_path / "rotating"
    previous = daemon.init_keys(folder)
    keys = daemon.KeyStore(folder)
    stage = {"op": "STAGE_ROTATION"}
    token = _exchange(keys, stage)["result"]
    assert "error" in _exchange(daemon.KeyStore(folder, "offline"), stage)
    keys = daemon.KeyStore(folder)
    assert _exchange(keys, stage)["result"] == token
    assert keys.public == previous
    pending = _exchange(keys, {"op": "PUBLIC_KEYS", "candidate": token})["result"]
    assert unb64(pending["128s"]) == previous["128s"]
    assert all(unb64(pending[kind]) != previous[kind] for kind in ("128f", "kem"))
    sig = _exchange(keys, {"op": "SIGN_128F", "candidate": token, "message": b64(MSG)})[
        "result"
    ]
    assert crypto.verify("128f", unb64(pending["128f"]), MSG, unb64(sig))
    commit = {"op": "COMMIT_ROTATION", "candidate": token}
    assert "error" in _exchange(keys, {**commit, "candidate": b64(bytes(16))})
    assert _exchange(keys, commit) == {"result": True}
    fresh = daemon.KeyStore(folder)
    assert _exchange(fresh, commit) == {"result": True}
    assert _exchange(fresh, {"op": "PUBLIC_KEYS"})["result"] == pending
    for kind, pk in previous.items():
        assert (folder / f"{kind}.pub").read_bytes() == pk
        assert (folder / f"{kind}.key").is_file()


def test_rotations_cannot_replace_public_root(tmp_path):
    folder = tmp_path / "signer"
    root = daemon.init_keys(folder)["128s"]
    store = daemon.KeyStore(folder)
    candidate = store.dispatch({"op": "STAGE_ROTATION"})
    pin = folder / ("hot-" + unb64(candidate, 16).hex()) / "128s.pub"
    alternate = bytes([root[0] ^ 1]) + root[1:]
    commit = {"op": "COMMIT_ROTATION", "candidate": candidate}
    pin.write_bytes(alternate)
    with pytest.raises(ValueError, match="pinned root"):
        store.dispatch(commit)
    assert store.public["128s"] == root
    pin.write_bytes(root)
    assert store.dispatch(commit)
    pin.write_bytes(alternate)
    with pytest.raises(ValueError, match="pinned root"):
        daemon.KeyStore(folder)
