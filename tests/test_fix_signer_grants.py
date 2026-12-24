"""The root key signs named grants that its owner has seen, and nothing else."""

import json
import os
import pty
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from wwaa_core import crypto
from wwaa_core import signer_daemon as daemon
from wwaa_core.canonical import b64, canonical_bytes, root_fingerprint, strict_loads, unb64
from wwaa_core.identity import RIGHTS
from wwaa_core.signer_client import SignerClient
from wwaa_core.spec_network import DELEGATION, delegate

ROOT = Path(__file__).resolve().parents[1]
PHRASE = "correct horse battery"


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    folder = tmp_path_factory.mktemp("grants") / "keys"
    return folder, daemon.init_keys(folder)


def compute(public, **changes):
    now = int(time.time())
    root = public["128s"]
    return {
        "purpose": DELEGATION,
        "root_pk": b64(root),
        "root_fp": root_fingerprint(root),
        "delegate_pk": b64(public["128f"]),
        "issued_at": now,
        "expires_at": now + 86400,
        "budget_micro_knc": 10_000_000,
        "bond_micro_knc": 0,
        "audience": {"origin": "https://node.invalid"},
        "actions": ["lease", "commit", "reveal", "fund"],
        **changes,
    }


def probe(public, **changes):
    now = int(time.time())
    return {
        "root_pk_128s_b64": b64(public["128s"]),
        "delegate_pk_128f_b64": b64(public["128f"]),
        "allowed_actions": ["CONSULT_EXECUTE"],
        "rights": RIGHTS,
        "issued_at": now,
        "expires_at": now + 86400,
        "active_policy_epoch": 1,
        **changes,
    }


def certificate(public, sequence=1, **changes):
    now = int(time.time())
    return {
        **probe(public),
        "receipt_cid": "c" * 64,
        "delegation_seq": sequence,
        "kem_pk_640_b64": b64(public["kem"]),
        "allowed_actions": ["SALON_POST"],
        "expires_at": now + 30 * 86400,
        "revoked": False,
        **changes,
    }


def ask(store, obj):
    message = obj if isinstance(obj, bytes) else canonical_bytes(obj)
    return store.dispatch({"op": "SIGN_128S", "message": b64(message)})


def test_root_signs_each_known_grant_after_approval(keys):
    folder, public = keys
    shown = []

    def approve(lines, label):
        shown.append((lines, label))
        return True

    store = daemon.KeyStore(folder, "offline", approve=approve)
    for grant in (compute(public), probe(public), certificate(public)):
        signature = unb64(ask(store, grant), 7856)
        assert crypto.verify("128s", public["128s"], canonical_bytes(grant), signature)
    assert store.issued == 3
    label = daemon.key_label(public["128f"])
    assert {entry[1] for entry in shown} == {label}
    text = "\n".join(shown[0][0])
    assert "10.000000 KNC" in text and "https://node.invalid" in text and label in text
    assert "This is an operational key from" in text


def test_root_refuses_raw_bytes_unknown_objects_and_excess(keys):
    folder, public = keys
    stranger = crypto.generate_keypair("128f")[0]
    store = daemon.KeyStore(folder, "offline", approve=lambda *_: True)
    now = int(time.time())
    for bad in (
        b"\x00not json",
        b'{"purpose":"ADMIN"}',
        canonical_bytes(compute(public)) + b" ",
        {**compute(public), "extra": 1},
        compute(public, expires_at=now + 100 * 365 * 86400),
        compute(public, budget_micro_knc=9 * 10**15),
        compute(public, bond_micro_knc=9 * 10**15),
        compute(public, purpose="OTHER"),
        compute(public, root_pk=b64(stranger)),
        compute(public, delegate_pk=b64(public["128s"])),
        compute(public, expires_at=now - 1, issued_at=now - 10),
        compute(public, issued_at=now + 86400, expires_at=now + 2 * 86400),
        compute(public, actions=["fund\x1b[2J"]),
        probe(public, expires_at=now + 2 * 86400),
        probe(public, rights={"AI_TRAINING": "ALLOW", "REDISTRIBUTE": "DENY"}),
        certificate(public, revoked="no"),
    ):
        with pytest.raises((PermissionError, ValueError)):
            ask(store, bad)
    assert store.issued == 0


def test_no_approval_means_no_signature(keys):
    folder, public = keys
    for approve in (None, lambda *_: False, lambda *_: "yes"):
        store = daemon.KeyStore(folder, "offline", approve=approve)
        with pytest.raises(PermissionError, match="did not approve"):
            ask(store, compute(public))
        assert store.issued == 0


def test_foreign_key_is_named_as_foreign(keys):
    folder, public = keys
    stranger = {**public, "128f": crypto.generate_keypair("128f")[0]}
    shown = []
    store = daemon.KeyStore(
        folder, "offline", approve=lambda lines, _: shown.extend(lines) or False
    )
    with pytest.raises(PermissionError):
        ask(store, compute(stranger))
    assert "NOT in" in shown[-1]


def test_encrypted_root_key_opens_only_with_its_passphrase(tmp_path):
    folder = tmp_path / "keys"
    public = daemon.init_keys(folder, passphrase=PHRASE.encode())
    raw = (folder / "128s.key").read_bytes()
    assert len(raw) != 64 and public["128s"] not in raw
    assert stat.S_IMODE((folder / "128s.key").stat().st_mode) == 0o600
    daemon.KeyStore(folder, "user")  # The operational signer never needs it.
    for wrong in (None, b"", b"wrong", lambda: b"wrong"):
        with pytest.raises(PermissionError):
            daemon.KeyStore(folder, "offline", passphrase=wrong)
    store = daemon.KeyStore(
        folder, "offline", passphrase=PHRASE.encode, approve=lambda *_: True
    )
    assert ask(store, compute(public))
    changed = strict_loads(raw)
    changed["ciphertext"] = "A" + changed["ciphertext"][1:]
    (folder / "128s.key").write_bytes(canonical_bytes(changed))
    with pytest.raises(PermissionError):
        daemon.KeyStore(folder, "offline", passphrase=PHRASE.encode())


def test_existing_root_key_can_be_encrypted_in_place(tmp_path):
    folder = tmp_path / "keys"
    daemon.init_keys(folder)
    secret = (folder / "128s.key").read_bytes()
    (folder / "128s.key.new").write_bytes(b"left by an interrupted run")
    daemon.protect_root(folder, PHRASE.encode())
    sealed = (folder / "128s.key").read_bytes()
    assert sealed != secret and not (folder / "128s.key.new").exists()
    assert daemon.open_root_key(sealed, PHRASE.encode()) == secret
    with pytest.raises(ValueError, match="already encrypted"):
        daemon.protect_root(folder, b"another")
    assert (folder / "128s.key").read_bytes() == sealed


class Terminal:
    """A signer command with a real terminal, driven like a person would."""

    def __init__(self, *args):
        self.master, slave = pty.openpty()
        self.process = subprocess.Popen(
            [sys.executable, "-m", "wwaa_core.signer_daemon", *map(str, args)],
            cwd=ROOT,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
        )
        os.close(slave)
        self.text = ""

    def wait_for(self, expected, timeout=30):
        os.set_blocking(self.master, False)
        end = time.monotonic() + timeout
        while expected not in self.text:
            assert time.monotonic() < end, self.text
            try:
                self.text += os.read(self.master, 65536).decode()
            except BlockingIOError:
                time.sleep(0.02)
            except OSError:  # The other side closed.
                assert expected in self.text, self.text

    def type(self, text):
        os.write(self.master, text.encode() + b"\n")

    def finish(self):
        code = self.process.wait(timeout=30)
        os.close(self.master)
        return code


@pytest.fixture
def short_dir():
    # Darwin limits socket paths to 104 bytes.
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        yield Path(folder)


def test_owner_confirms_on_the_signer_terminal(tmp_path, short_dir):
    from concurrent.futures import ThreadPoolExecutor

    folder, path = tmp_path / "keys", short_dir / "root.sock"
    public = daemon.init_keys(folder, passphrase=PHRASE.encode())
    label = daemon.key_label(public["128f"])
    terminal = Terminal(
        "serve", "--mode", "offline", "--key-dir", folder, "--socket", path
    )
    terminal.wait_for("Passphrase")
    terminal.type(PHRASE)
    terminal.wait_for("Signer ready")
    root = SignerClient(path)
    hot = type("Hot", (), {"public_keys": lambda self: public})()
    with ThreadPoolExecutor(1) as pool:
        with pytest.raises(PermissionError):
            root.sign("128s", b"anything")
        first = pool.submit(delegate, root, hot, budget_micro_knc=5)
        terminal.wait_for("type the first 8 characters")
        terminal.type("yes")
        with pytest.raises(PermissionError):
            first.result(30)
        terminal.wait_for("Not signed")
        terminal.text = ""
        second = pool.submit(delegate, root, hot, budget_micro_knc=5)
        terminal.wait_for("type the first 8 characters")
        terminal.type(label[:8])
        grant = second.result(60)
    assert crypto.verify(
        "128s",
        public["128s"],
        canonical_bytes(grant["claims"]),
        unb64(grant["signature"], 7856),
    )
    terminal.wait_for("Signed one grant and stopped")
    assert terminal.finish() == 0
    assert not path.exists()


def test_signer_waits_on_when_the_program_gave_up(tmp_path, short_dir):
    from concurrent.futures import ThreadPoolExecutor

    folder, path = tmp_path / "keys", short_dir / "root.sock"
    public = daemon.init_keys(folder)
    label = daemon.key_label(public["128f"])
    terminal = Terminal(
        "serve", "--mode", "offline", "--key-dir", folder, "--socket", path
    )
    terminal.wait_for("Signer ready")
    message = canonical_bytes(compute(public))
    with pytest.raises(TimeoutError):
        SignerClient(path, timeout=1).sign("128s", message)
    terminal.wait_for("type the first 8 characters")
    terminal.type(label[:8])
    terminal.wait_for("The program stopped waiting")
    terminal.text = ""
    with ThreadPoolExecutor(1) as pool:
        again = pool.submit(SignerClient(path).sign, "128s", message)
        terminal.wait_for("type the first 8 characters")
        terminal.type(label[:8])
        assert crypto.verify("128s", public["128s"], message, again.result(60))
    assert terminal.finish() == 0


def test_issue_signs_a_file_without_a_socket(tmp_path):
    folder = tmp_path / "keys"
    public = daemon.init_keys(folder)
    request, out = tmp_path / "request.json", tmp_path / "signed.json"
    request.write_text(json.dumps(certificate(public)))
    terminal = Terminal(
        "issue", "--key-dir", folder, "--request", request, "--out", out
    )
    terminal.wait_for("type the first 8 characters")
    terminal.type(daemon.key_label(public["128f"])[:8])
    assert terminal.finish() == 0
    signed = strict_loads(out.read_bytes())
    signature = unb64(signed.pop("signature_128s_b64"), 7856)
    assert crypto.verify("128s", public["128s"], canonical_bytes(signed), signature)


def test_root_signer_needs_a_terminal(tmp_path):
    folder = tmp_path / "keys"
    daemon.init_keys(folder)
    result = subprocess.run(
        [sys.executable, "-m", "wwaa_core.signer_daemon", "serve", "--mode", "offline"]
        + ["--key-dir", str(folder), "--socket", str(tmp_path / "s")],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 1
    assert "in a terminal" in result.stderr and "Traceback" not in result.stderr


def test_init_asks_for_a_passphrase_in_a_terminal(tmp_path):
    folder = tmp_path / "keys"
    terminal = Terminal("init", "--key-dir", folder)
    for prompt in ("New passphrase", "Repeat it"):
        terminal.wait_for(prompt)
        terminal.type(PHRASE)
    terminal.wait_for("Your operational key is")
    assert terminal.finish() == 0
    assert len((folder / "128s.key").read_bytes()) > 64
    assert strict_loads((folder / "policy.json").read_bytes()) == daemon.DEFAULT_POLICY
