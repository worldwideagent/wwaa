"""One signer owns one socket. A killed signer blocks nobody."""

import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from wwaa_core import signer_daemon as daemon
from wwaa_core.signer_client import SignerClient

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def master(tmp_path_factory):
    folder = tmp_path_factory.mktemp("socket") / "keys"
    daemon.init_keys(folder)
    return folder


@pytest.fixture
def place(master):
    # Darwin limits socket paths to 104 bytes.
    with tempfile.TemporaryDirectory(dir="/tmp") as name:
        folder = Path(name).resolve()
        shutil.copytree(master, folder / "keys")
        yield folder / "keys", folder / "s"


def command(*args, **options):
    options = {"stdin": subprocess.DEVNULL, "text": True, **options}
    return [sys.executable, "-m", "wwaa_core.signer_daemon", *map(str, args)], options


def start(keys, path, *extra):
    args, options = command("serve", "--key-dir", keys, "--socket", path, *extra)
    process = subprocess.Popen(args, cwd=ROOT, stderr=subprocess.PIPE, **options)
    line = process.stderr.readline()
    while "Signer ready" not in line:
        assert line, process.wait(timeout=10)
        line = process.stderr.readline()
    return process, line


def run(*args):
    args, options = command(*args)
    return subprocess.run(
        args, cwd=ROOT, capture_output=True, timeout=60, check=False, **options
    )


def stop(process, how=signal.SIGTERM):
    process.send_signal(how)
    code = process.wait(timeout=15)
    process.stderr.close()
    return code


def test_ready_line_names_the_socket_the_mode_and_the_key(place):
    keys, path = place
    process, line = start(keys, path)
    try:
        label = daemon.key_label((keys / "128f.pub").read_bytes())
        assert str(path) in line and "mode user" in line and label in line
    finally:
        assert stop(process) == 0


def test_restart_after_a_kill_needs_no_cleanup(place):
    keys, path = place
    process, _ = start(keys, path)
    stop(process, signal.SIGKILL)
    assert path.exists()
    process, _ = start(keys, path)
    try:
        assert SignerClient(path).public_keys()["128f"]
    finally:
        assert stop(process) == 0
    assert not path.exists()


def test_closing_the_terminal_removes_the_socket(place):
    keys, path = place
    process, _ = start(keys, path)
    assert stop(process, signal.SIGHUP) == 0
    assert not path.exists()


@pytest.mark.parametrize("mode", ["user", "offline"])
def test_a_second_signer_leaves_the_first_one_alone(place, mode):
    keys, path = place
    process, _ = start(keys, path)
    try:
        other = path.with_name("other")
        result = run(
            "serve", "--mode", mode, "--approve-without-asking", "--key-dir", keys,
            "--socket", path,
        )  # fmt: skip
        assert result.returncode == 1 and "Traceback" not in result.stderr
        assert "signer is" in result.stderr
        assert SignerClient(path).public_keys()["128f"]
        if mode == "user":
            again = run("serve", "--key-dir", keys, "--socket", other)
            assert again.returncode == 1 and "Another signer" in again.stderr
    finally:
        assert stop(process) == 0


def test_live_socket_of_an_earlier_release_is_kept(place):
    keys, path = place
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as old:
        old.bind(str(path))
        old.listen(1)
        with pytest.raises(daemon.SignerRunning):
            daemon.serve(keys, path)
        assert path.exists()


def test_other_files_at_the_socket_path_are_never_removed(place):
    keys, path = place
    path.write_text("important")
    target = path.with_name("target")
    target.write_text("important")
    link = path.with_name("link")
    link.symlink_to(target)
    for occupied in (path, link):
        with pytest.raises(FileExistsError, match="not a signer socket"):
            daemon.serve(keys, occupied)
    assert path.read_text() == target.read_text() == "important"
    assert link.is_symlink()


def test_lock_file_is_not_followed_through_a_link(place):
    keys, path = place
    target = path.with_name("target")
    target.write_text("important")
    path.with_name(path.name + ".lock").symlink_to(target)
    with pytest.raises(OSError):
        daemon.serve(keys, path)
    assert target.read_text() == "important" and not path.exists()


def test_first_run_mistakes_get_one_clear_line(place):
    keys, path = place
    missing = keys.with_name("none")
    for args, text in (
        (("serve", "--key-dir", missing, "--socket", path), "Run: wwaa-signer init"),
        (("init", "--key-dir", keys), "Run: wwaa-signer serve"),
        (("issue", "--key-dir", keys), "--request"),
        (("retire", "--key-dir", keys, "--generation", "xyz"), "as listed by"),
        (("rollback", "--key-dir", keys, "--generation", "original"), "--certificate"),
    ):
        result = run(*args)
        assert result.returncode == 1
        assert text in result.stderr
        assert "Traceback" not in result.stderr
        assert len(result.stderr.strip().splitlines()) == 1
    assert not missing.exists()


def test_init_without_a_terminal_warns_about_the_plain_root_key(place):
    folder = place[0].with_name("fresh")
    result = run("init", "--key-dir", folder)
    assert result.returncode == 0
    assert "stored unencrypted" in result.stderr and "protect" in result.stderr
    assert (folder / "policy.json").exists()
    listed = run("retire", "--key-dir", folder)
    assert listed.stdout.split() == ["original", "active"]


def test_directory_without_a_policy_gets_a_warning_and_keeps_working(place):
    keys, path = place
    process, _ = start(keys, path)
    try:
        assert "wwaa-signer policy" in process.stderr.readline()
        assert SignerClient(path).sign("128f", b"raw bytes as before")
    finally:
        stop(process)
    assert run("policy", "--key-dir", keys).returncode == 0
    process, _ = start(keys, path)
    try:
        with pytest.raises(PermissionError):
            SignerClient(path).sign("128f", b"raw bytes as before")
        assert "Refused" in process.stderr.readline()
    finally:
        stop(process)


def test_disconnecting_client_does_not_stop_the_signer(place):
    keys, path = place
    process, _ = start(keys, path)
    try:
        for data in (b"", b"\0", os.urandom(4), b"\0\0\0\x05{"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(str(path))
                client.sendall(data)
        time.sleep(0.1)
        assert SignerClient(path).public_keys()["128f"]
    finally:
        assert stop(process) == 0
