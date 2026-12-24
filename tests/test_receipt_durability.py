"""Crash-boundary checks for saved lookup handles, with an offline CLI transport."""

import os
import stat
from contextlib import nullcontext
from unittest.mock import Mock

import pytest

from wwaa_client import cli, receipts


def test_private_publication_syncs_new_parents_then_file_then_rename(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("WWAA_HOME", str(tmp_path / "home"))
    path = tmp_path / "home" / "funded" / "handle.json"
    events = []
    fsync, replace = os.fsync, os.replace

    def sync(fd):
        meta = os.fstat(fd)
        if stat.S_ISDIR(meta.st_mode):
            events.append(meta.st_ino)
        else:
            assert meta.st_size == len(b'{"job":"saved"}')
            events.append("file")
        fsync(fd)

    def publish(source, destination):
        assert destination == path
        replace(source, destination)
        events.append("rename")

    monkeypatch.setattr(os, "fsync", sync)
    monkeypatch.setattr(os, "replace", publish)
    receipts.write_json(path, {"job": "saved"})
    assert events == [
        tmp_path.stat().st_ino,
        (tmp_path / "home").stat().st_ino,
        "file",
        "rename",
        path.parent.stat().st_ino,
    ]
    assert receipts.read_json(path) == {"job": "saved"}
    for item in (path, path.parent, path.parent.parent):
        assert not stat.S_IMODE(item.stat().st_mode) & 0o077


def test_atomic_replacement_does_not_follow_target_link(tmp_path):
    prior = tmp_path / "prior"
    prior.write_text("preserve")
    path = tmp_path / "handle"
    path.symlink_to(prior)
    receipts.write_json(path, {"job": "fresh"})
    assert not path.is_symlink()
    assert receipts.read_json(path) == {"job": "fresh"}
    assert prior.read_text() == "preserve"


def test_interrupted_directory_creation_is_resynced_on_retry(tmp_path, monkeypatch):
    home = tmp_path / "state"
    monkeypatch.setenv("WWAA_HOME", str(home))
    target = home / "funded" / "handle.json"
    sync = receipts._sync_directory
    seen = []

    def interrupt(directory):
        seen.append(directory)
        if directory == home:
            raise OSError("directory created but entry not synced")
        sync(directory)

    monkeypatch.setattr(receipts, "_sync_directory", interrupt)
    for _ in range(2):
        with pytest.raises(OSError, match="entry not synced"):
            receipts.write_json(target, {"job": "saved"})
        assert target.parent.is_dir()
        assert not target.exists()
    assert seen == [tmp_path, home, tmp_path, home]


@pytest.mark.parametrize("fault", ["mkdir", "file", "rename"])
def test_sync_failure_blocks_funded_submission(tmp_path, monkeypatch, fault):
    # Isolate persistence from discovery, signer availability and networking.
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    remote = Mock()
    monkeypatch.setattr(cli, "Remote", lambda _: nullcontext(remote))
    monkeypatch.setattr(cli, "SignerClient", lambda _: object())
    monkeypatch.setattr(cli.doctor, "require_offer", lambda *_: None)
    cert = {"claims": {"audience": {"genesis_id": "a" * 64}}}
    monkeypatch.setattr(cli.worker, "credentials", lambda *_: cert)
    request = {"request": {"delegation_cid": "b" * 64}}
    monkeypatch.setattr(cli, "signed_request", lambda *_: request)
    directory = tmp_path / "funded"
    target = directory / (cli.funded_job_id(request["request"]) + ".json")
    fsync = os.fsync
    attempted = []

    def sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            step = "rename" if target.exists() else "mkdir"
        else:
            step = "file"
        if step == fault:
            attempted.append(step)
            raise OSError("injected sync failure")
        fsync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    assert (
        cli.main(["--remote", "https://reader.invalid", "spec-ask", "--funded", "test"])
        == 1
    )
    assert attempted == [fault]
    remote.call.assert_not_called()
    # A sync error after replace leaves a usable handle if the bytes survive.
    assert list(directory.glob("*")) == ([target] if fault == "rename" else [])
