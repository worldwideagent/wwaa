"""The starter accepts editable local offers without executing project code."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from wwaa_core import service_starter as starter


def _cli(capsys, *args, expected=0):
    result = starter.main([str(arg) for arg in args])
    doc = json.loads(capsys.readouterr().out)
    assert result == expected, doc
    return doc


@pytest.fixture
def kit(tmp_path, capsys):
    folder = tmp_path / "my-kit"
    assert _cli(capsys, "init", folder)["created"] == str(folder)
    return folder


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path, body):
    path.write_text(json.dumps(body), encoding="utf-8")


def test_cli_and_generated_integration(kit):
    # Avoid depending on a globally installed SDK or parent working directory.
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    for command in (["-m", "wwaa_core.service_starter", "check", str(kit)],
                    [str(kit / "integration.py")]):
        raw = subprocess.check_output([sys.executable, "-B", *command],
                                      env=env, cwd=kit.parent, timeout=15)
        result = json.loads(raw)
        assert result["offline_ready"] and result["mode"] == "local_trial_only"
        assert result["active"] == 3
        by_role = {row["role"]: row["settlers"] for row in result["offers"]}
        assert by_role == {"adapter": ["demo:settlement"], "service": ["demo:settlement"],
                           "settlement": []}


def test_edited_issuers_and_multiple_offers(kit, capsys):
    for path in kit.glob("*.json"):
        body = _read(path)
        body["issuer"] = "org:" + body["role"]
        body["audience"] = "members"
        if body["role"] != "settlement":
            body["rails"][0]["allowed_issuers"] = ["org:settlement"]
        _write(path, body)
    extra = _read(kit / "service.json")
    extra["issuer"] = "other:vendor"
    extra["capability"] = "claim.check"
    _write(kit / "second.json", extra)
    result = _cli(capsys, "check", kit, "--now", 1900000000)
    assert result["active"] == 4
    assert all(r["settlers"] == ["org:settlement"] for r in result["offers"]
               if r["role"] != "settlement")
    _write(kit / "mirror.json", extra)
    assert "duplicate" in _cli(capsys, "check", kit, expected=1)["error"]


def test_check_never_imports_target_or_overwrites(kit, capsys):
    canary = kit / "did-run"
    hook = kit / "integration.py"
    hook.write_text(f"open({str(canary)!r}, 'w').close()", encoding="utf-8")
    before = {p.name: p.read_bytes() for p in kit.iterdir()}
    assert _cli(capsys, "check", kit)["offline_ready"]
    assert not _cli(capsys, "init", kit, expected=1)["offline_ready"]
    assert not canary.exists()
    assert {p.name: p.read_bytes() for p in kit.iterdir()} == before


def test_incompatible_and_free(kit, capsys):
    (kit / "adapter.json").unlink()
    path = kit / "settlement.json"
    ad = _read(path)
    ad["audience"] = "elsewhere"
    _write(path, ad)
    assert not _cli(capsys, "check", kit, expected=1)["offline_ready"]
    path.unlink()
    assert not _cli(capsys, "check", kit, expected=1)["offline_ready"]
    free = _read(kit / "service.json")
    _write(kit / "service.json", dict(free, rails=[]))
    assert _cli(capsys, "check", kit)["offers"][0]["settlers"] == []


def test_standalone_settlement_and_expiry(kit, capsys):
    (kit / "adapter.json").unlink()
    (kit / "service.json").unlink()
    assert _cli(capsys, "check", kit, "--now", 1999999999)["active"] == 1
    assert "expired" in _cli(capsys, "check", kit, "--now", 2000000000,
                              expected=1)["error"]
    assert not _cli(capsys, "check", kit, "--now", -1, expected=1)["offline_ready"]


@pytest.mark.parametrize("payload", [b"x" * 65537, b'{"x":1,"x":1}', b'[]', b'{}', b'\xff'])
def test_invalid_source(kit, capsys, payload):
    (kit / "service.json").write_bytes(payload)
    failure = _cli(capsys, "check", kit, expected=1)
    assert not failure["offline_ready"] and "service.json" in failure["error"]


def test_reject_symlinks_and_nonfiles(kit, capsys):
    bad = kit / "copy.json"
    bad.symlink_to(kit / "service.json")
    assert "symlink" in _cli(capsys, "check", kit, expected=1)["error"]
    bad.unlink()
    bad.mkdir()
    assert "regular file" in _cli(capsys, "check", kit, expected=1)["error"]
    alias = kit.parent / "alias"
    alias.symlink_to(kit, target_is_directory=True)
    assert "symlink" in _cli(capsys, "init", alias / "sub", expected=1)["error"]
    assert not (kit / "sub").exists()


def test_demo_pin_binds_both_inputs():
    sign, verify = starter.demo_callbacks()
    token = sign("a", b"x")
    assert verify("a", b"x", token)
    assert not verify("b", b"x", token)
    assert not verify("a", b"y", token)
    assert not starter.demo_callbacks()[1]("a", b"x", token)


def test_custom_example(tmp_path):
    service = starter.template("service", "claim.check")
    service["rails"] = []
    target = tmp_path / "free"
    starter.initialize(target, {"service": service})
    assert _read(target / "service.json") == service
    assert not (target / "adapter.json").exists()
    assert not (target / "settlement.json").exists()
    with pytest.raises(ValueError):
        starter.initialize(tmp_path / "bad", {"../escape": service})
    assert not (tmp_path / "escape.json").exists()


def test_folder_size_limit(kit, capsys):
    for i in range(14):
        (kit / f"offer{i}.json").touch()
    assert "1 to 16" in _cli(capsys, "check", kit, expected=1)["error"]


def test_withdrawn_and_replaced_snapshots(kit, capsys):
    service = _read(kit / "service.json")
    _write(kit / "new.json", dict(service, sequence=2, release="v2"))
    assert "duplicate" in _cli(capsys, "check", kit, expected=1)["error"]
    body = {key: service[key] for key in ("profile", "issuer", "role", "capability", "audience")}
    _write(kit / "new.json", dict(body, sequence=2, withdrawn=True))
    assert "active offers" in _cli(capsys, "check", kit, expected=1)["error"]


def test_generated_native_mapping(kit):
    # Exercise only this freshly generated, unchanged example.
    import runpy

    adapt = runpy.run_path(str(kit / "integration.py"))["map_native"]
    row = {"actionId": "A", "attemptId": "try1", "decision": "refused"}
    assert adapt(row)["reported_effect_ids"] is None
    assert adapt(dict(row, effectIds=[]))["reported_effect_ids"] == []
    observed = adapt(dict(row, effectIds=["posted-1"]))
    assert observed["reported_effect_ids"] == ["posted-1"]
    assert not observed["independently_verified"]
    with pytest.raises(ValueError):
        adapt(dict(row, decision="unexpected"))
