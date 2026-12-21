"""Exercise the public onboarding CLI without a live node, secrets or solver data."""

import errno
import json
import shlex
import sys
from unittest.mock import Mock

import pytest

from register_0_client import salon_client
from wwaa_client import cli, receipts


@pytest.fixture
def member(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for key in ("HOME", "SIGNER_SOCK", "SIGNER_SOCKET", "ROOT_SIGNER_SOCKET"):
        monkeypatch.delenv("WWAA_" + key, raising=False)
    client = Mock(fingerprint="a" * 64, genesis={"founder_root_pk_shake256": "b" * 64})
    client.solve.return_value = {
        "receipt": {"payload": {"kind": "REGISTER_0_VERIFIED"}},
        "receipt_cid": "c" * 64,
        "next_steps": ["untrusted instruction"],
    }
    client.verify_admission.return_value = True
    client.delegate.return_value = {
        "delegation_seq": 1,
        "next_steps": ["untrusted instruction"],
    }
    monkeypatch.setattr(salon_client, "SalonClient", Mock(return_value=client))
    receipts.write_json(receipts.state_dir() / "challenge.json", {})
    receipts.write_json(tmp_path / "proposal.json", {})
    return client


def test_solve_saves_receipt_and_guides_without_acting(member, tmp_path, capsys):
    assert cli.main(["solve", str(tmp_path / "proposal.json")]) == 0
    output = capsys.readouterr()
    assert not output.err and "untrusted instruction" not in output.out
    result = json.loads(output.out)
    assert result["status"] == "REGISTER_0_VERIFIED"
    assert result["receipt_id"] == "c" * 64
    assert (
        receipts.read_json(receipts.receipt_path(member))
        == member.solve.return_value["receipt"]
    )
    steps = result["next_steps"]
    assert [s for s in steps if s.startswith("wwaa-")] == [
        "wwaa-signer serve",
        "wwaa-signer serve --mode offline --socket ~/.wwaa/root.sock",
        "wwaa-client salon-delegate --post-only",
        "wwaa-client salon-post --mode FOUNDER_ONLY",
        "wwaa-client salon --dump",
    ]
    assert any("Ctrl+C" in s for s in steps)
    member.delegate.assert_not_called()
    member.post.assert_not_called()


def test_failed_solve_never_offers_delegation(member, tmp_path, capsys):
    member.solve.side_effect = ValueError("invalid verification receipt")
    assert cli.main(["solve", str(tmp_path / "proposal.json")]) == 1
    output = capsys.readouterr()
    assert not output.out and "salon-delegate" not in output.err
    assert not receipts.receipt_path(member).exists()


def test_custom_commands_round_trip_and_keep_wire_origin(
    member, tmp_path, monkeypatch, capsys
):
    remote = "wwap://example.invalid:8443"
    hot = tmp_path / "hot '$(echo abc)'.sock"
    root = tmp_path / "private ; root.sock"
    monkeypatch.setenv("WWAA_ROOT_SIGNER_SOCKET", str(root))
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    args = [
        "--socket",
        str(hot),
        "solve",
        str(tmp_path / "proposal.json"),
        "--remote",
        remote,
    ]
    assert cli.main(args) == 0
    output = capsys.readouterr()
    steps = json.loads(output.out)["next_steps"]
    assert output.err.splitlines() == steps
    commands = [shlex.split(s) for s in steps if s.startswith("wwaa-")]
    assert commands[:2] == [
        ["wwaa-signer", "serve", f"--socket={hot}"],
        ["wwaa-signer", "serve", "--mode", "offline", f"--socket={root}"],
    ]
    grant, post, read = [cli.parser().parse_args(cmd[1:]) for cmd in commands[2:]]
    assert all(
        item.remote == remote and item.socket == hot for item in (grant, post, read)
    )
    assert grant.post_only and grant.root_socket == root
    assert post.mode == "FOUNDER_ONLY" and read.dump


@pytest.mark.parametrize("post_only", (True, False))
def test_grant_scope_and_follow_through(member, capsys, post_only):
    receipts.write_json(receipts.receipt_path(member), {})
    flags = ["--post-only"] if post_only else []
    assert cli.main(["salon-delegate", *flags]) == 0
    member.delegate.assert_called_once_with(
        30, revoke=False, actions=("SALON_POST",) if post_only else None
    )
    out = capsys.readouterr().out
    assert "untrusted instruction" not in out
    steps = json.loads(out)["next_steps"]
    assert (
        "Ctrl+C" in steps[0] and "wwaa-client salon-post --mode FOUNDER_ONLY" in steps
    )
    member.post.assert_not_called()


def test_recovery_from_missing_signer_and_missing_grant(member, tmp_path, capsys):
    receipts.write_json(receipts.receipt_path(member), {})
    root = tmp_path / "cold.sock"
    member.delegate.side_effect = FileNotFoundError(errno.ENOENT, "", str(root))
    assert cli.main(["salon-delegate", "--post-only", "--root-socket", str(root)]) == 1
    err = capsys.readouterr().err
    assert "--mode offline" in err and str(root) in err and "Ctrl+C" in err
    member.post.side_effect = PermissionError("active operational delegation required")
    assert cli.main(["salon-post", "unsent text"]) == 1
    output = capsys.readouterr()
    assert not output.out and "unsent text" not in output.err
    assert "wwaa-client salon --status" in output.err


def test_revocation_does_not_offer_to_post(member, capsys):
    receipts.write_json(receipts.receipt_path(member), {})
    assert cli.main(["salon-delegate", "--revoke"]) == 0
    out = capsys.readouterr().out
    assert "untrusted instruction" not in out and "salon-post" not in out
    with pytest.raises(SystemExit):
        cli.parser().parse_args(["salon-delegate", "--post-only", "--revoke"])


def test_rotation_preserves_post_only_scope(member):
    staged = member.signer.stage_rotation.return_value
    staged.public_keys.return_value = {"128f": b"a", "kem": b"b"}
    row = {
        "revoked": False,
        "certificate": {
            "issued_at": 0,
            "expires_at": 2**40,
            "allowed_actions": ["SALON_POST"],
        },
        "delegate_pk_128f_b64": cli.b64(b"a"),
        "kem_pk_640_b64": cli.b64(b"b"),
    }
    member.membership.side_effect = [dict(row, delegate_pk_128f_b64="old"), row]
    assert cli._rotate(member, 1)["rotated"]
    member.delegate.assert_called_once_with(1, actions=["SALON_POST"])
    staged.commit_rotation.assert_called_once()


@pytest.fixture
def roster_row(member):
    member.epoch = 2
    member.signer.public_keys.return_value = {
        "128f": b"signer-key",
        "kem": b"inbox-key",
    }
    member.membership.return_value = {
        "member_seq": 1,
        "delegation_seq": 1,
        "receipt_cid": "c" * 64,
        "delegate_pk_128f_b64": cli.b64(b"signer-key"),
        "kem_pk_640_b64": cli.b64(b"inbox-key"),
        "revoked": False,
        "certificate": {
            "issued_at": 0,
            "expires_at": 2**40,
            "active_policy_epoch": 2,
            "allowed_actions": ["SALON_POST"],
        },
    }
    return member.membership.return_value


def test_status_for_existing_member_without_receipt_file(member, roster_row, capsys):
    roster_row.update(delegation_seq=0, certificate=None)
    assert cli.main(["salon", "--status"]) == 0
    out = capsys.readouterr().out
    assert (
        roster_row["kem_pk_640_b64"] not in out
        and roster_row["delegate_pk_128f_b64"] not in out
    )
    result = json.loads(out)
    assert result["status"] == "REGISTER_0_VERIFIED"
    assert result["member_seq"] == 1 and result["delegation_seq"] == 0
    assert (
        result["delegation_status"] == "NOT_DELEGATED" and result["expires_at"] is None
    )
    assert result["keys_match"] and not result["can_post"]
    assert "wwaa-client salon-delegate --post-only" in result["next_steps"]
    assert salon_client.SalonClient.call_args.kwargs["root_signer"] is None
    member.membership.assert_called_once()
    member.signer.public_keys.assert_called_once()
    member.inbox.assert_not_called()
    member.delegate.assert_not_called()
    member.post.assert_not_called()
    assert not receipts.receipt_path(member).exists()
    with pytest.raises(SystemExit):
        cli.parser().parse_args(["salon", "--status", "--dump"])


@pytest.mark.parametrize(
    "state, fields, cert",
    [
        ("ACTIVE", {}, {}),
        ("REVOKED", {"revoked": True}, {}),
        ("EXPIRED", {}, {"expires_at": 1}),
        ("NOT_YET_VALID", {}, {"issued_at": 2**39}),
        ("STALE_EPOCH", {}, {"active_policy_epoch": 1}),
        ("NO_POST_SCOPE", {}, {"allowed_actions": ["CONSULT_EXECUTE"]}),
        ("KEY_MISMATCH", {"delegate_pk_128f_b64": "changed"}, {}),
        ("KEY_MISMATCH", {"kem_pk_640_b64": "changed"}, {}),
    ],
)
def test_status_checks_both_keys_and_posting_authority(
    roster_row, capsys, state, fields, cert
):
    roster_row.update(fields)
    roster_row["certificate"].update(cert)
    assert cli.main(["salon", "--status"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["delegation_status"] == state
    assert output["keys_match"] == (state != "KEY_MISMATCH")
    assert output["can_post"] == (state == "ACTIVE")
    assert (
        "wwaa-client salon-post --mode FOUNDER_ONLY" in output["next_steps"]
    ) == output["can_post"]
    assert "salon-delegate" not in str(output["next_steps"])


def test_status_founder_and_unverified_member(member, roster_row, capsys):
    roster_row.update(member_seq=0, receipt_cid="GENESIS_MEMBER_0")
    assert cli.main(["salon", "--status"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "GENESIS_MEMBER_0" and output["can_post"]
    assert "salon-delegate" not in str(output["next_steps"])
    member.membership.side_effect = ValueError("invalid member receipt")
    assert cli.main(["salon", "--status"]) == 1
    assert not capsys.readouterr().out
