"""The Python client of the signer reaches every operation that a policy allows."""

import ast
import io
import json
import sqlite3
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_fix_signer_policy import (
    CID,
    capsule,
    certificate,
    root_sign,
    rotate,
    user,  # noqa: F401  the fixture: real keys under the default policy
)

from register_0_client import tui_salon
from wwaa_core import crypto
from wwaa_core import signer_daemon as daemon
from wwaa_core.book import LocalBook
from wwaa_core.canonical import digest, shake
from wwaa_core.signer_client import SignerClient


class Through(SignerClient):
    """The real client in front of the real rules, without a socket."""

    def __init__(self, store, *, old=False):
        super().__init__("/nowhere")
        self.store, self.old = store, old

    def stage_rotation(self):
        staged = Through(self.store, old=self.old)
        staged._candidate = self._call({"op": "STAGE_ROTATION"})
        return staged

    def _call(self, request):
        if self._candidate is not None:
            request = {**request, "candidate": self._candidate}
        if self.old and "certificate" in request:
            raise PermissionError("an earlier release does not know this member")
        return self.store.dispatch(request)


def test_a_rotation_can_be_finished_with_the_certificate(user):  # noqa: F811
    folder, _, store = user
    staged = Through(store).stage_rotation()
    fresh = staged.public_keys()
    cert = root_sign(folder, certificate(fresh))
    with pytest.raises(PermissionError, match="has not signed"):
        staged.commit_rotation()
    staged.commit_rotation(cert)
    assert store.public == fresh
    with pytest.raises(ValueError, match="No staged signer"):
        staged.commit_rotation(cert)


def test_a_certificate_for_other_keys_changes_nothing(user):  # noqa: F811
    folder, public, store = user
    staged = Through(store).stage_rotation()
    with pytest.raises(PermissionError):
        staged.commit_rotation(root_sign(folder, certificate(public)))
    assert store.public == public


def test_a_signer_of_an_earlier_release_still_rotates(user):  # noqa: F811
    folder, _, store = user
    (folder / "policy.json").unlink()
    store = daemon.KeyStore(folder)
    staged = Through(store, old=True).stage_rotation()
    fresh = staged.public_keys()
    staged.commit_rotation(root_sign(folder, certificate(fresh)))
    assert store.public == fresh


def test_rollback_needs_a_newer_certificate(user):  # noqa: F811
    folder, public, store = user
    rotate(folder, store, 2)
    signer = Through(store)
    with pytest.raises(PermissionError):
        signer.rollback_rotation(bytes(16), root_sign(folder, certificate(public, 2)))
    with pytest.raises(ValueError, match="generation"):
        signer.rollback_rotation(b"short", {})
    signer.rollback_rotation(bytes(16), root_sign(folder, certificate(public, 3)))
    assert store.public == public


def test_the_narrow_operations_work_where_the_general_ones_are_refused(user):  # noqa: F811
    _, public, store = user
    signer = Through(store)
    sealed, shared = capsule(public["kem"], CID)
    assert signer.open_capsule(sealed, CID) == shared
    assert signer.open_capsule(sealed, "ee" * 32) is None
    ct, secret = crypto.encapsulate(public["kem"])
    with pytest.raises(PermissionError):
        signer.decapsulate(ct)
    nonce = shake("WWAA-REG0-CHALLENGE-v5.3", secret + b"c-1")
    proof = shake("WWAA-REG0-PROOF", nonce + bytes.fromhex(CID))
    assert signer.answer_challenge(ct, "c-1", CID) == proof
    with pytest.raises(ValueError, match="length"):
        signer.answer_challenge(b"short", "c-1", CID)
    manifest = dict.fromkeys(daemon._PROCEDURE, "x")
    cid = bytes.fromhex(digest("WWAA-PROCEDURE-v5.3", manifest))
    for endorse, tag in ((False, b"AUTHOR"), (True, b"ENDORSE")):
        message = b"WWAA-PROC-" + tag + b"-v5.3\0" + cid
        with pytest.raises(PermissionError):
            signer.sign("128f", message)
        signature = signer.sign_procedure(manifest, endorse=endorse)
        assert crypto.verify("128f", public["128f"], message, signature)


def test_a_refusal_says_where_the_reason_is():
    source = Path(daemon.__file__).with_name("signer_client.py").read_text()
    texts = {n.value for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Constant)}
    assert "Signer rejected the request. The terminal of the signer shows why" in texts


def vouch(author, *targets):
    return {"author_pk_fingerprint": author, "vouches": list(targets)}


def test_a_private_ring_does_not_outrank_an_honest_member():
    rows = [vouch("me", "honest", "stranger"), vouch("stranger", "ring")]
    rows += [vouch("ring", "stranger")]
    scores = tui_salon._rank(rows, ["me"])
    assert scores["stranger"] + scores.get("ring", 0) < 1.5 * scores["honest"]


def test_the_salon_view_reports_what_it_does_not_show():
    held = [
        {"seq": 4, "message_cid": CID, "reason": "KEY_ALREADY_REPLACED"},
        {"seq": 7, "message_cid": CID, "reason": "NO_MATCHING_KEY"},
    ]
    client = SimpleNamespace(inbox=list, unreadable=held, fingerprint="me")
    out = io.StringIO()
    with redirect_stdout(out):
        tui_salon.run(client, dump=True)
    assert json.loads(out.getvalue())["unreadable"] == held
    text = tui_salon.held_back(held)
    assert text.startswith("2 authentic messages are not shown.")
    assert "may be stolen" in text and "does not have" in text


def test_a_local_book_keeps_a_commit_through_a_power_loss(tmp_path):
    book = LocalBook(tmp_path / "book.db", genesis={"t0": 7})
    try:
        assert book.conn.execute("PRAGMA synchronous").fetchone()[0] == 3
        # EXTRA matters for the rollback journal, which LocalBook uses.
        assert book.conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        book.close()
    assert sqlite3.sqlite_version_info >= (3, 12)
