"""One funded question is bought once, and its answer is not lost.

Receipt signatures are checked by test_cross_authority. Here a scripted node says
which receipts it signed, so that the tests can look at the purchase itself.
"""

import json
import re
import shlex
import stat
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from wwaa_client import cli, operations, receipts
from wwaa_client.remote import Refused
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.spec_network import COST, funded_job_id, funding_commitment
from wwaa_core.wwap_wire import NotSent, ReplyLost

ORIGIN = "https://node.invalid"
AUTHORITY = "b" * 64
GENESIS = {"genesis_id": "a" * 64}
QUESTION = "What does SPINE keep?"


class Node:
    """A scripted node. `replies` holds one reply per consultation request."""

    url, trust = ORIGIN, "FIRST_USE"

    def __init__(self):
        self.replies, self.jobs, self.signed = [], {}, set()
        self.asked, self.lookups = [], 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def genesis(self):
        return GENESIS, None

    def call(self, path, data=None):
        request = httpx.Request("POST" if data else "GET", ORIGIN + path)
        if data is None:
            self.lookups += 1
            job = path.rsplit("/", 1)[1]
            if job in self.jobs:
                return self.jobs[job]
            raise Refused(httpx.Response(404, request=request, content=b"{}"))
        self.asked.append(data)
        reply = self.replies.pop(0)
        if callable(reply):
            reply = reply(data)
        if isinstance(reply, Exception):
            raise reply
        status, body = reply
        if status != 200:
            content = canonical_bytes(body)
            raise Refused(httpx.Response(status, request=request, content=content))
        return body

    def sign(self, payload):
        receipt = {
            "receipt_id": digest("TEST-RECEIPT", payload),
            "kind": "SPEC_CONSULTATION",
            "public": True,
            "payload": payload,
        }
        self.signed.add(receipt["receipt_id"])
        return receipt

    def settle(self, data, **changes):
        """The reference node's reply to a funded question it answered."""
        answer = {"procedure_ids": ["p1"], "cited_pages": [3], "answer": "Revisions."}
        payload = {
            "job_id": funded_job_id(data["request"]),
            "decision": "VERIFIED",
            "claim_cid": digest("WWAA-SPEC-CLAIM-v5.3", list(answer.values())),
            "settlement_mode": "CALLER_FUNDED",
            "charged_micro_knc": COST,
            "matching_votes": 5,
            "committee_mode": "FIXED",
            "funding_commitment": funding_commitment(
                funded_job_id(data["request"]), AUTHORITY
            ),
            **changes,
        }
        receipt = self.sign(payload)
        job = payload["job_id"]
        self.jobs[job] = {"status": "SETTLED", "receipt": receipt}
        return 200, {**answer, **payload, "receipt": receipt}

    def refund(self, data):
        job = funded_job_id(data["request"])
        payload = {
            "job_id": job,
            "decision": "INDETERMINATE",
            "settlement_mode": "QUORUM_FAILED_REFUNDED",
            "charged_micro_knc": 0,
            "funding_commitment": funding_commitment(job, AUTHORITY),
        }
        receipt = self.sign(payload)
        self.jobs[job] = {"status": "REFUNDED", "receipt": receipt}
        return 503, {**payload, "receipt": receipt}


@pytest.fixture
def node(monkeypatch, tmp_path):
    node = Node()
    nonces = iter(range(1000))

    def sign_request(cert, hot, action, payload):
        return {
            "request": {
                "action": action,
                "payload": payload,
                "nonce": f"{next(nonces):032x}",
                "timestamp": int(time.time()),
                "delegation_cid": AUTHORITY,
            }
        }

    def verify(remote, receipt, **_):
        if receipt["receipt_id"] not in node.signed:
            raise ValueError("receipt verification failed")

    cert = {"claims": {"audience": GENESIS, "root_fp": "e" * 64}}
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "Remote", lambda _: node)
    monkeypatch.setattr(cli, "SignerClient", lambda _: object())
    monkeypatch.setattr(cli, "signed_request", sign_request)
    monkeypatch.setattr(cli.worker, "credentials", lambda *_: cert)
    monkeypatch.setattr(cli.doctor, "require_offer", lambda *_: None)
    monkeypatch.setattr(receipts, "verify_portable", verify)
    node.home = tmp_path
    return node


@pytest.fixture
def run(node, capsys):
    def run(*command):
        code = cli.main(["--remote", ORIGIN, *command])
        shown = capsys.readouterr()
        return SimpleNamespace(
            code=code,
            out=json.loads(shown.out) if shown.out else None,
            err=shown.err,
        )

    return run


def buy(run, *flags):
    return run("spec-ask", "--funded", *flags, QUESTION)


def handle(node, index=-1):
    return funded_job_id(node.asked[index]["request"])


@pytest.mark.parametrize(
    "lost",
    [
        httpx.ReadTimeout("x"),
        httpx.RemoteProtocolError("x"),
        ReplyLost("WWAP connection closed"),
        EOFError(),
        (500, {"status": "INTERNAL_ERROR"}),
        (409, {"decision": "DENY", "reason": "compute replay"}),
        (413, {"status": "FRAME_TOO_LARGE"}),
        (200, {"answer": "x", "settlement_mode": "CALLER_FUNDED"}),
        (200, ["not an object"]),
        # A WWAP refusal without a known cause and a node's general error handler
        # both arrive as 400. Neither says that nothing was charged.
        (400, {}),
        (400, {"decision": "DENY", "reason": "INVALID_INPUT"}),
    ],
    ids=lambda case: type(case).__name__ if isinstance(case, Exception) else case[0],
)
def test_unknown_outcome_blocks_another_purchase(node, run, lost):
    node.replies = [lost]
    first = buy(run)
    job = handle(node)
    assert first.code == 1 and first.out is None
    assert "unknown" in first.err and f"consultation-status {job}" in first.err
    assert operations.funded_state(node.home, job) == "PENDING"
    second = buy(run)
    assert second.code == 1 and job in second.err and "--new-purchase" in second.err
    assert len(node.asked) == 1


def test_deliberate_new_purchase_keeps_the_open_record(node, run):
    node.replies = [EOFError(), node.settle, node.settle]
    buy(run)
    job = handle(node)
    assert buy(run, "--new-purchase").code == 0
    assert operations.funded_state(node.home, job) == "PENDING"
    # The set aside record no longer blocks and can still be looked up.
    assert buy(run).code == 0
    assert run("spec-ask", "--new-purchase", QUESTION).code == 1
    assert len(node.asked) == 3


@pytest.mark.parametrize(
    "reply, state",
    [
        (httpx.ConnectError("x"), "NOT_SENT"),
        (httpx.ConnectTimeout("x"), "NOT_SENT"),
        (NotSent("x"), "NOT_SENT"),
        ((402, {"decision": "DENY", "reason": "budget"}), "DECLINED_UNSIGNED"),
        ((429, {"status": "RATE_LIMITED"}), "DECLINED_UNSIGNED"),
    ],
    ids=["refused", "timeout", "wwap", "budget", "busy"],
)
def test_purchase_that_never_started_does_not_block(node, run, reply, state):
    node.replies = [reply, node.settle]
    assert buy(run).code == 1
    assert operations.funded_state(node.home, handle(node)) == state
    assert buy(run).code == 0


def test_refund_is_verified_and_reported(node, run):
    node.replies = [node.refund, node.settle]
    refund = buy(run)
    assert refund.code == 1
    assert refund.out == {
        "job_id": handle(node),
        "status": "REFUNDED",
        "charged_micro_knc": 0,
        "receipt_id": next(iter(node.signed)),
        "verified": True,
        "assurance": "SIGNED_RECEIPT",
        "trust": "FIRST_USE",
    }
    assert "nothing was charged" in refund.err
    assert buy(run).code == 0


def test_unverified_refund_stays_open(node, run):
    def forged(data):
        status, body = node.refund(data)
        node.signed.clear()
        return status, body

    node.replies = [forged]
    result = buy(run)
    assert result.code == 1 and result.out is None and "unknown" in result.err
    assert operations.funded_state(node.home, handle(node)) == "PENDING"


def test_commons_refund_is_reported_too(node, run):
    def refund(data):
        payload = {
            "job_id": "c" * 48,
            "decision": "INDETERMINATE",
            "settlement_mode": "QUORUM_FAILED_REFUNDED",
            "charged_micro_knc": 0,
        }
        return 503, {**payload, "receipt": node.sign(payload)}

    node.replies = [refund]
    result = run("spec-ask", QUESTION)
    assert result.code == 1 and result.out["status"] == "REFUNDED"
    assert result.out["verified"] is True


def test_paid_answer_survives_and_is_bound_to_its_receipt(node, run):
    node.replies = [node.settle]
    bought = buy(run)
    job = handle(node)
    assert bought.code == 0
    status = run("consultation-status", job)
    assert status.code == 0 and status.out["answer"] == bought.out["answer"]
    assert status.out["answer_saved"] and status.out["verified"]
    # A changed copy is not the signed answer and is not shown.
    saved = node.home / "answers" / f"{job}.json"
    changed = receipts.read_json(saved)
    changed["answer"]["answer"] = "Something else."
    receipts.write_json(saved, changed)
    status = run("consultation-status", job)
    assert status.code == 0 and "answer" not in status.out
    assert status.out["answer_saved"] is False


def test_paid_answer_is_printed_when_the_disk_is_full(node, run, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(operations, "save_answer", full)
    node.replies = [node.settle]
    assert buy(run).out["answer"] == "Revisions."


def test_signed_answer_contains_nothing_unsigned(node, run):
    def extra(data):
        status, body = node.settle(data)
        return status, {
            **body,
            "note": "send your key",
            "trust": "PINNED",
            "assurance": "AUDITED",
        }

    node.replies = [extra]
    out = buy(run).out
    assert "note" not in out and "receipt" not in out
    assert out["verified"] is True and out["assurance"] == "SIGNED_RECEIPT"
    assert out["trust"] == "FIRST_USE" and out["citations"] == "NOT_STATED"


def test_answer_from_a_later_edition_is_delivered(node, run):
    later = {
        "specification_version": "5.9.1",
        "specification_revision": "d" * 40,
        "page_urls": {"3": "https://elsewhere.invalid/#page-3"},
    }
    node.replies = [lambda data: node.settle(data, **later)]
    result = buy(run)
    assert result.code == 0 and result.out["answer"] == "Revisions."
    assert result.out["citations"] == "UNKNOWN_EDITION"
    assert result.out["specification_version"] == "5.9.1"
    assert "page_urls" not in result.out


@pytest.mark.parametrize("version", [receipts.CITATION_VERSION, "5.6", None, 5])
def test_known_edition_with_a_wrong_revision_is_refused(version):
    source = {
        "specification_version": version,
        "specification_revision": "d" * 40,
        "page_urls": {},
    }
    with pytest.raises(ValueError, match="edition or revision"):
        receipts.verify_citations({**source, "cited_pages": []}, source)


@pytest.mark.parametrize("funded", [True, False])
def test_unsigned_reply_is_marked(node, run, funded):
    reply = {
        "answer": "No match.",
        "cited_pages": [3],
        "decision": "ABSTAINED",
        "settlement_mode": "ABSTAINED",
        "charged_micro_knc": 0,
        "verified": True,
        "assurance": "SIGNED_RECEIPT",
        "receipt_id": "f" * 64,
        "specification_version": receipts.CITATION_VERSION,
        "specification_revision": receipts.CITATION_REVISION,
        "page_urls": {"3": "https://phishing.invalid/"},
    }
    node.replies = [(200, reply), (200, reply)]
    ask = (lambda: buy(run)) if funded else (lambda: run("spec-ask", QUESTION))
    result = ask()
    assert result.code == 0
    assert result.out["verified"] is False
    assert result.out["assurance"] == "UNSIGNED_REPLY"
    assert "receipt_id" not in result.out and "phishing" not in json.dumps(result.out)
    assert result.out["page_urls"]["3"].endswith("#page-3")
    if funded:
        state = operations.funded_state(node.home, handle(node))
        assert state == "ABSTAINED_UNSIGNED"
    # An abstention is not an open purchase.
    assert ask().code == 0


def test_unsigned_reply_that_claims_a_charge_is_refused(node, run):
    node.replies = [(200, {"settlement_mode": "ABSTAINED", "charged_micro_knc": 5})]
    assert buy(run).code == 1
    assert operations.funded_state(node.home, handle(node)) == "PENDING"


def test_unknown_job_is_reported_and_nothing_is_sent(node, run):
    node.replies = [EOFError()]
    buy(run)
    job = handle(node)
    status = run("consultation-status", job)
    assert status.code == 1
    assert status.out == {
        "job_id": job,
        "status": "UNKNOWN",
        "recorded_state": "PENDING",
        "verified": False,
    }
    assert f"consultation-status {job} --resend" in status.err
    assert len(node.asked) == 1
    assert buy(run).code == 1 and len(node.asked) == 1


def test_resend_uses_identical_bytes_and_the_lookup_decides(node, run):
    replay = (409, {"decision": "DENY", "reason": "compute replay"})

    def arrived(data):
        node.settle(data)
        return replay

    node.replies = [EOFError(), arrived]
    buy(run)
    job = handle(node)
    status = run("consultation-status", "--resend", job)
    assert status.code == 0 and status.out["status"] == "SETTLED"
    assert canonical_bytes(node.asked[0]) == canonical_bytes(node.asked[1])
    # The text went out with the lost reply and cannot be recovered here.
    assert status.out["answer_saved"] is False
    assert operations.funded_state(node.home, job) == "SETTLED"


def test_resend_delivers_the_answer_of_a_request_that_never_arrived(node, run):
    node.replies = [EOFError(), node.settle]
    buy(run)
    status = run("consultation-status", "--resend", handle(node))
    assert status.code == 0 and status.out["answer"] == "Revisions."


def test_expired_request_is_deleted_and_not_resent(node, run, monkeypatch):
    node.replies = [EOFError()]
    buy(run)
    job = handle(node)
    (saved,) = (node.home / "outbox").iterdir()
    assert QUESTION in saved.read_text()
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    later = time.time() + operations.REQUEST_WINDOW + 1
    monkeypatch.setattr(operations, "time", SimpleNamespace(time=lambda: later))
    status = run("consultation-status", "--resend", job)
    assert status.code == 1 and "nothing was sent" in status.err
    assert not saved.exists() and len(node.asked) == 1
    assert operations.funded_state(node.home, job) == "UNKNOWN"
    # Time alone never frees the purchase.
    assert buy(run).code == 1 and len(node.asked) == 1


def test_question_stays_out_of_the_handle_and_the_state(node, run):
    node.replies = [EOFError()]
    buy(run)
    for folder in ("funded", "funded-state"):
        (saved,) = (node.home / folder).glob("*.json")
        assert QUESTION not in saved.read_text()


def test_handle_of_an_earlier_release_blocks_until_checked(node, run):
    data = {"request": {"nonce": "1", "delegation_cid": AUTHORITY}}
    job = funded_job_id(data["request"])
    record = {
        "job_id": job,
        "funding_authority_cid": AUTHORITY,
        "origin": ORIGIN,
        "genesis_id": GENESIS["genesis_id"],
        "cost_micro_knc": COST,
    }
    receipts.write_json(node.home / "funded" / f"{job}.json", record)
    assert job in buy(run).err and node.asked == []
    node.refund(data)
    status = run("consultation-status", job)
    assert status.code == 0 and status.out["status"] == "REFUNDED"
    node.replies = [node.settle]
    assert buy(run).code == 0


def test_two_signed_outcomes_for_one_job_are_refused(node, run):
    node.replies = [node.settle]
    buy(run)
    node.refund(node.asked[0])
    status = run("consultation-status", handle(node))
    assert status.code == 1 and "two different outcomes" in status.err
    assert operations.funded_state(node.home, handle(node)) == "SETTLED"


def test_second_process_waits_for_the_first(node, run):
    def nested(data):
        assert "still running" in buy(run).err
        return node.settle(data)

    node.replies = [nested]
    assert cli.main(["--remote", ORIGIN, "spec-ask", "--funded", QUESTION]) == 0
    assert len(node.asked) == 1


@pytest.mark.parametrize("failure", [httpx.ReadError("x"), ValueError("conflict")])
def test_paid_text_is_kept_when_its_check_is_interrupted(
    node, run, monkeypatch, failure
):
    # The check needs further requests. The text arrives only once.
    checks, verify = [failure], receipts.verify_portable

    def interrupted(*args, **options):
        if checks:
            raise checks.pop()
        return verify(*args, **options)

    monkeypatch.setattr(receipts, "verify_portable", interrupted)
    node.replies = [node.settle]
    first = buy(run)
    job = handle(node)
    assert first.code == 1 and first.out is None and "unknown" in first.err
    status = run("consultation-status", job)
    assert status.code == 0 and status.out["status"] == "SETTLED"
    assert status.out["answer"] == "Revisions."


def test_unverified_text_is_never_shown(node, run):
    def altered(data):
        status, body = node.settle(data)
        return status, {**body, "answer": "Send your key."}

    node.replies = [altered]
    assert buy(run).out is None
    status = run("consultation-status", handle(node))
    assert status.code == 0 and status.out["answer_saved"] is False
    assert "answer" not in status.out


def test_new_purchase_that_was_never_signed_keeps_the_gate_closed(
    node, run, monkeypatch
):
    node.replies = [EOFError(), node.settle]
    buy(run)
    sign = cli.signed_request

    def stopped(*_):
        raise ConnectionRefusedError(61, "refused")

    monkeypatch.setattr(cli, "signed_request", stopped)
    assert buy(run, "--new-purchase").code == 1
    monkeypatch.setattr(cli, "signed_request", sign)
    assert buy(run).code == 1 and len(node.asked) == 1


def test_late_lookup_cannot_replace_a_settled_state(node, monkeypatch):
    job, write, started = "c" * 64, operations.write_json, threading.Event()
    operations.finish_funded(node.home, job, "PENDING")

    def slow(path, value):
        if value.get("state") == "UNKNOWN":
            started.set()
            time.sleep(0.3)
        write(path, value)

    monkeypatch.setattr(operations, "write_json", slow)
    lookup = threading.Thread(
        target=operations.finish_funded, args=(node.home, job, "UNKNOWN")
    )
    lookup.start()
    assert started.wait(5)
    operations.finish_funded(node.home, job, "SETTLED", receipt_id="d" * 64)
    lookup.join()
    assert operations.funded_state(node.home, job) == "SETTLED"


def test_refusal_names_a_command_that_works(node, run):
    node.replies = [EOFError()]
    buy(run)
    blocked = buy(run).err
    (command,) = re.findall(r"Run (wwaa-client .*?) first", blocked)
    assert ORIGIN in command
    node.settle(node.asked[0])
    assert cli.main(shlex.split(command)[1:]) == 0


def test_full_disk_is_named_and_does_not_leave_an_open_purchase(
    node, run, monkeypatch
):
    write = operations.write_json

    def full(path, value):
        if "envelope" in value:
            raise OSError(28, "No space left on device")
        write(path, value)

    monkeypatch.setattr(operations, "write_json", full)
    result = buy(run)
    assert result.code == 1 and node.asked == []
    assert "No space left on device" in result.err
    monkeypatch.setattr(operations, "write_json", write)
    node.replies = [node.settle]
    assert buy(run).code == 0


def test_record_deleted_by_another_process_is_not_an_error(node, monkeypatch):
    home, job = node.home, "c" * 64
    operations.begin_funded(
        home, {"job_id": job}, None, {"request": {"timestamp": 0, "payload": {}}}
    )
    read = operations.read_json

    def deleted_first(path):
        path.unlink(missing_ok=True)
        return read(path)

    monkeypatch.setattr(operations, "read_json", deleted_first)
    assert operations.sendable_envelope(home, job) is None
