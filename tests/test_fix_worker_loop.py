"""The continuous worker survives ordinary events and checks its granted price."""

import sqlite3
from contextlib import closing
from types import SimpleNamespace

import httpx
import pytest

from wwaa_client import remote, worker
from wwaa_core import spec_network
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.vouch import Q64, Vouch, live_value
from wwaa_core.wwap_wire import NotSent, Op, ReplyLost

ROOT, JOB = "e" * 64, "f" * 48
AUDIENCE = {
    "origin": "https://node.invalid",
    "genesis_id": "a" * 64,
    "cost_micro_knc": 10_000_000,
    "rights_micro_knc": 2_000_000,
}
TASK = {
    "candidates": [
        {"procedure_id": "p1", "answer": "Public", "score": 2, "cited_pages": [1]}
    ]
}


class Stop(Exception):
    pass


class Node:
    """One scripted node behind either transport. Signatures are not under test."""

    def __init__(self, wire, script):
        self.wire, self.script, self.calls = wire, list(script), []
        self.committed = None

    def reply(self, path, body):
        action = body["request"]["action"] if body else "lookup"
        self.calls.append(action)
        if action == "commit":
            self.committed = body["request"]["payload"]["commitment"]
        if not self.script:
            raise Stop
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        if step == "LEASE":
            return 200, {
                "lease_id": "1" * 48,
                "job_id": JOB,
                "worker": ROOT,
                "task": TASK,
                "task_cid": digest("WWAA-CITATION-TASK-v5.3", TASK),
                "commitments": [],
                "slot": 0,
            }
        if step == "REVEAL":
            seats = [{"slot": 0, "commitment": self.committed}]
            seats += [{"slot": n, "commitment": f"{n:064x}"} for n in range(1, 8)]
            return 200, {"status": "REVEAL", "commitments": seats}
        return step


@pytest.fixture(params=["https", "wwap"])
def play(request, monkeypatch):
    """Run the loop against a script and return the calls, notices and pauses."""
    wire = request.param == "wwap"
    origin = f"{request.param}://node.invalid"
    cert = {"claims": {"root_fp": ROOT, "audience": {**AUDIENCE, "origin": origin}}}

    def signed(delegation, signer, action, payload):
        return {"request": {"action": action, "payload": payload}}

    def run(script, *, once=False, lookup=None):
        node, notices, pauses = Node(wire, script), [], []

        def over_wire(url, op, body, timeout=0):
            assert op in (Op.COMPUTE_LEASE_POLL, Op.COMPUTE_SUBMIT)
            return node.reply(None, body)[1]

        def over_http(call):
            status, body = node.reply(call.url.path, remote.strict_loads(call.content))
            headers = {"Retry-After": "7"} if status == 429 else {}
            return httpx.Response(
                status, headers=headers, content=canonical_bytes(body)
            )

        client = httpx.Client
        with monkeypatch.context() as patch:
            patch.setattr(worker, "credentials", lambda *_: cert)
            patch.setattr(spec_network, "signed_request", signed)
            patch.setattr(remote, "wwap_request", over_wire)
            patch.setattr(
                httpx,
                "Client",
                lambda **kw: client(transport=httpx.MockTransport(over_http)),
            )
            patch.setattr(
                worker,
                "time",
                SimpleNamespace(sleep=pauses.append, monotonic=lambda: 0),
            )
            patch.setattr(
                worker,
                "lookup_result",
                lookup or (lambda *a, **k: pytest.fail("unexpected lookup")),
            )
            try:
                worker.run(origin, None, None, once=once, emit=notices.append)
                ended = None
            except Exception as exc:  # The test inspects why the loop ended.
                ended = exc
        return node, notices, pauses, ended

    run.wire = wire
    return run


def deny(status, reason):
    return status, {"decision": "DENY", "reason": reason}


def test_late_slot_is_reported_and_the_worker_polls_again(play):
    late = deny(409, "invalid or late commitment")
    node, notices, _, ended = play(["LEASE", late, "LEASE", late])
    assert isinstance(ended, Stop)
    assert node.calls == ["lease", "commit"] * 2 + ["lease"]
    assert notices == [{"status": "SUBMISSION_REJECTED", "verified": False}] * 2


def test_rate_limit_and_outage_only_pause_the_worker(play):
    lost = ReplyLost("x") if play.wire else httpx.ReadTimeout("x")
    down = NotSent("x") if play.wire else httpx.ConnectError("x")
    busy = (429, {"status": "RATE_LIMITED"})
    node, notices, pauses, ended = play([busy, lost, down, deny(429, "BUSY")])
    assert isinstance(ended, Stop) and node.calls == ["lease"] * 5
    assert [n["status"] for n in notices] == ["RETRYING"] * 4
    assert "RATE_LIMITED" in notices[0]["reason"] and "BUSY" in notices[3]["reason"]
    # The pauses grow, and the node's own Retry-After is respected.
    assert pauses[1] >= 2 and pauses[2] >= 4 and pauses[3] >= 8
    assert play.wire or pauses[0] >= 7


def test_backoff_is_bounded():
    assert all(worker._backoff(n) <= worker.MAX_BACKOFF + 1 for n in (0, 6, 10**6))


def test_lost_authority_stops_with_the_reason(play):
    node, _, _, ended = play([deny(403, "expired compute authorization")])
    assert isinstance(ended, remote.Refused) and ended.code == 403
    assert ended.reason == "expired compute authorization"
    assert node.calls == ["lease"]


def test_lost_reveal_reply_is_looked_up_before_new_work(play):
    lost = ReplyLost("x") if play.wire else httpx.ReadTimeout("x")
    seen = []

    def lookup(peer, job_id, root_fp, commitment, **checks):
        seen.append((job_id, root_fp, commitment, checks["audience"]["cost_micro_knc"]))
        if len(seen) == 1:
            raise lost
        return {"job_id": job_id, "status": "SETTLED", "verified": True}

    node, notices, _, ended = play(["LEASE", "REVEAL", lost], lookup=lookup)
    assert isinstance(ended, Stop)
    assert node.calls == ["lease", "commit", "reveal", "lease"]
    assert seen == [(JOB, ROOT, node.committed, 10_000_000)] * 2
    assert notices == [{"job_id": JOB, "status": "SETTLED", "verified": True}]


def test_unknown_reveal_outcome_stays_unconfirmed(play):
    lost = ReplyLost("x") if play.wire else httpx.ReadTimeout("x")

    def lookup(*a, **k):
        raise lost

    _, notices, _, ended = play(["LEASE", "REVEAL", lost], once=True, lookup=lookup)
    assert ended is None
    assert notices == [{"job_id": JOB, "status": "UNCONFIRMED", "verified": False}]


def test_immediate_idle_replies_do_not_become_a_flood(play):
    idle = (200, {"status": "IDLE"})
    _, notices, pauses, _ = play([idle, idle])
    assert notices == [{"status": "IDLE"}] * 2 and pauses == [1, 1]


def test_worker_reply_size_is_bounded(play):
    if play.wire:
        pytest.skip("frames have their own limit")
    _, _, _, ended = play([(200, {"x": "y" * 3 * 1024 * 1024})])
    assert isinstance(ended, ValueError) and "2 MiB" in str(ended)


def test_direct_call_bounds_the_reply_and_raises_refusals(monkeypatch):
    replies = {
        "https": [(200, {"x": "y" * 3 * 1024 * 1024}), deny(403, "no")],
        "wwap": [deny(403, "expired compute authorization")],
    }
    monkeypatch.setattr(
        spec_network, "signed_request", lambda *a: {"request": {"action": a[2]}}
    )
    client = httpx.Client

    def serve(request):
        status, body = replies["https"].pop(0)
        return httpx.Response(status, content=canonical_bytes(body))

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(serve))
    )
    monkeypatch.setattr(
        "wwaa_core.wwap_wire.wwap_request", lambda *a, **k: replies["wwap"].pop(0)[1]
    )

    def grant(origin):
        return {"claims": {"root_fp": ROOT, "audience": {"origin": origin}}}

    secure = "https://node.invalid"
    with pytest.raises(ValueError, match="2 MiB"):
        spec_network.worker_once(secure, grant(secure), None)
    for origin in (secure, "wwap://node.invalid"):
        with pytest.raises(httpx.HTTPStatusError) as refusal:
            spec_network.worker_once(origin, grant(origin), None)
        assert refusal.value.response.status_code == 403
        assert b"DENY" in refusal.value.response.content


def settlement(paid_shares, charged=10_000_000, index=Q64):
    share = paid_shares * 95 // 100 // 5
    posting = {
        "hold_id": "compute:" + JOB,
        "paid_shares": paid_shares,
        "index_q64": str(index),
        "deltas": {"acct:" + ROOT: share, "rest": -share},
    }
    return {
        "receipt_id": "a",
        "kind": "SPEC_CONSULTATION",
        "payload": {
            "job_id": JOB,
            "decision": "VERIFIED",
            "charged_micro_knc": charged,
            "evidence": [{"worker": ROOT, "commitment": "c" * 64}],
            "winners": [ROOT, "A", "B", "C", "D"],
            "postings": [posting],
        },
    }


@pytest.mark.parametrize(
    "receipt, accepted",
    [
        (settlement(8_000_000), True),
        (settlement(7_999_999), True),
        (settlement(800), False),
        (settlement(7_999_000), False),
        (settlement(8_000_100), False),
        (settlement(8_000_000, charged=9_000_000), False),
        (settlement(8_000_000, charged=None), False),
    ],
)
def test_payout_is_checked_against_the_granted_tariff(monkeypatch, receipt, accepted):
    monkeypatch.setattr(worker, "verify_portable", lambda *_, **__: None)
    service = SimpleNamespace(call=lambda _: {"status": "SETTLED", "receipt": receipt})

    def look(**checks):
        return worker.lookup_result(service, JOB, ROOT, "c" * 64, **checks)

    if accepted:
        result = look(audience=AUDIENCE)
        pool = receipt["payload"]["postings"][0]["paid_shares"]
        assert result["verified"] and result["pool_micro_knc"] == pool
    else:
        with pytest.raises(ValueError, match="your grant fixes 8000000"):
            look(audience=AUDIENCE)
    # Without a grant only the split of the reported amount can be checked.
    assert look()["verified"]


@pytest.mark.parametrize("seconds", [0, 1, 30, 120, 3600])
def test_tolerance_covers_an_honest_settlement(tmp_path, seconds):
    from wwaa_core.vouch import AUDIT_POOL, GENESIS_ACCOUNTS

    clock = SimpleNamespace(now=1_900_000_000)
    payer = next(k for k, v in GENESIS_ACCOUNTS.items() if v > 10**9)
    with closing(sqlite3.connect(tmp_path / "book.db", isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row

        class Book:
            genesis = {"t0": clock.now}

            def __init__(self):
                self.conn = conn

            def now(self):
                return clock.now

            def tx(self):
                return conn

        vouch = Vouch(Book())
        conn.execute("BEGIN")
        vouch.open_hold(conn, "compute:x", payer, AUDIT_POOL, 8_000_000)
        clock.now += seconds
        paid = vouch.settle(conn, "compute:x")
        conn.execute("COMMIT")
    pool = live_value(paid["paid_shares"], int(paid["index_q64"]))
    assert 0 <= 8_000_000 - pool <= worker.ROUNDING_MICRO_KNC


def test_job_refunded_by_a_node_restart_does_not_stop_the_worker(play):
    """A restarted node cancels open jobs and signs no receipt for them."""
    look = worker.lookup_result

    def lookup(peer, *args, **options):
        peer = SimpleNamespace(call=lambda _: {"status": "REFUNDED", "receipt": None})
        return look(peer, *args, **options)

    received = (200, {"status": "RECEIVED", "job_id": JOB})
    node, notices, _, ended = play(["LEASE", "REVEAL", received], lookup=lookup)
    assert isinstance(ended, Stop) and node.calls[-1] == "lease"
    assert notices == [{"job_id": JOB, "status": "UNCONFIRMED", "verified": False}]


def test_settlement_without_a_receipt_is_still_refused():
    service = SimpleNamespace(call=lambda _: {"status": "SETTLED", "receipt": None})
    with pytest.raises(ValueError, match="missing settlement receipt"):
        worker.lookup_result(service, JOB, ROOT, "c" * 64)
