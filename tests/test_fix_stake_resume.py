"""A lost reply to a stake or a message never leads to a second one."""

import json
import re
import secrets
import shlex
import time
from types import SimpleNamespace

import httpx
import pytest

from register_0_client import salon_client
from wwaa_client import cli, operations, receipts
from wwaa_core.canonical import canonical_bytes
from wwaa_core.wwap_wire import NotSent

ORIGIN = "https://node.invalid"
AUTHOR = "e" * 64
STAKE = 5_000_000
SPEC = {
    "max_spend": 5,
    "initial_state": "a",
    "bad_states": ["b"],
    "transitions": [{"from": "a", "event": "x", "to": "b", "delta_spend": 1}],
}

MEMBER = {
    "root_pk_fingerprint": AUTHOR,
    "certificate": {},
    "revoked": False,
    "delegation_seq": 1,
}


class Salon:
    """The storage rules of the reference node, without its signature checks."""

    def __init__(self):
        self.now, self.rows, self.holds = int(time.time()), [], {}
        self.faults, self.sent = [], []

    def request(self, method, url, params=None, headers=None, content=None):
        request = httpx.Request(method, url)
        if method == "GET":
            rows = [r for r in self.rows if r["seq"] > params["cursor"]][:2]
            body = {
                "envelopes": rows,
                "next_cursor": rows[-1]["seq"] if rows else params["cursor"],
            }
            return httpx.Response(200, json=body, request=request)
        shard = json.loads(content)
        fault = self.faults.pop(0) if self.faults else None
        if fault == "UNSENT":
            raise httpx.ConnectError("x", request=request)
        self.sent.append(shard["envelope_cid"])
        if fault == "LOST_REQUEST":
            raise httpx.ReadTimeout("x", request=request)
        status, body = self.store(shard)
        if fault == "LOST_REPLY":
            raise httpx.ReadTimeout("x", request=request)
        return httpx.Response(status, json=body, request=request)

    def store(self, shard):
        if any(row["envelope_cid"] == shard["envelope_cid"] for row in self.rows):
            return 409, {"decision": "DENY", "reason": "SHARD_ALREADY_STORED"}
        if not self.now - 300 <= shard["created_epoch"] <= self.now:
            return 409, {"decision": "DENY", "reason": "STALE_ROSTER"}
        hold = None
        if shard.get("bond_commitment"):
            hold = "bond:" + shard["message_cid"]
            self.holds[hold] = shard["bond_commitment"]["bond_stake_micro_knc"]
        seq = len(self.rows) + 1
        self.rows.append({**shard, "seq": seq})
        names = ("message_cid", "envelope_cid")
        return 200, {
            **{name: shard[name] for name in names},
            "seq": seq,
            "draft_id": None,
            "hold_id": hold,
        }


def fake_seal(body, roster, author, seq, signer, created, *, bond_commitment, **_):
    message = secrets.token_hex(32)
    return [
        {
            "message_cid": message,
            "envelope_cid": secrets.token_hex(32),
            "shard_index": index,
            "shard_count": len(roster),
            "author_pk_fingerprint": author,
            "created_epoch": created,
            "lane": body["lane"],
            **({"bond_commitment": bond_commitment} if bond_commitment else {}),
        }
        for index in range(len(roster))
    ]


@pytest.fixture
def salon(monkeypatch, tmp_path):
    salon = Salon()
    salon.home, salon.shards = tmp_path, 1
    clock = SimpleNamespace(time=lambda: salon.now)

    class Member(salon_client.SalonClient):
        fingerprint, trust = AUTHOR, "PINNED"

        def __init__(self, url, hot, **_):
            self.remote, self.session, self.signer = url, salon, hot
            self.genesis, self.epoch = {"genesis_id": "a" * 64}, 1
            self.roster_seq = 0
            self.memory = SimpleNamespace(remember=lambda *_: None)

        def _require_live(self):
            pass

        def _is_current(self, cert):
            return True

        def _verify_binding(self, member):
            pass

        def members(self):
            return [MEMBER] * salon.shards

        def membership(self, roster=None):
            return MEMBER

    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.setattr(salon_client, "SalonClient", Member)
    monkeypatch.setattr(salon_client, "seal_message", fake_seal)
    monkeypatch.setattr(salon_client, "recipients", lambda roster, *_: roster[:1])
    monkeypatch.setattr(salon_client, "time", clock)
    monkeypatch.setattr(receipts, "require_admission", lambda _: None)
    return salon


@pytest.fixture
def run(salon, capsys):
    invariant = salon.home / "invariant.json"
    invariant.write_text(json.dumps(SPEC))

    def run(command, *rest):
        if command == "stake":
            rest = (str(invariant), "--amount-micro-knc", str(STAKE), "--expires-at")
            rest += (str(salon.now + 3600),)
        code = cli.main([command, "--remote", ORIGIN, *rest])
        shown = capsys.readouterr()
        out = json.loads(shown.out) if shown.out else None
        return SimpleNamespace(code=code, out=out, err=shown.err)

    return run


def saved(salon):
    (path,) = (salon.home / "outbox").glob("*.salon.json")
    return path.name.partition(".")[0], receipts.read_json(path)


@pytest.mark.parametrize("fault", ["LOST_REPLY", "LOST_REQUEST"])
def test_lost_reply_to_a_stake_leaves_one_hold(salon, run, fault):
    salon.faults = [fault]
    first = run("stake")
    handle, record = saved(salon)
    assert first.code == 1 and record["state"] == "PENDING"
    assert f"Message handle {handle}" in first.err
    assert f"salon-resume {handle}" in first.err
    again = run("stake")
    assert again.code == 1 and handle in again.err and len(salon.sent) == 1
    resumed = run("salon-resume", handle)
    assert resumed.code == 0
    assert resumed.out["status"] == "CONFIRMED"
    assert resumed.out["hold_id"] == "bond:" + handle
    assert salon.holds == {"bond:" + handle: STAKE}
    assert saved(salon)[1]["prepared"]["shards"] == []
    # The first stake is settled, so a second one is a new decision.
    assert run("stake").code == 0 and len(salon.holds) == 2


def test_partial_message_is_finished_under_the_same_id(salon, run):
    salon.shards = 5
    salon.faults = [None, None, "LOST_REPLY"]
    first = run("salon-post", "hello")
    handle, record = saved(salon)
    assert first.code == 1 and record["state"] == "PENDING"
    resumed = run("salon-resume", handle)
    assert resumed.code == 0 and resumed.out["shards_stored"] == 5
    assert {row["message_cid"] for row in salon.rows} == {handle}
    assert len(salon.rows) == 5 and len(salon.sent) == len(set(salon.sent))
    # A finished message is reported again without any new request.
    assert run("salon-resume", handle).out["status"] == "SENT"
    assert len(salon.sent) == 5


def test_nothing_is_resent_after_the_window(salon, run):
    salon.faults = ["LOST_REQUEST"]
    run("stake")
    handle, _ = saved(salon)
    salon.now += salon_client.POST_WINDOW + 1
    # A node with a slow clock could still accept the first copy.
    waiting = run("salon-resume", handle)
    assert waiting.code == 1 and waiting.out["status"] == "PENDING"
    assert run("stake").code == 1
    salon.now += salon_client.CLOCK_MARGIN
    late = run("salon-resume", handle)
    assert late.code == 1 and late.out["status"] == "EXPIRED_UNSENT"
    assert len(salon.sent) == 1 and salon.holds == {}
    assert run("stake").code == 0 and len(salon.holds) == 1


def test_incomplete_message_is_reported_as_partial(salon, run):
    salon.shards = 3
    salon.faults = [None, "LOST_REQUEST"]
    run("salon-post", "hello")
    handle, _ = saved(salon)
    salon.now += salon_client.POST_WINDOW + salon_client.CLOCK_MARGIN
    late = run("salon-resume", handle)
    assert late.code == 1 and late.out["status"] == "PARTIAL"
    assert late.out["shards_stored"] == 1 and len(salon.sent) == 2


def test_unsent_or_refused_stake_does_not_block(salon, run):
    salon.faults = ["UNSENT"]
    assert run("stake").code == 1
    assert saved(salon)[1]["state"] == "NOT_SENT"
    salon.now += 400
    refuse, salon.store = salon.store, lambda shard: (403, {"reason": "NO_SCOPE"})
    refused = run("stake")
    assert refused.code == 1 and "NO_SCOPE" in refused.err
    salon.store = refuse
    assert run("stake").code == 0 and len(salon.holds) == 1


def test_wwap_connection_failure_counts_as_unsent(salon, run, monkeypatch):
    def refuse(*_, **__):
        raise NotSent("WWAP connection failed")

    monkeypatch.setattr(salon, "request", refuse)
    assert run("stake").code == 1
    assert saved(salon)[1]["state"] == "NOT_SENT"


def test_node_cannot_confirm_a_message_with_changed_content(salon, run):
    salon.faults = ["LOST_REPLY"]
    run("stake")
    handle, _ = saved(salon)
    salon.rows[0]["bond_commitment"] = {"bond_stake_micro_knc": 1}
    resumed = run("salon-resume", handle)
    assert resumed.code == 1 and resumed.out["status"] == "PENDING"


def test_message_belongs_to_one_node(salon, run, capsys):
    salon.faults = ["LOST_REPLY"]
    run("stake")
    handle, _ = saved(salon)
    other = ["salon-resume", "--remote", "https://other.invalid", handle]
    assert cli.main(other) == 1
    assert "different node" in capsys.readouterr().err
    assert run("salon-resume", "../../etc/passwd").code == 1


def test_library_caller_can_store_the_message_before_it_is_sent(salon):
    client = salon_client.SalonClient(ORIGIN, None)
    seen = []

    def store(prepared):
        assert salon.sent == []
        seen.append(json.loads(canonical_bytes(prepared)))

    ack = client.post("hello", before_send=store)
    assert ack["message_cid"] == seen[0]["message_cid"] and ack["shard_count"] == 1
    assert client.resume_post(seen[0])["status"] == "CONFIRMED"
    assert len(salon.rows) == 1


def test_open_stake_of_another_invariant_does_not_block(tmp_path):
    prepared = {
        "message_cid": "1" * 64,
        "hold_id": None,
        "shards": [
            {
                "author_pk_fingerprint": AUTHOR,
                "bond_commitment": {"invariant_cid": "2" * 64},
            }
        ],
    }
    operations.begin_message(tmp_path, ORIGIN, "a" * 64, prepared)
    operations.require_no_open_stake(tmp_path, "a" * 64, AUTHOR, "3" * 64)
    with pytest.raises(operations.Unresolved, match="1" * 64):
        operations.require_no_open_stake(tmp_path, "a" * 64, AUTHOR, "2" * 64)


def test_delivered_stake_is_reported_when_the_disk_is_full(salon, run, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(operations, "finish_message", full)
    result = run("stake")
    assert result.code == 0 and result.out["hold_id"] in salon.holds


def test_refusal_names_a_command_that_works(salon, run):
    salon.faults = ["LOST_REPLY"]
    run("stake")
    (command,) = re.findall(r"Run (wwaa-client .*?) first", run("stake").err)
    assert ORIGIN in command
    assert cli.main(shlex.split(command)[1:]) == 0


@pytest.mark.parametrize(
    "reason, state",
    [
        (None, "PENDING"),
        ("INVALID_INPUT", "PENDING"),
        ("BOND_EXPIRY_OUT_OF_RANGE", "DECLINED_UNSIGNED"),
    ],
)
def test_only_an_explained_refusal_closes_the_stake(salon, run, reason, state):
    body = {"decision": "DENY", "reason": reason} if reason else {}
    salon.store = lambda shard: (400, body)
    assert run("stake").code == 1
    assert saved(salon)[1]["state"] == state


def test_resume_waits_for_the_rate_limit_of_a_long_salon(salon, run, monkeypatch):
    salon.faults = ["LOST_REPLY"]
    run("stake")
    handle, _ = saved(salon)
    serve, pauses, limited = salon.request, [], [True]

    def request(method, url, **options):
        if method == "GET" and limited:
            limited.pop()
            return httpx.Response(
                429, headers={"Retry-After": "60"}, request=httpx.Request(method, url)
            )
        return serve(method, url, **options)

    monkeypatch.setattr(salon, "request", request)
    monkeypatch.setattr(salon_client.time, "sleep", pauses.append, raising=False)
    assert run("salon-resume", handle).out["status"] == "CONFIRMED"
    assert pauses == [60]
