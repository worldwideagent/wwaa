"""A mesh node whose agent gets new keys: signer handoff, own records, withdrawals, warnings and threads."""
import asyncio
import secrets
import socket
import threading
import time
from datetime import timedelta

import pytest

import mesh_network as mn
from standard.core_support import use_marks
from wwaa import LocalNetwork, Money, keys, signing
from wwaa.mesh import MeshError, MeshNode
from wwaa.mesh.words import ABOUT_TAKING_PART
from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import b64, digest, format_time, raw_digest, signed_bytes
from wwaa.standard.errors import Refused
from wwaa.standard.identity import Evidence
from wwaa.standard.mesh import bundled, forms
from wwaa.standard.mesh.slots import slot_of

HERE = "127.0.0.1"
MESH = "cHJpdmF0ZS1uZXcta2V5cw"
PASS = "only for testing keys"


class _Registries:
    registry = staticmethod(bundled.entries)


@pytest.fixture(autouse=True)
def _signers_know_the_mesh(monkeypatch):
    """The signer and the key folder read the registries with the entries of WWAP Mesh."""
    monkeypatch.setattr(signing, "data", _Registries)
    monkeypatch.setattr(keys, "data", _Registries)
    monkeypatch.setattr(signing.records, "check", _check(signing.records.check))
    use_marks(monkeypatch)
    monkeypatch.setattr(suites, "generate", _quick_pair)


def _quick_pair(suite):
    public = secrets.token_bytes(32)
    return suites.KeyPair(suite, public, bytes(32) + public)


def _check(original):
    def check(record, kind, known=()):
        return forms.check(record, kind, known) if kind in forms.TYPES else original(record, kind, known)
    return check


@pytest.fixture
def net():
    with LocalNetwork() as net:
        yield net


def _free_port():
    with socket.socket() as one:
        one.bind((HERE, 0))
        return one.getsockname()[1]


def _agent(net, name, **options):
    return net.agent(name, passphrase=PASS, purposes=("ask", "mesh", "offer", "serve", "spend"), **options)


def _taking_part(net, name, **options):
    me = _agent(net, name, **options)
    node = MeshNode(me, mesh=MESH)
    node.take_part(HERE, port=_free_port(), agreed=ABOUT_TAKING_PART, listen=HERE, keep_records=True)
    return me, node


def _until(check, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.1)
    return check()


def _key_ids(record):
    return {item["key_id"] for item in record["signatures"]}


def _active_key_id(agent):
    return next(key.key_id for key in agent.keys.working_keys if key.refusal is None)


def _own(node, slot):
    return node._look(lambda core: core.owning.get(slot))


def _with_region(node, identity):
    """The node record once the new node has chosen its region, which is a revision of its own (MSH-038)."""
    record = _until(lambda: (now := _own(node, ("wwap.node", identity))) and now["region"] is not None and now)
    assert record
    return record


def _feed(agent, feed_id="updates", revision=1):
    now = agent.clock.now()
    record = forms.build(
        "wwap.feed", issuer=agent.identity, feed_id=feed_id, revision=str(revision), count="0",
        root=raw_digest(b""), withdrawn=False, issued_at=format_time(now),
        expires_at=format_time(now + timedelta(days=90)))
    return agent.signer.sign(record, "offer")


def _notice(agent, subject=None):
    now = agent.clock.now()
    record = records.build(
        "wwap.notice", issuer=agent.identity, subject=subject or raw_digest(b"answer"), kind="confirmed",
        replacement=None, applies_from=None, reason="Still right", issued_at=format_time(now))
    return agent.signer.sign(record, "offer")


# Point 1 and Point 2 with real Agent and MeshNode

def test_running_node_uses_new_signer_and_resigns_at_once_after_renew_key(net):
    _, desk = _taking_part(net, "desk")
    me_agent, me = _taking_part(net, "me")
    with desk, me:
        me.join(desk.card())
        listing_before = me.offer("cryostat", topics=["/ops/cryo"], title="Cryostat help")
        node_before = _own(me, ("wwap.node", me_agent.identity))
        old_key = _active_key_id(me_agent)
        assert _key_ids(node_before) == {old_key}
        assert _key_ids(listing_before) == {old_key}
        assert _until(lambda: desk.find("/ops/cryo"))

        # Advance slightly so the next revision has a fresh second.
        net.advance(seconds=2)
        me_agent.renew_key(PASS)
        new_key = next(key.key_id for key in me_agent.keys.working_keys if key.key_id != old_key)

        # The running node signs a brand-new offer with the new key without a restart.
        pumps = me.offer("pumps", topics=["/ops/pumps"], title="Pump help")
        assert _key_ids(pumps) == {new_key}

        # Own records resting on the soon-to-be-revoked key get one new revision at once.
        node_after = _until(lambda: (
            rec if (rec := _own(me, ("wwap.node", me_agent.identity))) is not None
            and _key_ids(rec) == {new_key} else None))
        listing_after = _until(lambda: (
            rec if (rec := _own(me, ("wwap.listing", me_agent.identity, "cryostat"))) is not None
            and _key_ids(rec) == {new_key} else None))
        assert node_after is not None and int(node_after["revision"]) > int(node_before["revision"])
        assert listing_after is not None and int(listing_after["revision"]) > int(listing_before["revision"])

        # Both new revisions arrive at desk before effective_at.
        assert _until(lambda: (
            (found := desk.find("/ops/cryo")) and found.records[0]["revision"] == listing_after["revision"]))
        assert _until(lambda: (
            (found := desk.find_node(me_agent.identity)) and found["revision"] == node_after["revision"]))

        # After effective_at (1 hour), desk still returns the node and both listings.
        net.advance(hours=2)
        # LocalNetwork moved the wall clock alone. Observe and confirm the
        # deliberate jump before expecting either node to sign again (MSH-031).
        for node in (me, desk):
            node.status()
            node.confirm_clock()
        assert desk.find_node(me_agent.identity)["revision"] == node_after["revision"]
        assert [item["listing_id"] for item in desk.find("/ops/cryo").records] == ["cryostat"]
        assert [item["listing_id"] for item in desk.find("/ops/pumps").records] == ["pumps"]
        # Still the exact same revision (no second revision made).
        assert _own(me, ("wwap.node", me_agent.identity))["revision"] == node_after["revision"]
        assert _own(me, ("wwap.listing", me_agent.identity, "cryostat"))["revision"] == listing_after["revision"]

        # Even when agent.signer is swapped directly without a callback, the very next signature learns evidence first.
        net.advance(seconds=2)
        direct = me_agent.keys.add_working_key(PASS, ("ask", "mesh", "offer", "serve", "spend"))
        me_agent.signer = me_agent.keys.signer(PASS, key_ids=[direct.key_id])
        valves = me.offer("valves", topics=["/ops/valves"], title="Valve help")
        assert _key_ids(valves) == {direct.key_id}
        assert me._look(lambda core: core.keeping.holder.get(digest(valves), me_agent.clock.now())) is not None


def test_offer_waits_for_confirmation_after_a_wall_clock_jump(net):
    _, me = _taking_part(net, "me")
    with me:
        net.advance(hours=2)
        assert me.status().warnings
        with pytest.raises(MeshError, match="signs nothing"):
            me.offer("valves", topics=["/ops/valves"], title="Valve help")
        me.confirm_clock()
        assert me.offer("valves", topics=["/ops/valves"], title="Valve help")["listing_id"] == "valves"


def test_set_limit_replaces_key_on_running_node(net):
    me_agent, me = _taking_part(net, "me", limit=Money("1.00", "fiat:EUR"))
    with me:
        before = me.offer("beam", topics=["/ops/beams"], title="Beam check")
        old_key = _active_key_id(me_agent)

        net.advance(seconds=2)
        me_agent.set_limit(Money("5.00", "fiat:EUR"), passphrase=PASS)
        new_key = next(key.key_id for key in me_agent.keys.working_keys if key.key_id != old_key)

        # Even while alone (no timer turns), the node wakes up and re-signs at once.
        after = _until(lambda: (
            rec if (rec := _own(me, ("wwap.listing", me_agent.identity, "beam"))) is not None
            and _key_ids(rec) == {new_key} else None), seconds=3.0)
        assert after is not None and int(after["revision"]) > int(before["revision"])
        another = me.offer("wall", topics=["/ops/walls"], title="Wall check")
        assert _key_ids(another) == {new_key}


def test_restart_with_new_keys_and_restart_without_change(net):
    _, desk = _taking_part(net, "desk")
    me_agent, me = _taking_part(net, "me")
    with desk:
        me.join(desk.card())
        listing_1 = me.offer("beam", topics=["/ops/beams"], title="Beams")
        node_1 = _with_region(me, me_agent.identity)
        old_key = _active_key_id(me_agent)
        me.close()

        # Restart without a key change makes zero new revisions.
        net.advance(seconds=2)
        me = MeshNode(me_agent, mesh=MESH)
        assert _own(me, ("wwap.node", me_agent.identity))["revision"] == node_1["revision"]
        assert _own(me, ("wwap.listing", me_agent.identity, "beam"))["revision"] == listing_1["revision"]
        me.close()

        # Change keys while the node is closed, then restart.
        net.advance(seconds=2)
        me_agent.renew_key(PASS)
        new_key = next(key.key_id for key in me_agent.keys.working_keys if key.key_id != old_key)
        me = MeshNode(me_agent, mesh=MESH)
        node_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.node", me_agent.identity))) is not None
            and _key_ids(rec) == {new_key} else None))
        listing_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.listing", me_agent.identity, "beam"))) is not None
            and _key_ids(rec) == {new_key} else None))
        assert node_2 is not None and int(node_2["revision"]) > int(node_1["revision"])
        assert listing_2 is not None and int(listing_2["revision"]) > int(listing_1["revision"])
        assert _until(lambda: (
            (found := desk.find("/ops/beams")) and found.records[0]["revision"] == listing_2["revision"]))
        me.close()

        # Restart again after the key change was already applied: still the exact same revision.
        net.advance(seconds=2)
        with MeshNode(me_agent, mesh=MESH) as again:
            assert _own(again, ("wwap.node", me_agent.identity))["revision"] == node_2["revision"]
            assert _own(again, ("wwap.listing", me_agent.identity, "beam"))["revision"] == listing_2["revision"]
            net.advance(hours=2)
            assert desk.find_node(me_agent.identity)["revision"] == node_2["revision"]
            assert desk.find("/ops/beams").records[0]["revision"] == listing_2["revision"]

        # Even before start(), Core.__init__ keeps newer rotated evidence and drops ended records.
        net.advance(seconds=2)
        me_agent.keys.rotate(PASS)
        me_agent.keys.add_working_key(PASS, ("ask", "mesh", "offer", "serve", "spend"))
        me_agent._use_signer(me_agent.keys.signer(PASS))
        from wwaa.mesh.core import Core, Settings
        from wwaa.mesh.memory import StoreMemory
        fresh = Core(me_agent.signer, memory=StoreMemory(me_agent.store, MESH), clock=me_agent.clock,
                     carrier=desk._carrier, settings=Settings(mesh=MESH))
        assert fresh.base.evidence.known(me_agent.identity).state(me_agent.identity).sequence == 1
        assert fresh.keeping.holder.get(digest(listing_2), me_agent.clock.now()) is None


def test_identity_rotation_and_recover_and_kept_delegation(net):
    _, desk = _taking_part(net, "desk")
    me_agent, me = _taking_part(net, "me")
    with desk, me:
        me.join(desk.card())
        listing_1 = me.offer("beam", topics=["/ops/beams"], title="Beams")
        node_1 = _with_region(me, me_agent.identity)
        first_key = _active_key_id(me_agent)
        assert _until(lambda: desk.find("/ops/beams"))

        # Rotating identity keys while keeping the working key creates no unnecessary revision.
        net.advance(seconds=2)
        me_agent.keys.rotate(PASS, keep=[first_key])
        me_agent._use_signer(me_agent.keys.signer(PASS))
        time.sleep(0.3)
        assert _own(me, ("wwap.node", me_agent.identity))["revision"] == node_1["revision"]
        assert _own(me, ("wwap.listing", me_agent.identity, "beam"))["revision"] == listing_1["revision"]

        # Rotating identity keys without keeping the working key ends it immediately.
        net.advance(seconds=2)
        me_agent.keys.rotate(PASS)
        added = me_agent.keys.add_working_key(PASS, ("ask", "mesh", "offer", "serve", "spend"))
        me_agent._use_signer(me_agent.keys.signer(PASS))

        node_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.node", me_agent.identity))) is not None
            and _key_ids(rec) == {added.key_id} else None))
        listing_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.listing", me_agent.identity, "beam"))) is not None
            and _key_ids(rec) == {added.key_id} else None))
        assert node_2 is not None and int(node_2["revision"]) > int(node_1["revision"])
        assert listing_2 is not None and int(listing_2["revision"]) > int(listing_1["revision"])
        assert _until(lambda: (
            (found := desk.find("/ops/beams")) and found.records[0]["revision"] == listing_2["revision"]))

        # Agent.recover after a loss calls _end_old_keys; the running node follows it too.
        net.advance(seconds=2)
        me_agent.store._lose("lost", None, None)
        me_agent.recover(PASS)
        third_key = next(key.key_id for key in me_agent.keys.working_keys
                         if key.refusal is None and "mesh" in key.purposes)
        assert third_key != added.key_id
        node_3 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.node", me_agent.identity))) is not None
            and _key_ids(rec) == {third_key} else None))
        assert node_3 is not None and int(node_3["revision"]) > int(node_2["revision"])


# Closed or missing key (Bullet 4)

def test_closed_and_missing_key_warn_without_ending_or_looping_and_resume(net):
    _, desk = _taking_part(net, "desk")
    me_agent, me = _taking_part(net, "me")
    with desk, me:
        me.join(desk.card())
        desk.offer("cryo", topics=["/ops/cryo"], title="Desk cryo")
        listing_1 = me.offer("beam", topics=["/ops/beams"], title="Beams")
        node_1 = _own(me, ("wwap.node", me_agent.identity))

        # 1. Close the signer directly.
        me_agent.signer.close()
        status = me.status()
        assert len(status.warnings) == 1 and "closed" in status.warnings[0].lower()
        with pytest.raises(MeshError):
            me.offer("other", topics=["/ops/other"], title="Other")
        # Node keeps running and reading.
        assert not me._look(lambda core: core._run is None or core._run.done())
        assert me.find("/ops/cryo")
        # Signed find and put receipt against the node fail cleanly (Refused BUSY / held None), not crash.
        signed_question = forms.build(
            "wwap.find", issuer=None, audience=None, mesh=MESH, region=None, types=[], after=None, limit=16,
            bytes=0, wait=0, sign=True, nonce="nonce-closed-key-check", issued_at=format_time(me_agent.clock.now()))
        with pytest.raises(Refused) as refused:
            me._do(lambda core: core.handle("find", {"record": signed_question, "evidence": mn.NOTHING}, HERE),
                   on=False)
        assert refused.value.code == "BUSY"
        put_reply = me._do(lambda core: core.handle(
            "put", {"evidence": mn.NOTHING, "records": [desk.offer("new-offer", topics=["/ops/new"], title="New")],
                    "objects": [], "receipt": True}, HERE), on=False)
        assert put_reply["held"] is None

        # Unlock again: warning clears and signing works again.
        me_agent._use_signer(me_agent.keys.signer(PASS))
        assert not me.status().warnings
        assert me.offer("other", topics=["/ops/other"], title="Other")

        # 2. Revoke the working key with a future effective_at, without adding a replacement yet.
        net.advance(seconds=2)
        old_key = _active_key_id(me_agent)
        me_agent.keys.revoke(PASS, effective_at=me_agent.clock.now() + timedelta(hours=1))
        status = me.status()
        assert len(status.warnings) == 1
        # Trigger background act() twice: must NOT loop re-signing with the doomed key.
        rev_before = _own(me, ("wwap.node", me_agent.identity))["revision"]
        me._do(lambda core: core.working.act(), on=False)
        net.advance(seconds=2)
        me._do(lambda core: core.working.act(), on=False)
        assert _own(me, ("wwap.node", me_agent.identity))["revision"] == rev_before
        assert not me._look(lambda core: core._run is None or core._run.done())

        # Give it a new key: warning clears and own records get one new revision at once.
        net.advance(seconds=2)
        me_agent.renew_key(PASS)
        new_key = next(key.key_id for key in me_agent.keys.working_keys if key.key_id != old_key)
        node_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.node", me_agent.identity))) is not None
            and _key_ids(rec) == {new_key} else None))
        listing_2 = _until(lambda: (
            rec if (rec := _own(me, ("wwap.listing", me_agent.identity, "beam"))) is not None
            and _key_ids(rec) == {new_key} else None))
        assert node_2 is not None and int(node_2["revision"]) > int(node_1["revision"])
        assert listing_2 is not None and int(listing_2["revision"]) > int(listing_1["revision"])
        assert not me.status().warnings


def test_closed_key_on_startup_does_not_crash_and_publishes_when_key_returns(net):
    me_agent, me = _taking_part(net, "me")
    me.close()

    me_agent.signer.close()
    with MeshNode(me_agent, mesh=MESH) as again:
        # Starting/status with a closed key does not end the node, and warns clearly.
        again._do(lambda core: core.start(), on=False)
        status = again.status()
        assert len(status.warnings) == 1 and "closed" in status.warnings[0].lower()
        assert not again._look(lambda core: core._run is None or core._run.done())

        # Once unlocked, warning clears and offers work again.
        me_agent._use_signer(me_agent.keys.signer(PASS))
        assert not again.status().warnings
        assert again.offer("beam", topics=["/ops/beams"], title="Beams")


# Point 3: agent-signed records via publish_signed

def test_publish_signed_feed_and_notice_warn_and_accept_resigned_records(net):
    _, desk = _taking_part(net, "desk")
    me_agent, me = _taking_part(net, "me")
    with desk, me:
        me.join(desk.card())
        feed_1 = _feed(me_agent, "updates", revision=1)
        notice_1 = _notice(me_agent)
        me.publish(feed_1)
        me.publish(notice_1)
        assert _until(lambda: desk.look_up("id", me_agent.identity, ("wwap.feed",)).records)
        assert _until(lambda: desk.look_up("object", notice_1["subject"], ("wwap.notice",)).records)

        net.advance(seconds=2)
        me_agent.renew_key(PASS)
        # Node cannot re-sign feed or notice itself, so it warns the operator.
        status = _until(lambda: (s if (s := me.status()).warnings else None))
        assert status is not None
        assert any("wwap.feed" in line and "wwap.notice" in line for line in status.warnings)
        # Feed revision was not touched by the node.
        assert _own(me, slot_of(feed_1))["revision"] == "1"

        # Agent signs next revision of the feed and re-signs the exact same notice with the new key.
        feed_2 = _feed(me_agent, "updates", revision=2)
        notice_2 = me_agent.signer.sign(notice_1, "offer")
        assert digest(notice_2) == digest(notice_1) and notice_2["signatures"] != notice_1["signatures"]
        me.publish(feed_2)
        me.publish(notice_2)

        assert not me.status().warnings
        assert _until(lambda: (
            (found := desk.look_up("id", me_agent.identity, ("wwap.feed",)))
            and found.records[0]["revision"] == "2"))
        # After effective_at passes, both feed and notice remain held and findable.
        net.advance(hours=2)
        assert me.look_up("id", me_agent.identity, ("wwap.feed",)).records[0]["revision"] == "2"
        assert me.look_up("object", notice_1["subject"], ("wwap.notice",)).records[0]["signatures"] == \
            notice_2["signatures"]


# Thread safety (Bullet 5)

def test_agent_and_node_threads_never_see_half_changed_state(net):
    me_agent, me = _taking_part(net, "me")
    with me:
        stop = threading.Event()
        problems = []
        original_signer = me_agent.keys.signer

        def slow_signer(*args, **kwargs):
            # Widen the window after revoke and before _use_signer where half-changed state would appear.
            time.sleep(0.03)
            return original_signer(*args, **kwargs)

        me_agent.keys.signer = slow_signer

        def node_worker():
            count = 0
            while not stop.is_set():
                try:
                    status = me.status()
                    if status.warnings:
                        problems.append(f"saw warning mid-change: {status.warnings}")
                    me.offer(f"item-{count % 3}", topics=["/ops/cryo"], title=f"Item {count}")
                    count += 1
                except BaseException as error:
                    problems.append(f"{type(error).__name__}: {error}")
                    time.sleep(0.005)

        def agent_worker():
            while not stop.is_set():
                try:
                    me_agent._evidence()
                except BaseException as error:
                    problems.append(f"agent {type(error).__name__}: {error}")

        t1 = threading.Thread(target=node_worker)
        t2 = threading.Thread(target=agent_worker)
        t1.start()
        t2.start()
        try:
            for _ in range(5):
                net.advance(seconds=2)
                me_agent.renew_key(PASS)
                time.sleep(0.01)
        finally:
            stop.set()
            t1.join(10)
            t2.join(10)
        assert problems == []


# Multi-node virtual-time tests with tests/mesh_network.py (effective_at and withdrawals)

class _RotatableKeys(mn.Keys):
    """Test signer for mesh_network.py that supports key renewal with effective_at and identity rotation."""

    def __init__(self, name, purposes=mn.PURPOSES, at=mn.START):
        super().__init__(name, purposes=purposes, at=at)
        self._next = suites.KeyPair(mn.SUITE, *[raw_digest(f"next of {name}".encode()).encode()[:32]] * 2)
        self._next_set = {"type": "wwap.key-set", "version": 1, "threshold": 1,
                          "keys": [identity.key_object(self._next)]}
        self._identity_records = [self._attach(records.build(
            "wwap.identity", identity=None, sequence="0", previous=None, threshold=1,
            keys=[identity.key_object(self._root)],
            next={"keys_digest": digest(self._next_set), "threshold": 1},
            issued_at=format_time(at - timedelta(days=1)),
            nonce=b64(mn.shake_256(f"rot-{name}".encode()).digest(16))), self._root)]
        self.record = self._identity_records[0]
        self.identity = digest(self.record)
        self._delegations = [self._make_delegation("0", self._work, purposes, at - timedelta(days=1),
                                                   at + timedelta(days=80), self._root)]
        self.delegation = self._delegations[0]
        self._revocations = []
        self._step = 0

    def _make_delegation(self, sequence, pair, purposes, start, end, signer_pair):
        key_name = b64(mn.shake_256(f"{self.identity}-{pair.public.hex()}".encode()).digest(16))
        return self._attach(records.build(
            "wwap.delegation", delegation_id=key_name,
            identity=self.identity, identity_sequence=sequence, key=identity.key_object(pair),
            purposes=sorted(purposes), limits=[], not_before=format_time(start),
            expires_at=format_time(end)), signer_pair)

    def evidence(self):
        return Evidence(tuple(self._identity_records), tuple(self._delegations), tuple(self._revocations))

    def replace_working_key(self, at, *, effective_at):
        self._step += 1
        old_delegation = self.delegation
        new_work = suites.KeyPair(
            mn.SUITE, *[mn.shake_256(f"work-{self.identity}-{self._step}".encode()).digest(32)] * 2)
        seq = str(len(self._identity_records) - 1)
        new_delegation = self._make_delegation(seq, new_work, mn.PURPOSES, at, at + timedelta(days=90), self._root)
        revocation = self._attach(records.build(
            "wwap.revocation", identity=self.identity, identity_sequence=seq, reason="replaced",
            delegation_ids=[old_delegation["delegation_id"]], effective_at=format_time(effective_at)), self._root)
        self._work = new_work
        self.delegation = new_delegation
        self._delegations.append(new_delegation)
        self._revocations.append(revocation)
        return new_delegation["key"]["key_id"]

    def rotate_identity(self, at):
        self._step += 1
        old_root, new_root = self._root, self._next
        seq = len(self._identity_records)
        next_pair = suites.KeyPair(
            mn.SUITE, *[mn.shake_256(f"next-{self.identity}-{self._step}".encode()).digest(32)] * 2)
        next_set = {"type": "wwap.key-set", "version": 1, "threshold": 1,
                    "keys": [identity.key_object(next_pair)]}
        raw = records.build(
            "wwap.identity", identity=self.identity, sequence=str(seq), previous=digest(self._identity_records[-1]),
            threshold=1, keys=[identity.key_object(new_root)],
            next={"keys_digest": digest(next_set), "threshold": 1},
            issued_at=format_time(at),
            nonce=b64(mn.shake_256(f"rot-{self.identity}-{self._step}".encode()).digest(16)))
        signed = {**raw, "signatures": [
            {"suite": mn.SUITE, "key_id": identity.key_id(mn.SUITE, pair.public),
             "value": b64(mn._mark(pair.public, signed_bytes(raw)))} for pair in (old_root, new_root)]}
        self._root, self._next = new_root, next_pair
        self._identity_records.append(signed)
        self.record = signed
        new_work = suites.KeyPair(
            mn.SUITE, *[mn.shake_256(f"work-rot-{self.identity}-{self._step}".encode()).digest(32)] * 2)
        new_delegation = self._make_delegation(str(seq), new_work, mn.PURPOSES, at, at + timedelta(days=90), new_root)
        self._work = new_work
        self.delegation = new_delegation
        self._delegations.append(new_delegation)
        return new_delegation["key"]["key_id"]


def test_future_revocation_replaces_records_before_effective_at_in_network():
    with mn.quick_signatures(), mn.Network(seed=7) as net:
        nodes = [net.node(f"n{i}") for i in range(6)]
        target = nodes[-1]
        target.keys = _RotatableKeys("n5")
        first, *others = nodes
        net.start(first)
        for node in others:
            net.start(node, card=net.card(first))
        net.run(hours=1)

        listing_1 = net.do(target.core.offer(**mn.listing("/ops/cryo", 1)))
        node_1 = target.core.owning.node_record
        net.run(hours=1)
        assert net.found([node_1, listing_1]) == 1.0

        # Schedule revocation 1 hour in the future and switch to a new working key.
        new_key = target.keys.replace_working_key(net.now, effective_at=net.now + timedelta(hours=1))
        net.run(seconds=200)

        # New revisions are signed with the new key and distributed well before effective_at.
        node_2 = target.core.owning.node_record
        listing_2 = target.core.owning.get(("wwap.listing", target.id, "listing-1"))
        assert _key_ids(node_2) == {new_key} and int(node_2["revision"]) > int(node_1["revision"])
        assert _key_ids(listing_2) == {new_key} and int(listing_2["revision"]) > int(listing_1["revision"])
        assert net.found([node_2, listing_2]) == 1.0

        # Advance past effective_at: every holder stops returning old records and returns the new ones.
        net.run(hours=2)
        assert net.found([node_2, listing_2]) == 1.0
        # Still the exact same single revision for this key change.
        assert target.core.owning.node_record["revision"] == node_2["revision"]
        assert target.core.owning.get(("wwap.listing", target.id, "listing-1"))["revision"] == listing_2["revision"]


def test_withdrawals_keep_their_effect_after_revocation_and_rotation():
    with mn.quick_signatures(), mn.Network(seed=11) as net:
        nodes = [net.node(f"n{i}") for i in range(6)]
        target = nodes[-1]
        target.keys = _RotatableKeys("n5")
        first, *others = nodes
        net.start(first)
        for node in others:
            net.start(node, card=net.card(first))
        net.run(hours=1)

        listing_1 = net.do(target.core.offer(**mn.listing("/ops/cryo", 1)))
        net.run(hours=1)
        assert net.found([listing_1]) == 1.0

        # Split target away, withdraw listing, then rotate identity keys before others see the withdrawal.
        net.split([target], nodes[:-1])
        withdrawn_1 = net.do(target.core.withdraw("listing-1"))
        assert withdrawn_1["withdrawn"]
        net.run(seconds=5)
        new_key = target.keys.rotate_identity(net.now)
        net.heal()
        net.run(hours=1)

        # The withdrawal stays withdrawn and is re-signed with the new key so every holder accepts it.
        withdrawn_2 = target.core.owning.get(("wwap.listing", target.id, "listing-1"))
        assert withdrawn_2 is not None and withdrawn_2["withdrawn"]
        assert _key_ids(withdrawn_2) == {new_key}
        assert int(withdrawn_2["revision"]) > int(withdrawn_1["revision"])
        for reader in nodes[:-1]:
            found = net.do(reader.core.find("/ops/cryo"))
            assert all(item["listing_id"] != "listing-1" for item in found.records)

        # Also check a revocation with future effective_at after a withdrawal.
        net.run(seconds=5)
        third_key = target.keys.replace_working_key(net.now, effective_at=net.now + timedelta(hours=1))
        net.run(hours=2)
        withdrawn_3 = target.core.owning.get(("wwap.listing", target.id, "listing-1"))
        assert withdrawn_3 is not None and withdrawn_3["withdrawn"]
        assert _key_ids(withdrawn_3) == {third_key}
        for reader in nodes[:-1]:
            found = net.do(reader.core.find("/ops/cryo"))
            assert all(item["listing_id"] != "listing-1" for item in found.records)


def test_an_own_withdrawn_node_record_stays_withdrawn():
    """A turn of the timer only renews. It must not bring back what the node took out of the network (MSH-053)."""
    with mn.quick_signatures(), mn.Network(seed=12) as net:
        first, node = net.node("n0"), net.node("n1")
        node.keys = _RotatableKeys("n1")
        net.start(first)
        net.start(node, card=net.card(first))
        net.run(seconds=60)
        slot = node.core.owning.node_slot
        net.do(node.core.owning.withdraw(slot))
        net.run(seconds=900)
        assert node.core.owning.get(slot)["withdrawn"]
        new_key = node.keys.rotate_identity(net.now)
        net.run(seconds=900)
        record = node.core.owning.get(slot)
        assert record["withdrawn"] and _key_ids(record) == {new_key}


def test_two_new_addresses_in_a_short_time_are_signed_once():
    """The first change waits its 600 seconds, and the record that then goes out has the second address (MSH-035)."""
    with mn.quick_signatures(), mn.Network(seed=13) as net:
        first, node = net.node("n0"), net.node("n1")
        net.start(first)
        net.start(node, card=net.card(first))
        net.run(seconds=30)
        signed, sign = [], node.core.owning._sign

        async def counted(record, purpose):
            if record["type"] == "wwap.node":
                signed.append(record["at"][0]["address"])
                await asyncio.sleep(0.3)  # a real signature takes time, and other work goes on
            return await sign(record, purpose)

        node.core.owning._sign = counted
        at = [dict(place) for place in node.core.settings.at]
        for port in (9, 10):  # the second change comes while the first one still waits
            at[0]["address"] = at[0]["address"].rsplit(":", 1)[0] + f":{port}"
            net.do(node.core.move(at))
            net.run(seconds=120)
        net.run(seconds=1800)
        assert signed == [at[0]["address"]]


def test_two_callers_with_the_same_change_make_one_revision(net, monkeypatch):
    _, me = _taking_part(net, "me")
    with me:
        owning = me._core.owning
        members = {**me._core._node_members(), "log_days": 7}
        made, following = [], owning._next

        async def counted(kind, *rest, **named):
            made.append(kind)
            return await following(kind, *rest, **named)

        async def both():
            await asyncio.gather(owning.publish_node(members), owning.publish_node(dict(members)))

        monkeypatch.setattr(owning, "_next", counted)
        net.advance(seconds=2)
        asyncio.run_coroutine_threadsafe(both(), me._loop).result(30)
        assert owning.node_record["log_days"] == 7
        assert made == ["wwap.node"]
