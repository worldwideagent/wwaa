"""How records travel: the local network with its faults, HTTPS and the frame binding.

Everything stays on this computer. The servers listen on 127.0.0.1 and take a free port.
"""
import asyncio
import base64
import hashlib
import json
import logging
import re
import socket
import ssl
import struct
import threading
import time
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from wwaa import net as wire
from wwaa.errors import NoReply, Unreachable
from wwaa.net import Internet, Line, is_public, locators, pack, parse_address, unpack
from wwaa.net import frame as framing
from wwaa.net.frame import FrameServer
from wwaa.net.http_client import read_headers
from wwaa.net.http_server import HttpServer, Limits, _group, _Rate
from wwaa.net.local import Crashed, LocalClock, LocalNetwork
from wwaa.standard import frames
from wwaa.standard.encoding import MAX_MESSAGE_BYTES, b64, canonical, raw_digest
from wwaa.standard.errors import Refused
from wwaa.store import Store, StoreError
from wwaa.testing import FakeClock, crash_at, make_certificate

VECTORS = Path(__file__).parent / "vectors" / "core"
EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}
RECORD = {"type": "wwap.example", "version": 1, "signatures": []}
MANIFEST = {"type": "wwap.manifest", "version": 1, "signatures": []}
SUBMIT = {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE}
STATED = {"records": [RECORD], "objects": [], "evidence": EVIDENCE}
LOOKUP = {"record": RECORD, "evidence": EVIDENCE}
BUSY = {"type": "about:blank", "title": "Busy", "status": 429, "code": "BUSY"}

needs_websockets = pytest.mark.skipif(framing.ServerProtocol is None, reason="The package websockets is not here")


def outcome(state):
    """The reply to an acceptance or a lookup while the operation is in this state."""
    operation = {"type": "wwap.operation", "version": 1, "state": state, "answer_digest": None, "signatures": []}
    return {"operation": operation, "answer": None, "content": None, "receipt": None, "with": [], "objects": [],
            "evidence": EVIDENCE}


class Desk:
    """An endpoint that remembers what it was asked. `reply` is a body, an error, or a function."""

    def __init__(self, reply=None):
        self.asked, self.reply, self.closed = [], reply, 0

    def handle(self, operation, body):
        self.asked.append((operation, body))
        reply = self.reply(operation, body) if callable(self.reply) else self.reply
        if isinstance(reply, BaseException):
            raise reply
        return reply or {"manifest": MANIFEST, "submit": STATED}.get(operation) or outcome("accepted")

    def close(self):
        self.closed += 1


@pytest.fixture(scope="module")
def certificate():
    return make_certificate()


@pytest.fixture
def desk():
    return Desk()


@pytest.fixture
def local(desk):
    with LocalNetwork(clock=FakeClock()) as net:
        net.attach("desk", desk)
        yield net


def ask(net, operation="submit", body=SUBMIT, *, sender="me", to="desk", timeout=30.0):
    return net.transport(sender).send(net.locator(to), operation, body, timeout=timeout)


# Addresses

@pytest.mark.parametrize("text, scheme, host, port, written", [
    ("https://desk.example", "https", "desk.example", 443, "https://desk.example"),
    ("https://Desk.Example:8443/", "https", "desk.example", 8443, "https://desk.example:8443"),
    ("https://desk.example:443", "https", "desk.example", 443, "https://desk.example"),
    ("wss://[2001:db8::1]", "wss", "2001:db8::1", 443, "wss://[2001:db8::1]"),
    ("tls://desk.example", "tls", "desk.example", 9754, "tls://desk.example"),
    ("tls://192.0.2.1:99", "tls", "192.0.2.1", 99, "tls://192.0.2.1:99"),
    ("http://127.0.0.1:8080", "http", "127.0.0.1", 8080, "http://127.0.0.1:8080"),
])
def test_an_address_has_a_scheme_a_host_and_a_port(text, scheme, host, port, written):
    address = parse_address(text)
    assert (address.scheme, address.host, address.port, str(address)) == (scheme, host, port, written)


@pytest.mark.parametrize("text", [
    "desk.example", "https://", "ftp://desk.example", "https://desk.example/path", "https://desk.example?x=1",
    "https://someone@desk.example", "https://desk.example:0", "https://desk.example:65536", "https://desk.example:x",
    "https://desk.example\r\nX: y", "https://desk .example", "https://[::1", " https://desk.example", None, 7])
def test_anything_else_is_not_an_address(text):
    with pytest.raises(Unreachable, match="not the address"):
        parse_address(text)


def test_the_addresses_of_a_manifest_come_in_the_order_of_use():
    endpoints = {"frame-stream": ["tls://a.example"], "https": ["https://a.example", "https://b.example"],
                 "carrier-pigeon": ["coo://a.example"]}
    assert locators(endpoints) == ["https://a.example", "https://b.example", "tls://a.example"]
    assert locators({}) == []


@pytest.mark.parametrize("ip, public", [
    ("93.184.216.34", True), ("2606:2800:220:1::1", True), ("127.0.0.1", False), ("10.1.2.3", False),
    ("192.168.1.1", False), ("172.16.0.1", False), ("169.254.169.254", False), ("100.64.0.1", False),
    ("0.0.0.0", False), ("224.0.1.1", False), ("::1", False), ("fe80::1", False), ("fd00::1", False),
    ("::ffff:10.0.0.1", False), ("::ffff:93.184.216.34", True), ("2002:0a00:0001::", False),
    ("2002:5db8:d822::", True), ("64:ff9b::a9fe:a9fe", False), ("64:ff9b::5db8:d822", True), ("::7f00:1", False),
    ("::a00:1", False), ("::", False), ("64:ff9b:1::1", False), ("2001:0:5db8:d822::1", False)])
def test_which_ip_addresses_are_public(ip, public):
    assert is_public(ip) is public


# Bodies

def test_a_wrong_body_does_not_leave():
    with pytest.raises(Unreachable, match="MALFORMED"):
        pack("submit", {"record": RECORD})
    with pytest.raises(Unreachable, match="wrong form"):
        pack("another", {"number": 1.5})
    with pytest.raises(Unreachable, match="TOO_LARGE"):
        pack("another", {"text": "a" * MAX_MESSAGE_BYTES})
    assert pack("submit", SUBMIT) == canonical(SUBMIT)


@pytest.mark.parametrize("case", [case for case in json.loads((VECTORS / "bodies.json").read_text())["cases"]
                                  if case["reply"]], ids=lambda case: case["id"])
def test_every_published_reply_is_read_or_counts_as_none(case):
    raw, expect = json.dumps(case["body"]).encode(), case["expect"]
    if expect.get("body") == "success":
        assert unpack(case["operation"], raw) == case["body"]
    elif expect.get("code"):
        with pytest.raises(Refused) as caught:
            unpack(case["operation"], raw)
        assert caught.value.code == expect["code"]
    else:
        with pytest.raises(NoReply):
            unpack(case["operation"], raw)


def test_a_reply_that_cannot_be_read_is_no_reply():
    for raw in (b"", b"<html>", b"[]", b'{"a":1,"a":2}', b'{"a":1.5}'):
        with pytest.raises(NoReply, match="The HTTP status is 502"):
            unpack("lookup", raw, note="The HTTP status is 502.")


def test_the_nesting_of_a_manifest_counts_from_itself():
    def nested(levels):
        return b'{"a":' + b"[" * (levels - 1) + b"]" * (levels - 1) + b"}"
    unpack("manifest", nested(64))
    unpack("another", nested(68))
    for operation, levels in (("manifest", 65), ("another", 69)):
        with pytest.raises(NoReply, match="deeper"):
            unpack(operation, nested(levels))


def test_an_operation_of_another_document_can_answer_with_an_error():
    assert unpack("another", b'{"found":[]}') == {"found": []}
    with pytest.raises(Refused, match="BUSY"):
        unpack("another", json.dumps(BUSY).encode())


# The local network

def test_a_message_arrives_as_bytes_and_is_answered(local, desk):
    body = json.loads(json.dumps(SUBMIT))
    assert ask(local, body=body) == STATED
    assert desk.asked == [("submit", SUBMIT)] and desk.asked[0][1] is not body
    assert ask(local, "manifest", {}) == MANIFEST
    assert [tuple(sent) for sent in local.messages] == [
        ("me", "desk", "submit", "answered"), ("me", "desk", "manifest", "answered")]


def test_an_error_of_the_other_side_keeps_its_members(local, desk):
    desk.reply = Refused("NOT_CURRENT", "Too old", provider_time="2026-12-01T08:00:00Z")
    with pytest.raises(Refused) as caught:
        ask(local)
    assert (caught.value.code, caught.value.members) == ("NOT_CURRENT", {"provider_time": "2026-12-01T08:00:00Z"})
    assert local.messages[-1].result == "refused"


def test_a_mistake_in_the_endpoint_is_logged_and_gives_no_reply(local, desk, caplog):
    desk.reply = RuntimeError("a bug")
    with pytest.raises(NoReply, match="made a mistake") as caught:
        ask(local)
    assert isinstance(caught.value.__cause__, RuntimeError) and "a bug" in caplog.text


def test_a_reply_in_the_wrong_form_is_no_reply(local, desk):
    desk.reply = {"records": []}
    with pytest.raises(NoReply):
        ask(local)


def test_the_endpoint_never_sees_a_body_in_the_wrong_form(local, desk):
    wrong = local._receive("desk", "submit", canonical({"record": RECORD}))
    assert json.loads(wrong)["code"] == "MALFORMED" and desk.asked == []


def test_nobody_is_at_an_unknown_address(local):
    for locator in ("https://nobody.test", "https://desk.example"):
        with pytest.raises(Unreachable):
            local.transport("me").send(locator, "manifest", {})
    local.stop("desk")
    with pytest.raises(Unreachable):
        ask(local)
    assert {sent.result for sent in local.messages} == {"unreachable"}


def test_a_lost_request_never_arrives_and_a_lost_reply_does(local, desk):
    local.drop_request(to="desk")
    with pytest.raises(NoReply):
        ask(local)
    assert desk.asked == []
    fault = local.drop_reply(operation="submit", skip=1)
    ask(local)
    ask(local, "manifest", {})
    with pytest.raises(NoReply):
        ask(local)
    assert (fault.used, len(desk.asked)) == (1, 3)
    ask(local)


def test_a_fault_fits_by_sender_receiver_and_operation(local):
    local.attach("shop", Desk())
    fault = local.drop_request(sender="me", to=local._parties["desk"].endpoint, operation="submit", times=5)
    ask(local, sender="you")
    ask(local, to="shop")
    ask(local, "manifest", {})
    assert fault.used == 0
    with pytest.raises(NoReply):
        ask(local)
    fault.remove()
    ask(local)


def test_a_refused_connection_sends_nothing(local, desk):
    local.refuse_connection()
    with pytest.raises(Unreachable):
        ask(local)
    assert desk.asked == []


def test_a_message_can_arrive_twice(local, desk):
    local.duplicate()
    assert ask(local) == STATED
    assert len(desk.asked) == 2
    local.duplicate(after=60)
    ask(local)
    assert len(desk.asked) == 3
    local.advance(59)
    assert len(desk.asked) == 3
    local.advance(1)
    assert len(desk.asked) == 4 and desk.asked[-1] == ("submit", SUBMIT)


def test_a_short_delay_moves_the_time_and_a_long_one_outlives_the_sender(local, desk):
    start = local.clock.now()
    desk.reply = lambda *_: seen.append(local.clock.now() - start)
    seen = []
    local.delay(10)
    ask(local)
    local.delay(100)
    with pytest.raises(NoReply, match="30 seconds"):
        ask(local)
    assert local.clock.now() - start == timedelta(seconds=40)
    local.advance(minutes=5)
    assert seen == [timedelta(seconds=10), timedelta(seconds=110)]
    assert local.clock.now() - start == timedelta(seconds=340)


def test_late_messages_can_be_delivered_at_once_and_are_lost_at_a_dead_party(local, desk):
    for _ in range(2):
        local.delay(1000)
        with pytest.raises(NoReply):
            ask(local)
    assert local.deliver_late() == 2 and len(desk.asked) == 2
    local.duplicate(after=5)
    ask(local)
    local.stop("desk")
    local.advance(10)
    assert len(desk.asked) == 3


def test_a_late_message_comes_before_the_next_one(local, desk):
    local.delay(40)
    with pytest.raises(NoReply):
        ask(local, "manifest", {})
    local.clock.advance(20)
    ask(local)
    assert [operation for operation, _ in desk.asked] == ["manifest", "submit"]


def test_healing_ends_faults_that_did_not_happen(local):
    local.drop_request()
    local.heal()
    ask(local)


def test_a_party_that_ends_by_itself_is_down(local, desk):
    desk.reply = Crashed("at a point of its store")
    with pytest.raises(NoReply):
        ask(local)
    with pytest.raises(Unreachable):
        ask(local)


def test_a_partition_lasts_until_it_is_healed(local):
    local.attach("shop", Desk())
    local.partition(["me"], ["desk", "shop"])
    for to in ("desk", "shop"):
        with pytest.raises(Unreachable):
            ask(local, to=to)
    ask(local, sender="shop")
    ask(local, sender="somebody")
    local.heal()
    ask(local)


@pytest.mark.parametrize("when, handled", [("before", 0), ("after", 1)])
def test_a_receiver_can_die_before_and_after_it_acts(local, desk, when, handled):
    local.attach("desk", desk, restart=lambda: Desk())
    local.crash("desk", when=when, operation="submit")
    with pytest.raises(NoReply, match="ended while"):
        ask(local)
    assert len(desk.asked) == handled
    with pytest.raises(Unreachable):
        ask(local)
    fresh = local.restart("desk")
    assert fresh is not desk and desk.closed == 1
    ask(local)
    assert len(fresh.asked) == 1


@pytest.mark.parametrize("when, handled", [("before", 0), ("after", 1)])
def test_a_sender_can_die_before_and_after_the_message(local, desk, when, handled):
    local.attach("me", Desk(), restart=lambda: Desk())
    local.crash_sender("me", when=when)
    with pytest.raises(Crashed):
        ask(local)
    assert len(desk.asked) == handled
    with pytest.raises(Crashed):
        ask(local)
    local.restart("me")
    ask(local)


def test_a_party_that_dies_while_it_asks_somebody_else_is_down(local, desk):
    local.attach("keeper", Desk())
    desk.reply = lambda *_: ask(local, sender="desk", to="keeper")
    local.crash_sender("desk")
    with pytest.raises(NoReply):
        ask(local)
    with pytest.raises(Unreachable):
        ask(local)
    assert [sent.result for sent in local.messages][:2] == ["no-reply", "no-reply"]


def test_a_crash_is_not_an_exception_that_a_program_catches():
    assert not issubclass(Crashed, Exception)


def test_a_party_without_a_way_to_restart_says_so(local):
    with pytest.raises(ValueError, match="restart"):
        local.restart("desk")


def test_each_party_can_have_a_wrong_clock(local):
    local.set_clock("desk", -200)
    now = local.clock.now()
    assert local.clock_of("desk").now() == now - timedelta(seconds=200)
    assert local.clock_of("me").now() == now
    local.advance(hours=1)
    assert local.clock_of("desk").now() == now + timedelta(seconds=3400)


def test_the_clock_of_this_computer_can_be_moved_forward_only():
    clock = LocalClock()
    before = datetime.now(timezone.utc)
    assert clock.advance(days=1) - before >= timedelta(days=1)
    with pytest.raises(ValueError, match="back"):
        clock.advance(-1)
    fake = FakeClock("2026-12-01T08:00:00Z")
    assert fake.now() == fake.now() == datetime(2026, 12, 1, 8, tzinfo=timezone.utc)


def test_waiting_by_a_fake_clock_moves_it_and_brings_what_was_delayed(local, desk):
    start = local.clock.now()
    local.duplicate(after=5)
    ask(local)
    local.clock_of("me").sleep(4)
    assert local.clock.now() - start == timedelta(seconds=4) and len(desk.asked) == 1
    local.clock_of("me").sleep(2)
    assert len(desk.asked) == 2


def test_waiting_by_the_clock_of_this_computer_takes_that_time():
    start = time.monotonic()
    LocalNetwork().clock_of("me").sleep(0.03)
    assert time.monotonic() - start >= 0.03


class Busy(Desk):
    """An endpoint with regular work. `act` runs in each tick."""

    def __init__(self, act=lambda: None):
        super().__init__()
        self.ticks, self.act, self.ticked = 0, act, threading.Event()

    def tick(self):
        self.ticks += 1
        self.ticked.set()
        self.act()


def test_a_service_does_its_regular_work_when_time_passes(local, caplog):
    busy, buyer = Busy(), Busy()
    local.attach("shop", busy, restart=lambda: busy)
    local.attach("buyer", buyer)
    local.advance(1)
    assert busy.ticks == 0
    ask(local, sender="buyer", to="shop")
    local.advance(1)
    local.clock_of("buyer").sleep(1)
    assert (busy.ticks, buyer.ticks) == (2, 0)
    local.stop("shop")
    local.advance(1)
    assert busy.ticks == 2
    local.restart("shop")
    local.tick()
    assert busy.ticks == 3
    busy.act = local.tick
    local.tick()
    assert busy.ticks == 4
    busy.act = lambda: 1 / 0
    local.tick()
    assert "ZeroDivisionError" in caplog.text


def test_a_service_can_die_in_its_regular_work(local):
    busy = Busy(lambda: ask(local, sender="shop"))
    local.attach("shop", busy)
    ask(local, to="shop")
    local.crash_sender("shop")
    local.advance(1)
    with pytest.raises(Unreachable):
        ask(local, to="shop")


def test_messages_are_counted(local):
    ask(local)
    ask(local, sender="you")
    ask(local, "manifest", {})
    assert (local.count(), local.count("submit"), local.count(sender="me"), local.count("submit", to="desk")) == \
        (3, 2, 2, 2)


def test_names_become_addresses_that_do_not_exist_outside(local):
    assert local.attach("Survey Desk", Desk()) == "https://survey-desk.test"
    ask(local, to="survey-desk")
    for name in ("", "???"):
        with pytest.raises(ValueError):
            local.attach(name, Desk())
    with pytest.raises(ValueError):
        local.locator(7)


def test_closing_the_network_closes_the_parties_and_removes_the_folder():
    net, desk = LocalNetwork(), Desk()
    net.attach("desk", desk)
    folder = net.folder
    assert folder.is_dir() and folder.stat().st_mode & 0o077 == 0
    net.close()
    assert desk.closed == 1 and not folder.exists()


def test_an_agent_of_the_network_comes_back_with_its_options(monkeypatch):
    from wwaa.agent import Agent
    from wwaa.policy import Policy
    opened, really = [], Agent.open
    monkeypatch.setattr(Agent, "open", lambda *place, **options: opened.append(options) or really(*place, **options))
    policy = Policy()
    with LocalNetwork(clock=FakeClock()) as net:
        first = net.agent("Survey Desk", policy=policy)
        assert (first.name, list(first.endpoints.values())) == ("Survey Desk", [["https://survey-desk.test"]])
        with pytest.raises(ValueError, match="already"):
            net.agent("survey-desk")
        net.set_clock(first, 90)
        assert first.clock.now() == net.clock.now() + timedelta(seconds=90)
        assert net.transport("me").send(net.locator(first), "manifest", {})["issuer"] == first.identity
        second = net.restart(first)
        assert second is not first and second.identity == first.identity and second.policy is policy
        assert second.clock is first.clock and opened[0]["quick"] is True
        assert net.transport("me").send(net.locator(first), "manifest", {})["issuer"] == first.identity


def test_two_threads_can_use_the_network(local, desk):
    threads = [threading.Thread(target=lambda: [ask(local) for _ in range(20)]) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(desk.asked) == 80 == local.count()


# Crashes of a store

def test_a_crash_point_keeps_what_was_durable_and_nothing_else(tmp_path):
    def run(store):
        for name in ("one", "two"):
            store.set_setting(name, True)

    found = []
    for point in range(10):
        with Store.create(tmp_path / str(point), clock=FakeClock(), flush_disk=False) as store:
            with crash_at(store, point) as crash:
                run(store)
            if crash.reached:
                with pytest.raises(Crashed):
                    store.set_setting("three", True)
                with pytest.raises(Crashed):
                    with store.transaction():
                        pytest.fail("A process that has ended does nothing more")
        with Store.open(tmp_path / str(point), clock=FakeClock(), flush_disk=False) as again:
            found.append([again.setting(name, False) for name in ("one", "two", "three")])
        if not crash.reached:
            break
    assert found == [[False] * 3, [True, False, False], [True, False, False], [True, True, False],
                     [True, True, False]]


def test_a_crash_of_somebody_else_leaves_the_block(tmp_path):
    with Store.create(tmp_path / "store", clock=FakeClock(), flush_disk=False) as store:
        with pytest.raises(Crashed, match="other"):
            with crash_at(store, 5):
                raise Crashed("other")
        store.set_setting("one", True)


# HTTPS

def internet(certificate, **options):
    return Internet(tls=certificate.client, private=True, **options)


@contextmanager
def talk(server, tls=None):
    """A bare connection, for requests that no honest client sends."""
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as connection:
        if tls:
            connection = tls.wrap_socket(connection, server_hostname="127.0.0.1")
        with connection:
            yield connection


def everything(connection):
    whole = b""
    while piece := connection.recv(65536):
        whole += piece
    return whole


def http(server, request):
    """Send these bytes over plain HTTP. Returns the status, the headers and the body."""
    with talk(server) as connection:
        connection.sendall(request)
        head, _, body = everything(connection).partition(b"\r\n\r\n")
    first, *rest = head.decode().split("\r\n")
    return int(first.split()[1]), {name.lower(): value for name, value in (line.split(": ", 1) for line in rest)}, body


def post(path="/wwap/v1/records", body=SUBMIT, *headers, method="POST", kind="application/json", size=None):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    lines = [f"{method} {path} HTTP/1.1", "Host: desk.example", f"Content-Type: {kind}",
             f"Content-Length: {len(raw) if size is None else size}", *headers]
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + raw


@pytest.fixture
def server(desk):
    with HttpServer(desk) as running:
        yield running


def test_every_operation_goes_to_its_path_over_tls(certificate, desk):
    paper = {"record": RECORD, "with": [], "evidence": EVIDENCE}
    requests = {"manifest": {}, "quote": {**paper, "input": b64(b"Which wall?")}, "accept": paper, "lookup": LOOKUP,
                "close": paper, "open-operations": LOOKUP, "submit": SUBMIT}
    replies = {"quote": {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE},
               "open-operations": {"record": RECORD, "with": [], "evidence": EVIDENCE}}
    desk.reply = lambda operation, _: replies.get(operation)
    with HttpServer(desk, tls=certificate.server) as server:
        assert server.locator == f"https://127.0.0.1:{server.port}"
        for operation, body in requests.items():
            reply = internet(certificate).send(server.locator, operation, body)
            assert reply == (replies.get(operation) or Desk().handle(operation, {})), operation
        assert desk.asked == list(requests.items())


def test_the_bytes_on_the_wire_are_those_of_the_standard(server):
    seen = {}
    for path, body in {"/wwap/v1/quotes": {**LOOKUP, "with": [], "input": ""}, "/wwap/v1/consultations":
                       {**LOOKUP, "with": []}, "/wwap/v1/operations/lookup": LOOKUP, "/wwap/v1/operations/open": LOOKUP,
                       "/wwap/v1/operations/close": {**LOOKUP, "with": []}, "/wwap/v1/records": SUBMIT}.items():
        http(server, post(path, body))
        seen[path] = server.endpoint.asked[-1][0]
    assert list(seen.values()) == ["quote", "accept", "lookup", "open-operations", "close", "submit"]
    for path in ("/wwap/manifest", "/.well-known/wwap.json", "/wwap/manifest?x=1"):
        status, headers, body = http(server, f"GET {path} HTTP/1.1\r\nHost: a\r\n\r\n".encode())
        assert (status, headers["content-type"], json.loads(body)) == (200, "application/json", MANIFEST)


@pytest.mark.parametrize("state, status", [("accepted", 202), ("unknown", 202), ("failed", 200), ("refused", 200)])
def test_the_status_follows_the_signed_state(server, desk, state, status):
    desk.reply = outcome(state)
    assert http(server, post("/wwap/v1/operations/lookup", LOOKUP))[0] == status


def test_an_error_is_a_problem_document_with_the_status_of_its_code(server, desk):
    desk.reply = Refused("BUSY", "Rebuilding", retry_after_seconds=7)
    status, headers, body = http(server, post())
    assert (status, headers["content-type"], headers["retry-after"]) == (429, "application/problem+json", "7")
    assert json.loads(body) == {"type": "about:blank", "title": "Rebuilding", "status": 429, "code": "BUSY",
                                "retry_after_seconds": 7}


WRONG = {
    "no HTTP": (b"hello\r\n\r\n", "MALFORMED"),
    "another version": (b"GET /wwap/manifest HTTP/2.0\r\nHost: a\r\n\r\n", "MALFORMED"),
    "no host": (b"GET /wwap/manifest HTTP/1.1\r\n\r\n", "MALFORMED"),
    "two hosts": (b"GET /wwap/manifest HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "MALFORMED"),
    "unknown path": (post("/wwap/v2/quotes"), "UNSUPPORTED_RECORD"),
    "manifest with POST": (post("/wwap/manifest"), "MALFORMED"),
    "operation with GET": (post(method="GET"), "MALFORMED"),
    "another type": (post(kind="text/plain"), "MALFORMED"),
    "two types": (post("/wwap/v1/records", SUBMIT, "Content-Type: application/json"), "MALFORMED"),
    "chunked": (post("/wwap/v1/records", SUBMIT, "Transfer-Encoding: chunked"), "MALFORMED"),
    "compressed": (post("/wwap/v1/records", SUBMIT, "Content-Encoding: gzip"), "MALFORMED"),
    "two lengths": (post("/wwap/v1/records", SUBMIT, "Content-Length: 5"), "MALFORMED"),
    "no number": (post(size=f"+{len(json.dumps(SUBMIT))}"), "MALFORMED"),
    "no length": (b"POST /wwap/v1/records HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n", "MALFORMED"),
    "too large": (post(size=MAX_MESSAGE_BYTES + 1), "TOO_LARGE"),
    "folded header": (b"GET /wwap/manifest HTTP/1.1\r\nHost: a\r\n b\r\n\r\n", "MALFORMED"),
    "space in a name": (b"GET /wwap/manifest HTTP/1.1\r\nHost: a\r\nX : y\r\n\r\n", "MALFORMED"),
    "control character": (b"GET /wwap/manifest HTTP/1.1\r\nHost: a\x00\r\n\r\n", "MALFORMED"),
    "long line": (b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: a\r\n\r\n", "MALFORMED"),
    "many headers": (b"GET /wwap/manifest HTTP/1.1\r\nHost: a\r\n" + b"X: y\r\n" * 6000 + b"\r\n", "MALFORMED"),
    "no JSON": (post(body=b"{"), "MALFORMED"),
    "a name twice": (post(body=b'{"record":{},"record":{}}'), "MALFORMED"),
    "another member": (post(body={**SUBMIT, "more": 1}), "MALFORMED"),
}


@pytest.mark.parametrize("name", WRONG)
def test_a_wrong_request_is_refused_before_the_endpoint_sees_it(server, desk, name):
    request, code = WRONG[name]
    status, _, body = http(server, request)
    assert json.loads(body)["code"] == code and status == Refused(code).status
    assert desk.asked == []


def test_headers_with_many_spaces_cost_no_time():
    near, far = socket.socketpair()
    with near, far:
        far.sendall(b"X:" + b" " * 7000 + b"\x00\r\n\r\n")
        start = time.process_time()
        with pytest.raises(ValueError):
            read_headers(Line(near, 5))
        assert time.process_time() - start < 0.1


def test_a_provider_can_state_a_lower_limit(desk):
    with HttpServer(desk, limits=Limits(body_bytes=100)) as server:
        status, _, body = http(server, post(size=101, body=b""))
        assert (status, json.loads(body)["code"]) == (413, "TOO_LARGE")


def test_a_client_gets_the_refusal_of_a_large_message_that_was_not_read(certificate, desk):
    large = {**SUBMIT, "record": {**RECORD, "text": "a" * 3_000_000}}
    with HttpServer(desk, tls=certificate.server, limits=Limits(body_bytes=1_048_576)) as server:
        with pytest.raises(Refused, match="TOO_LARGE"):
            internet(certificate).send(server.locator, "submit", large)


def test_a_client_that_asks_first_may_go_on(server):
    with talk(server) as connection:
        head, body = post("/wwap/v1/records", SUBMIT, "Expect: 100-continue").split(b"\r\n\r\n")
        connection.sendall(head + b"\r\n\r\n")
        assert connection.recv(100) == b"HTTP/1.1 100 Continue\r\n\r\n"
        connection.sendall(body)
        assert everything(connection).startswith(b"HTTP/1.1 200 OK")


@pytest.mark.parametrize("reply", [RuntimeError("secret detail"), OSError("disk"), {"records": [1.5]},
                                   {**STATED, "text": "a" * MAX_MESSAGE_BYTES}])
def test_a_mistake_in_the_program_gives_no_readable_reply_and_no_detail(server, desk, reply, caplog):
    desk.reply = reply
    status, _, body = http(server, post())
    assert (status, body) == (500, b"")
    assert "submit" in caplog.text
    with pytest.raises(NoReply, match="500"):
        Internet().send(server.locator, "submit", SUBMIT)


def test_a_slow_caller_is_cut_off(desk):
    with HttpServer(desk, limits=Limits(seconds=0.1)) as server:
        with talk(server) as connection:
            connection.sendall(b"GET /wwap/man")
            assert everything(connection) == b""
        with talk(server) as connection:
            connection.sendall(post(size=200))
            assert everything(connection) == b""
    assert desk.asked == []


def drip(connection):
    """Send the start of a TLS message, and then byte after byte. Returns how long the other side allows it."""
    start = time.monotonic()
    connection.sendall(b"\x16\x03\x01\x02\x00\x01")
    try:
        while time.monotonic() - start < 5:
            connection.sendall(b"\x00")
            time.sleep(0.02)
    except OSError:
        pass
    return time.monotonic() - start


def test_the_start_of_tls_has_a_time_limit_for_both_sides(certificate, desk):
    with HttpServer(desk, tls=certificate.server, limits=Limits(seconds=0.1)) as server:
        with talk(server) as connection:
            assert drip(connection) < 4
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def run():
            connection, _ = listener.accept()
            with connection:
                drip(connection)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        start = time.monotonic()
        with pytest.raises(Unreachable):
            internet(certificate).send(f"https://127.0.0.1:{listener.getsockname()[1]}", "submit", SUBMIT, timeout=0.1)
        assert time.monotonic() - start < 4
        thread.join(6)


def test_one_address_cannot_take_all_connections(desk):
    with HttpServer(desk, limits=Limits(per_address=2)) as server:
        with talk(server) as one, talk(server) as two, talk(server) as three:
            three.settimeout(5)
            assert three.recv(1) == b""
            one.sendall(post())
            assert everything(one).startswith(b"HTTP/1.1 200")
            two.sendall(post())
            assert everything(two).startswith(b"HTTP/1.1 200")


def test_all_connections_together_have_a_limit(desk):
    with HttpServer(desk, limits=Limits(connections=1)) as server:
        with talk(server), talk(server) as second:
            assert second.recv(1) == b""


def test_a_server_without_a_free_thread_closes_the_connection_and_goes_on(server, monkeypatch):
    begin, left = threading.Thread.start, [1]

    def start(thread):
        if thread.name == "wwaa-connection" and left.pop():
            left.append(0)
            raise RuntimeError("can't start new thread")
        begin(thread)
    monkeypatch.setattr(threading.Thread, "start", start)
    with talk(server) as connection:
        assert connection.recv(1) == b""
    left[:] = [0]
    assert http(server, post())[0] == 200 and len(server._open) <= 1


def test_an_address_that_asks_too_often_has_to_wait(desk):
    with HttpServer(desk, limits=Limits(per_minute=2)) as server:
        assert [http(server, post())[0] for _ in range(3)] == [200, 200, 429]
        status, headers, body = http(server, post())
        assert 1 <= json.loads(body)["retry_after_seconds"] <= 31 and headers["retry-after"]
    assert len(desk.asked) == 2


def test_the_allowance_of_an_address_comes_back_and_the_list_stays_short():
    now = [0.0]
    rate = _Rate(60, lambda: now[0])
    for _ in range(60):
        rate.take("a")
    with pytest.raises(Refused) as caught:
        rate.take("a")
    assert caught.value.members == {"retry_after_seconds": 2}
    rate.take("b")
    now[0] = 2.0
    rate.take("a")
    rate.take("a")
    with pytest.raises(Refused):
        rate.take("a")
    now[0] = 1000.0
    for _ in range(60):
        rate.take("a")
    with pytest.raises(Refused):
        rate.take("a")
    for number in range(10_050):
        rate.take(str(number))
    assert len(rate._left) == 10_000


def test_a_network_of_ipv6_addresses_counts_as_one():
    assert _group("2001:db8::1") == _group("2001:db8::ffff:1") != _group("2001:db8:0:1::1")
    assert _group("::ffff:192.0.2.1") == _group("192.0.2.1") != _group("192.0.2.2")


def test_behind_a_proxy_the_last_entry_names_the_caller(desk):
    def answers(server, *callers):
        return [http(server, post("/wwap/v1/records", SUBMIT, f"X-Forwarded-For: {caller}"))[0] for caller in callers]
    reached = []
    with HttpServer(desk, behind_proxy=True, reached=lambda: reached.append(1), limits=Limits(per_minute=1)) as server:
        assert answers(server, "93.184.216.34", "1.1.1.1, 93.184.216.34", "93.184.216.34, 10.0.0.1") == [200, 429, 200]
        assert len(reached) == 1
        assert answers(server, "nonsense") == [200]
        assert http(server, post())[0] == 429
    with HttpServer(desk, limits=Limits(per_minute=1)) as server:
        assert answers(server, "192.0.2.1", "192.0.2.2") == [200, 429]


def test_the_service_hears_that_the_internet_reaches_it_before_it_decides(desk, caplog):
    order = []
    desk.reply = lambda *_: order.append("handled")
    server = HttpServer(desk, reached=lambda: order.append("reached"))
    with server:
        assert server._ask("93.184.216.34", "submit", SUBMIT, lambda *_: b"x") == b"x"
        assert server._ask("192.168.1.7", "submit", SUBMIT, lambda *_: b"x") == b"x"
        assert order == ["reached", "handled", "handled"]

        def broken():
            raise StoreError("The clock of this computer is wrong.")
        server._reached = broken
        assert server._ask("93.184.216.34", "submit", SUBMIT, lambda *_: b"x") is None
        assert order.count("handled") == 2 and "clock" in caplog.text


class Keeper(Desk):
    """An endpoint that decides by its own clock. `wrong` is what goes wrong with this clock."""

    def __init__(self):
        super().__init__()
        self.order, self.wrong = [], None
        self.reply = lambda operation, _: self.order.append(operation)

    def reached(self):
        self.order.append("reached")
        if self.wrong:
            raise self.wrong


def test_an_endpoint_hears_only_of_messages_from_outside_its_network():
    keeper, chosen = Keeper(), []
    with HttpServer(keeper) as server:
        http(server, post())
        assert keeper.order == ["submit"]
        for ip in ("93.184.216.34", "192.168.1.7", "2606:2800:220:1::1", "fd00::7"):
            server._ask(ip, "submit", SUBMIT, lambda *_: b"")
        assert keeper.order == ["submit", "reached", "submit", "submit", "reached", "submit", "submit"]
    server = HttpServer(keeper, reached=lambda: chosen.append(1))
    server._ask("93.184.216.34", "submit", SUBMIT, lambda *_: b"")
    assert chosen == [1] and keeper.order[-2:] == ["submit", "submit"]
    server.stop()


def test_the_messages_of_others_on_the_local_network_come_from_outside(local):
    keeper = Keeper()
    local.attach("keeper", keeper)
    ask(local, to="keeper")
    assert keeper.order == ["reached", "submit"]


def test_the_own_test_of_a_party_proves_nothing_when_it_arrives(local):
    """It counts when its reply comes back, and the party notes that by itself (WIR-057)."""
    keeper = Keeper()
    local.attach("keeper", keeper)
    local.drop_reply()
    with pytest.raises(NoReply):
        ask(local, "manifest", {}, sender="keeper", to="keeper")
    with HttpServer(keeper) as server:
        server._ask("93.184.216.34", "manifest", {}, lambda *_: b"")
    assert keeper.order == ["manifest", "manifest"]


def test_with_a_wrong_clock_only_lookups_and_closes_are_answered(local, caplog):
    keeper = Keeper()
    local.attach("keeper", keeper)
    keeper.wrong = StoreError("The clock of this computer is wrong.")
    paper = {**LOOKUP, "with": []}
    for operation, body in (("quote", {**paper, "input": ""}), ("accept", paper), ("submit", SUBMIT),
                            ("open-operations", LOOKUP)):
        with pytest.raises(NoReply):
            ask(local, operation, body, to="keeper")
    assert keeper.asked == []
    caplog.clear()
    for operation, body in (("lookup", LOOKUP), ("close", paper)):
        ask(local, operation, body, to="keeper")
    assert [operation for operation, _ in keeper.asked] == ["lookup", "close"] and "clock" in caplog.text


def test_a_server_without_tls_stays_on_this_computer(desk):
    for host in ("0.0.0.0", "", "192.0.2.1", "desk.example"):
        with pytest.raises(ValueError, match="TLS"):
            HttpServer(desk, host)
    HttpServer(desk, "localhost").stop()


def test_stopping_lets_a_running_answer_finish_and_ends_idle_connections(desk):
    begun, go_on = threading.Event(), threading.Event()

    def slow(*_):
        begun.set()
        go_on.wait(5)
    desk.reply = slow
    server = HttpServer(desk).start()
    with talk(server) as busy, talk(server) as idle:
        busy.sendall(post())
        assert begun.wait(5)
        threading.Timer(0.03, go_on.set).start()
        server.stop()
        assert everything(busy).startswith(b"HTTP/1.1 200")
        assert everything(idle) == b""
    with pytest.raises(OSError):
        with talk(server):
            pass
    server.stop()
    with pytest.raises(RuntimeError):
        server.start()


def test_a_server_calls_the_regular_work_of_its_endpoint(monkeypatch, caplog):
    monkeypatch.setattr("wwaa.net.http_server._TICK", 0.01)
    busy = Busy(lambda: 1 / 0)
    with HttpServer(busy):
        for _ in range(3):
            assert busy.ticked.wait(5)
            busy.ticked.clear()
    ticks = busy.ticks
    assert ticks >= 3 and "ZeroDivisionError" in caplog.text
    time.sleep(0.03)
    assert busy.ticks == ticks


def test_two_servers_of_one_service_never_do_its_regular_work_at_once(monkeypatch):
    monkeypatch.setattr("wwaa.net.http_server._TICK", 0.005)
    inside, most = [], []

    def act():
        inside.append(1)
        most.append(len(inside))
        time.sleep(0.01)
        inside.pop()
    busy = Busy(act)
    with HttpServer(busy) as first:
        with HttpServer(busy):
            for _ in range(5):
                assert busy.ticked.wait(5)
                busy.ticked.clear()
        first.stop()
        busy.ticked.clear()
        ticks = busy.ticks
        with HttpServer(busy):
            assert busy.ticked.wait(5)
    assert set(most) == {1} and busy.ticks > ticks


def test_a_server_reads_its_certificate_from_files(monkeypatch, tmp_path, desk):
    monkeypatch.setattr("wwaa.testing.tempfile.TemporaryDirectory", lambda **_: nullcontext(tmp_path))
    made = make_certificate()
    with HttpServer(desk, tls=(tmp_path / "chain.pem", str(tmp_path / "key.pem"))) as server:
        assert internet(made).send(server.locator, "submit", SUBMIT) == STATED


def test_waiting_for_a_server_ends_when_it_stops(server):
    threading.Timer(0.02, server.stop).start()
    server.wait()
    with pytest.raises(OSError):
        with talk(server):
            pass


def test_waiting_ends_only_when_the_running_answers_have_left(desk):
    begun, go_on = threading.Event(), threading.Event()

    def slow(*_):
        begun.set()
        go_on.wait(5)
    desk.reply = slow
    server = HttpServer(desk).start()
    waiting = threading.Thread(target=server.wait, daemon=True)
    waiting.start()
    with talk(server) as busy:
        busy.sendall(post())
        assert begun.wait(5)
        stopping = threading.Thread(target=server.stop)
        stopping.start()
        waiting.join(0.2)
        assert waiting.is_alive()  # A program that ends now would cut the answer off
        go_on.set()
        assert everything(busy).startswith(b"HTTP/1.1 200")
    stopping.join(5)
    waiting.join(5)
    assert not waiting.is_alive()


def test_a_stopped_server_frees_its_port(desk):
    server = HttpServer(desk)
    server.stop()
    HttpServer(desk, port=server.port).stop()


# The side that sends

@contextmanager
def scripted(*replies):
    """A server that reads one request for each entry, sends these bytes and closes the connection."""
    listener, seen = socket.create_server(("127.0.0.1", 0)), []

    def run():
        for reply in replies:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                try:
                    seen.append(connection.recv(65536))
                    for piece in reply if isinstance(reply, list) else [reply]:
                        time.sleep(0 if piece is reply else 0.02)
                        connection.sendall(piece)
                except OSError:
                    pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    with listener:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", seen
        thread.join(5)


def written(body, *headers, status="200 OK"):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return "\r\n".join([f"HTTP/1.1 {status}", *headers]).encode() + b"\r\n\r\n" + raw


GOOD = json.dumps(STATED).encode()
READABLE = {
    "with a length": written(GOOD, f"Content-Length: {len(GOOD)}"),
    "to the end": written(GOOD),
    "in parts": written(b"%x\r\n%s\r\n0\r\n\r\n" % (len(GOOD), GOOD), "Transfer-Encoding: chunked"),
    "in small parts": written(b"5;x=y\r\n%s\r\n%X\r\n%s\r\n0\r\n\r\n" % (GOOD[:5], len(GOOD) - 5, GOOD[5:]),
                              "transfer-encoding: Chunked"),
    "after a note": b"HTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n" + written(GOOD),
    "in another status": written(GOOD, status="500 Oh"),
    "without a reason": written(GOOD, status="200"),
}


@pytest.mark.parametrize("name", READABLE)
def test_a_client_reads_every_usual_form_of_a_reply(name):
    with scripted(READABLE[name]) as (locator, seen):
        assert Internet().send(locator, "submit", SUBMIT) == STATED
    head, _, body = seen[0].partition(b"\r\n\r\n")
    assert head.startswith(b"POST /wwap/v1/records HTTP/1.1\r\nHost: 127.0.0.1:")
    assert b"\r\nContent-Type: application/json\r\n" in head and body == canonical(SUBMIT)


CHUNKED = "Transfer-Encoding: chunked"
UNREADABLE = {
    "nothing": (b"", "closed"),
    "no HTTP": (b"hello\r\n\r\n", "not a reply of a web server"),
    "a page": (written(b"<html>Bad gateway</html>", status="502 Bad Gateway"), "502"),
    "cut": (written(GOOD[:-1], f"Content-Length: {len(GOOD)}"), "closed"),
    "cut in a part": (written(b"%x\r\n%s" % (len(GOOD), GOOD[:-1]), CHUNKED), "closed"),
    "a wrong part": (written(b"zz\r\n", CHUNKED), "no length"),
    "a part with another length": (written(b"%x\r\n%s\r\n0\r\n\r\n" % (len(GOOD) - 1, GOOD), CHUNKED), "wrong length"),
    "compressed": (written(GOOD, "Content-Encoding: gzip"), "compressed"),
    "an unknown coding": (written(GOOD, "Transfer-Encoding: gzip, chunked"), "coding"),
    "two lengths": (written(GOOD, f"Content-Length: {len(GOOD)}", "Content-Length: 3"), "not clear"),
    "a length with a sign": (written(GOOD, f"Content-Length: +{len(GOOD)}"), "not clear"),
    "too large by its length": (written(GOOD, f"Content-Length: {MAX_MESSAGE_BYTES + 1}"), "too large"),
    "too large by its part": (written(b"%x\r\n" % (MAX_MESSAGE_BYTES + 1), CHUNKED), "too large"),
    "another operation": (written(outcome("accepted")), "200"),
    "empty": (written(b"", status="204 No Content"), "204"),
}


@pytest.mark.parametrize("name", UNREADABLE)
def test_anything_else_counts_as_no_reply(name):
    reply, reason = UNREADABLE[name]
    with scripted(reply) as (locator, _):
        with pytest.raises(NoReply, match=reason):
            Internet().send(locator, "submit", SUBMIT)


class Plug:
    """A socket that takes `takes` messages and gives these pieces. `done` has what happened to it."""

    def __init__(self, *pieces, takes=0):
        self.pieces, self.takes, self.done = list(pieces), takes, []

    def settimeout(self, seconds):
        assert seconds > 0

    def send(self, data):
        if not self.takes:
            raise BrokenPipeError
        self.takes -= 1
        return len(data)

    def recv(self, size):
        self.done.append("read")
        return self.pieces.pop(0) if self.pieces else b""

    def shutdown(self, how):
        self.done.append("shutdown")

    def close(self):
        self.done.append("closed")


def test_a_refusal_that_came_before_the_whole_request_was_read_still_counts():
    line = Line(Plug(b"HTTP/1.1 413 Large\r\n"), 5)
    line.write_request(b"a request that nobody reads")
    assert line.readline(100) == b"HTTP/1.1 413 Large"
    with pytest.raises(BrokenPipeError):
        line.write(b"a reply that nobody reads")


def test_nothing_is_read_or_written_after_the_deadline():
    line = Line(Plug(b"late", takes=1), 0)
    for late in (lambda: line.read(1), lambda: line.write(b"late")):
        with pytest.raises(TimeoutError, match="over"):
            late()
    line.extend(5)
    assert line.read(4) == b"late"


def test_a_line_without_an_end_is_not_collected():
    plug = Plug(*[b"a" * 1000] * 100)
    with pytest.raises(ValueError, match="longer than 5000"):
        Line(plug, 5).readline(5000)
    assert len(plug.done) == 6


def test_what_still_arrives_is_read_before_the_connection_closes():
    plug = Plug(b"more", b"and more")
    Line(plug, 5).finish()
    assert plug.done == ["shutdown", "read", "read", "read", "closed"]


def test_a_reply_without_an_end_is_not_collected():
    with scripted([written(b" " * 1_000_000)] + [b" " * 1_000_000] * 5) as (locator, _):
        with pytest.raises(NoReply, match="too large"):
            Internet().send(locator, "submit", SUBMIT)


@pytest.mark.parametrize("status", ["301 Moved", "307 Temporary Redirect", "308 Permanent Redirect"])
def test_a_record_never_follows_a_redirect(status):
    with scripted(READABLE["to the end"]) as (other, reached):
        with scripted(written(GOOD, f"Location: {other}/wwap/v1/records", status=status)) as (locator, _):
            with pytest.raises(NoReply, match="never sent on"):
                Internet().send(locator, "submit", SUBMIT)
        assert reached == []
        Internet().send(other, "submit", SUBMIT)


def test_a_slow_server_cannot_hold_a_client_longer_than_its_time():
    with scripted([b"HTTP/1.1 200 OK\r\n"] + [b"X: y\r\n"] * 40) as (locator, _):
        start = time.monotonic()
        with pytest.raises(NoReply, match="in time"):
            Internet().send(locator, "submit", SUBMIT, timeout=0.2)
        assert time.monotonic() - start < 2


def test_nothing_was_sent_when_nobody_listens():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    with pytest.raises(Unreachable, match="Nothing listens"):
        Internet().send(f"http://127.0.0.1:{port}", "submit", SUBMIT)


def test_an_operation_without_a_path_is_not_sent(server, desk):
    with pytest.raises(Unreachable, match="no path"):
        Internet().send(server.locator, "another", {})
    assert desk.asked == []


def test_the_certificate_has_to_be_accepted(certificate, desk):
    with HttpServer(desk, tls=certificate.server) as server:
        for tls in (None, make_certificate().client):
            with pytest.raises(Unreachable, match="certificate"):
                Internet(tls=tls, private=True).send(server.locator, "submit", SUBMIT)
    with HttpServer(desk, tls=make_certificate("desk.example").server) as server:
        with pytest.raises(Unreachable):
            internet(certificate).send(server.locator, "submit", SUBMIT)
    assert desk.asked == []


def test_a_manifest_cannot_send_an_agent_into_its_own_network(certificate, desk, monkeypatch):
    with HttpServer(desk, tls=certificate.server) as server:
        careful = Internet(tls=certificate.client)
        for host in ("127.0.0.1", "localhost", "[::1]"):
            with pytest.raises(Unreachable, match="private"):
                careful.send(f"https://{host}:{server.port}", "submit", SUBMIT)
        monkeypatch.setattr(wire, "_look_up", lambda address, seconds: ["10.0.0.7", "127.0.0.1"])
        with pytest.raises(Unreachable, match="private"):
            careful.send(f"https://desk.example:{server.port}", "submit", SUBMIT)
    assert desk.asked == []


def test_only_public_answers_of_the_name_service_are_used(monkeypatch):
    used = []
    monkeypatch.setattr(wire, "_look_up", lambda address, seconds: ["10.0.0.7", "93.184.216.34", "93.184.216.35"])
    monkeypatch.setattr(socket, "create_connection", lambda place, timeout: used.append(place) or refuse())

    def refuse():
        raise ConnectionRefusedError
    with pytest.raises(Unreachable, match="Nothing listens"):
        Internet().send("https://desk.example", "submit", SUBMIT)
    assert used == [("93.184.216.34", 443), ("93.184.216.35", 443)]


def test_plain_http_is_for_this_computer_only(monkeypatch):
    monkeypatch.setattr(wire, "_look_up", lambda address, seconds: ["93.184.216.34"])
    for private in (False, True):
        with pytest.raises(Unreachable, match="without protection"):
            Internet(private=private).send("http://desk.example", "submit", SUBMIT)


def test_a_name_service_that_does_not_answer_costs_no_more_than_the_time(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: release.wait(5))
    with pytest.raises(Unreachable, match="in time"):
        Internet().send("https://desk.example", "submit", SUBMIT, timeout=0.05)
    release.set()

    def unknown(*_, **__):
        raise socket.gaierror(8, "text of the system")
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    with pytest.raises(Unreachable, match="not found"):
        Internet().send("https://desk.example", "submit", SUBMIT)


# The frame binding

def frame(body, operation="submit", **changes):
    """One frame, with single fields of its header changed."""
    raw = body if isinstance(body, bytes) else canonical(body)
    fields = {"magic": b"WWAP", "version": 0x53, "code": {"manifest": 32, "lookup": 35, "submit": 38}[operation],
              "flags": 0, "size": len(raw), **changes}
    return struct.pack(">4sBBHI", *fields.values()) + raw


def next_frame(connection):
    line = Line(connection, 10)
    head = line.read(12)
    return head[5], frames.read_body(frames.read_header(head[:5] + b"\x20" + head[6:]), line.read(
        int.from_bytes(head[8:], "big")))


@pytest.fixture
def stream(certificate, desk):
    with FrameServer(desk, port=0, tls=certificate.server) as running:
        yield running


def test_a_stream_carries_the_same_bodies(certificate, stream, desk):
    assert stream.locator == f"tls://127.0.0.1:{stream.port}"
    sender = internet(certificate)
    assert sender.send(stream.locator, "submit", SUBMIT) == STATED
    assert sender.send(stream.locator, "manifest", {}) == MANIFEST
    desk.reply = Refused("BUSY", "Later", retry_after_seconds=5)
    with pytest.raises(Refused) as caught:
        sender.send(stream.locator, "submit", SUBMIT)
    assert (caught.value.code, caught.value.members) == ("BUSY", {"retry_after_seconds": 5})
    assert [operation for operation, _ in desk.asked] == ["submit", "manifest", "submit"]


def test_one_connection_carries_many_requests_and_keeps_their_order(certificate, stream, desk):
    with talk(stream, certificate.client) as connection:
        line = Line(connection, 10)
        connection.sendall(frame({}, "manifest") + frame(SUBMIT) + frame({}, "manifest"))
        codes = []
        for _ in range(3):
            head = line.read(12)
            assert head[6:8] == b"\x00\x01"
            line.read(int.from_bytes(head[8:], "big"))
            codes.append(head[5])
        assert codes == [32, 38, 32]


WRONG_FRAMES = {
    "another start": (frame(SUBMIT, magic=b"HTTP"), 38, "MALFORMED"),
    "another version": (frame(SUBMIT, version=0x54), 38, "MALFORMED"),
    "a flag": (frame(SUBMIT, flags=2), 38, "MALFORMED"),
    "a response": (frame(SUBMIT, flags=1), 38, "MALFORMED"),
    "an unknown operation": (frame(SUBMIT, code=200), 200, "UNSUPPORTED_RECORD"),
    "a deployed operation": (frame({}, code=1), 1, "UNSUPPORTED_RECORD"),
    "too large": (frame(b"", size=MAX_MESSAGE_BYTES + 1), 38, "TOO_LARGE"),
    "not canonical": (frame(json.dumps(SUBMIT).encode()), 38, "MALFORMED"),
    "another member": (frame({**SUBMIT, "more": 1}), 38, "MALFORMED"),
}


@pytest.mark.parametrize("name", WRONG_FRAMES)
def test_a_wrong_frame_gets_an_error_with_its_operation(certificate, stream, desk, name):
    raw, code, error = WRONG_FRAMES[name]
    with talk(stream, certificate.client) as connection:
        connection.sendall(raw)
        operation, body = next_frame(connection)
        assert (operation, body["code"]) == (code, error)
    assert desk.asked == []


def test_a_wrong_body_does_not_end_the_connection_and_a_wrong_header_does(certificate, stream):
    with talk(stream, certificate.client) as connection:
        for raw, code in ((frame(b"[]"), "MALFORMED"), (frame({}, "manifest"), None)):
            connection.sendall(raw)
            assert next_frame(connection)[1].get("code") == code
        connection.sendall(frame(SUBMIT, magic=b"HTTP"))
        assert next_frame(connection)[1]["code"] == "MALFORMED"
        assert everything(connection) == b""


def test_a_frame_server_has_the_limits_of_every_server(certificate, desk):
    with FrameServer(desk, port=0, tls=certificate.server,
                     limits=Limits(per_minute=2, body_bytes=100, seconds=0.2)) as server:
        with talk(server, certificate.client) as connection:
            connection.sendall(frame(SUBMIT, flags=1))  # The size comes before every other fault.
            assert next_frame(connection)[1]["code"] == "TOO_LARGE"
        with talk(server, certificate.client) as connection:
            connection.sendall(frame({}, "manifest"))
            assert next_frame(connection)[1] == MANIFEST
            connection.sendall(frame({}, "manifest"))
            assert next_frame(connection)[1]["code"] == "BUSY"
        with talk(server, certificate.client) as connection:
            connection.sendall(b"WW")
            assert everything(connection) == b""


def test_a_mistake_behind_a_frame_ends_the_connection_at_once(certificate, stream, desk, caplog):
    desk.reply = RuntimeError("a bug")
    with pytest.raises(NoReply, match="closed"):
        internet(certificate).send(stream.locator, "submit", SUBMIT, timeout=stream.limits.seconds / 2)
    assert "a bug" in caplog.text


def test_a_frame_server_stops_at_once_when_its_connections_wait(certificate, desk):
    server = FrameServer(desk, port=0, tls=certificate.server).start()
    with talk(server, certificate.client) as connection:
        connection.sendall(frame({}, "manifest"))
        next_frame(connection)
        start = time.monotonic()
        server.stop()
        assert time.monotonic() - start < 5


@contextmanager
def frames_sent_back(certificate, *replies):
    """A TLS server that reads one request for each entry and answers with these bytes."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        def run():
            for reply in replies:
                with certificate.server.wrap_socket(listener.accept()[0], server_side=True) as connection:
                    request = connection.recv(65536)
                    connection.sendall(reply(request) if callable(reply) else reply)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        yield f"tls://127.0.0.1:{listener.getsockname()[1]}"
        thread.join(5)


@pytest.mark.parametrize("reply", [
    b"", b"WWAP", frame(STATED), frame(STATED, "manifest", flags=1), frame(STATED, flags=1, version=1),
    frame(STATED, flags=1)[:-1], frame(json.dumps(STATED).encode(), flags=1), frame(MANIFEST, flags=1),
    frame(b"", flags=1, size=MAX_MESSAGE_BYTES + 1)],
    ids=["nothing", "cut", "a request", "another operation", "another version", "a short body", "not canonical",
         "another body", "too large"])
def test_any_other_frame_counts_as_no_reply(certificate, reply):
    with frames_sent_back(certificate, reply, frame(STATED, flags=1)) as locator:
        with pytest.raises(NoReply):
            internet(certificate).send(locator, "submit", SUBMIT)
        assert internet(certificate).send(locator, "submit", SUBMIT) == STATED


def test_an_operation_without_a_frame_is_not_sent(certificate, stream, desk):
    with pytest.raises(Unreachable, match="frame"):
        internet(certificate).send(stream.locator, "another", {})
    assert desk.asked == []


# Frames over a WebSocket

@pytest.fixture
def secure(certificate, desk):
    with HttpServer(desk, tls=certificate.server) as running:
        yield running


def as_websocket(server):
    return server.locator.replace("https://", "wss://")


@needs_websockets
def test_a_websocket_carries_the_same_bodies_on_the_port_of_https(certificate, secure, desk):
    sender = internet(certificate)
    assert sender.send(as_websocket(secure), "submit", SUBMIT) == STATED
    assert sender.send(secure.locator, "submit", SUBMIT) == STATED
    large = {**SUBMIT, "objects": [b64(b"x" * 1_500_000)],
             "record": {**RECORD, "file": raw_digest(b"x" * 1_500_000)}}
    assert sender.send(as_websocket(secure), "submit", large) == STATED
    assert desk.asked[-1] == ("submit", large)
    desk.reply = Refused("NOT_AVAILABLE", "No")
    with pytest.raises(Refused, match="NOT_AVAILABLE"):
        sender.send(as_websocket(secure), "submit", SUBMIT)


def by_websocket(certificate, server, steps, subprotocols=("wwap.v5.3",)):
    """Run `steps(connection)` in a client of the library itself, as another implementation would use it."""
    from websockets.asyncio.client import connect

    async def run():
        async with connect(f"{as_websocket(server)}/_wwap", ssl=certificate.client, subprotocols=subprotocols,
                           proxy=None) as connection:
            await steps(connection)
    asyncio.run(asyncio.wait_for(run(), 10))


@needs_websockets
@pytest.mark.parametrize("name", framing.SUBPROTOCOLS)
def test_another_client_can_use_the_websocket(certificate, secure, name):
    async def steps(connection):
        assert connection.subprotocol == name
        for _ in range(3):
            await connection.send([frame({}, "manifest")[:5], frame({}, "manifest")[5:]])
            assert frames.decode(await connection.recv()) == frames.Frame("manifest", True, MANIFEST)
        await (await connection.ping())
        for wrong in (frame(b"[]"), frame(SUBMIT) + b" "):
            await connection.send(wrong)
            assert frames.decode(await connection.recv()).body["code"] == "MALFORMED"
    by_websocket(certificate, secure, steps, ["other", name])


@needs_websockets
@pytest.mark.parametrize("message, code", [("text", 1003), (b"WWAP", 1000), (frame({}, code=200), 1000)])
def test_what_is_not_a_frame_ends_the_websocket(certificate, secure, desk, message, code):
    from websockets.exceptions import ConnectionClosed

    async def steps(connection):
        await connection.send(message)
        with pytest.raises(ConnectionClosed) as caught:
            while True:
                assert (await connection.recv())[5] == 200
        assert caught.value.rcvd.code == code
    by_websocket(certificate, secure, steps)
    assert desk.asked == []


@needs_websockets
@pytest.mark.parametrize("subprotocols", [None, ["other"]])
def test_a_websocket_without_a_known_name_is_not_opened(certificate, secure, subprotocols):
    from websockets.exceptions import InvalidStatus
    with pytest.raises(InvalidStatus) as caught:
        by_websocket(certificate, secure, None, subprotocols)
    assert caught.value.response.status_code == 400


@needs_websockets
def test_a_websocket_that_is_not_opened_has_sent_nothing(certificate, desk):
    with frames_sent_back(certificate, written(b"", status="404 Not Found")) as locator:
        with pytest.raises(Unreachable, match="frame binding"):
            internet(certificate).send(locator.replace("tls", "wss"), "submit", SUBMIT)
    with frames_sent_back(certificate, b"") as locator:
        with pytest.raises(Unreachable, match="nothing was sent"):
            internet(certificate).send(locator.replace("tls", "wss"), "submit", SUBMIT)

    def without_a_name(request):
        """A WebSocket for something else. It takes every message, so nothing may be sent to it."""
        key = re.search(rb"(?i)sec-websocket-key: (\S+)", request)[1]
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()).decode()
        return written(b"", "Upgrade: websocket", "Connection: Upgrade", f"Sec-WebSocket-Accept: {accept}",
                       status="101 Switching Protocols")
    with frames_sent_back(certificate, without_a_name) as locator:
        with pytest.raises(Unreachable, match="frame binding"):
            internet(certificate).send(locator.replace("tls", "wss"), "submit", SUBMIT)


@needs_websockets
def test_a_mistake_behind_a_websocket_gives_no_reply_at_once(certificate, secure, desk):
    desk.reply = RuntimeError("a bug")
    with pytest.raises(NoReply, match="closed"):
        internet(certificate).send(as_websocket(secure), "submit", SUBMIT, timeout=secure.limits.seconds / 2)


@needs_websockets
def test_a_message_above_the_limit_is_not_collected(certificate, secure, desk):
    from websockets.exceptions import ConnectionClosed

    async def steps(connection):
        with pytest.raises(ConnectionClosed) as caught:
            for _ in range(6):
                await connection.send([b"a" * 1_000_000] * 6)
                await connection.recv()
        assert caught.value.rcvd.code == 1009
    by_websocket(certificate, secure, steps)
    assert desk.asked == []


@needs_websockets
def test_a_large_message_over_a_websocket_gets_more_time(monkeypatch):
    from websockets.frames import Frame, Opcode
    from websockets.protocol import Protocol, Side
    now, message = [0.0], b"x" * 1_000_000
    monkeypatch.setattr(wire, "time", SimpleNamespace(monotonic=lambda: now[0]))

    class Slow(Plug):
        def recv(self, size):
            now[0] += 1
            return super().recv(size)

    def receive(piece):
        raw = Frame(Opcode.BINARY, message).serialize(mask=True)
        plug = Slow(*(raw[at:at + piece] for at in range(0, len(raw), piece)))
        return framing._Messages(Line(plug, 15), Protocol(Side.SERVER), 25_000).receive()

    assert receive(30_000) == message and now[0] > 30  # Seconds, and 15 were allowed for a small message
    with pytest.raises(TimeoutError):
        receive(10_000)


@needs_websockets
def test_only_the_server_gives_more_time(certificate, secure, monkeypatch):
    """The caller has said how long it wants to wait in all."""
    paces, really = [], framing._Messages
    monkeypatch.setattr(framing, "_Messages", lambda *given: paces.append(given[2:]) or really(*given))
    internet(certificate).send(as_websocket(secure), "submit", SUBMIT)
    assert sorted(paces) == [(), (25_000,)]


@needs_websockets
def test_the_library_writes_no_content_into_the_log(certificate, secure, caplog):
    with caplog.at_level(logging.DEBUG):
        internet(certificate).send(as_websocket(secure), "submit", SUBMIT)
    assert not [entry for entry in caplog.records if "websocket" in entry.name]


def test_the_path_of_the_websocket_needs_an_upgrade(server, desk):
    status, _, _ = http(server, b"GET /_wwap HTTP/1.1\r\nHost: a\r\n\r\n")
    assert status == (426 if framing.ServerProtocol else 422)
    assert http(server, post("/_wwap"))[0] == 422 and desk.asked == []


# The published frames, through a server and back

@pytest.mark.parametrize("case", json.loads((VECTORS / "frames.json").read_text())["cases"],
                         ids=lambda case: case["id"])
def test_the_published_frames_get_the_stated_error(certificate, stream, case):
    raw = bytes.fromhex(case["bytes"])
    expect = case["expect"].get("error") or ("MALFORMED" if case["id"] != "manifest-request" else None)
    if case["id"] in ("cut-header", "length-too-long"):
        return  # On a stream the rest could still come.
    with talk(stream, certificate.client) as connection:
        connection.sendall(raw)
        assert next_frame(connection)[1].get("code") == expect
