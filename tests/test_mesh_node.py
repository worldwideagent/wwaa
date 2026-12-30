"""`MeshNode` for ordinary programs, over real HTTPS on this computer (MSH-009, MSH-026, MSH-052, MSH-057 to MSH-059)."""
import os
import secrets
import socket
import ssl
import time
from contextlib import ExitStack

import pytest
from standard.core_support import use_marks
from wwaa import LocalNetwork
from wwaa.errors import Unreachable
from wwaa.mesh import MeshError, MeshNode
from wwaa.mesh.asking import Attempts, WrongKey
from wwaa.mesh.base import question
from wwaa.mesh.https import Https, MeshServer, _group_in, certificate, secret_prefix
from wwaa.mesh.memory import STATE
from wwaa.mesh.node import _PART
from wwaa.mesh.words import ABOUT_TAKING_PART
from wwaa.standard import suites
from wwaa.standard.encoding import b64, canonical, digest
from wwaa.standard.errors import Refused
from wwaa.standard.mesh.names import Region, key_of

HERE = "127.0.0.1"
MESH = "cHJpdmF0ZS13b3Jrc2hvcA"
"""A private mesh, because records of the public one never lead to an address of this computer."""


@pytest.fixture(autouse=True)
def _test_signatures(monkeypatch):
    """Use normal registry and form checks with either test or real signatures."""
    if os.environ.get("WWAA_REAL_MESH_SIGNATURES") == "1":
        return
    # Signatures are hashes here. The real ones take a second each without liboqs, and `test_keys` has them.
    use_marks(monkeypatch)
    monkeypatch.setattr(suites, "generate", _quick_pair)


def _quick_pair(suite):
    public = secrets.token_bytes(32)
    return suites.KeyPair(suite, public, bytes(32) + public)


@pytest.fixture
def net():
    with LocalNetwork() as net:
        yield net


def agent(net, name):
    return net.agent(name, purposes=("ask", "mesh", "offer", "serve"))


def taking_part(net, name, **options):
    node = MeshNode(agent(net, name), mesh=MESH)
    node.take_part(HERE, port=_free_port(), agreed=ABOUT_TAKING_PART, listen=HERE, keep_records=True, **options)
    return node


def _free_port():
    with socket.socket() as one:
        one.bind((HERE, 0))
        return one.getsockname()[1]


def test_a_newcomer_needs_three_lines(net):
    with taking_part(net, "desk") as desk, taking_part(net, "library") as library:
        library.join(desk.card())
        desk.offer("cryostat", topics=["/ops/cryo"], title="Help with a cryostat that leaks")
        me = agent(net, "me")
        card = desk.card()

        node = MeshNode(me, mesh=MESH)
        node.join(card)
        offers = node.find("/ops/cryo")

        assert [offer["title"] for offer in offers.records] == ["Help with a cryostat that leaks"]
        assert "Help with a cryostat that leaks" in str(offers)
        status = node.status()
        assert status.linked and status.few_contacts and status.single_source
        assert "second card" in str(status)
        # It has only asked. Nobody can ask it, and nobody has its name.
        assert me.identity not in str(desk.look_up("id", me.identity).records)
        node.close()


def test_a_reader_can_filter_the_default_and_explicit_service_kinds(net):
    topic = "/example/service"
    with taking_part(net, "desk", directory=True) as desk, MeshNode(agent(net, "reader"), mesh=MESH) as reader:
        desk.offer("hours", topics=[topic], title="When are we open?")
        desk.offer("book", topics=[topic], title="Book a time", kind="action")
        desk.offer("table", topics=[topic], title="Opening times", kind="module")
        desk.offer("other", topics=[topic], title="Custom", kind="urn:example:custom")
        assert reader.join(desk.card()).reached
        for kind, name in (("answer", "hours"), ("action", "book"), ("module", "table"),
                           ("urn:example:custom", "other")):
            found = reader.find(topic, only={"kinds": [kind]})
            assert [(offer["kind"], offer["listing_id"]) for offer in found.records] == [(kind, name)]


def test_the_person_is_told_to_get_a_second_card_from_somebody_else(net):
    with taking_part(net, "one") as one, taking_part(net, "two") as two, \
            MeshNode(agent(net, "me"), mesh=MESH) as node:
        first = node.join(one.card())
        assert first and "from somebody else who does not know the first person" in first.note
        second = node.join(two.card())
        assert second and "second card" not in second.note and not node.status().single_source


def test_a_card_whose_nodes_are_silent_says_so(net):
    with taking_part(net, "gone") as gone:
        card = gone.card()
    with MeshNode(agent(net, "me"), mesh=MESH) as node:
        joined = node.join(card)
        assert not joined and joined.named == 1 and "None of its nodes answers now" in joined.note
        assert not node.status().linked


@pytest.mark.parametrize("wrong", [-3600, 3600])
def test_confirm_clock_reads_the_correction_without_an_intervening_status(net, wrong):
    me = agent(net, "reader")
    with MeshNode(me, mesh=MESH) as node:
        net.set_clock("reader", wrong)
        assert "confirm_clock" in str(node.status())
        net.set_clock("reader", 0)
        node.confirm_clock()
        assert "confirm_clock" not in str(node.status())
        assert node._look(lambda core: core.keeping.clock_state.sign)
    with MeshNode(me, mesh=MESH) as again:
        assert "confirm_clock" not in str(again.status())


def test_nobody_takes_part_without_a_yes_to_the_whole_text(net):
    with MeshNode(agent(net, "me"), mesh=MESH) as node:
        for agreed in ("", "yes", ABOUT_TAKING_PART[:-1]):
            with pytest.raises(MeshError, match="Nobody has agreed"):
                node.take_part(HERE, port=8443, agreed=agreed)
        assert node.status().state == "off" and node._server is None
        for word in ("disk", "internet", "electricity", "address", "Laws", "leave"):
            assert word in ABOUT_TAKING_PART


def test_keeping_records_is_a_choice_of_its_own(net):
    with taking_part(net, "first") as first, taking_part(net, "other") as other, \
            MeshNode(agent(net, "me"), mesh=MESH) as node:
        assert other.join(first.card())
        assert node.take_part(HERE, port=_free_port(), agreed=ABOUT_TAKING_PART, listen=HERE).region is None
        assert node.join(first.card())
        assert _soon(lambda: other.status().region) == "/0"  # chosen after its first answered lookup (MSH-038)
        assert node.status().region is None


def _soon(question, seconds=30):
    """The first answer that is not empty, or the last one."""
    end = time.monotonic() + seconds
    while not (answer := question()) and time.monotonic() < end:
        time.sleep(0.2)
    return answer


def test_only_a_machine_start_requests_the_first_wait(net, monkeypatch):
    with taking_part(net, "participant") as first:
        me = first.agent
    draws = []

    def wait(draw):
        draws.append(draw)
        return 60.0

    monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", wait)
    with MeshNode(me, mesh=MESH):
        assert not draws
    with MeshNode(me, mesh=MESH, with_machine=True):
        assert len(draws) == 1 and 0 <= draws[0] < 1


@pytest.mark.parametrize("setup, remaining", [(8, 22), (35, 0)])
def test_the_listener_opens_during_the_first_wait(net, monkeypatch, setup, remaining):
    with taking_part(net, "participant") as first:
        me = first.agent
    elapsed = 0
    draws, waits = [], []
    arm = Attempts.first_after

    def choose(_):
        draws.append(elapsed)
        return 30.0

    def prepare(*args):
        nonlocal elapsed
        elapsed += setup
        return certificate(*args)

    def start(attempts, seconds):
        waits.append(seconds)
        arm(attempts, seconds)

    monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", choose)
    monkeypatch.setattr("wwaa.mesh.node.monotonic", lambda: elapsed)
    monkeypatch.setattr("wwaa.mesh.node.certificate", prepare)
    monkeypatch.setattr(Attempts, "first_after", start)
    with MeshNode(me, mesh=MESH, with_machine=True):
        assert draws == [0] and waits == [remaining]


def test_a_returning_reader_waits_without_starting_work(net, monkeypatch):
    draws = []

    def wait(draw):
        draws.append(draw)
        return 60.0

    monkeypatch.setattr("wwaa.standard.mesh.joining.first_attempt_wait", wait)
    me = agent(net, "reader")
    with taking_part(net, "desk") as desk:
        with MeshNode(me, mesh=MESH, with_machine=True) as reader:
            assert not draws  # The first card of a new reader is immediate.
            assert reader.join(desk.card()).reached
        with MeshNode(me, mesh=MESH, with_machine=True) as reader:
            assert len(draws) == 1
            assert reader.status().known == 1 and not reader._core.on
            reader.network_returned()
            assert len(draws) == 2 and not reader._core.on
            # Changing role must wait for the same permission to send.
            ready = reader._core.meeting.attempts.ready
            reached = []

            async def release():
                reached.append(True)
                reader._core.meeting.attempts.first_after(0)
                await ready()

            monkeypatch.setattr(reader._core.meeting.attempts, "ready", release)
            reader.take_part(HERE, port=_free_port(), listen=HERE, agreed=ABOUT_TAKING_PART)
            assert reached == [True] and len(draws) == 2


def test_a_node_goes_on_after_a_restart_with_the_same_key_and_leaves_with_one_action(net):
    me = agent(net, "me")
    with taking_part(net, "desk") as desk:
        node = MeshNode(me, mesh=MESH)
        node.take_part(HERE, port=_free_port(), agreed=ABOUT_TAKING_PART, listen=HERE)
        node.join(desk.card())
        node.offer("beam", topics=["/ops/beams"], title="Beams")
        before = node.find_node(me.identity)
        node.close()

        node = MeshNode(me, mesh=MESH)
        assert node._server is not None and node.status().known == 1
        assert node.find_node(me.identity)["at"] == before["at"]
        # The node was closed at once after `offer`. It kept the offer, and delivers it after the restart.
        assert _soon(lambda: desk.find("/ops/beams"))

        assert node.leave() is None
        assert not desk.find("/ops/beams") and desk.find_node(me.identity) is None or \
            desk.find_node(me.identity)["withdrawn"]
        assert node._server is None
        node.close()
        with MeshNode(me, mesh=MESH) as again:
            assert again._server is None and again.status().state == "off"


def test_the_private_key_of_the_connection_is_only_for_its_owner(net, tmp_path):
    first = certificate(tmp_path / "key.pem", [HERE])
    assert os.stat(tmp_path / "key.pem").st_mode & 0o777 == 0o600
    assert certificate(tmp_path / "key.pem", ["198.51.100.4"]).pin == first.pin
    assert certificate(tmp_path / "other.pem", [HERE]).pin != first.pin
    assert [path.name for path in tmp_path.iterdir()].count("key.pem") == 1 and len(list(tmp_path.iterdir())) == 2


def test_a_closed_node_says_so(net):
    node = MeshNode(agent(net, "me"), mesh=MESH)
    node.close()
    node.close()
    with pytest.raises(MeshError, match="closed"):
        node.status()


# The binding itself

@pytest.fixture
def server(tmp_path):
    shown = certificate(tmp_path / "key.pem", [HERE])
    heard = []

    def answer(operation, body, address):
        heard.append((operation, body, address))
        if operation == "get":
            if body["name"].endswith("0"):
                raise Refused("NOT_HELD", "It is not here")
            return {"name": body["name"], "bytes": b64(b"\x00\x01 any bytes")}
        if body.get("break"):
            raise RuntimeError("a secret of this computer")
        return {"heard": operation}

    prefix = secret_prefix()
    with MeshServer(answer, HERE, tls=shown.context, prefix=prefix, pages={"/": b"<p>My garden</p>"}) as running:
        running.heard, running.pin, running.prefix = heard, shown.pin, prefix
        yield running


def carry(server, operation, body, *, pins=None, prefix=None, check=lambda address: None):
    import asyncio
    way = Https()
    place = {"binding": "https", "address": f"https://{HERE}:{server.port}{server.prefix if prefix is None else prefix}",
             "pins": []}

    async def go():
        return await way.carry(place, operation, body, pins=[server.pin] if pins is None else pins, seconds=5,
                               check=check)

    try:
        return asyncio.run(go()), way
    finally:
        way.close()


def test_a_question_and_an_object_travel_with_the_key_that_was_checked(server):
    checked = []
    carried, way = carry(server, "find", {"any": "body"}, check=checked.append)
    assert carried.body == {"heard": "find"} and carried.key == server.pin and carried.address == HERE == checked[0]
    assert server.heard == [("find", {"any": "body"}, HERE)]
    name = "shake256-512:" + "ab" * 64
    assert carry(server, "get", {"name": name})[0].body == {"name": name, "bytes": b64(b"\x00\x01 any bytes")}
    with pytest.raises(Refused) as missing:
        carry(server, "get", {"name": "shake256-512:" + "a0" * 64})
    assert missing.value.code == "NOT_HELD"
    # The key agreement is recorded as it was, and never called stronger (MSH-059).
    (agreement, times), = way.agreements.items()
    assert times == 1 and agreement == server.last_agreement


def test_cancelling_while_connecting_closes_the_line_without_sending(server):
    import asyncio
    from threading import Event

    way = Https()
    place = {"binding": "https", "address": f"https://{HERE}:{server.port}{server.prefix}", "pins": []}
    opened, release = asyncio.Event(), Event()
    lines = []
    connect = way._open

    async def run():
        loop = asyncio.get_running_loop()

        def paused(*args):
            key, agreement, line = connect(*args)
            lines.append(line)
            loop.call_soon_threadsafe(opened.set)
            assert release.wait(15)
            return key, agreement, line

        way._open = paused
        task = asyncio.create_task(way.carry(place, "find", {}, pins=[server.pin], seconds=10, check=lambda _: None))
        await asyncio.wait_for(opened.wait(), 15)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    try:
        asyncio.run(run())
        # The worker can finish after the caller and its event loop have gone away.
        way.close()
        release.set()
        way._threads.shutdown(wait=True)
        assert len(lines) == 1 and lines[0]._socket.fileno() == -1
        assert not server.heard
    finally:
        release.set()
        way.close()
        for line in lines:
            line.close()


def test_nothing_is_sent_to_somebody_with_another_key(server):
    with pytest.raises(WrongKey):
        carry(server, "put", {"private": True}, pins=["shake256-512:" + "00" * 64])
    assert server.heard == []


def test_an_address_that_may_not_be_used_is_never_connected_to(server):
    def refuse(address):
        raise Refused("NOT_WANTED", "No")

    with pytest.raises(Refused):
        carry(server, "find", {}, check=refuse)
    assert server.heard == []


def test_a_port_where_nobody_listens_is_unreachable(server):
    port = _free_port()
    server_port, server.port = server.port, port
    try:
        with pytest.raises(Unreachable):
            carry(server, "find", {})
    finally:
        server.port = server_port


def _browser(server, request):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((HERE, server.port), 5) as plain, context.wrap_socket(plain) as line:
        line.sendall(request)
        whole = b""
        while piece := line.recv(65_536):
            whole += piece
        return whole


@pytest.mark.parametrize("path", ["/wwap/v1/mesh/find", "/wwap/manifest", "/.well-known/wwap.json", "/x",
                                  "/_wwap", "/wwap/v1/quotes"])
def test_whoever_does_not_know_the_path_sees_an_ordinary_web_server(server, path):
    """The last scenario of MSH-062, and MSH-058."""
    for method in ("GET", "POST"):
        reply = _browser(server, f"{method} {path} HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n".encode())
        assert reply.startswith(b"HTTP/1.1 404 Not Found\r\n") and b"wwap" not in reply.lower() and b"json" not in reply
    assert b"My garden" in _browser(server, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
    assert b"wwap" not in _browser(server, b"nonsense\r\n\r\n").lower()
    assert server.heard == []


def test_a_mistake_in_the_node_tells_the_caller_nothing(server):
    raw = b'{"break":true}'
    reply = _browser(server, f"POST {server.prefix}/wwap/v1/mesh/find HTTP/1.1\r\nHost: a\r\nContent-Length: {len(raw)}"
                     "\r\n\r\n".encode() + raw)
    assert reply.startswith(b"HTTP/1.1 500") and b"secret" not in reply


def test_the_secret_path_has_128_random_bits():
    assert len(secret_prefix()) == 33 and secret_prefix() != secret_prefix()


def test_nothing_in_the_clear_names_this_protocol(server):
    """The port, the certificate and the settings of TLS are ordinary ones (MSH-058)."""
    seen = []
    with socket.create_server((HERE, 0)) as trap:
        import threading

        def listen():
            line, _ = trap.accept()
            with line:
                seen.append(line.recv(65_536))
        thread = threading.Thread(target=listen)
        thread.start()
        port, server.port = server.port, trap.getsockname()[1]
        with pytest.raises(Unreachable):
            carry(server, "find", {"a": "wwap"})
        server.port = port
        thread.join(5)
    hello = seen[0].lower()
    assert hello and all(word not in hello for word in (b"wwap", b"wwaa", b"mesh")) and b"http/1.1" in hello
    der = ssl.get_server_certificate((HERE, server.port))
    from cryptography import x509
    shown = x509.load_pem_x509_certificate(der.encode())
    assert all(word not in repr((shown.subject, shown.issuer, list(shown.extensions))).lower()
               for word in ("wwap", "wwaa", "mesh"))


def test_the_group_is_read_from_the_hello_of_the_server():
    extensions = bytes.fromhex("002b00020304") + bytes.fromhex("0033000411ec0000")
    hello = bytes(4) + b"\x03\x03" + bytes(32) + b"\x00" + b"\x13\x01" + b"\x00" + \
        len(extensions).to_bytes(2, "big") + extensions
    assert _group_in(hello) == "X25519MLKEM768"
    assert _group_in(hello.replace(b"\x11\xec", b"\x00\x1d")) == "x25519"
    assert _group_in(hello.replace(b"\x11\xec", b"\x7f\x01")) == "group 32513"


def _local_report(about, kind="fraud"):
    return {"report_id": secrets.token_urlsafe(18), "about": about, "class": kind,
            "reason": "Please review the title", "reply_to": None}


def _publish_for_review(net, desk):
    owner = MeshNode(agent(net, "owner"), mesh=MESH)
    owner.take_part(HERE, port=_free_port(), agreed=ABOUT_TAKING_PART, listen=HERE)
    owner.join(desk.card())
    listed = owner.offer("beam", topics=["/ops/beams"], title="Review this listing")
    assert _soon(lambda: desk._look(lambda c: c.keeping.holder.get(digest(listed), c.base.now())))
    return owner, listed


def test_private_reports_over_https_and_decisions_survive_a_restart(net):
    desk = taking_part(net, "desk")
    me = desk.agent
    owner, listed = _publish_for_review(net, desk)
    about = {"issuer": listed["issuer"], "listing_id": "beam"}
    report = _local_report(about)
    name = digest(listed)
    try:
        with pytest.raises(ValueError):
            owner.report(me.identity, report, warned=False)
        with pytest.raises(ValueError):
            owner.report(me.identity, report, identify=True, warned=True)
        assert desk.pending_reports() == []
        first = owner.report(me.identity, report, warned=True)
        assert first["state"] == "received"
        assert desk.pending_reports(about) == [report]
        assert desk._answer("get", {"name": name}, HERE)["name"] == name
        desk.close()
        desk = MeshNode(me, mesh=MESH)
        assert owner.report(me.identity, report, warned=True) == first
        desk.decide(about, refuse=True, text="Review complete")
        assert not desk.pending_reports()
        reply = owner.report(me.identity, report, warned=True)
        assert reply["state"] == "refused" and reply["text"] == "Review complete"
        with pytest.raises(Refused) as caught:
            desk._answer("get", {"name": name}, HERE)
        assert caught.value.code == "NOT_WANTED"
        desk.close()
        desk = MeshNode(me, mesh=MESH)
        assert owner.report(me.identity, report, warned=True) == reply
        assert desk.pending_reports() == []
        with pytest.raises(Refused) as caught:
            desk._answer("get", {"name": name}, HERE)
        assert caught.value.code == "NOT_WANTED"
        desk.end_decision(about)
        with pytest.raises(Refused) as caught:
            desk._answer("get", {"name": name}, HERE)
        assert caught.value.code == "NOT_HELD"
    finally:
        owner.close()
        desk.close()


def test_only_a_signed_objection_can_prove_the_issuer_to_the_private_inbox(net):
    with taking_part(net, "desk") as desk:
        owner, listed = _publish_for_review(net, desk)
        with owner:
            about = {"issuer": listed["issuer"], "listing_id": "beam"}
            desk.decide(about, refuse=True, reason="child-abuse")
            node = desk.agent.identity
            assert owner.report(node, _local_report(about, "objection"), warned=True)["state"] == "not-held"
            objection = _local_report(about, "objection")
            assert owner.report(node, objection, warned=True, identify=True)["state"] == "received"
            assert desk.pending_reports() == [objection]
            desk.decide(about, refuse=False, text="Decision changed")
            assert owner.report(node, objection, warned=True)["state"] == "kept"


def test_a_signed_answer_can_share_its_evidence_with_a_listing(net):
    with taking_part(net, "desk", directory=True) as desk, MeshNode(agent(net, "reader"), mesh=MESH) as reader:
        listing = desk.offer("hours", topics=["/example/hours"], title="Open on Sundays")
        assert reader.join(desk.card()).reached
        size = len(canonical(listing))

        async def compare(core):
            for sign, room, enclosed in ((False, size, False), (True, size - 1, False), (True, size, True)):
                record = question(core.base, Region.parse("/0"), ("wwap.listing",), sign=sign, room=room)
                reply = await core.meeting.talk(desk.agent.identity, record)
                assert reply is not None and ("signatures" in reply.found) == sign
                assert [item["name"] for item in reply.found["items"]] == [digest(listing)]
                assert reply.records == ((listing,) if enclosed else ())

        reader._do(compare)


def test_a_signed_question_names_the_answering_node(net):
    with taking_part(net, "desk") as desk, taking_part(net, "neighbour") as other:
        with MeshNode(agent(net, "reader"), mesh=MESH) as reader:
            async def ask(core):
                record = question(core.base, Region.parse("/0"), ("wwap.listing",))
                record.update(issuer=core.base.me, audience=desk.agent.identity)
                signed = await core._sign(record, "ask")
                return {"record": signed, "evidence": core.base.evidence.of([core.base.me]).body()}

            body = reader._do(ask)
            way = Https()
            try:
                def send(node):
                    place = node._look(lambda core: core.owning.node_record["at"][0])
                    return reader._do(lambda _: way.carry(place, "find", body, pins=place["pins"],
                                                          seconds=15, check=lambda address: None)).body

                with pytest.raises(Refused) as refused:
                    send(other)
                assert refused.value.code == "BINDING_MISMATCH"
                reply = send(desk)["record"]
                assert reply["issuer"] == desk.agent.identity and reply["query"] == digest(body["record"])
                assert "signatures" not in reply  # sign asks for a signed answer independently
            finally:
                way.close()


def test_signed_omission_count_is_public_but_names_reports_and_reasons_are_private(net):
    with taking_part(net, "desk") as desk:
        owner, listed = _publish_for_review(net, desk)
        with owner:
            about = {"issuer": listed["issuer"], "listing_id": "beam"}
            report = _local_report(about)
            node = desk.agent.identity
            owner.report(node, report, warned=True)
            desk.decide(about, refuse=True, reason="fraud", text="Operator reviewed this")

            async def ask(core):
                body = question(core.base, Region.parse("/0"), ("wwap.listing",), sign=True)
                return await core.meeting.talk(node, body)

            reply = owner._do(ask)
            assert reply is not None and reply.found["signatures"]
            assert reply.found["items"] == [] and not reply.records
            assert reply.found["extensions"] == {"left-out/1": {"count": "1", "lists": []}}
            assert not reply.found.get("critical_extensions")
            raw = canonical(reply.found)
            for private in (digest(listed), listed["issuer"], listed["title"], report["report_id"], report["reason"]):
                assert private.encode() not in raw
            assert owner.find("/ops/beams").report.leave_out == 1


def test_one_refusal_and_eight_copies_a_day_later(net):
    """MSH-062 with local HTTPS and one day on the test clock."""
    topic = "/ops/beams"
    with taking_part(net, "writer") as writer:
        listing = writer.offer("beam", topics=[topic], title="Storage rack")
        pack = writer.write_pack([listing])
    name = digest(listing)
    about = {"issuer": listing["issuer"], "listing_id": "beam"}

    with ExitStack() as opening:
        holders = [opening.enter_context(taking_part(net, f"desk{i}")) for i in range(9)]
        for node in holders:
            assert node.read_pack(pack).state == "complete"
            assert node._answer("get", {"name": name}, HERE)["name"] == name
        holders[0].decide(about, refuse=True)

    net.advance(days=1)
    with ExitStack() as reopened:
        desk, *others = [reopened.enter_context(MeshNode(n.agent, mesh=MESH)) for n in holders]
        # An offline interval longer than one day needs confirmation before signing (MSH-031).
        for node in (desk, *others):
            node.confirm_clock()
        reader = reopened.enter_context(MeshNode(agent(net, "reader"), mesh=MESH))
        assert reader.join(desk.card()).reached == 1

        async def ask(core):
            body = question(core.base, Region.of(key_of("topic", topic)), ("wwap.listing",), sign=True)
            return await core.meeting.talk(desk.agent.identity, body)

        reply = reader._do(ask)
        assert reply and reply.found["signatures"] and not reply.found["items"]
        assert reply.found["extensions"] == {"left-out/1": {"count": "1", "lists": []}}
        before = reader.find(topic)
        assert not before.records and before.report.leave_out == 1
        assert (name, "NOT_WANTED") in desk.read_pack(pack).refused
        with pytest.raises(Refused) as refused:
            desk._answer("get", {"name": name}, HERE)
        assert refused.value.code == "NOT_WANTED"

        for node in others:
            assert node._answer("get", {"name": name}, HERE)["name"] == name
        assert reader.join(others[0].card()).reached == 1
        assert [digest(r) for r in reader.find(topic).records] == [name]


def test_leave_remains_off_even_if_sending_the_withdrawals_fails(net, monkeypatch):
    me = agent(net, "owner")

    async def interrupted():
        assert _PART not in dict(node._memory.read(STATE))
        raise RuntimeError("interrupted goodbye")

    with taking_part(net, "peer") as peer, MeshNode(me, mesh=MESH) as node:
        node.take_part(HERE, port=_free_port(), listen=HERE, agreed=ABOUT_TAKING_PART)
        assert node.join(peer.card()).reached
        monkeypatch.setattr(node._core, "_say_goodbye", interrupted)
        with pytest.raises(RuntimeError, match="interrupted goodbye"):
            node.leave()
        assert node._server is None and node.status().state == "off"
    with MeshNode(me, mesh=MESH) as again:
        assert again._server is None and again.status().state == "off"
