"""Real Core exchanges over HTTPS with a separately built peer.

See wwaa/README.md. The control pipe carries the test address and the
digests to compare. Both peers check the actual messages independently.
"""
import base64
import json
import multiprocessing
import os
import secrets
import ssl
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import pytest
from wwaa import Agent, Money
from wwaa.errors import NoReply, OutcomeUnknown
from wwaa.net import Internet
from wwaa.net.http_server import HttpServer
from wwaa.standard.encoding import digest, raw_digest, unb64
from wwaa.standard.errors import Refused
from wwaa.testing import make_certificate

PEER = os.environ.get("WWAA_CORE_PEER")
pytestmark = pytest.mark.skipif(not PEER, reason="Set WWAA_CORE_PEER to the Go Core test binary")
PRICE = Money("0.40", "test:credit")
FREE = Money("0.00", "test:credit")
prices = pytest.mark.parametrize("price", [PRICE, FREE], ids=["test-credit", "none"])


def peer(role, price):
    return subprocess.Popen([PEER, "-test.run=^TestCoreHTTPS$", "-test.timeout=180s"],
                            env={**os.environ, "WWAA_CORE_ROLE": role, "WWAA_CORE_RAIL": "test-credit" if price else "none"}, text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def report(process, address=None):
    stdout, _ = process.communicate(json.dumps(address) if address else None, timeout=190)
    assert process.returncode == 0, stdout
    return json.loads(stdout.splitlines()[0])


def receipt_digest(receipt):
    return digest(receipt) if receipt is not None else ""


def papers(lookup):
    records = {item["type"]: item for item in lookup["with"]}
    return {"quote": digest(records["wwap.quote"]), "acceptance": digest(records["wwap.acceptance"]),
            "answer": digest(lookup["answer"]), "receipt": receipt_digest(lookup["receipt"]),
            "content": raw_digest(unb64(lookup["content"]))}


@contextmanager
def provide(seller, effects, price, *, drop=None, host="127.0.0.1"):
    lookups = []

    class Endpoint:
        def handle(self, operation, body):
            result = seller.handle(operation, body)
            if operation == drop and result["operation"]["state"] == {"accept": "ready", "close": "refused"}[drop]:
                os._exit(73)  # Child only. No reply, no cleanup or final database flush.
            if operation == "lookup":
                lookups.append(result)
            return result

    cert = make_certificate(host)
    # Give the isolated two-host trial a distinct endpoint after restart.
    port = 0 if host == "127.0.0.1" else (8443 if drop else 8444)
    with HttpServer(Endpoint(), host=host, port=port, tls=cert.server) as server:
        seller.endpoints["https"] = [server.locator]

        @seller.service("echo", price=price or None)
        def echo(text: str) -> str:
            with effects.open("a", encoding="utf-8") as log:
                print(text, file=log)
            return text

        root, = cert.client.get_ca_certs(binary_form=True)
        yield {"url": server.locator, "identity": seller.identity,
               "ca": base64.b64encode(root).decode("ascii")}, lookups


def until_commit(folder, password, effects, price, pipe, host, drop):
    with Agent.create(folder, "seller", passphrase=password) as seller:
        with provide(seller, effects, price, drop=drop, host=host) as (address, _):
            pipe.send(address)
            threading.Event().wait(120)


def start_purchase(out, folder, password, effects, price, host="127.0.0.1", *, drop="accept"):
    ctx = multiprocessing.get_context("spawn")
    reader, writer = ctx.Pipe(duplex=False)
    worker = ctx.Process(target=until_commit, args=(folder, password, effects, price, writer, host, drop))
    with reader, writer:
        worker.start()
        try:
            assert reader.poll(90), "provider did not start"
            initial = reader.recv()
            print(json.dumps(initial), file=out, flush=True)
            worker.join(90)
            assert worker.exitcode == 73, "the provider must stop after the decision"
            return initial
        finally:
            if worker.is_alive():
                worker.terminate()
            worker.join()


@prices
@pytest.mark.parametrize("restart", [False, True], ids=["reply", "lost-reply"])
def test_python_provider(tmp_path, price, restart):
    folder, password, effects = tmp_path / "provider", secrets.token_urlsafe(), tmp_path / "effects"
    with peer("recover" if restart else "caller", price) as caller:
        if restart:
            initial = start_purchase(caller.stdin, folder, password, effects, price)
            agent = Agent.open(folder, passphrase=password)
        else:
            agent = Agent.create(folder, "seller", passphrase=password, quick=True)
        with agent as seller:
            with provide(seller, effects, price) as (address, lookups):
                if restart:
                    assert initial["identity"] == address["identity"]
                    assert initial["ca"] != address["ca"]
                bought = report(caller, address)
            check_sale(seller, effects, lookups, bought, price)


def check_sale(seller, effects, lookups, bought, price):
    reply, = lookups
    assert papers(reply) == bought
    assert effects.read_text(encoding="utf-8").splitlines() == [unb64(reply["content"]).decode()]
    sale, = seller.desk.sales()
    assert sale.state == "ready" and sale.charged == price
    assert sale.returned.amount == sale.still_chargeable.amount == 0
    assert (sale.receipt is None) == (price == FREE)
    assert receipt_digest(sale.receipt) == bought["receipt"]


def refusal(reply):
    operation = reply["operation"]
    assert operation["state"] == "refused" and operation["code"] == "CLOSED_BY_CALLER"
    assert reply["answer"] is reply["receipt"] is reply["content"] is None and not reply["with"]
    return {"acceptance": operation["acceptance_digest"], "refusal": digest(operation),
            "quote": "", "answer": "", "content": "", "receipt": ""}


def check_closed(seller, effects, lookups, closed):
    reply, = lookups
    assert refusal(reply) == closed
    assert not effects.exists()
    sale, = seller.desk.sales()
    assert sale.state == "refused" and sale.receipt is None
    # The provider never accepted this operation, so it has no price or currency.
    assert sale.price is sale.charged is sale.returned is sale.still_chargeable is None


@prices
def test_python_provider_closed_first(tmp_path, price):
    folder, password, effects = tmp_path / "provider", secrets.token_urlsafe(), tmp_path / "effects"
    with peer("close-caller", price) as caller:
        initial = start_purchase(caller.stdin, folder, password, effects, price, drop="close")
        with Agent.open(folder, passphrase=password) as seller:
            with provide(seller, effects, price) as (address, lookups):
                assert initial["identity"] == address["identity"] and initial["ca"] != address["ca"]
                closed = report(caller, address)
            check_closed(seller, effects, lookups, closed)


class Trace(Internet):
    """Keep the actual messages so we can repeat them without changing a byte."""

    def __init__(self, address, tls):
        super().__init__(tls=tls, private=True)
        self.address, self.calls, self.lost = address, [], []

    def send(self, locator, operation, body, **options):
        assert locator == self.address
        self.calls.append((operation, body))
        try:
            reply = super().send(locator, operation, body, **options)
        except NoReply:
            self.lost.append(operation)
            raise
        if operation == "lookup":
            self.recovered = reply
        if operation == "quote":
            self.quote = reply["record"]
        return reply


def connection(server, transport=Trace):
    line = server.stdout.readline()
    assert line.startswith("{"), line
    address = json.loads(line)
    url = address["url"]
    origin = urlsplit(url)
    assert origin.scheme == "https" and origin.hostname == "127.0.0.1" and origin.port
    trusted = base64.b64decode(address["ca"], validate=True)
    trace = transport(url, ssl.create_default_context(cadata=trusted))
    trace.identity = address["identity"]
    return trace


@prices
def test_python_caller(tmp_path, price):
    with peer("provider", price) as server:
        trace = connection(server)
        url = trace.address
        password = secrets.token_urlsafe()
        folder = tmp_path / "caller"
        question = "café / 東京 " + secrets.token_urlsafe(16)
        with Agent.create(folder, "buyer", passphrase=password, transport=trace, limit=price, quick=True) as buyer:
            assert buyer.add_provider(url) == trace.identity
            result = buyer.ask(url, "echo", question)
            assert trace.lost == ["accept"]
            assert result.text == question and result.paid == price and result.operation.settled
            assert result.operation.held.amount == 0
            assert [op for op, _ in trace.calls if op != "manifest"] == ["quote", "accept", "lookup"]
            bought = papers(trace.recovered)
            assert bought["acceptance"] == result.operation.acceptance_digest
            assert (result.receipt is None) == (price == FREE)
            assert bought["receipt"] == receipt_digest(result.receipt)
            assert trace.quote["rail"] == ("test-credit" if price else "none")
            accept, = [body for op, body in trace.calls if op == "accept"]
            look, = [body for op, body in trace.calls if op == "lookup"]
            assert bought["quote"] == digest(trace.quote)
            assert bought["acceptance"] == digest(accept["record"])
            for record in trace.recovered["with"]:
                buyer.store.evidence.verify(record, record["type"])
            with pytest.raises(Refused) as replay:
                trace.send(url, "lookup", look)
            assert replay.value.code == "NOT_CURRENT" and replay.value.members["provider_time"]
            again = trace.send(url, "accept", accept)
            assert again["answer"] is again["content"] is None
            buyer.store.evidence.verify(again["operation"], "wwap.operation")
            assert digest(again["operation"]) == digest(trace.recovered["operation"])
        sold = report(server)
    assert bought == sold
    # Reopen the caller with its provider gone. The same question costs nothing more.
    with Agent.open(folder, passphrase=password, transport=trace, quick=True) as buyer:
        count = len(trace.calls)
        again = buyer.ask(url, "echo", question)
        assert again.continued and again.text == question and again.paid == price
        assert again.operation.acceptance_digest == bought["acceptance"]
        assert len(buyer.history()) == 1 and len(trace.calls) == count


class Delayed(Trace):
    """Keep the first acceptance in transit until the buyer has closed it."""

    def send(self, locator, operation, body, **options):
        if operation == "accept":
            assert locator == self.address and not hasattr(self, "delayed")
            self.delayed = body
            raise NoReply()
        try:
            reply = super().send(locator, operation, body, **options)
        except Refused as error:
            if operation == "lookup" and error.code == "OPERATION_NOT_FOUND":
                self.missing = True
            raise
        if operation == "close":
            self.closed = reply
        return reply

    def deliver(self):
        return super().send(self.address, "accept", self.delayed)


@prices
def test_python_caller_closed_first(tmp_path, price):
    folder, password = tmp_path / "caller", secrets.token_urlsafe()
    with peer("close-provider", price) as server:
        trace = connection(server, Delayed)
        with Agent.create(folder, "buyer", passphrase=password, transport=trace, limit=price, quick=True) as buyer:
            assert buyer.add_provider(trace.address) == trace.identity
            # One attempt, then a lookup. The miss leaves the hold intact (WIR-039).
            for _ in range(2):
                with pytest.raises(OutcomeUnknown) as pending:
                    buyer.ask(trace.address, "echo", "in transit", wait=0)
            op = pending.value.operation
            assert trace.missing and op.held == price and not op.settled
            assert op.acceptance_digest == digest(trace.delayed["record"])
            still = buyer.close_operation(op)
            assert trace.lost == ["close"] and not still.settled and still.held == price
        with Agent.open(folder, passphrase=password, transport=trace, quick=True) as buyer:
            closed = buyer.close_operation(op.operation_key)
            assert closed.state == "refused" and closed.settled and closed.held.amount == 0
            assert not buyer.open_operations() and not buyer.store.outbox.waiting()
            first, again = [body for action, body in trace.calls if action == "close"]
            assert first == again
            late = trace.deliver()
            buyer.store.evidence.verify(late["operation"], "wwap.operation")
            assert refusal(late) == refusal(trace.closed)
            assert len(buyer.history()) == 1
        assert report(server) == refusal(late)


def serve_segment(price, *, close=False):
    """Exchange only addresses and the final digest comparison over the two consoles."""
    if not __debug__:
        raise RuntimeError("The test requires Python assertions")
    host = "192.0.2.1"
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        folder, password, effects = path / "provider", secrets.token_urlsafe(), path / "effects"
        initial = start_purchase(sys.stdout, folder, password, effects, price, host, drop="close" if close else "accept")
        with Agent.open(folder, passphrase=password) as seller:
            with provide(seller, effects, price, host=host) as (address, lookups):
                assert initial["identity"] == address["identity"]
                assert initial["ca"] != address["ca"]
                assert initial["url"] != address["url"]
                print(json.dumps(address), flush=True)
                bought = json.loads(input())
            if close:
                check_closed(seller, effects, lookups, bought)
                print("PASS signed refusal after restart", flush=True)
            else:
                check_sale(seller, effects, lookups, bought, price)
                print("PASS one signed purchase after restart", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] != ["--segment-provider"] or set(sys.argv[2:]) - {"--free", "--close"}:
        raise SystemExit("Use --segment-provider [--free] [--close] on the isolated test segment")
    serve_segment(FREE if "--free" in sys.argv else PRICE, close="--close" in sys.argv)
