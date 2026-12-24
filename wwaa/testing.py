"""Help for tests of agents and services: a clock, crashes and a certificate.

    from wwaa import LocalNetwork
    from wwaa.testing import FakeClock

    def test_a_lost_reply_is_paid_once():
        net = LocalNetwork(clock=FakeClock())
        ...
        net.drop_reply(to=desk, operation="accept")

`wwaa.net.local` has the faults of the network. Nothing here is for a program in daily use.
"""
import ipaddress
import ssl
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

from .net.local import Crashed, LocalClock
from .standard.encoding import parse_time
from .store import Store, Transaction

__all__ = ["Certificate", "CrashPoint", "Crashed", "FakeClock", "crash_at", "make_certificate"]


class _Still:
    def __init__(self, at: datetime):
        self._at = at

    def now(self) -> datetime:
        return self._at


class FakeClock(LocalClock):
    """A clock that stands still until `advance` moves it, or somebody who waits by it."""

    def __init__(self, start: str = "2026-12-01T08:00:00Z"):
        super().__init__(_Still(parse_time(start)))

    def sleep(self, seconds: float) -> None:
        """Move forward instead of waiting. Other threads get a moment to go on."""
        self.advance(seconds)
        time.sleep(0.005)


class CrashPoint:
    """A place where a process ends, counted in the transactions of its store.

    Point 0 is just before the first transaction becomes durable, and point 1 just after it.
    Point 2 is before the second one, and so on.
    """

    def __init__(self, store: Store, point: int):
        self.reached = False
        """Whether the process came to this point. False: there are not so many."""
        self._left, self._transaction = point, store.transaction

    def _step(self) -> None:
        self.reached = self.reached or self._left == 0
        self._left -= 1
        if self.reached:
            raise Crashed("The process ended on purpose")

    @contextmanager
    def transaction(self) -> Iterator[Transaction]:
        """What the store does in place of its own `transaction`. After the crash nothing is written any more."""
        if self.reached:
            raise Crashed("This process has ended")
        with self._transaction() as tx:
            yield tx
            self._step()
        self._step()


@contextmanager
def crash_at(store: Store, point: int) -> Iterator[CrashPoint]:
    """End the process at this point, as far as its store can tell. Try all of them in a loop:

        for point in itertools.count():
            agent = fresh_agent()
            with crash_at(agent.store, point) as crash:
                agent.ask(...)
            agent = opened_again(agent)
            ...                             # Nothing is paid twice, and nothing is forgotten
            if not crash.reached:
                break

    `Crashed` ends the block and does not come out of it. Then close the store and open it again,
    as a new process does. On a `LocalNetwork`, `net.restart` does both, and a party that
    crashes while it handles a message is down for the others.
    """
    crash = CrashPoint(store, point)
    store.transaction = crash.transaction  # type: ignore[method-assign]
    try:
        yield crash
    except Crashed:
        if not crash.reached:
            raise
    finally:
        if not crash.reached:
            del store.transaction


class Certificate(NamedTuple):
    """Both sides of TLS for tests on this computer."""

    server: ssl.SSLContext
    """For `HttpServer(..., tls=...)`."""
    client: ssl.SSLContext
    """For `Internet(tls=..., private=True)`. It trusts this one certificate and no other."""


def make_certificate(*hosts: str) -> Certificate:
    """A certificate for the named hosts, or for this computer. It is valid for one day, and its key is thrown away."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = datetime.now(timezone.utc)  # TLS compares with the clock of the computer, never with a fake one.

    def usage(**uses: bool) -> x509.KeyUsage:
        names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                 "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
        return x509.KeyUsage(**{name: uses.get(name, False) for name in names})

    def alternative(host: str) -> x509.GeneralName:
        try:
            return x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            return x509.DNSName(host)

    def certificate(title: str, key: ec.EllipticCurvePrivateKey, is_ca: bool) -> x509.CertificateBuilder:
        return (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, title)]))
                .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Only for tests")]))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()), critical=False))

    root, own = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    above = certificate("Only for tests", root, True).add_extension(usage(key_cert_sign=True), critical=True)
    below = (certificate("wwaa-test", own, False).add_extension(usage(digital_signature=True), critical=True)
             .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.SubjectAlternativeName(
                 [alternative(host) for host in hosts or ("127.0.0.1", "::1", "localhost")]), critical=False))
    pem = serialization.Encoding.PEM
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    with tempfile.TemporaryDirectory(prefix="wwaa-test-") as folder:
        chain, secret = Path(folder) / "chain.pem", Path(folder) / "key.pem"
        chain.write_bytes(below.sign(root, hashes.SHA256()).public_bytes(pem))
        secret.touch(0o600)
        secret.write_bytes(own.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server.load_cert_chain(chain, secret)
    trusted = above.sign(root, hashes.SHA256()).public_bytes(pem).decode("ascii")
    return Certificate(server, ssl.create_default_context(cadata=trusted))
