"""How a question reaches another node: carriers, and the places for attempts (MSH-026, MSH-028).

A `Carrier` opens one connection, sends one message and returns the reply together with what the
connection proved: the address to which it went and the key that TLS showed. `Https` in
`wwaa.mesh.https` is the usual one. `Through` uses any `Transport` of this package.
"""
import asyncio
import ipaddress
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import shake_256
from typing import Any, NamedTuple, Protocol

from ..errors import NoReply, Unreachable
from ..standard.encoding import canonical
from ..standard.errors import Refused
from ..standard.mesh import rules
from ..standard.mesh.addresses import host_port, same_host
from ..standard.mesh.joining import HostAttempt, HostAttempts

__all__ = ["Attempt", "Attempts", "Carried", "Carrier", "NotNow", "Purse", "Through", "WrongKey", "next_attempt",
           "purse"]

NO_EVIDENCE: Mapping[str, Any] = {"identity_records": [], "delegations": [], "revocations": []}


class Carried(NamedTuple):
    """The reply to one message, and what its connection showed."""
    body: dict[str, Any]
    address: str
    """The IP address to which the connection went."""
    key: str | None
    """The raw-bytes digest of the public key that TLS showed, or None when the carrier cannot tell."""
    size: int
    """The bytes of the request and of the reply together."""


class WrongKey(Unreachable):
    """Somebody else answers at this address. Nothing was sent (MSH-009)."""


class NotNow(Exception):
    """This node may not open that connection now (MSH-028). It was not tried, so it is no failure."""


class Carrier(Protocol):
    """Sends one message to one address."""

    bindings: frozenset[str]
    """The bindings that it understands."""

    async def carry(self, place: Mapping[str, Any], operation: str, body: Mapping[str, Any], *,
                    pins: Sequence[str], seconds: float, check: Callable[[str], None]) -> Carried:
        """Send `body` to the locator `place`, and return the reply.

        `check` is called with the IP address after a name was resolved and before the
        connection is opened. What it raises ends the attempt. With `pins`, nothing is sent
        unless TLS shows one of these keys (`WrongKey`). `seconds` is the time without a byte
        from the other side after which the attempt ends.

        Raises `Unreachable`, `NoReply`, or `Refused` with the code of the other node.
        """
        ...


class Purse:
    """The bytes that one background action may move, in both directions and with all its questions (MSH-036).

    A task that needs more waits in `allow` for its next turn, and goes on there.
    """

    ONE_QUESTION = 8_192
    """What a question with its answer takes, about. So many questions at once stay below the limit."""

    def __init__(self) -> None:
        self.moved = 0
        self._most = 0
        self._open = 0
        self._free = asyncio.Event()
        self._idle = asyncio.Event()

    def fill(self, most: int) -> None:
        """The task has its turn and may move so many bytes."""
        self.moved, self._most = 0, most
        self._idle.clear()
        self._free.set()

    @property
    def left(self) -> int:
        """How many bytes a next message may have."""
        return self._most - self.moved - self._open * self.ONE_QUESTION

    async def allow(self) -> None:
        """Wait until one more question is allowed. An action always has at least one."""
        while self.left < self.ONE_QUESTION and (self.moved or self._open):
            self._free.clear()
            if not self._open:
                self._idle.set()
            await self._free.wait()
        self._open += 1

    def spend(self, size: int) -> None:
        self.moved += size

    def close(self) -> None:
        """A question that `allow` let through has ended."""
        self._open -= 1
        if self.left >= self.ONE_QUESTION:
            self._free.set()
        elif not self._open and not self._free.is_set():
            self._idle.set()

    async def used_up(self) -> None:
        """Wait until the task cannot go on in this turn."""
        await self._idle.wait()


purse: ContextVar[Purse | None] = ContextVar("purse", default=None)
"""That of the background action to which a question belongs. None for what a person asks for."""


# The places for attempts, MSH-028

@dataclass(eq=False)
class Attempt:
    """One attempt that waits for a place, or has one. It ends when the other side has answered, or with an error."""
    node: str
    place: Mapping[str, Any]
    proven: bool
    """The node has proven itself to this one before."""
    since: datetime
    turn: "asyncio.Future[None]" = field(repr=False)


def next_attempt(waiting: Sequence[Attempt], running: Sequence[Attempt], at: datetime) -> Attempt | None:
    """Which attempt gets a place now, or None when the next one has to wait (MSH-028, "attempts at once").

    THE place for this decision. The text gives eight places to whoever comes first. So eight
    addresses that stay silent hold up everybody for ten seconds (point R3 of the measurements).
    """
    return waiting[0] if waiting and len(running) < rules.ATTEMPTS_AT_ONCE else None


class Attempts:
    """Opens connections within the limits of MSH-028, and in the order of `next_attempt`."""

    def __init__(self, carrier: Carrier, now: Callable[[], datetime], mesh: str):
        self.carrier, self._now = carrier, now
        self.hosts = HostAttempts(mesh)
        self.waiting: list[Attempt] = []
        self.running: list[Attempt] = []
        self._first: asyncio.Future[None] | None = None
        self._timer: asyncio.TimerHandle | None = None

    def first_after(self, seconds: float) -> None:
        """One wait for every caller after a machine start or network return (MSH-028)."""
        if self._timer is not None:
            self._timer.cancel()
        loop = asyncio.get_running_loop()
        if self._first is None or self._first.done():
            self._first = loop.create_future()
        self._timer = loop.call_later(seconds, self._first.set_result, None)

    async def ready(self) -> None:
        # A search can be cancelled without shortening the wait for the others.
        while self._first is not None and not self._first.done():
            await asyncio.shield(self._first)

    def stop(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._first is not None:
            self._first.cancel()
            self._first = None

    def _start(self) -> None:
        while (attempt := next_attempt(self.waiting, self.running, self._now())) is not None:
            self.waiting.remove(attempt)
            self.running.append(attempt)
            attempt.turn.set_result(None)

    async def _place(self, attempt: Attempt) -> None:
        self.waiting.append(attempt)
        self._start()
        try:
            await attempt.turn
        except asyncio.CancelledError:
            self._leave(attempt)
            raise

    def _leave(self, attempt: Attempt) -> None:
        for places in (self.waiting, self.running):
            if attempt in places:
                places.remove(attempt)
        self._start()

    async def send(self, node: str, place: Mapping[str, Any], operation: str, body: Mapping[str, Any], *,
                   pins: Sequence[str] = (), proven: bool = False, given: bool = False, after: str | None = None,
                   seconds: float = 0) -> Carried:
        """Send one message to one locator.

        `given` says that a person gave this address in the last 24 hours. `after` is the IP
        address from which an answer of the same attempt came just now. `seconds` are those for
        which the other side may hold the question open (MSH-018). The attempt counts as failed
        until `hosts.proved` is called.
        """
        begun: list[tuple[str, HostAttempt | None]] = []

        def check(address: str) -> None:
            try:
                counted = self.hosts.begin(address, self._now(), place=place["address"], node=node,
                                           given=given or same_host(after, address))
            except Refused as error:
                raise NotNow(error.detail) from None
            begun.append((address, counted))

        attempt = Attempt(node, place, proven, self._now(), asyncio.get_running_loop().create_future())
        await self._place(attempt)
        try:
            await self.ready()
            carried = await self.carrier.carry(place, operation, body, pins=pins,
                                               seconds=rules.ATTEMPT_SILENCE + seconds, check=check)
        except Refused as error:
            if error.code == "BUSY" and begun:
                self.hosts.not_failed(begun[-1][0], place["address"], node)
            raise
        finally:
            # A name can have several addresses. Each one that was tried is an attempt of its own.
            for _, counted in begun:
                self.hosts.end(counted)
            self._leave(attempt)
        count = purse.get()
        if count is not None:
            count.spend(carried.size)
        return carried


# Any transport of this package

class Through:
    """Carries the questions of the mesh over a `Transport`, for example that of a `LocalNetwork`.

    Such a transport does not show the TLS key. So a contact has to sign its answer to prove
    itself, and private records never go this way (MSH-026).
    """

    bindings = frozenset({"https", "frame-websocket", "frame-stream"})

    def __init__(self, transport: Any, run: Callable[..., Awaitable[Any]] = asyncio.to_thread):
        self._transport, self._run = transport, run

    async def carry(self, place: Mapping[str, Any], operation: str, body: Mapping[str, Any], *,
                    pins: Sequence[str], seconds: float, check: Callable[[str], None]) -> Carried:
        where = host_port(place["binding"], place["address"])
        if where is None:
            raise Unreachable("This binding opens no connection to a host.")
        if pins:
            raise WrongKey("This transport does not show which key answers.", "Use wwaa.mesh.https.Https.")
        address = str(where.literal or _stand_in(where.host))
        check(address)
        reply = await self._run(lambda: self._transport.send(place["address"], operation, body, timeout=seconds))
        return Carried(reply, address, None, len(canonical(body)) + len(canonical(reply)))


def _stand_in(name: str) -> ipaddress.IPv6Address:
    """An address for counting only, for a transport that does not say where a name led."""
    documentation = int(ipaddress.ip_address("2001:db8::"))
    return ipaddress.IPv6Address(documentation | int.from_bytes(shake_256(name.encode()).digest(12), "big"))


async def first_of(places: Iterable[Mapping[str, Any]],
                   send: Callable[[Mapping[str, Any]], Awaitable[Carried]]) -> tuple[Mapping[str, Any], Carried]:
    """Try one locator after another (MSH-057). Raises the error of the last one, or `NotNow` when none was tried."""
    last: Exception = Unreachable("This node has no address that can be used here.")
    for place in places:
        try:
            return place, await send(place)
        except NotNow as error:
            last = last if isinstance(last, (NoReply, WrongKey)) else error
        except (NoReply, Unreachable) as error:
            last = error
    raise last
