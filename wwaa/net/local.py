"""A network inside one process, for the first steps, for demos and for tests.

    net = LocalNetwork()
    desk = net.agent("survey-desk")
    me = net.agent("me")

Everything is real except the wire: each message becomes bytes, is checked as over HTTPS and is
answered by the same code. Nothing leaves this computer.

The network can also go wrong on purpose. Each of these counts for the next message that fits,
and `skip` lets some of them pass first:

    net.drop_request(to=desk, operation="accept")       # It never arrives
    net.drop_reply(to=desk, operation="accept")         # It arrives, and the reply is lost
    net.duplicate(to=desk, operation="accept")          # It arrives twice
    net.delay(60, to=desk)                              # It arrives when the caller has given up
    net.crash(desk, operation="accept", when="after")   # The provider dies before it replies
    net.partition([me], [desk])                         # Nobody gets through until net.heal()
    net.set_clock(desk, 200)                            # Its clock is 200 seconds ahead

`net.advance(hours=1)` moves the clock of everybody. With `LocalNetwork(clock=FakeClock())` from
`wwaa.testing` nothing waits: an agent that pauses moves the clock instead.
"""
import heapq
import itertools
import logging
import re
import shutil
import tempfile
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from ..signing import SystemClock
from ..standard.encoding import canonical
from ..store import Clock
from . import TIMEOUT, Endpoint, NoReply, Unreachable, answer, pack, parse, parse_address, unpack

if TYPE_CHECKING:
    from ..agent import Agent

__all__ = ["Crashed", "Fault", "LocalClock", "LocalNetwork", "Sent"]

_log = logging.getLogger("wwaa.net")
_KEPT = 10_000
_OF_OPEN = frozenset({"passphrase", "clock", "transport", "policy", "note", "owner_log", "own_host", "quick"})


class Crashed(BaseException):
    """The process of a party ended here. It is only raised on purpose, in tests and demos.

    It is no `Exception`, so that a program does not catch it by accident: a dead process
    cannot do that either.
    """


class LocalClock:
    """A clock that can be moved forward by hand. Without `base` it starts from the clock of this computer."""

    def __init__(self, base: Clock | None = None):
        self._base: Clock = base or SystemClock()
        self._ahead = timedelta(0)

    def now(self) -> datetime:
        return self._base.now() + self._ahead

    def advance(self, seconds: float = 0, **parts: float) -> datetime:
        """Move forward, for example `advance(30)` or `advance(hours=2)`. Returns the new time."""
        step = timedelta(seconds=seconds, **parts)
        if step < timedelta(0):
            raise ValueError("Time does not go back. Use set_clock for one party with a wrong clock.")
        self._ahead += step
        return self.now()

    def sleep(self, seconds: float) -> None:
        """Wait. This clock goes on by itself meanwhile."""
        time.sleep(seconds)


class _PartyClock:
    """The clock of one party: that of the network, and how far it is wrong."""

    def __init__(self, network: "LocalNetwork"):
        self._network = network
        self.wrong_by = timedelta(0)

    def now(self) -> datetime:
        return self._network.clock.now() + self.wrong_by

    def sleep(self, seconds: float) -> None:
        """Wait while the others go on."""
        self._network.clock.sleep(seconds)
        self._network._deliver_due()
        self._network.tick()


class Sent(NamedTuple):
    """One message as the network saw it."""

    sender: str
    to: str
    operation: str
    result: Literal["answered", "refused", "no-reply", "unreachable"]


@dataclass
class Fault:
    """Something that goes wrong on purpose. `used` says how often it did, and `remove` ends it."""

    kind: str
    sender: str | None
    to: str | None
    operation: str | None
    skip: int
    times: int
    seconds: float = 0
    used: int = 0

    def remove(self) -> None:
        self.times = self.used

    def _hits(self, sender: str, to: str, operation: str) -> bool:
        if self.used >= self.times or any(wanted not in (None, found) for wanted, found in
                                          ((self.sender, sender), (self.to, to), (self.operation, operation))):
            return False
        if self.skip > 0:
            self.skip -= 1
            return False
        self.used += 1
        return True


class _Party:
    def __init__(self, name: str, network: "LocalNetwork"):
        self.name = name
        self.clock = _PartyClock(network)
        self.endpoint: Endpoint | None = None
        self.former: list[Endpoint] = []  # What stood for this party before a restart
        self.restart: Callable[[], Endpoint] | None = None
        self.down = False
        self.asked = False  # Whether it has received a message, as a party with a server does


class _LocalTransport:
    """The `Transport` of one party on a local network."""

    def __init__(self, network: "LocalNetwork", name: str):
        self._network, self._name = network, name

    def send(self, locator: str, operation: str, body: Mapping[str, Any], *,
             timeout: float = TIMEOUT) -> dict[str, Any]:
        """See `Transport.send`. A timeout moves the clock of the network and does not wait."""
        return self._network._send(self._name, locator, operation, body, timeout)


class LocalNetwork:
    """Agents that reach each other inside this process. The top of this module shows how to use it.

    `clock` is the clock that everybody starts from, for example `wwaa.testing.FakeClock()`.
    Close the network, or use it in a `with` block, to close its agents and remove their folder.
    """

    def __init__(self, *, clock: Clock | None = None):
        self.clock = clock if isinstance(clock, LocalClock) else LocalClock(clock)
        self.messages: deque[Sent] = deque(maxlen=_KEPT)
        """What was sent, the oldest first."""
        self._parties: dict[str, _Party] = {}
        self._faults: list[Fault] = []
        self._cuts: set[frozenset[str]] = set()
        self._late: list[tuple[datetime, int, str, str, bytes]] = []
        self._numbers = itertools.count()
        self._turn = threading.RLock()
        self._ticking = threading.Lock()
        self._folder: Path | None = None

    # Parties

    def agent(self, name: str, **options: Any) -> "Agent":
        """A new agent with its own keys and its own store in a temporary folder, which goes with this network.

        The options are those of `Agent.create`. Money exists here only in units without value,
        such as `test:credit`. The keys and files are the quick ones for tests, unless you say
        `quick=False`.
        """
        from ..agent import Agent
        party = self._join(name)
        if party.endpoint is not None:
            raise ValueError(f"There is a party {party.name!r} on this network already")
        folder, passphrase = self.folder / party.name, f"only for {party.name}"
        options = {"quick": True, "clock": party.clock, "transport": self.transport(name), **options}
        agent = Agent.create(folder, name, **{"passphrase": passphrase, "locator": self.locator(name), **options})
        again = {"passphrase": passphrase, **{key: value for key, value in options.items() if key in _OF_OPEN}}
        self.attach(name, agent, restart=lambda: Agent.open(folder, **again))
        return agent

    def attach(self, name: str, endpoint: Endpoint, *, restart: Callable[[], Endpoint] | None = None) -> str:
        """Put any endpoint on the network under a name, and return its address.

        `restart` opens it again from what it has stored. `net.restart(name)` calls it.
        """
        party = self._join(name)
        if party.endpoint is not None:
            party.former.append(party.endpoint)
        party.endpoint, party.restart, party.down = endpoint, restart, False
        return self.locator(name)

    def _join(self, name: str) -> _Party:
        label = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:63]
        if not label:
            raise ValueError("A name on this network needs a letter or a digit")
        with self._turn:
            return self._parties.setdefault(label, _Party(label, self))

    def _party(self, party: Any) -> _Party:
        """The party with this name, or the one that this agent is or was before a restart."""
        with self._turn:
            known_parties = tuple(self._parties.values())
        for known in known_parties:
            if any(party is one for one in (known.endpoint, *known.former)):
                return known
        name = party if isinstance(party, str) else getattr(party, "name", None)
        if not isinstance(name, str):
            raise ValueError("Name a party of this network, or give its agent")
        return self._join(name)

    def locator(self, party: Any) -> str:
        """The address of a party. It ends with `.test`, which never exists outside (RFC 6761)."""
        return f"https://{self._party(party).name}.test"

    def transport(self, party: Any) -> _LocalTransport:
        """The network as this party sees it."""
        return _LocalTransport(self, self._party(party).name)

    def clock_of(self, party: Any) -> Clock:
        """The clock of this party. `set_clock` makes it wrong."""
        return self._party(party).clock

    @property
    def folder(self) -> Path:
        """The temporary folder of the agents that `agent` makes."""
        if self._folder is None:
            self._folder = Path(tempfile.mkdtemp(prefix="wwaa-local-"))
            self._remove = weakref.finalize(self, shutil.rmtree, self._folder, True)
        return self._folder

    def close(self) -> None:
        """Close every party that can be closed, and remove the temporary folder."""
        with self._turn:
            parties = tuple(self._parties.values())
        for party in parties:
            party.down = True
            if party.endpoint is not None and hasattr(party.endpoint, "close"):
                party.endpoint.close()
        if self._folder is not None:
            self._remove()

    def __enter__(self) -> "LocalNetwork":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # Faults

    def _fault(self, kind: str, sender: Any, to: Any, operation: str | None, skip: int, times: int,
               seconds: float = 0) -> Fault:
        names = [None if party is None else self._party(party).name for party in (sender, to)]
        fault = Fault(kind, *names, operation, skip, times, seconds)
        with self._turn:
            self._faults.append(fault)
        return fault

    def refuse_connection(self, *, sender: Any = None, to: Any = None, operation: str | None = None,
                          skip: int = 0, times: int = 1) -> Fault:
        """No connection is made, so the sender knows that nothing left (`Unreachable`)."""
        return self._fault("no-connection", sender, to, operation, skip, times)

    def drop_request(self, *, sender: Any = None, to: Any = None, operation: str | None = None,
                     skip: int = 0, times: int = 1) -> Fault:
        """The connection breaks before the request arrives. The sender gets `NoReply`."""
        return self._fault("drop-request", sender, to, operation, skip, times)

    def drop_reply(self, *, sender: Any = None, to: Any = None, operation: str | None = None,
                   skip: int = 0, times: int = 1) -> Fault:
        """The request arrives and takes effect, and the reply is lost. The sender gets `NoReply`."""
        return self._fault("drop-reply", sender, to, operation, skip, times)

    def duplicate(self, after: float = 0, *, sender: Any = None, to: Any = None, operation: str | None = None,
                  skip: int = 0, times: int = 1) -> Fault:
        """The same bytes arrive a second time, so many seconds later. Nobody reads the second reply."""
        return self._fault("duplicate", sender, to, operation, skip, times, after)

    def delay(self, seconds: float, *, sender: Any = None, to: Any = None, operation: str | None = None,
              skip: int = 0, times: int = 1) -> Fault:
        """The request takes so long. With more seconds than the sender waits, it gets `NoReply`, and the
        request still arrives later: when the clock has moved that far, or at `deliver_late`."""
        return self._fault("delay", sender, to, operation, skip, times, seconds)

    def crash(self, party: Any, *, operation: str | None = None, when: Literal["before", "after"] = "before",
              skip: int = 0) -> Fault:
        """This party dies while it handles the next message, before it does anything or before it replies.

        The sender gets `NoReply`. The party is down until `restart`.
        """
        return self._fault(f"receiver-{when}", None, party, operation, skip, 1)

    def crash_sender(self, party: Any, *, operation: str | None = None, when: Literal["before", "after"] = "before",
                     skip: int = 0) -> Fault:
        """This party dies when it sends its next message: before the message leaves, or after it was answered
        and before the reply is read. `Crashed` comes out of the call that it was in."""
        return self._fault(f"sender-{when}", party, None, operation, skip, 1)

    def stop(self, party: Any) -> None:
        """This party is down from now on. Others get `Unreachable`."""
        self._party(party).down = True

    def restart(self, party: Any) -> Endpoint:
        """Open the party again from what it has stored, as a new process does, and return it."""
        found = self._party(party)
        if found.restart is None:
            raise ValueError(f"Give restart=... to attach, so that {found.name!r} can be opened again")
        if hasattr(found.endpoint, "close"):
            found.endpoint.close()  # Otherwise the old object would still hold the lock of the store.
        again = found.restart()
        found.former.append(found.endpoint)
        found.endpoint, found.down = again, False
        return found.endpoint

    def partition(self, *groups: Iterable[Any]) -> None:
        """Parties of different groups cannot reach each other. Anybody who is in no group reaches everybody."""
        names = [[self._party(party).name for party in group] for group in groups]
        with self._turn:
            self._cuts |= {frozenset((one, other)) for first, second in itertools.combinations(names, 2)
                           for one in first for other in second if one != other}

    def heal(self) -> None:
        """End every partition and every fault that has not happened yet."""
        with self._turn:
            self._cuts.clear()
            self._faults.clear()

    def set_clock(self, party: Any, seconds: float) -> None:
        """The clock of this party is so many seconds ahead of the others, or behind with a negative number."""
        self._party(party).clock.wrong_by = timedelta(seconds=seconds)

    # Time and messages

    def advance(self, seconds: float = 0, **parts: float) -> None:
        """Move the time forward for everybody. What was delayed arrives on the way, each at its time.

        At the end each service does what is due (`tick`). One long step is like a pause of all
        computers. When a service has to be there all the time, take steps of 15 seconds.
        """
        end = self.clock.now() + timedelta(seconds=seconds, **parts)
        while True:
            with self._turn:
                due = self._late[0][0] if self._late and self._late[0][0] <= end else None
            if due is None:
                break
            self.clock.advance(max(0, (due - self.clock.now()).total_seconds()))
            self._deliver_due()
        self.clock.advance(max(0, (end - self.clock.now()).total_seconds()))
        self.tick()

    def tick(self) -> None:
        """Let every service do what is due, as a server does every 15 seconds.

        That is the method `tick` of each party that is up and has received a message before.
        """
        if not self._ticking.acquire(blocking=False):
            return  # A service that waits inside its own tick
        try:
            with self._turn:
                parties = tuple(self._parties.values())
            for party in parties:
                act = getattr(party.endpoint, "tick", None)
                if act is None or party.down or not party.asked:
                    continue
                try:
                    act()
                except Crashed:
                    party.down = True
                except Exception:
                    _log.exception("The endpoint of %s made a mistake with its regular work", party.name)
        finally:
            self._ticking.release()

    def deliver_late(self) -> int:
        """Let everything arrive now that is still on its way. Returns how many messages that were."""
        count = 0
        while late := self._next_late(None):
            self._receive_late(*late)
            count += 1
        return count

    def count(self, operation: str | None = None, *, sender: Any = None, to: Any = None) -> int:
        """How many messages were sent, for example `net.count("accept", to=desk)`."""
        wanted = [None if party is None else self._party(party).name for party in (sender, to)] + [operation]
        return sum(all(want in (None, found) for want, found in zip(wanted, sent)) for sent in tuple(self.messages))

    def _next_late(self, until: datetime | None) -> tuple[str, str, bytes] | None:
        with self._turn:
            if not self._late or until is not None and self._late[0][0] > until:
                return None
            return heapq.heappop(self._late)[2:]

    def _deliver_due(self) -> None:
        while late := self._next_late(self.clock.now()):
            self._receive_late(*late)

    def _receive_late(self, to: str, operation: str, raw: bytes) -> None:
        if not self._parties[to].down:
            try:
                self._receive(to, operation, raw)
            except NoReply:
                pass

    def _keep_for_later(self, seconds: float, to: str, operation: str, raw: bytes) -> None:
        with self._turn:
            heapq.heappush(self._late, (self.clock.now() + timedelta(seconds=seconds), next(self._numbers),
                                        to, operation, raw))

    def _send(self, sender: str, locator: str, operation: str, body: Mapping[str, Any],
              timeout: float) -> dict[str, Any]:
        if self._parties[sender].down:
            raise Crashed(f"{sender} is down and cannot send")
        to = parse_address(locator).host.removesuffix(".test")
        result = "no-reply"
        try:
            reply = self._carry(sender, to, operation, pack(operation, body), timeout)
            result = "refused"
            reply = unpack(operation, reply)
            result = "answered"
            return reply
        except Unreachable:
            result = "unreachable"
            raise
        except NoReply:
            result = "no-reply"
            raise
        finally:
            self.messages.append(Sent(sender, to, operation, result))

    def _take_fault(self, kind: str, sender: str, to: str, operation: str) -> Fault | None:
        with self._turn:
            for fault in self._faults:
                if fault.kind == kind and fault._hits(sender, to, operation):
                    return fault
        return None

    def _carry(self, sender: str, to: str, operation: str, raw: bytes, timeout: float) -> bytes:
        self._deliver_due()
        if self._take_fault("sender-before", sender, to, operation):
            self._die(sender)
        with self._turn:
            party = self._parties.get(to)
            cut = frozenset((sender, to)) in self._cuts
        if (party is None or party.endpoint is None or party.down or cut
                or self._take_fault("no-connection", sender, to, operation)):
            raise Unreachable(f"{to} cannot be reached on this local network.")
        if self._take_fault("drop-request", sender, to, operation):
            raise NoReply(f"The connection to {to} broke.")
        if delayed := self._take_fault("delay", sender, to, operation):
            if delayed.seconds >= timeout:
                self._keep_for_later(delayed.seconds, to, operation, raw)
                self.clock.advance(timeout)
                raise NoReply(f"{to} did not answer in {timeout:g} seconds.")
            self.clock.advance(delayed.seconds)
        duplicated = self._take_fault("duplicate", sender, to, operation)
        if duplicated is not None:
            self._keep_for_later(duplicated.seconds, to, operation, raw)
        reply = self._receive(to, operation, raw, sender)
        if duplicated is not None:
            self._deliver_due()
        if self._take_fault("sender-after", sender, to, operation):
            self._die(sender)
        if self._take_fault("drop-reply", sender, to, operation):
            raise NoReply(f"The connection to {to} broke before the reply arrived.")
        return reply

    def _die(self, name: str) -> None:
        self._parties[name].down = True
        raise Crashed(f"{name} ended on purpose")

    def _receive(self, to: str, operation: str, raw: bytes, sender: str | None = None) -> bytes:
        """The receiving side. It gets bytes and returns bytes, like every binding."""
        party = self._parties[to]
        party.asked = True
        try:
            if sender is not None and self._take_fault("receiver-before", sender, to, operation):
                self._die(to)
            reached = getattr(party.endpoint, "reached", None)  # Every other party here is outside.
            reply = canonical(answer(party.endpoint, operation, parse(operation, raw), reached)[1])
            if sender is not None and self._take_fault("receiver-after", sender, to, operation):
                self._die(to)
            return reply
        except Crashed:
            party.down = True
            raise NoReply(f"{to} ended while it handled this message.") from None
        except Exception as error:
            _log.exception("The endpoint of %s made a mistake with %s", to, operation)
            raise NoReply(f"{to} made a mistake and did not answer.") from error
