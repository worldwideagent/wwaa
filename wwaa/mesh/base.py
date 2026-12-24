"""What all parts of one node share: its name, its clock, its evidence and its memory."""
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime
from random import Random
from typing import Any

from ..standard.encoding import format_time, new_identifier
from ..standard.mesh import signing
from ..standard.mesh.names import Region
from ..standard.records import Record
from ..store import Clock
from .evidence import PublicEvidence
from .memory import STATE, Memory

__all__ = ["Base", "question"]


async def _here(run: Callable[..., Any], *arguments: Any) -> Any:
    return run(*arguments)


class Base:
    """The common ground of the parts of a node. Only the thread of its event loop uses it."""

    def __init__(self, me: str, *, memory: Memory, clock: Clock, draw: Random, mesh: str,
                 forward: Callable[[], float], beside: Callable[..., Awaitable[Any]] = _here):
        """`forward` is a clock that only runs forward, in seconds. `beside` runs slow work, such as signing."""
        self.me, self.mesh, self.draw = me, mesh, draw
        self.memory, self.clock, self.forward, self.beside = memory, clock, forward, beside
        self.evidence = PublicEvidence()
        self._changes: dict[tuple[str, str], Any] = {}
        self._state = dict(memory.read(STATE))

    def now(self) -> datetime:
        return self.clock.now()

    # Memory

    def state(self, name: str, default: Any = None) -> Any:
        """A single value that the node keeps."""
        return self._state.get(name, default)

    def set_state(self, name: str, value: Any) -> None:
        if self._state.get(name) != value:
            self._state[name] = value
            self.keep(STATE, name, value)

    def keep(self, kind: str, name: str, value: Any) -> None:
        """Write this with the next `flush`. None takes the entry out."""
        self._changes[kind, name] = value

    def flush(self) -> None:
        """Make every change durable. Call it before anything leaves that rests on one."""
        if self._changes:
            changes, self._changes = self._changes, {}
            self.memory.change(changes)

    # Records

    def verify(self, record: Record) -> list[str]:
        """Check the signature of a record with what is known. Returns the delegations on which it rests."""
        name = signing.signer_of(record)[0]
        return signing.verifier(self.evidence.known(name), self.now())(record)


def question(base: Base, region: Region | None, types: tuple[str, ...] = (), *, after: str | None = None,
             limit: int = 256, room: int = 0, wait: int = 0, sign: bool = False,
             extensions: Mapping[str, Any] | None = None) -> Record:
    """An anonymous question (MSH-018). `room` is the member `bytes`: without it, the answer has names only."""
    record: Record = {
        "type": "wwap.find", "version": 1, "issuer": None, "audience": None, "mesh": base.mesh,
        "region": None if region is None else str(region), "types": sorted(types), "after": after, "limit": limit,
        "bytes": room, "wait": wait, "sign": sign, "nonce": new_identifier(), "issued_at": format_time(base.now())}
    if extensions:
        record |= {"extensions": dict(extensions), "critical_extensions": sorted(extensions)}
    return record
