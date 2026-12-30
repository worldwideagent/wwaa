"""Opt-in custody of inline parcels for named recipients (MSH-046)."""
import asyncio
from collections.abc import Mapping

from ..standard.mesh.addresses import check_locator
from ..standard.mesh.bundled import require
from ..standard.mesh.holding import Page
from ..standard.mesh.mailbox import Mailbox
from ..standard.records import Record
from .base import Base
from .memory import MAILBOX


def check_space(me: str, space: Mapping[str, int]) -> None:
    """Check the operator's choices before changing a listener or opening a queue."""
    for recipient, limit in space.items():
        if not isinstance(recipient, str) or recipient == me or type(limit) is not int or limit < 1:
            raise ValueError("A mailbox needs another identity and a positive byte limit")
        check_locator("mailbox", recipient)


class LocalMailbox:
    """Keep each recipient's queue and delivered names outside the public record store."""

    def __init__(self, base: Base, space: Mapping[str, int], order: str):
        self.base = base
        check_space(base.me, space)
        self.box = Mailbox(space, order=order, mesh=base.mesh)
        self.events = {name: asyncio.Event() for name in space}
        for name, state in base.memory.read(MAILBOX):
            if name in space:
                self.box.restore_inline(name, state)

    def save(self, name: str) -> None:
        self.base.keep(MAILBOX, name, self.box.inline_state(name))

    def tidy(self) -> None:
        for name in self.events:
            self._expire(name)

    def _expire(self, name: str) -> None:
        if name in self.events and self.box.forget(name, self.base.now()):
            self.save(name)

    def deliver(self, parcel: Record, group: str) -> str:
        require(parcel.get("file") is None, "NOT_WANTED", "This mailbox accepts only inline messages")
        if isinstance(name := parcel.get("to"), str):
            self._expire(name)
        status = self.box.deliver(parcel, group, self.base.now())
        if status == "kept":
            name = parcel["to"]
            self.save(name)
            self.events[name].set()
            self.events[name] = asyncio.Event()
        return status

    def received(self, held: Record, *, delete: bool) -> None:
        """Called only after checking the signature and the right to speak for this identity."""
        if delete:
            self._expire(held["issuer"])
        if self.box.received(held, None):
            self.save(held["issuer"])

    def find(self, question: Record, *, delete: bool) -> Page:
        page = self.box.find(question, self.base.now())
        assert page is not None
        if delete:
            self._expire(question["issuer"])
        return page
