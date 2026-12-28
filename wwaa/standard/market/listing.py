"""Local state for MKT-003, 009 and 037. Persist a decision before acknowledging it."""

from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass

from ..encoding import digest
from ..records import Record, require
from .calls import bind
from .offers import check_offer


@dataclass(frozen=True)
class Entry:
    name: str
    worker: str
    number: int
    price: int
    firm: bool


class OfferList:
    """A decider's private list of checked offers. Never expose sealed entries before a result."""

    def __init__(self, call: Record):
        self._call = deepcopy(call)
        self.close = call["offers_close"]
        self.limit = call["rule"]["max_offers"]
        self.choose = call["rule"]["choose"]
        self.withdrawn = self.decided = False
        self._issued: dict[str, Entry] = {}
        self._workers: set[str] = set()
        self._listed: dict[str, Entry] = {}
        self._removed: set[str] = set()

    @property
    def full(self) -> bool:
        return len(self._listed) == self.limit

    def closed(self, at: str) -> bool:
        return self.decided or at >= self.close or (self.choose == "first" and self.full)

    def submit(self, quote: Record, at: str, proved: Iterable[Record] = ()) -> Entry:
        """Receive an authenticated quote after checking any order and consents.

        A retry supplies the original content and needs no new admission.
        Persist the entry with the signed reply before sending the reply.
        """
        key = digest(quote)
        if key in self._issued:
            return self._issued[key]
        check_offer(self._call, quote, at, proved, withdrawn=self.withdrawn)
        firm = "subject-to-availability/1" not in quote.get("extensions", {})
        return self.offer(key, quote["issuer"], int(quote["price"]["amount"]), at, firm=firm)

    def offer(self, name: str, worker: str, price: int, at: str, *, firm: bool) -> Entry:
        """Accept a verified offer digest once. Return its original number on retry, even after replacement."""
        if name in self._issued:
            item = self._issued[name]
            bind((worker, price, firm) == (item.worker, item.price, item.firm), "offer")
            return item
        require(at < self.close and worker not in self._workers, "NOT_CURRENT", "offers_close or worker")
        require(not self.withdrawn and not self.decided, "NOT_AVAILABLE", "call")
        if self.full:
            dearest = max(self._listed.values(), key=lambda x: (x.price, x.number))
            require(self.choose == "lowest-price" and price < dearest.price, "NOT_AVAILABLE", "max_offers")
            del self._listed[dearest.name]
        item = Entry(name, worker, len(self._issued) + 1, price, firm)
        self._workers.add(worker)
        self._issued[name] = self._listed[name] = item
        return item

    def withdraw(self, name: str, by: str, at: str) -> Entry:
        item = self._issued.get(name)
        bind(item is not None and not item.firm, "unknown or firm offer")
        require(item.worker == by, "NOT_AUTHORIZED", "worker")
        if name in self._removed:
            return item
        require(not self.closed(at), "NOT_CURRENT", "offers_close")
        # A displaced offer still has its signed entry. Acknowledge its
        # withdrawal without putting it back or admitting another offer.
        self._removed.add(name)
        return item

    def withdraw_call(self) -> None:
        if not self.withdrawn:
            require(not self.decided, "NOT_CURRENT", "result")
            self.withdrawn = True

    def note_result(self) -> None:
        """After any signed result, even a disputed one, the issuer can no longer withdraw."""
        self.decided = True

    def entries(self) -> list[Record]:
        """The private entries in number order. A withdrawal leaves the entry in place."""
        return [
            {
                "offer_digest": x.name,
                "number": str(x.number),
                "code": "NOT_AVAILABLE" if x.name in self._removed else None,
            }
            for x in self._listed.values()
        ]
