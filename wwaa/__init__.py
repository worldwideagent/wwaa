"""An agent that can discover, buy, sell and remember, on top of the WWAP standard.

    from wwaa import LocalNetwork, Money

    net = LocalNetwork()
    desk = net.agent("survey-desk")

    @desk.service("survey-check", price=Money("2.00", "test:credit"), rights=["read", "use-internally"])
    def check(question: str) -> str:
        return "Section 4 names the north wall. An engineer has to confirm it."

    me = net.agent("me", limit=Money("5.00", "test:credit"))
    result = me.ask(desk, "survey-check", "Which wall can carry the beam?", use=["read"])
    print(result.text)
    print(result.paid, me.wallet.available)

Everything here needs no network and no other package until you use it. The parts are in modules
of their own: `wwaa.agent`, `wwaa.service`, `wwaa.wallet`, `wwaa.policy`, `wwaa.errors`, `wwaa.keys`,
`wwaa.net`, and `wwaa.standard` for the records themselves.
"""
import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .agent import Agent as Agent, Document as Document, Quote as Quote, Result as Result
    from .errors import (ApprovalNeeded as ApprovalNeeded, NotDelivered as NotDelivered,
                         OutcomeUnknown as OutcomeUnknown, StillOpen as StillOpen, StillWorking as StillWorking,
                         WWAPError as WWAPError)
    from .keys import KeyLimit as KeyLimit
    from .net.local import LocalNetwork as LocalNetwork
    from .policy import Decision as Decision, Policy as Policy
    from .service import Context as Context, Service as Service
    from .store import FileNote as FileNote, FileOwnerLog as FileOwnerLog, Store as Store
    from .wallet import Money as Money

# A name is loaded when it is first used, so that a program loads only what it needs.
_PLACES = {
    "agent": ("Agent", "Document", "Quote", "Result"),
    "errors": ("ApprovalNeeded", "NotDelivered", "OutcomeUnknown", "StillOpen", "StillWorking", "WWAPError"),
    "keys": ("KeyLimit",),
    "net.local": ("LocalNetwork",),
    "policy": ("Decision", "Policy"),
    "service": ("Context", "Service"),
    "store": ("FileNote", "FileOwnerLog", "Store"),
    "wallet": ("Money",),
}
_PLACE_OF = {name: place for place, names in _PLACES.items() for name in names}

__all__ = sorted(_PLACE_OF)


def __getattr__(name: str) -> Any:
    if name not in _PLACE_OF:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f".{_PLACE_OF[name]}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
