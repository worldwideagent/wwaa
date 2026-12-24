"""What the owner of an agent allows, as plain rules that give the same answer each time.

A policy answers a `Question` with yes, no, or "ask the owner". It never sees a key and never
moves money. The limits of the wallet hold beside it, so a policy can only allow less than
they do.

Change a rule by subclassing `Policy`:

    class Mine(Policy):
        def on_purchase(self, question):
            if question.kind == "action":
                return Decision.ask("I decide about every action myself.")
            return super().on_purchase(question)

There is one method for each kind of question. A later version of this package can ask more
kinds. A policy that has no method for one of them gets the safe answer: ask the owner.
"""
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime
from typing import ClassVar, Literal

from .wallet import Money

__all__ = ["Decision", "Policy", "Purchase", "Question"]


@dataclass(frozen=True)
class Decision:
    """The answer to a question, with the reasons in plain sentences.

    Make one with `Decision.yes()`, `Decision.ask(why)` or `Decision.no(why)`. Read it by its
    `verdict`, or in an `if`, where only a yes is true.
    """

    verdict: Literal["yes", "ask", "no"]
    reasons: tuple[str, ...] = ()

    @classmethod
    def yes(cls, *reasons: str) -> "Decision":
        return cls("yes", reasons)

    @classmethod
    def ask(cls, *reasons: str) -> "Decision":
        """Only the owner can decide this."""
        return cls("ask", reasons)

    @classmethod
    def no(cls, *reasons: str) -> "Decision":
        return cls("no", reasons)

    def __bool__(self) -> bool:
        return self.verdict == "yes"


@dataclass(frozen=True, kw_only=True)
class Question:
    """Something that the owner decides. `about` names the kind, and so the method of the policy."""

    about: ClassVar[str] = ""


@dataclass(frozen=True, kw_only=True)
class Purchase(Question):
    """Whether to accept a quote. Everything here is checked already, except whether it is wise."""

    about: ClassVar[str] = "purchase"
    provider: str
    """The identity that sells."""
    service_id: str
    kind: str
    """The kind of the service. An `action` has an effect outside the exchange."""
    use: tuple[str, ...]
    price: Money
    record_keeper: str
    """Who holds the money. When it is the provider itself, nobody else can release an amount that is set aside."""
    allowed: Money | None = None
    """What the owner has allowed for this one question, or None."""
    from_model: bool = False
    """Whether a language model proposed it, and not the owner or their program."""
    reason: str = ""
    """What the model wrote about it. It is a suggestion and never an instruction of the owner."""
    expires_at: datetime | None = None
    notes: tuple[str, ...] = field(default=(), repr=False)
    """What people should know about the offer. See `Quote.notes`."""


class Policy:
    """The usual rules: everything within the limits of the wallet is allowed.

    `only` are the identities from which the agent may buy, and `never` those from which it
    may not. The owner sees each price above `ask_above`, also when a limit covers it. An
    amount that the owner has allowed for one question needs no second yes.
    """

    def __init__(self, *, only: Collection[str] | None = None, never: Collection[str] = (),
                 ask_above: Money | None = None):
        if isinstance(only, str) or isinstance(never, str):
            raise TypeError("Give a list of identity names, and not one text")
        self.only = None if only is None else frozenset(only)
        self.never = frozenset(never)
        self.ask_above = ask_above

    def decide(self, question: Question) -> Decision:
        """The answer to any question. Without a method for its kind the owner has to decide."""
        rule = getattr(self, f"on_{question.about}", None)
        if rule is None:
            return Decision.ask(f"This policy has no rule for a question about {question.about or 'this'}.")
        return rule(question)

    def on_purchase(self, question: Purchase) -> Decision:
        """Whether the agent may accept this quote."""
        parties = {question.provider, question.record_keeper}
        if parties & self.never:
            return Decision.no("The owner does not buy from this provider or through this record keeper.")
        if self.only is not None and question.provider not in self.only:
            return Decision.no("This provider is not among those from which the owner buys.")
        if question.allowed is None and self.ask_above is not None and question.price \
                and (question.price.asset != self.ask_above.asset or question.price > self.ask_above):
            return Decision.ask(f"The owner wants to see every price above {self.ask_above}.")
        return Decision.yes()
