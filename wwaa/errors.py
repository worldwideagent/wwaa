"""Every error that this package raises for its users, with the next step in plain words.

All of them derive from `WWAPError`:

    try:
        result = agent.ask(desk, "survey-check", "Which wall can carry the beam?")
    except WWAPError as error:
        print(error.what_happened)
        print(error.what_to_do)

Decide in a program by the class or by `code`, and never by the text. A code in capital letters
is one of the standard (WIR-046), and each has a class of its own: `QUOTE_EXPIRED` is
`QuoteExpired`. A code in small letters belongs to this package. New codes can come, so end a
list of cases with `WWAPError`.

An error never says that a purchase failed (WIR-037). Look at `operation`: it shows what is
still set aside. Asking the same question again never pays twice, because the agent goes on
with the purchase that it has stored.
"""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from .standard import errors as standard
from .standard.bodies import Unreadable

if TYPE_CHECKING:
    from .agent import Quote
    from .wallet import Money, Operation

__all__ = [
    "AgentInUse", "ApprovalNeeded", "AssetMismatch", "BindingMismatch", "Busy", "Declined", "FundsNotAvailable",
    "BookConflict", "EpochEnded", "EvidenceMissing", "NotHeld", "NotWanted",
    "IdentityForked", "KeyProblem", "LimitTooLow", "Malformed", "NoReply", "NotAuthorized", "NotAvailable",
    "NotCurrent", "NotDelivered", "OperationKeyConflict", "OperationNotFound", "OutcomeUnknown", "PaidNotAnswered",
    "QuoteExpired", "RecoverFirst", "SignatureInvalid", "StillOpen", "StillWorking", "StoreProblem", "TooLarge",
    "Unreachable", "Unsupported", "UnsupportedCritical", "UnsupportedProfile", "UnsupportedRecord",
    "UnsupportedSuite", "UseNotOffered", "WWAPError", "explain", "explained", "of_code"]


class WWAPError(Exception):
    """Something did not work. The text of the error says what happened and what to do."""

    code: str | None = None
    """The name of the error, for programs. The keyword `code` replaces it for one that has no class here."""
    safe_to_retry: bool = False
    """Whether the same call can work later without a change. It never pays twice. False: change something first."""
    happened: str = "Something did not work."
    todo: str = "Read the code and the text of the error."

    def __init__(self, what_happened: str = "", what_to_do: str = "", *, code: str | None = None,
                 safe_to_retry: bool | None = None, operation: "Operation | None" = None):
        self.what_happened = what_happened or self.happened
        self.what_to_do = what_to_do or self.todo
        super().__init__(self.what_happened, self.what_to_do)
        self.operation = operation
        """The purchase that this is about, as the agent knows it now, or None."""
        if code is not None:
            self.code = code
        if safe_to_retry is not None:
            self.safe_to_retry = safe_to_retry

    def __str__(self) -> str:
        return " ".join(part for part in (self.what_happened, self.what_to_do) if part)


# One class for each code of the standard. The advice is that of the table in WIR-046.

class Malformed(WWAPError):
    """A message or a record has the wrong form."""
    code = "MALFORMED"
    happened = "A message has the wrong form."
    todo = "Correct the message. If this package made it, compare the versions of both sides."


class Unsupported(WWAPError):
    """One side does not implement something that the other side requires."""
    happened = "One side does not implement something that the other side requires."
    todo = "Compare with the manifest of the provider. Never leave out a condition that you need."


class UnsupportedRecord(Unsupported):
    code = "UNSUPPORTED_RECORD"
    happened = "This type of record or service is not implemented."


class UnsupportedProfile(Unsupported):
    code = "UNSUPPORTED_PROFILE"
    happened = "The provider does not support a profile that this agent requires."


class UnsupportedCritical(Unsupported):
    code = "UNSUPPORTED_CRITICAL"
    happened = "A record has a condition that is not implemented here."
    todo = "Do not go on without it. Update the package, or choose another provider."


class UnsupportedSuite(Unsupported):
    code = "UNSUPPORTED_SUITE"
    happened = "The two sides have no signature suite in common."
    todo = "Make a working key with a suite that the manifest of the provider lists."


class SignatureInvalid(WWAPError):
    """A signature is wrong or missing."""
    code = "SIGNATURE_INVALID"
    happened = "A signature is wrong or missing."
    todo = "Stop. A repeat does not help. Check that you reach the right party."


class IdentityForked(WWAPError):
    """Two histories of one identity exist, so nobody knows who owns it now."""
    code = "IDENTITY_FORKED"
    happened = "This identity has signed two different histories of its keys."
    todo = "Trust none of its new statements. Ask its owner in another way for a new introduction."


class NotAuthorized(WWAPError):
    """The key or the party may not make this statement."""
    code = "NOT_AUTHORIZED"
    happened = "The key or the party may not do this."
    todo = "Check the purposes, the limits and the end of the working key. A repeat does not help."


class BindingMismatch(WWAPError):
    """A record does not agree with another one, or with the party that you mean."""
    code = "BINDING_MISMATCH"
    happened = "Two records do not agree with each other."
    todo = "Correct what the text names, or ask for a new quote."


class AssetMismatch(WWAPError):
    """Two amounts are in different assets, or the asset is not accepted."""
    code = "ASSET_MISMATCH"
    happened = "The amounts are in different assets."
    todo = "Use an asset that the manifest of the provider lists, with its exponent."


class UseNotOffered(WWAPError):
    """The provider does not allow a use that you asked for."""
    code = "USE_NOT_OFFERED"
    happened = "The provider does not offer a use that you asked for."
    todo = "Ask for other uses only if they are enough for your need."


class NotAvailable(WWAPError):
    """The provider cannot supply this now, or accepts none of your ways to pay."""
    code = "NOT_AVAILABLE"
    happened = "The provider cannot supply this now."
    todo = "Choose another provider, or ask again later."


class NotCurrent(WWAPError):
    """A record is outside its period, too old or used before."""
    code = "NOT_CURRENT"
    happened = "A record is outside its period or was used before."
    todo = "Compare the clocks of both sides, then try again."


class QuoteExpired(WWAPError):
    """The quote can no longer be accepted."""
    code = "QUOTE_EXPIRED"
    happened = "The quote has expired."
    todo = "Ask for a new quote."


class LimitTooLow(WWAPError):
    """The price is above a limit."""
    code = "LIMIT_TOO_LOW"
    happened = "The price is above the limit."
    todo = "Only the owner can raise the limit."


class FundsNotAvailable(WWAPError):
    """The balance does not cover the price."""
    code = "FUNDS_NOT_AVAILABLE"
    happened = "The balance does not cover the price."
    todo = "Pay money in, and then ask again."


class OperationKeyConflict(WWAPError):
    """The key was used with other content, or the quote was accepted before."""
    code = "OPERATION_KEY_CONFLICT"
    happened = "This purchase was made before with other content."
    todo = "Look the first purchase up. Never use another key to avoid this."


class OperationNotFound(WWAPError):
    """The other party has no record of this purchase at this moment. It is not a refusal (WIR-039)."""
    code = "OPERATION_NOT_FOUND"
    happened = "The other party has no record of this purchase at this moment."
    todo = "Do not buy it again yet, because the first message can still arrive. Close it, or use agent.recover()."


class TooLarge(WWAPError):
    """A message is larger than the receiver allows."""
    code = "TOO_LARGE"
    happened = "The message is too large."
    todo = "Send less. The manifest of the provider states its limit."


class Busy(WWAPError):
    """The other party has no time now."""
    code = "BUSY"
    safe_to_retry = True
    happened = "The other party is busy."
    todo = "Wait a moment and ask the same again."


class EvidenceMissing(WWAPError):
    """The receiver needs more evidence to verify this record."""
    code = "EVIDENCE_MISSING"
    happened = "Some supporting records are missing."
    todo = "Supply the missing records before trying again."


class EpochEnded(WWAPError):
    """The book has moved past this term or epoch."""
    code = "EPOCH_ENDED"
    happened = "The book has moved on."
    todo = "Check the current term and epoch before sending another entry."


class BookConflict(WWAPError):
    """The supplied history contradicts a checkpoint."""
    code = "BOOK_CONFLICT"
    happened = "The histories of the book disagree."
    todo = "Keep both records and check the last checkpoint they share."


class NotHeld(WWAPError):
    """The node has no copy of the object."""
    code = "NOT_HELD"
    happened = "This node does not hold the object."
    todo = "Ask another holder for the object by name."


class NotWanted(WWAPError):
    """The node declines to hold the object."""
    code = "NOT_WANTED"
    happened = "This node declined the record."
    todo = "Check the mesh and the policy of the node before offering it again."


# Errors of this package

class Unreachable(WWAPError):
    """The request certainly did not leave, for example because no connection was made.

    A transport raises it only when it is sure. Otherwise it raises `NoReply`.
    """
    code = "unreachable"
    safe_to_retry = True
    happened = "The other party cannot be reached, and nothing was sent to it."
    todo = "Check the address and the network, and try again."


class NoReply(WWAPError):
    """The request can have arrived, but no readable reply came back. What it did is unknown."""
    code = "no-reply"
    safe_to_retry = True
    happened = "No readable reply came back, so nobody knows whether the request arrived."
    todo = "Try again. The agent repeats the same request."


class ApprovalNeeded(WWAPError):
    """The owner has to decide about this price. Nothing was bought and nothing was sent.

    `quote` is the exact offer. `agent.accept(error.quote)` says yes to it, also after a
    restart. To say no, do nothing or use `agent.decline(error.quote)`.
    """
    code = "approval-needed"
    happened = "The owner has to approve this price."
    todo = "Accept with agent.accept(error.quote), or set a limit."

    def __init__(self, quote: "Quote", why: str = "", what_to_do: str = "", *, code: str | None = None):
        self.quote = quote
        """The offer that waits. It shows the price, the terms and until when it can be accepted."""
        super().__init__(why, what_to_do, code=code)


class Declined(WWAPError):
    """The rules of the owner do not allow this. Nothing was bought."""
    code = "declined"
    happened = "The rules of the owner do not allow this."
    todo = "Choose another offer. Only the owner can change the rules."


class OutcomeUnknown(WWAPError):
    """Nobody knows yet what became of a purchase, also after the agent has looked it up.

    The amount stays set aside. It does not become free because time passes.
    """
    code = "outcome-unknown"
    safe_to_retry = True
    happened = "The outcome of this purchase is not known yet. Its amount stays set aside."
    todo = "Do not buy it elsewhere yet. Use agent.recover(), or ask the same question again: it goes on with this " \
           "purchase and never pays twice."


class PaidNotAnswered(OutcomeUnknown):
    """The record keeper has charged a purchase, and the provider does not say what became of the answer.

    Nothing is set aside any more, so nothing can be closed or released. `agent.owed(error.operation)`
    is what the provider has to return because its time is over (WIR-034).
    """
    code = "paid-not-answered"
    happened = "This purchase was charged, and its answer has not come."
    todo = "Ask the same question again, or use agent.recover(). Both ask for the answer and never pay twice."


class StillWorking(WWAPError):
    """The provider has accepted the purchase and is still at work."""
    code = "still-working"
    safe_to_retry = True
    happened = "The provider is still at work on this."
    todo = "Ask the same question again later. It goes on with this purchase and never pays twice."


class NotDelivered(WWAPError):
    """The provider signed that no answer will come. `operation` shows the money."""
    code = "not-delivered"
    happened = "The provider will not deliver an answer."
    todo = "Ask with new=True for a new attempt, or choose another provider."


class StillOpen(WWAPError):
    """An earlier purchase for the same question can still succeed (WIR-037).

    `earlier` is the most that it can cost and `new` the price of the other one. Only the
    owner can decide to pay both, with `accept_both=True`.
    """
    code = "still-open"
    happened = "An earlier purchase for the same question can still succeed."
    todo = "Close it with agent.close_operation(error.operation), or accept both if the owner agrees to pay twice."

    def __init__(self, what_happened: str = "", what_to_do: str = "", *, operation: "Operation | None" = None,
                 earlier: "Money | None" = None, new: "Money | None" = None):
        super().__init__(what_happened, what_to_do, operation=operation)
        self.earlier, self.new = earlier, new


class RecoverFirst(WWAPError):
    """Records of this agent are missing, so it may have bought this already (WIR-055)."""
    code = "recover-first"
    happened = "Records of this agent are missing, so it may have bought this already."
    todo = "Use agent.recover(passphrase=...). It ends the old working keys and asks every partner what is open."


class StoreProblem(WWAPError):
    """The memory of this agent on disk cannot do this now."""
    code = "store-problem"
    happened = "The store of this agent cannot do this now."
    todo = "Read the text of the error."


class AgentInUse(StoreProblem):
    """Another process has this agent open. Only one can, so that nothing is bought twice."""
    code = "agent-in-use"
    safe_to_retry = True
    happened = "Another process has this agent open."
    todo = "Stop the other one, or open this one with wait=30, which waits so many seconds for it."


class KeyProblem(WWAPError):
    """The keys of this agent cannot do this now."""
    code = "key-problem"
    happened = "The keys of this agent cannot do this now."
    todo = "Read the text of the error."


def _all(kind: type[WWAPError]) -> Iterator[type[WWAPError]]:
    for item in kind.__subclasses__():
        yield item
        yield from _all(item)


_BY_CODE = {kind.code: kind for kind in _all(WWAPError) if kind.code and kind.code.isupper()}
_ENDS = (".", "!", "?")


def _sentence(text: str) -> str:
    text = text.strip()
    return text if not text or text.endswith(_ENDS) else f"{text}."


def of_code(code: str, what_happened: str = "", what_to_do: str = "", *,
            operation: "Operation | None" = None) -> WWAPError:
    """The error for a code of the standard. One without a class here is a plain `WWAPError` with that code."""
    return _BY_CODE.get(code, WWAPError)(_sentence(what_happened), what_to_do, code=code, operation=operation)


def explain(error: Exception, operation: "Operation | None" = None) -> WWAPError:
    """The error for users that stands for one of the inner modules. One for users comes back as it is.

    An exception of another kind is a mistake in a program and is raised again.
    """
    from . import store, wallet
    from .signing import KeysError
    if isinstance(error, WWAPError):
        if operation is not None and error.operation is None:
            error.operation = operation
        return error
    if isinstance(error, standard.Refused):
        return of_code(error.code, error.detail, operation=operation)
    if isinstance(error, Unreadable):
        return NoReply("A reply came back, but it cannot be read.", operation=operation)
    if isinstance(error, wallet.StillOpen):
        return StillOpen(error.what_happened, operation=error.earlier, new=error.new,
                         earlier=error.earlier.held + error.earlier.spent)
    if isinstance(error, wallet.RecoverFirst):
        return RecoverFirst(error.what_happened, operation=operation)
    if isinstance(error, store.StoreError):
        if isinstance(error, store.StoreInUse):
            return AgentInUse(error.what_happened, operation=operation)
        return StoreProblem(error.what_happened, error.what_to_do, operation=operation)
    if isinstance(error, KeysError):
        return KeyProblem(error.what_happened, error.what_to_do, operation=operation)
    raise error


@contextmanager
def explained(operation: "Callable[[], Operation | None] | None" = None) -> Iterator[Any]:
    """Raise every error of the inner modules as the one for users. `operation` gives the purchase that it is about."""
    from .signing import KeysError
    from .store import StoreError
    try:
        yield
    except (standard.Refused, StoreError, KeysError, Unreadable) as error:
        raise explain(error, operation and operation()) from error
