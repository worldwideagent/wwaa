"""Page-grounded v5.6 explanations shared by the CLI and citation service."""

import re
from typing import NamedTuple

EDITION = "5.6"
SPEC_REVISION = "af4baeabf8513842edb4bbfb9ea3acb21a863a7b"
SOURCE = (
    f"https://github.com/worldwideagent/wwaa-spec/blob/{SPEC_REVISION}/docs/v{EDITION}/"
)
CLOSURE_CHAPTER = "40-commerce-closure-and-replacement.md"


class Guide(NamedTuple):
    procedure_id: str
    chapter: str
    pages: tuple[int, ...]
    answer: str


CHANGES = Guide(
    "WWAA-EDITION",
    CLOSURE_CHAPTER,
    (723, 725, 726, 728, 731),
    "WWAA v5.6 adds Chapter 40 on recovering from an uncertain purchase. "
    "The broker keeps the original reservation until the responsible owners "
    "supply durable closure evidence. The client retains portable receipts, "
    "reconciles payment separately and permits at most one authorized replacement "
    "for the same need. Page 726 maps earlier v5.3 citations to this edition.",
)
EXCHANGE = Guide(
    "WWAP-EXCHANGE",
    "04-exchange-and-assurance.md",
    (115, 116, 117, 118),
    "WWAP is WWAA's protocol for exchanging requests, results and evidence "
    "between agents. A client discovers a publisher, checks its identity and "
    "authority, and accepts a scoped quote. The publisher binds the result "
    "to the request and terms. A signature alone cannot establish the truth "
    "of an answer. WWAP-ROUTE helps locate a publisher. The draft describes "
    "HTTPS discovery at /wwap/manifest. "
    "This node also carries WWAP/5.3 frames over secure WebSockets.",
)
RECOVERY = Guide(
    "BROKER-UNKNOWN",
    CLOSURE_CHAPTER,
    (724, 728, 731, 732, 733, 738),
    "Keep UNKNOWN exposure reserved after a lost reply. Even signed NOT_FOUND "
    "or quote expiry cannot prove non-execution. STATUS reads the original "
    "outcome without acting. Retry EXECUTE only for the same authorized "
    "operation while the provider's idempotency guarantee holds. On withdrawal, "
    "stop execution retries and separately authorize CLOSE against the original "
    "instruction. A silent owner leaves the case open for review.",
)
REPLACEMENT = Guide(
    "WWAP-COMMERCE-CLOSE",
    CLOSURE_CHAPTER,
    (728, 731, 733, 735, 736, 742),
    "WWAP-COMMERCE-CLOSE/1.0 requires evidence from every responsible owner, "
    "including capacity, delegated work and payment. FENCED_UNUSED proves prior "
    "non-use and prevents future execution. A missing reply does neither. "
    "Account for actual effects, refunds and fees once. Only after closure, "
    "check remaining need, current authority and funding. Admit at most one "
    "successor per exclusive slice and generation.",
)
PAYMENT = Guide(
    "CLOSURE-PAYMENT",
    CLOSURE_CHAPTER,
    (735, 736, 743),
    "Keep uncertain amounts reserved until the payment owner confirms the "
    "outcome. Record the original charge, final refund and retained fees once. "
    "For a budget of 10, a charge of 8 and a final refund of 6 leave 8 available "
    "if the mandate restores refunds, or only 2 under a gross limit. A refund "
    "alone cannot authorize a replacement.",
)
PROTECTED = Guide(
    "VOUCH-PROTECTED",
    "39-conserved-decay-and-protected-commitments.md",
    (493, 497, 501, 503, 504, 505),
    "Reserve full exposure before dispatch. Indexed private holdings continue "
    "to decay. Fund the protected principal through a bounded horizon, preserve "
    "the refund reference and settle each outcome in shares. An unresolved "
    "claim still needs recovery when its funded horizon expires.",
)


def lookup(question: str) -> Guide | None:
    """Recognize protocol terms in context. A generic 'status' need not mean WWAP."""
    text = " ".join(re.findall(r"[a-z0-9]+(?:\.[0-9]+)*", question.lower()))
    words = set(text.split())
    topic = re.sub(
        r"^(?:what is |what s |explain |define |describe )(?:the |a )?", "", text
    )

    def mentions(*groups: str) -> bool:
        """Require at least one whole term from each group of synonyms."""
        return all(not words.isdisjoint(group.split()) for group in groups)

    if (
        re.fullmatch(r"(?:wwaa )?v?5\.6(?: edition)?", topic)
        or re.search(r"\b(?:new|changed) in (?:wwaa|v?5\.6)\b", text)
        or mentions("v5.6 5.6", "changed changes differences changelog compare vs")
    ):
        return CHANGES
    if mentions("protected", "commitment commitments claim claims"):
        return PROTECTED
    if mentions(
        "refund refunds reversal void",
        "payment charge budget mandate capture gross net",
    ):
        return PAYMENT
    if (
        mentions("closure rebook rebooking booking")
        or topic
        in {"replacement", "successor", "cancellation", "fence", "wwap commerce"}
        or re.search(
            r"\b(?:fenced unused|effect final|effect reversed|commerce close|signed refusal)\b",
            text,
        )
        or mentions("again second", "buy purchase book")
        or mentions(
            "switch replace replacement change cancel fence successor",
            "order purchase provider providers vendor vendors booking",
        )
    ):
        return REPLACEMENT
    if (
        mentions(
            "ack acknowledgement acknowledgment broker retry retries timeout withdrawal"
        )
        or topic in {"unknown", "not found", "expiry"}
        or ("not found" in text and mentions("order purchase signed unsigned wwap"))
        or mentions("lost dropped missing", "reply response")
        or mentions("expiry expired", "quote offer order")
        or mentions(
            "close status execute unknown",
            "command instruction operation order purchase checkout",
        )
        or mentions("close", "status")
        or re.fullmatch(r"(?:wwap )?(?:close|status|execute|unknown)", topic)
    ):
        return RECOVERY
    if topic == "wwap" or mentions(
        "wwap",
        "discovery discover route transport wire manifest protocol version exchange 5.3 5.6 work mean",
    ):
        return EXCHANGE
    return None
