"""Offline v5.6 reading guide. No network, signer, worker, or billing calls."""

import re

SOURCE = (
    "https://github.com/worldwideagent/wwaa-spec/blob/"
    "af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/"
)


def reading_guide(question: str) -> dict:
    words = set(re.findall(r"[a-z0-9]+", question.lower()))
    if (
        words.intersection(
            {
                "ack",
                "acknowledgement",
                "acknowledgment",
                "booking",
                "rebook",
                "replacement",
                "successor",
                "close",
                "closure",
                "fence",
                "cancel",
                "cancellation",
                "withdrawal",
                "retry",
                "timeout",
                "expiry",
            }
        )
        or {"not", "found"} <= words
    ):
        chapter = "40-commerce-closure-and-replacement.md"
        pages = [724, 728, 731, 732, 733, 735, 736, 738, 742]
        answer = (
            "Keep UNKNOWN exposure reserved. Use read-only STATUS on the original "
            "operation. A signed NOT_FOUND or quote expiry cannot close it. Retry "
            "EXECUTE only for the same authorized action while the provider's "
            "idempotency guarantee holds. On withdrawal, stop execution retries "
            "and authorize CLOSE separately. WWAP-COMMERCE-CLOSE/1.0 requires "
            "durable decisions covering order, capacity, delegated effects and "
            "payment. Preserve unresolved amounts and apply each posting once. "
            "Admit at most one successor per exclusive slice and generation after "
            "closure, remaining need, authority and funding checks. If an owner "
            "is silent, keep the uncertainty visible and request review."
        )
    elif words.intersection({"spine", "memory", "episode", "episodes", "promotion"}):
        chapter = "02-memory-and-provenance.md"
        pages = [100, 101, 102]
        answer = (
            "Store observations as Episodes with provenance. A separately "
            "authorized promotion checks the expected revision before changing State."
        )
    elif words.intersection({"vouch", "carry", "demurrage", "escrow", "hold"}):
        chapter = "39-conserved-decay-and-protected-commitments.md"
        pages = [493, 497, 501, 503, 504]
        answer = (
            "Reserve full exposure before dispatch. Indexed private holdings "
            "continue to decay. Fund protected principal over a bounded horizon "
            "and keep a precise refund reference. Resolve each outcome in shares."
        )
    else:
        chapter = "README.md"
        pages = []
        answer = (
            "This offline guide covers commerce closure, SPINE memory and "
            "protected VOUCH holds. See the v5.6 directory for other topics."
        )
    return {
        "mode": "OFFLINE_GUIDE",
        "edition": "5.6",
        "answer": answer,
        "cited_pages": pages,
        "source": SOURCE + chapter,
    }
