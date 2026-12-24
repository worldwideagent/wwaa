"""Offline v5.6 reading guide. No network, signer, worker, or billing calls."""

import re
import sysconfig
from pathlib import Path

from wwaa_core.spec_guide import CLOSURE_CHAPTER, EDITION, SOURCE, lookup


_LATER = (
    "No entry for {name} in {where}. This guide holds the v5.6 edition only. The name "
    "may belong to a later edition or to another chapter. Search a node that serves "
    "the current edition at /api/spec-search?q={name}, or read the bundled "
    f"spec/v{EDITION}/llms-full.txt."
)


def _closure_row(code: str) -> tuple[list[int], str]:
    """Use the actual table row from the checked-out or wheel-installed guide."""
    relative = Path("spec") / f"v{EDITION}" / "10-commerce-closure.md"
    for base in (
        Path(__file__).resolve().parents[1],
        Path(sysconfig.get_path("data")) / "share/wwaa-sdk",
    ):
        path = base / relative
        if not path.is_file():
            continue
        page = None
        for line in path.read_text(encoding="utf-8").splitlines():
            heading = re.match(r"^### \[PDF page (\d+)]", line)
            if heading:
                page = int(heading[1])
            elif page and line.startswith(f"| {code} /"):
                return [page], line.strip("| ")
        break
    return [], _LATER.format(name=code, where="the available Chapter 40 tables")


# Requirement names and lettered folios outside the closure tables of this edition.
# A bare 30s or 7d is a duration, so a folio needs its word in front.
_OTHER_ID = re.compile(
    r"\b((?:CORE|DEC|LIQ|CLS|CMP|SIG|CRY|CHN)-[A-Z]*-?\d{1,3})\b"
    r"|\b(?:folios?|pages?|pp?\.)\s*(\d{1,3}[a-z])\b",
    re.IGNORECASE,
)


def reading_guide(question: str) -> dict:
    words = set(re.findall(r"[a-z0-9]+", question.lower()))
    code = re.search(
        r"\b(?:CLS-(?:T\d\d|\d{3})|CORE-(?:9[5-9]|100)|DEC-(?:21[5-9]|22[0-6]))\b",
        question,
        re.IGNORECASE,
    )
    if code:
        chapter = CLOSURE_CHAPTER
        pages, answer = _closure_row(code[0].upper())
    elif other := _OTHER_ID.search(question):
        chapter, pages = "README.md", []
        name = other[1].upper() if other[1] else other[2].lower()
        answer = _LATER.format(name=name, where="this offline guide")
    elif guide := lookup(question):
        chapter, pages, answer = guide.chapter, list(guide.pages), guide.answer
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
            "This is not an answer to your question. This offline guide covers v5.6 "
            "changes, WWAP, commerce closure, SPINE memory and protected VOUCH holds. "
            "See the v5.6 directory for other topics. To set up a client or a signer, "
            "read README.md of the SDK or run wwaa-client doctor. For the parts that "
            "this SDK implements, run wwaa-client scope."
        )
    return {
        "mode": "OFFLINE_GUIDE",
        "edition": EDITION,
        "answer": answer,
        "cited_pages": pages,
        "source": SOURCE + chapter,
    }
