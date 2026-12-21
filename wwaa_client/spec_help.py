"""Offline v5.6 reading guide. No network, signer, worker, or billing calls."""

import re
import sysconfig
from pathlib import Path

from wwaa_core.spec_guide import CLOSURE_CHAPTER, EDITION, SOURCE, lookup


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
    return [], f"No entry for {code} in the available Chapter 40 tables."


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
            "This offline guide covers v5.6 changes, WWAP, commerce closure, "
            "SPINE memory and protected VOUCH holds. See the v5.6 directory "
            "for other topics."
        )
    return {
        "mode": "OFFLINE_GUIDE",
        "edition": EDITION,
        "answer": answer,
        "cited_pages": pages,
        "source": SOURCE + chapter,
    }
