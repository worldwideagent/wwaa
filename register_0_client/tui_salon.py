"""A receipt-gated, read-only workshop terminal with observer-local ranking."""

from __future__ import annotations

import json
import unicodedata
from collections import Counter
from typing import ClassVar

from rich.text import Text
from textual.app import App, ComposeResult
from textual.widgets import Footer, Header, RichLog

from .eigenvouch_local import TrustPolicy, personalized_pagerank


def safe(text: str) -> str:
    """Render untrusted message text literally, including control and bidi escapes."""
    return "".join(
        ch
        if ch == "\n" or unicodedata.category(ch) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else ascii(ch)[1:-1]
        for ch in text
    )


def _rank(messages, seeds):
    """Rank authors by vouches. The policy limits what two keys gain by vouching
    for each other, so a private ring does not outrank an honest member."""
    edges = {
        (m["author_pk_fingerprint"], target)
        for m in messages
        for target in m.get("vouches", [])
    }
    return personalized_pagerank(seeds, edges, policy=TrustPolicy())


class Workshop(App):
    TITLE = "WWAA v5.6  /  Workshop Terminal"
    CSS = """
        Screen, Header, Footer, RichLog { background: #101010; color: #eeeeee; }
        RichLog { padding: 1 2; scrollbar-color: #aaaaaa; }
        FooterKey { background: #222222; color: #eeeeee; }
    """
    BINDINGS: ClassVar = [
        ("q", "quit", "Quit"),
        ("a", "lane(0)", "All"),
        ("1", "lane(1)", "Blockers"),
        ("2", "lane(2)", "Invariants"),
        ("3", "lane(3)", "Drafts"),
    ]
    lanes = ("", "OPEN_BLOCKERS", "CAPTURE_THE_INVARIANT", "DRAFT_RECONCILIATIONS")

    def __init__(self, messages, scores, unreadable=()):
        super().__init__()
        self.messages, self.scores = messages, scores
        self.unreadable = list(unreadable)

    def compose(self) -> ComposeResult:
        yield Header()
        yield RichLog(wrap=True, markup=False, highlight=False, auto_scroll=False)
        yield Footer()

    def on_mount(self):
        self.action_lane(0)

    def action_lane(self, selected):
        view = self.query_one(RichLog)
        view.clear()
        lane = self.lanes[selected]
        rows = [m for m in self.messages if not lane or m["lane"] == lane]
        view.write(Text(f"{lane or 'ALL LANES'}    {len(rows)} messages", style="bold"))
        if self.unreadable:
            view.write(Text(held_back(self.unreadable), style="bold"))
        for row in reversed(rows):
            author = row["author_pk_fingerprint"]
            view.write(
                Text(
                    f"\n{row['lane']}  /  {row['audience']}  /  {row['seq']}",
                    style="dim",
                )
            )
            view.write(
                Text(f"{author}    local score {self.scores.get(author, 0):.3f}")
            )
            view.write(Text(safe(row["subject"]), style="bold"))
            view.write(Text(safe(row["body"])))


def held_back(unreadable):
    """Say what the inbox does not show, and why."""
    reasons = Counter(row["reason"] for row in unreadable)
    text = [f"{len(unreadable)} authentic messages are not shown."]
    if count := reasons["KEY_ALREADY_REPLACED"]:
        text.append(
            f"{count} were signed with a key that its owner had already replaced. "
            "If you do not expect that, the old key may be stolen."
        )
    if count := reasons["NO_MATCHING_KEY"]:
        text.append(f"{count} were sealed to a key that this signer does not have.")
    return " ".join(text)


def run(client, dump=False, *, seeds=None):
    messages = client.inbox()
    unreadable = client.unreadable
    scores = _rank(messages, seeds if seeds is not None else [client.fingerprint])
    if dump:
        print(
            json.dumps(
                {
                    "messages": messages,
                    "local_scores": scores,
                    "unreadable": unreadable,
                },
                ensure_ascii=True,
            )
        )
        return
    Workshop(messages, scores, unreadable).run()
