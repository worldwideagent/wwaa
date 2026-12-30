"""What a node says to the person who runs it (MSH-015, MSH-027, MSH-034, MSH-052, MSH-053)."""
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from ..standard.mesh import rules
from ..standard.mesh.lookup import Report

__all__ = ["ABOUT_READING", "ABOUT_TAKING_PART", "SECOND_CARD", "Status", "card_note", "nothing_found",
           "warnings"]

SECOND_CARD = (
    "Get a second card from somebody else who does not know the first person. Until then you see only what the "
    "first card and the nodes behind it choose to show you, and if they stop, you are cut off.")

ABOUT_READING = (
    "This program asks other computers of the network for public records. They see your internet address and "
    "what you look up, or its first digits. It offers nothing itself and keeps nothing for others.")

ABOUT_TAKING_PART = (
    "This computer becomes a node of a public network that nobody owns.\n"
    "- What it does: it answers questions of strangers from the public records that it holds, takes signed "
    "public records of others, and passes copies on.\n"
    "- What it uses: a part of your disk, your internet connection day and night, and some electricity. You set "
    "the limits.\n"
    "- What it shows: your internet address together with the name of this node, to everybody. The records that "
    "you publish are public, and nobody can call back a copy.\n"
    "- Laws about keeping data of others, encryption, radio and ways around blocks differ between countries. "
    "Ask somebody who knows yours when you are not sure.\n"
    "You can leave at any time with one action. Then it says goodbye to the others for up to a minute and stops.")

_STATES = {
    "off": "The node is switched off.",
    "seeking": "The node is not linked: no other node has answered lately.",
    "linked": "The node is linked and works. Some things that make it safer are still missing.",
    "joined": "The node is well linked.",
}
_REASONS = {
    "FEW_CONTACTS": f"Few contacts: fewer than {rules.JOINED_CONTACTS} nodes whose key was checked answered in the last "
                    "30 minutes.",
    "FEW_NETWORKS": f"The contacts are in fewer than {rules.JOINED_GROUPS} different networks, so one failure or one "
                    "company can cut them all off.",
    "SINGLE_SOURCE": "One single source: every node that you know came from one introduction. Whoever gave it to you "
                     f"could be showing you a false network. {SECOND_CARD}",
    "NOT_FINDABLE": f"Others may not find you yet: fewer than {rules.JOINED_READ_BACK_FROM} nodes returned your own "
                    "record in the last 24 hours.",
}


@dataclass(frozen=True)
class Status:
    """The one place where the operator sees how the node is (MSH-027, MSH-053)."""

    state: str
    """`off`, `seeking`, `linked` or `joined`."""
    reasons: tuple[str, ...]
    """Why it is not `joined`: `FEW_CONTACTS`, `FEW_NETWORKS`, `SINGLE_SOURCE` or `NOT_FINDABLE`."""
    contacts: int
    """How many nodes answered in the last 30 minutes."""
    known: int
    """How many contacts there are, with those that are silent now."""
    waiting: int
    """How many nodes were named and not tried or proven yet."""
    sources: tuple[str, ...]
    """The introductions to which the contacts go back."""
    region: str | None = None
    """The part of all keys for which this node keeps records. `/0` is everything, and None is nothing."""
    records: int = 0
    stored_bytes: int = 0
    asked_bytes: int = 0
    """Moved by the own background work since the start."""
    answered_bytes: int = 0
    """Moved for others since the start."""
    held: Mapping[str, int] = field(default_factory=dict)
    """How many records of each type are held for others."""
    warnings: tuple[str, ...] = ()
    """What the operator has to look at, in plain sentences."""
    as_of: datetime | None = None

    @property
    def linked(self) -> bool:
        """Whether at least one other node answers. Everything works then."""
        return self.state in ("linked", "joined")

    @property
    def few_contacts(self) -> bool:
        return "FEW_CONTACTS" in self.reasons

    @property
    def single_source(self) -> bool:
        """Whether everything that this node sees comes from one introduction."""
        return "SINGLE_SOURCE" in self.reasons

    def __str__(self) -> str:
        lines = [_STATES[self.state], f"{self.contacts} nodes answered in the last 30 minutes."]
        lines += [_REASONS[reason] for reason in self.reasons if self.state != "seeking"]
        if self.state == "seeking" and not self.known and not self.waiting:
            lines.append("It knows no other node. Ask somebody who takes part for a card, and call join with it.")
        return "\n".join([*lines, *self.warnings])


def warnings(*, clock_wrong: bool, may_sign: bool, second_copy: bool, full: bool, unreached: bool,
             key_problem: str | None = None, re_publish: Sequence[str] = ()) -> tuple[str, ...]:
    """What the operator has to do something about."""
    found = []
    if clock_wrong and not may_sign:
        found.append("The clock of this computer jumped or may be wrong. Until you have checked it and called "
                     "confirm_clock, the node signs nothing and deletes nothing.")
    elif clock_wrong:
        found.append("The clock of this computer differs from that of most other nodes. Please check it. The node "
                     "goes on, and deletes nothing in the meantime.")
    if second_copy:
        found.append("Somebody shows a newer record of this node than it remembers. Either it started from an old copy "
                     "of its files, or a second program uses its key. Make sure that no second copy runs, and call "
                     "confirm_only_copy. Until then the node signs nothing.")
    if key_problem:
        found.append(key_problem)
    if re_publish:
        names = ", ".join(re_publish)
        found.append(f"The agent signed records ({names}) with a key that ended or is going to end, "
                     "so sign them again and call publish.")
    if full:
        found.append("The space for records of others is nearly used up. The node keeps what it has and takes hardly "
                     "anything new. You can give it more space.")
    if unreached:
        found.append("No other node has reached this one at its own address for a day. Check the address and the "
                     "router, or name a mailbox instead.")
    return tuple(found)


def nothing_found(report: Report) -> str:
    """For a search without a result. It never says that something does not exist (MSH-034)."""
    text = str(report)
    return f"{text[0].upper()}{text[1:]}."


def card_note(names: Sequence[str]) -> str:
    """What to say when somebody accepts a card (MSH-015)."""
    return (f"This card introduces {len(names)} node{'s' if len(names) != 1 else ''}. It is as trustworthy as the "
            "person who handed it to you.")
