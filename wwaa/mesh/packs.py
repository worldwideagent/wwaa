"""Files for people: packs that carry records and introductions without a connection (MSH-025, MSH-049)."""
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from ..standard.encoding import canonical, digest, parse
from ..standard.errors import Refused
from ..standard.mesh import rules
from ..standard.mesh.carrying import PackReader, held_set, write_pack
from ..standard.mesh.forms import object_names
from ..standard.mesh.joining import read_card, write_card
from ..standard.mesh.upkeep import copy_first
from ..standard.records import Record
from .base import Base
from .keeping import Keeping, evidence_for
from .meeting import Meeting

__all__ = ["PackReport", "card_of", "joining_pack", "pack_of", "read_pack"]

_FOR_EACH_FRAME = rules.MAX_PUT_BYTES // 2


@dataclass(frozen=True)
class PackReport:
    """What a pack had in it. Check `state` before you rely on it."""

    state: str
    """`complete`, `incomplete`, or `unknown` when it has no list at its end."""
    frames: int
    """How many frames could be read."""
    stopped: str | None
    """The code of the fault that ended the reading, or None."""
    kept: int
    known: int
    refused: tuple[tuple[str, str], ...]
    """Name and error code of each record that was not taken."""
    cards: tuple[bytes, ...]
    parcels: tuple[Record, ...]
    nodes: tuple[str, ...]
    """The nodes whose records it had."""
    issuer: str | None
    """Who signed the list at the end, when the signature is good."""


def batches(records: Iterable[Record]) -> list[list[Record]]:
    """Records in the order of MSH-037, in groups that fit into one `put`."""
    result: list[list[Record]] = []
    size = 0
    for record in sorted(records, key=lambda item: 3 if item["type"] in ("wwap.card", "wwap.parcel") else
                         copy_first(item)):
        more = len(canonical(record))
        if not result or len(result[-1]) >= rules.MAX_PUT_OBJECTS or size + more > _FOR_EACH_FRAME:
            result.append([])
            size = 0
        result[-1].append(record)
        size += more
    return result


async def pack_of(records: Iterable[Record], base: Base, sign: Callable[[Record, str], Awaitable[Record]]) -> bytes:
    """A pack with these records, their evidence, and a signed list at the end."""
    bodies = [{"evidence": evidence_for(base, batch).body(), "records": batch, "objects": [], "receipt": False}
              for batch in batches(records)]
    names = [name for body in bodies for name in object_names(body)]
    listed = await sign(held_set(base.me, names, base.now()), "mesh")
    closing = {"evidence": base.evidence.of([base.me]).body(), "records": [listed], "objects": [], "receipt": False}
    return b"".join(write_pack(bodies, closing))


def card_of(meeting: Meeting, own: Record | None, *, days: int = 90) -> bytes:
    """A card with this node and up to 7 contacts that are known longest, in different address groups.

    With more than one node on it, the card still works when the first one stops.
    """
    base = meeting.base
    peers: list[dict[str, Any]] = []
    if own is not None and (at := _card_places(own["at"])):
        peers.append({"id": base.me, "at": at})
    groups: Counter[str] = Counter()
    others = [contact for contact in meeting.contacts if contact.live(base.now()) and _card_places(contact.at)]
    for contact in sorted(others, key=lambda item: item.since):
        if groups[contact.group] < rules.GROUP_LIMIT and len(peers) < 8:
            groups[contact.group] += 1
            peers.append({"id": contact.node, "at": _card_places(contact.at)})
    if not peers:
        raise ValueError("This node has no address and knows nobody who has one")
    return write_card(peers, base.now() + timedelta(days=days), base.mesh)


def _card_places(at: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{"binding": place["binding"], "address": place["address"]} for place in at][:4]


async def joining_pack(meeting: Meeting, own: Record | None, sign: Callable[[Record, str], Awaitable[Record]]) -> bytes:
    """A pack with which somebody can join: a card, and the records of the nodes on it."""
    card = card_of(meeting, own)
    names = [peer["id"] for peer in read_card(card, meeting.base.mesh)["peers"]]
    records = [record for name in names if (record := own if name == meeting.base.me else meeting.record_of(name))]
    return await pack_of([parse(card), *records], meeting.base, sign)


def read_pack(raw: bytes, keeping: Keeping) -> PackReport:
    """Read a pack from a stranger. What it brings is checked like everything from the network."""
    base, reader = keeping.base, PackReader(raw)
    kept, known, refused, cards, parcels, nodes = 0, 0, [], [], [], []
    for body in reader:
        offered = keeping.offered(body["evidence"])
        for record in body["records"]:
            kind = record.get("type")
            if kind == "wwap.card":
                cards.append(canonical(record))
                continue
            if kind == "wwap.parcel":
                parcels.append(record)
                continue
            try:
                result = keeping.take(record, offered.verify)
            except Refused as error:
                refused.append((digest(record), error.code))
                continue
            kept += result.status == "kept"
            known += result.status == "known"
            if result.status == "refused":
                refused.append((result.name, result.code or ""))
            elif kind == "wwap.node":
                nodes.append(record["issuer"])
        refused += [(name, "NOT_WANTED") for name in object_names(body)[len(body["records"]):]]
    issuer = None
    if reader.closing is not None:
        listed = reader.closing["records"][0]
        try:
            keeping.offered(reader.closing["evidence"]).verify(listed)
            issuer = listed["issuer"]
        except Refused as error:
            refused.append((digest(listed), error.code))
    return PackReport(reader.state, reader.frames, reader.code, kept, known, tuple(refused), tuple(cards),
                      tuple(parcels), tuple(nodes), issuer)

