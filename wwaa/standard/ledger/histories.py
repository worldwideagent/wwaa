"""Compare histories of already covered checkpoints (LDG-006, LDG-023, LDG-024)."""
from collections.abc import Sequence
from typing import Literal

from ..data import schema
from ..encoding import digest, unb64
from ..mesh import tree
from ..mesh.rules import TILE_NAMES
from ..records import Record, require
from .forms import check
from .groups import bound


def _size(history: Record) -> int:
    summary = {key: history.get(key) for key in ("size", "root")}
    schema.definition("urn:wwap:schema:ledger:1#/$defs/ledger.size_and_root")(summary, "history")
    return int(summary["size"])


def _path(size: int, index: int, tiles: Sequence[str]) -> bytes:
    """Ledger encodes each tile separately. Check the boundaries before joining them."""
    bound(type(index) is int and 0 <= index < size)
    parts = []
    for text in tiles:
        bound(size > 0)
        index //= TILE_NAMES
        tile = unb64(text)
        bound(len(tile) == tree.tile_bytes(size, index))
        parts.append(tile)
        size = (size + TILE_NAMES - 1) // TILE_NAMES if size > TILE_NAMES else 0
    bound(size == 0)
    return b"".join(parts)


def leaf(history: Record, position: int, tiles: Sequence[str]) -> str:
    """Read the entry digest at a position using the covered size and root."""
    size = _size(history)
    return tree.leaf_at(position, size, _path(size, position, tiles), history["root"])


def resume(checkpoint: Record, last: Record, tiles: Sequence[str]) -> tree.RunningRoot:
    """Bind the final entry and every tile to a covered checkpoint (LDG-042)."""
    size = _size(checkpoint)
    check(last, "wwap.entry")
    bound(last["book"] == checkpoint["book"] and last["position"] == str(size - 1))
    return tree.RunningRoot.resume(digest(last), size, _path(size, size - 1, tiles), checkpoint["root"])


def extends(earlier: Record, later: Record, tiles: Sequence[str]) -> bool:
    """Return false for a different prefix. An invalid proof raises BINDING_MISMATCH."""
    old, size = _size(earlier), _size(later)
    if not old:
        bound(not tiles)
        return earlier["root"] == tree.EMPTY_ROOT
    if old == size and not tiles:
        return earlier["root"] == later["root"]
    path = _path(size, old - 1, tiles)
    return tree.earlier_root(old, size, path, later["root"]) == earlier["root"]


def older_entry(certified: Record, present: Record | None, tiles: Sequence[str]) -> Literal["act", "wait"]:
    """Decide whether a previously unseen entry can be used after a change of term or epoch.

    Supply the covered checkpoint of its certificate and the covered checkpoint of
    the present term and epoch, if known. The caller verifies both quorums first.
    Keep the certificate while waiting. Only a proven disagreement stops the book.
    """
    check(certified, "wwap.checkpoint")
    if present is None:
        return "wait"
    check(present, "wwap.checkpoint")
    bound(certified["book"] == present["book"])
    current = int(present["term"]), int(present["epoch"])
    previous = int(certified["term"]), int(certified["epoch"])
    if current < previous or int(present["size"]) < int(certified["size"]):
        return "wait"
    require(extends(certified, present, tiles), "BOOK_CONFLICT", "The histories disagree on a certified entry")
    return "act"
