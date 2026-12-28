"""Compare covered heads and rebuild a copy from multiple holders (LDG-026)."""
from collections.abc import Iterable, Sequence

from ..data import schema
from ..encoding import digest
from ..mesh.tree import RunningRoot
from ..records import Record, require
from .book import replay
from .forms import check
from .groups import bound


def _order(head: Record) -> tuple[int, int, int, str]:
    return int(head["term"]), int(head["epoch"]), int(head["size"]), head["issued_at"]


def _roots(names: Sequence[str], sizes: set[int]) -> dict[int, str]:
    # A single pass suffices, even when the inputs are out of order.
    history = RunningRoot()
    roots = {0: history.root}
    validate = schema.definition("urn:wwap:schema:core:1#/$defs/digest")
    for name in names:
        validate(name, "name")
        history.add(name)
        if history.count in sizes:
            roots[history.count] = history.root
    return roots


def report(book: str, checkpoints: Sequence[Record], names: Sequence[str],
           entries: Iterable[Record], *, first_term: Record | None = None) -> Record:
    """Report missing positions and conflicts even if no complete copy was found.

    The caller verifies the covered checkpoints and their term chains first.
    Supply the digests from the tiles of the newest checkpoint in order,
    and the available entries in any order. Supply first_term for a carry-over.
    A longer history in an earlier term or epoch still needs a prefix proof.
    """
    require(bool(checkpoints), "EVIDENCE_MISSING", "Supply a covered checkpoint")
    for head in checkpoints:
        check(head, "wwap.checkpoint")
        bound(head["book"] == book)
    rank = max(map(_order, checkpoints))
    sizes = [int(h["size"]) for h in checkpoints]
    bound(len(names) == rank[2])
    prefixes = _roots(names, set(sizes))
    matching = [h for h in checkpoints if _order(h) == rank and h["root"] == prefixes[len(names)]]
    bound(bool(matching))
    newest = matching[0]
    longer = [i for i, size in enumerate(sizes) if size > len(names)]
    conflicts = [i for i, size in enumerate(sizes) if size in prefixes and prefixes[size] != checkpoints[i]["root"]]

    if first_term is not None:
        bound(digest(first_term) == book)
    found = {digest(e): e for e in entries}
    missing = [str(i) for i, name in enumerate(names) if name not in found]
    if not missing:
        replay(newest, (found[name] for name in names), first_term=first_term)
        bound(all(h["state"] == newest["state"] for h in matching))

    result = {"size": newest["size"], "issued_at": newest["issued_at"],
              "missing": missing, "conflicts": conflicts}
    if longer:
        result["longer"] = longer
    return result
