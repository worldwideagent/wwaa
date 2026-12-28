"""Lists of names, their roots, files in pieces and feeds (MSH-004, MSH-005, MSH-013).

A tile is the joined digests of up to 16 names. The names of the tiles are the next list,
until one tile is left. A path is the tiles that lead from one position to the root, joined,
the bottom one first.
"""
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from hashlib import shake_256
from typing import Any

from ..encoding import DIGEST_ALGORITHM, parse_time, raw_digest
from ..records import counter
from . import rules
from .bundled import require
from .rules import TILE_NAMES

_SIZE = 64
_PREFIX = f"{DIGEST_ALGORITHM}:"
EMPTY_ROOT = raw_digest(b"")


def _bytes(name: str) -> bytes:
    require(name.startswith(_PREFIX), "BINDING_MISMATCH", "All names of a list have the digest algorithm of its root")
    return bytes.fromhex(name.removeprefix(_PREFIX))


def _above(count: int) -> int:
    return -(-count // TILE_NAMES)


def names_in(tile: bytes) -> list[str]:
    """The names that a tile joins."""
    return [_PREFIX + tile[start:start + _SIZE].hex() for start in range(0, len(tile), _SIZE)]


def tile_bytes(count: int, group: int) -> int:
    """The length of tile number `group` in a list of `count` names."""
    return _SIZE * min(TILE_NAMES, count - TILE_NAMES * group)


class Tree:
    """All tiles over a list of names that is held completely."""

    def __init__(self, names: Iterable[str]):
        level = [_bytes(name) for name in names]
        self.count = len(level)
        self.levels: list[list[bytes]] = []
        while level:
            tiles = [b"".join(level[start:start + TILE_NAMES]) for start in range(0, len(level), TILE_NAMES)]
            self.levels.append(tiles)
            level = [_bytes(raw_digest(tile)) for tile in tiles] if len(tiles) > 1 else []

    @property
    def root(self) -> str:
        return raw_digest(self.levels[-1][0]) if self.levels else EMPTY_ROOT

    def path(self, index: int) -> bytes:
        """The tiles that prove the name at `index`."""
        if not 0 <= index < self.count:
            raise IndexError("There is no such position")
        tiles = []
        for level in self.levels:
            index //= TILE_NAMES
            tiles.append(level[index])
        return b"".join(tiles)

    def tiles(self) -> dict[str, bytes]:
        """Every tile by its name, as objects to serve."""
        return {raw_digest(tile): tile for level in self.levels for tile in level}


class RunningRoot:
    """The root and count of a list whose names come one after another. It keeps only one tile of each level."""

    def __init__(self) -> None:
        self.count = 0
        self._open: list[list[bytes]] = []

    @classmethod
    def resume(cls, last: str, count: int, tiles: bytes, root: str) -> "RunningRoot":
        """Continue a nonempty list using only the proven path of its last name."""
        steps = _proven(count - 1, count, tiles, root)
        bottom, position = steps[0]
        require(_name_at(bottom, position) == _bytes(last), "BINDING_MISMATCH", "Another last name")
        history = cls()
        history.count = count
        # Keep the final leaf. Above it keep only its left siblings, since
        # root and add compute the rightmost branch from the level below.
        for level, (tile, place) in enumerate(steps):
            length = place + (level == 0)
            history._open.append([_name_at(tile, i) for i in range(length)])
        return history

    def add(self, name: str) -> None:
        self.count += 1
        value, level = _bytes(name), 0
        while True:
            if level == len(self._open):
                self._open.append([])
            tile = self._open[level]
            if len(tile) < TILE_NAMES:
                tile.append(value)
                return
            full, self._open[level] = b"".join(tile), [value]
            value, level = _bytes(raw_digest(full)), level + 1

    @property
    def root(self) -> str:
        carry: list[bytes] = []
        for tile in self._open:
            row = [*tile, *carry]
            carry = [_bytes(raw_digest(b"".join(row[start:start + TILE_NAMES])))
                     for start in range(0, len(row), TILE_NAMES)]
        if len(carry) > 1:
            carry = [_bytes(raw_digest(b"".join(carry)))]
        return _PREFIX + carry[0].hex() if carry else EMPTY_ROOT


def _walk(index: int, count: int, tiles: bytes) -> Iterator[tuple[bytes, int]]:
    """Cut a path into its tiles, each with the place of the position in it. The depth comes from `count`."""
    start = 0
    while True:
        group, place = divmod(index, TILE_NAMES)
        size = tile_bytes(count, group)
        tile = tiles[start:start + size]
        require(len(tile) == size, "BINDING_MISMATCH", "A tile of the path is missing")
        yield tile, place
        start += size
        index, count = group, _above(count)
        if count == 1:
            break
    require(start == len(tiles), "BINDING_MISMATCH", "The path has more bytes than its tiles need")


def _name_at(tile: bytes, place: int) -> bytes:
    return tile[_SIZE * place:_SIZE * (place + 1)]


def _proven(index: int, count: int, tiles: bytes, root: str) -> list[tuple[bytes, int]]:
    """The tiles of a path, after each was found in the one above it and the last one under `root`."""
    require(0 <= index < count, "BINDING_MISMATCH", "The position is not in the list")
    steps = list(_walk(index, count, tiles))
    above = [_name_at(tile, place) for tile, place in steps[1:]] + [_bytes(root)]
    require(all(_bytes(raw_digest(tile)) == name for (tile, _), name in zip(steps, above)), "BINDING_MISMATCH",
            "The path does not lead to the root")
    return steps


def leaf_at(index: int, count: int, tiles: bytes, root: str) -> str:
    """Read one name only after verifying the path against the signed count and root."""
    tile, place = _proven(index, count, tiles, root)[0]
    return _PREFIX + _name_at(tile, place).hex()


def check_path(name: str, index: int, count: int, tiles: bytes, root: str) -> None:
    """Refuse unless the list with this root and count has `name` at `index` (MSH-004).

    Take `count` from the signed record that states the root, never from the data.
    """
    tile, place = _proven(index, count, tiles, root)[0]
    require(_name_at(tile, place) == _bytes(name), "BINDING_MISMATCH", "The list has another name at this position")


def earlier_root(old: int, count: int, tiles: bytes, root: str) -> str:
    """The root over the first `old` names of a longer list (MSH-004).

    `tiles` is the path of position `old` - 1 in the longer list, and is checked against
    its `root` first. For `old` 0 it is empty.
    """
    require(0 <= old <= count, "BINDING_MISMATCH", "The earlier list is longer than the later one")
    if old == 0:
        return EMPTY_ROOT
    carry = b""
    for tile, place in _proven(old - 1, count, tiles, root):
        carry = _bytes(raw_digest(tile[:_SIZE * place] + (carry or _name_at(tile, place))))
        if old <= TILE_NAMES:
            break
        old = _above(old)
    return _PREFIX + carry.hex()


def path_from(tiles: Mapping[str, bytes], root: str, count: int, index: int) -> tuple[bytes | None, str]:
    """Join a path from single tiles that are held by name, from the root down.

    Returns the path and the root, or None and the name of the first tile that is missing.
    """
    require(0 <= index < count, "BINDING_MISMATCH", "The position is not in the list")
    rows = [(index, count)]
    while rows[-1][1] > TILE_NAMES:
        position, size = rows[-1]
        rows.append((position // TILE_NAMES, _above(size)))
    name, path = root, b""
    for position, size in reversed(rows):
        tile = tiles.get(name)
        if tile is None:
            return None, name
        group, place = divmod(position, TILE_NAMES)
        require(len(tile) == tile_bytes(size, group), "BINDING_MISMATCH", "A tile has the length of another list")
        path = tile + path
        name = names_in(tile)[place]
    return path, root


# Files

@dataclass(frozen=True)
class FileSummary:
    """What a `wwap.held` record or a parcel states about a file."""
    name: str
    root: str
    count: int
    size: int

    def members(self) -> dict[str, str]:
        return {"name": self.name, "root": self.root, "count": counter(self.count), "size": counter(self.size)}


def pieces_in(size: int) -> int:
    """How many pieces a file of this size has (MSH-012)."""
    return -(-size // rules.PIECE_BYTES)


def piece_size(size: int, index: int) -> int:
    """The length that piece `index` of a file has."""
    require(0 <= index < pieces_in(size), "BINDING_MISMATCH", "The file has no such piece")
    return min(rules.PIECE_BYTES, size - index * rules.PIECE_BYTES)


def summarize(chunks: bytes | Iterable[bytes]) -> tuple[FileSummary, Tree]:
    """Name and tree of a file (MSH-005). Give the bytes, or parts of any length in their order."""
    whole = shake_256(f"{DIGEST_ALGORITHM}\0wwap.raw/1\0".encode("ascii"))
    names, waiting, size = [], bytearray(), 0
    for chunk in (chunks,) if isinstance(chunks, (bytes, bytearray, memoryview)) else chunks:
        whole.update(chunk)
        size += len(chunk)
        waiting += chunk
        while len(waiting) >= rules.PIECE_BYTES:
            names.append(raw_digest(bytes(waiting[:rules.PIECE_BYTES])))
            del waiting[:rules.PIECE_BYTES]
    if waiting:
        names.append(raw_digest(bytes(waiting)))
    tree = Tree(names)
    return FileSummary(_PREFIX + whole.hexdigest(_SIZE), tree.root, tree.count, size), tree


@dataclass(frozen=True, order=True)
class Part:
    """Positions from `first` up to `end`, and how many live holders have them."""
    holders: int
    first: int
    end: int


def rarest_first(held: Iterable[tuple[int, int]], count: int) -> list[Part]:
    """The parts of a file or book in the order in which to fetch or keep them (MSH-005, MSH-043).

    `held` has `from` and `to` of each live holder. A part with 0 holders cannot be fetched.
    There are never more than two parts for each holder and one more, however large `count` is.
    """
    changes: Counter[int] = Counter({0: 0, count: 0})
    for first, end in held:
        if 0 <= first < end <= count:
            changes[first] += 1
            changes[end] -= 1
    parts, holders, edges = [], 0, sorted(changes)
    for first, end in zip(edges, edges[1:]):
        holders += changes[first]
        parts.append(Part(holders, first, end))
    return sorted(parts)


def worth_keeping(held: Iterable[tuple[int, int]], count: int) -> list[Part]:
    """The parts that too few hold, the rarest first (MSH-043).

    Count holders that are in different address groups and under different owners only once
    in `held`. A copy may end at any time, and must not be sold as an archive.
    """
    return [part for part in rarest_first(held, count) if part.holders < rules.WANTED_KEEPERS]


# Feeds

def notices_to_keep(count: int) -> range:
    """The positions of the newest notices of a feed, which a holder keeps with the tiles (MSH-013)."""
    return range(max(0, count - rules.FEED_NOTICES_KEPT), count)


@dataclass(frozen=True)
class FeedStep:
    """What a reader finds when it compares a new head of a feed with the last one (MSH-013).

    Without `continues`, keep both heads as proof of a fault and stop using the feed. With
    `warn`, show that notices can be missing, and mark the works concerned for review.
    """
    continues: bool
    missing: tuple[int, ...]
    warn: bool


def feed_step(seen_count: int, seen_root: str, head: Mapping[str, Any], path: bytes,
              missing: Iterable[int], at: datetime,
              kept: Iterable[tuple[Mapping[str, Any], bytes]] = ()) -> FeedStep:
    """Check that `head` continues the list up to which every notice was applied.

    `path` is the path of position `seen_count` - 1 under the new head, and empty when
    nothing was seen. `missing` names the positions that no holder returned. `kept` has
    other heads and their paths under the new head.
    """
    count = int(head["count"])
    earlier = [(seen_count, seen_root, path),
               *((int(other["count"]), other["root"], other_path) for other, other_path in kept
                 if int(other["revision"]) < int(head["revision"]))]
    continues = all(old <= count and earlier_root(old, count, old_path, head["root"]) == root
                    for old, root, old_path in earlier)
    lost = tuple(sorted(position for position in missing if seen_count <= position < count)) if continues else ()
    contradicted = any(other["revision"] == head["revision"] for other, _ in kept)
    void = head.get("withdrawn", False) or contradicted or (
        "expires_at" in head and at >= parse_time(head["expires_at"]))
    return FeedStep(continues, lost, not continues or bool(lost) or void)
