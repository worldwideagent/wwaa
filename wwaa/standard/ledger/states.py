"""Build a book state and prove one row or its absence (LDG-007).

The caller supplies already admitted rows when building and an independently
covered checkpoint's state when reading. A path proves the digest of a row.
It does not disclose the row or prove the accounting that produced the state.
"""
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from itertools import groupby

from ..data import schema
from ..encoding import DIGEST_ALGORITHM, b64, canonical, raw_digest, unb64
from ..records import Record, counter, require

_KEYS = {
    "balance": ("account", "part", "asset_id", "exponent"),
    "name": ("name",),
    "spent": ("identity", "key_id", "asset_id", "exponent"),
    "limit": ("book", "asset_id", "exponent"),
    "book": ("book",),
    "transit": ("book", "sequence"),
}
_SIZE = 64
_BRANCHES = 16
_PREFIX = DIGEST_ALGORITHM + ":"
_EMPTY = bytes(_SIZE)
_VALUES = {
    "balance": ("delta",),
    "name": ("position", "until"),
    "spent": ("delta", "until"),
    "limit": ("amount",),
    "book": ("sent", "returned", "refused", "open"),
    "transit": ("account", "asset_id", "exponent", "amount"),
}


def row_index(row: Record) -> tuple:
    """Local lookup key of a complete LDG-007 row, without its value."""
    kind = row.get("row")
    require(isinstance(kind, str) and kind in _KEYS and set(row) == {"row", *_KEYS[kind], *_VALUES[kind]},
            "MALFORMED", "Expected a complete state row")
    key = (kind, *(row[k] for k in _KEYS[kind]))
    require(all(type(v) in (int, str) for v in key), "MALFORMED", "Invalid state row key")
    return key


def _match(ok: bool) -> None:
    require(ok, "BINDING_MISMATCH", "The row path does not match this key and state")


def _value(name: str) -> bytes:
    schema.definition("urn:wwap:schema:core:1#/$defs/digest")(name, "name")
    _match(name.startswith(_PREFIX) and len(name) == len(_PREFIX) + 2 * _SIZE)
    return bytes.fromhex(name[len(_PREFIX):])


def row_key(row: Record) -> str:
    """Take just the row type and key members, also from a complete row."""
    kind = row.get("row")
    require(isinstance(kind, str) and kind in _KEYS and all(field in row for field in _KEYS[kind]),
            "MALFORMED", "Expected a row type and its key members")
    return raw_digest(canonical({field: row[field] for field in ("row", *_KEYS[kind])}))


@dataclass(frozen=True)
class State:
    """The checkpoint summary and the node bytes available to a reader."""

    count: int
    root: str
    nodes: dict[str, bytes]

    def summary(self) -> Record:
        return {"count": counter(self.count), "root": self.root}

    def proof(self, key: str) -> list[str]:
        """The base64url nodes from the root down, also for a missing row."""
        path = []

        def fetch(name: str) -> bytes:
            node = self.nodes[name]
            path.append(b64(node))
            return node

        _walk(self.summary(), key, fetch)
        return path


def build(rows: Iterable[Record]) -> State:
    """Index an unordered set of admitted rows. Two rows cannot have the same key."""
    index = {}
    for row in rows:
        key = row_key(row).removeprefix(_PREFIX)
        require(key not in index, "MALFORMED", "Duplicate state row key")
        index[key] = raw_digest(canonical(row)).removeprefix(_PREFIX)
    nodes = {}

    def put(keys: list[str], depth: int) -> bytes:
        if not keys:
            return _EMPTY
        if len(keys) <= _BRANCHES:
            node = b"\x00" + b"".join(bytes.fromhex(k + index[k]) for k in keys)
        else:
            children = [_EMPTY] * _BRANCHES
            for digit, group in groupby(keys, key=lambda k: k[depth]):
                children[int(digit, 16)] = put(list(group), depth + 1)
            node = b"\x01" + b"".join(children)
        name = raw_digest(node)
        nodes[name] = node
        return bytes.fromhex(name.removeprefix(_PREFIX))

    return State(len(index), _PREFIX + put(sorted(index), 0).hex(), nodes)


def _walk(state: Record, key: str, fetch: Callable[[str], bytes]) -> str | None:
    schema.definition("urn:wwap:schema:ledger:1#/$defs/ledger.state")(state, "state")
    digits, wanted = _value(key).hex(), _value(state["root"])
    count = int(state["count"])
    _match((count == 0) == (wanted == _EMPTY))
    depth = 0
    while wanted != _EMPTY:
        name = _PREFIX + wanted.hex()
        node = fetch(name)
        _match(bool(node) and raw_digest(node) == name)
        if node[0] == 0:
            pairs, rest = divmod(len(node) - 1, 2 * _SIZE)
            _match(not rest and 1 <= pairs <= _BRANCHES and (depth > 0 or pairs == count))
            previous, result = "", None
            for offset in range(1, len(node), 2 * _SIZE):
                here = node[offset:offset + _SIZE].hex()
                _match(here > previous and here.startswith(digits[:depth]))
                if here == digits:
                    result = _PREFIX + node[offset + _SIZE:offset + 2 * _SIZE].hex()
                previous = here
            return result
        _match(node[0] == 1 and len(node) == 1 + _BRANCHES * _SIZE and depth < len(digits) and count > _BRANCHES)
        _match(any(node[1:]))
        offset = 1 + _SIZE * int(digits[depth], 16)
        wanted = node[offset:offset + _SIZE]
        depth += 1
    return None


def row_at(state: Record, key: str, nodes: Sequence[str]) -> str | None:
    """Check the entire supplied path. Return N(row), or None for a proven absence."""
    used = 0

    def fetch(_: str) -> bytes:
        nonlocal used
        _match(used < len(nodes))
        text = nodes[used]
        used += 1
        # The largest leaf holds 16 key and value pairs, plus its one-byte tag.
        _match(isinstance(text, str) and len(text) <= 2732)
        return unb64(text)

    result = _walk(state, key, fetch)
    _match(used == len(nodes))
    return result
