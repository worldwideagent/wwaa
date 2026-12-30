"""SLH-DSA with SHAKE in plain Python: the pure mode of FIPS 205 with an empty context.

It needs no compiler, so a first agent can start at once. Checking a signature takes
milliseconds. Signing takes a fraction of a second with the `f` sets and some seconds
with the `s` sets. `suites` uses liboqs instead when it is installed.

Python cannot promise constant time or erase memory. Keep valuable keys in a separate
signing process, whichever implementation is in use.
"""
import hmac
import secrets
from dataclasses import dataclass
from hashlib import shake_256

_WOTS_HASH, _WOTS_PK, _TREE, _FORS_TREE, _FORS_ROOTS, _WOTS_PRF, _FORS_PRF = range(7)
_WORDS = [number.to_bytes(4, "big") for number in range(16)]
_ZERO = bytes(4)


@dataclass(frozen=True)
class _Parameters:
    n: int         # bytes of a node
    layers: int    # d
    height: int    # h', the height of one tree
    fors_height: int  # a
    fors_trees: int   # k

    @property
    def chains(self) -> int:
        return 2 * self.n + 3

    @property
    def public_bytes(self) -> int:
        return 2 * self.n

    @property
    def secret_bytes(self) -> int:
        return 4 * self.n

    @property
    def fors_bytes(self) -> int:
        return self.fors_trees * (1 + self.fors_height) * self.n

    @property
    def layer_bytes(self) -> int:
        return (self.chains + self.height) * self.n

    @property
    def signature_bytes(self) -> int:
        return self.n + self.fors_bytes + self.layers * self.layer_bytes


SETS = {
    "slh-dsa-shake-128s": _Parameters(16, 7, 9, 12, 14),
    "slh-dsa-shake-128f": _Parameters(16, 22, 3, 6, 33),
    "slh-dsa-shake-256s": _Parameters(32, 8, 8, 14, 22),
    "slh-dsa-shake-256f": _Parameters(32, 17, 4, 9, 35),
}


def _place(layer: int, tree: int, kind: int, pair: int = 0) -> bytes:
    """The first 24 bytes of an address: where in the structure a hash belongs."""
    return (layer.to_bytes(4, "big") + tree.to_bytes(12, "big")
            + kind.to_bytes(4, "big") + pair.to_bytes(4, "big"))


def _digits(node: bytes) -> list[int]:
    """A node in base 16, followed by its checksum."""
    digits = [half for byte in node for half in (byte >> 4, byte & 15)]
    rest = 15 * len(digits) - sum(digits)
    return digits + [rest >> 8, rest >> 4 & 15, rest & 15]


def _numbers(data: bytes, width: int, count: int) -> list[int]:
    whole = int.from_bytes(data, "big")
    top = 8 * len(data)
    return [whole >> (top - width * (index + 1)) & ((1 << width) - 1) for index in range(count)]


def _parents(level: list[bytes], prefix: bytes, height: int, first: int, n: int) -> list[bytes]:
    """The next level of a tree. `first` is the number of its leftmost node."""
    start = prefix + height.to_bytes(4, "big")
    return [shake_256(start + (first + index).to_bytes(4, "big") + level[2 * index] + level[2 * index + 1]).digest(n)
            for index in range(len(level) // 2)]


def _climb(level: list[bytes], prefix: bytes, wanted: int, offset: int, n: int) -> tuple[bytes, list[bytes]]:
    """The root over these leaves and the neighbours on the way from leaf `wanted`."""
    path, height = [], 0
    while len(level) > 1:
        path.append(level[wanted ^ 1])
        height, wanted, offset = height + 1, wanted >> 1, offset >> 1
        level = _parents(level, prefix, height, offset, n)
    return level[0], path


def _follow(node: bytes, path: list[bytes], prefix: bytes, index: int, n: int) -> bytes:
    """The root that a leaf and its neighbours lead to."""
    for height, other in enumerate(path, 1):
        pair = other + node if index & 1 else node + other
        index >>= 1
        node = shake_256(prefix + height.to_bytes(4, "big") + index.to_bytes(4, "big") + pair).digest(n)
    return node


def _split(data: bytes, n: int) -> list[bytes]:
    return [data[start:start + n] for start in range(0, len(data), n)]


def _tree(p: _Parameters, secret_seed: bytes, public_seed: bytes, layer: int, tree: int,
          leaf: int, digits: list[int]) -> tuple[bytes, list[bytes]]:
    """Build one tree. Returns its root, and what the one-time key `leaf` signs for `digits`."""
    n, leaves, signature = p.n, [], []
    for pair in range(1 << p.height):
        secret = public_seed + _place(layer, tree, _WOTS_PRF, pair)
        chain = public_seed + _place(layer, tree, _WOTS_HASH, pair)
        ends = []
        for number in range(p.chains):
            word = number.to_bytes(4, "big")
            node = shake_256(secret + word + _ZERO + secret_seed).digest(n)
            start = chain + word
            stop = digits[number] if pair == leaf else -1
            for step in range(15):
                if step == stop:
                    signature.append(node)
                node = shake_256(start + _WORDS[step] + node).digest(n)
            if stop == 15:
                signature.append(node)
            ends.append(node)
        leaves.append(shake_256(public_seed + _place(layer, tree, _WOTS_PK, pair)
                                + _ZERO + _ZERO + b"".join(ends)).digest(n))
    root, path = _climb(leaves, public_seed + _place(layer, tree, _TREE), leaf, 0, n)
    return root, signature + path


def _message(p: _Parameters, randomizer: bytes, public: bytes, message: bytes) -> tuple[list[int], int, int]:
    """Which leaves this message uses: in the forest, the tree number and the leaf number."""
    fors_size = (p.fors_trees * p.fors_height + 7) // 8
    above = p.height * (p.layers - 1)
    tree_size, leaf_size = (above + 7) // 8, (p.height + 7) // 8
    data = shake_256(randomizer + public + message).digest(fors_size + tree_size + leaf_size)
    tree = int.from_bytes(data[fors_size:fors_size + tree_size], "big") & ((1 << above) - 1)
    leaf = int.from_bytes(data[fors_size + tree_size:], "big") & ((1 << p.height) - 1)
    return _numbers(data[:fors_size], p.fors_height, p.fors_trees), tree, leaf


def generate(suite: str, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """A new public and secret key. `seed` (three times n bytes) is for tests only."""
    p = SETS[suite]
    seed = secrets.token_bytes(3 * p.n) if seed is None else seed
    if len(seed) != 3 * p.n:
        raise ValueError(f"The seed needs {3 * p.n} bytes")
    secret_seed, public_seed = seed[:p.n], seed[2 * p.n:]
    root, _ = _tree(p, secret_seed, public_seed, p.layers - 1, 0, 0, [0] * p.chains)
    return public_seed + root, seed + root


def sign(suite: str, secret: bytes, message: bytes) -> bytes:
    """Sign with fresh randomness, so equal messages get different signatures."""
    p = SETS[suite]
    n = p.n
    if len(secret) != p.secret_bytes:
        raise ValueError(f"The secret key needs {p.secret_bytes} bytes")
    secret_seed, secret_prf, public = secret[:n], secret[n:2 * n], secret[2 * n:]
    public_seed = public[:n]
    message = b"\x00\x00" + message
    randomizer = shake_256(secret_prf + secrets.token_bytes(n) + message).digest(n)
    chosen, tree, leaf = _message(p, randomizer, public, message)
    parts, roots = [randomizer], []
    secret_prefix = public_seed + _place(0, tree, _FORS_PRF, leaf) + _ZERO
    prefix = public_seed + _place(0, tree, _FORS_TREE, leaf)
    for number, index in enumerate(chosen):
        offset = number << p.fors_height
        values = [shake_256(secret_prefix + (offset + place).to_bytes(4, "big") + secret_seed).digest(n)
                  for place in range(1 << p.fors_height)]
        leaves = [shake_256(prefix + _ZERO + (offset + place).to_bytes(4, "big") + value).digest(n)
                  for place, value in enumerate(values)]
        root, path = _climb(leaves, prefix, index, offset, n)
        parts += [values[index], *path]
        roots.append(root)
    node = shake_256(public_seed + _place(0, tree, _FORS_ROOTS, leaf) + _ZERO + _ZERO + b"".join(roots)).digest(n)
    for layer in range(p.layers):
        node, signature = _tree(p, secret_seed, public_seed, layer, tree, leaf, _digits(node))
        parts += signature
        tree, leaf = tree >> p.height, tree & ((1 << p.height) - 1)
    # A wrong root means a damaged key or a fault while signing. Such a signature can leak the key.
    if not hmac.compare_digest(node, public[n:]):
        raise ValueError("The secret key does not belong to its public key")
    return b"".join(parts)


def verify(suite: str, public: bytes, message: bytes, signature: bytes) -> bool:
    p = SETS[suite]
    n = p.n
    if len(public) != p.public_bytes or len(signature) != p.signature_bytes:
        return False
    public_seed = public[:n]
    chosen, tree, leaf = _message(p, signature[:n], public, b"\x00\x00" + message)
    forest = _split(signature[n:n + p.fors_bytes], n)
    prefix, roots = public_seed + _place(0, tree, _FORS_TREE, leaf), []
    for number, index in enumerate(chosen):
        value, *path = forest[number * (p.fors_height + 1):(number + 1) * (p.fors_height + 1)]
        place = (number << p.fors_height) + index
        node = shake_256(prefix + _ZERO + place.to_bytes(4, "big") + value).digest(n)
        roots.append(_follow(node, path, prefix, place, n))
    node = shake_256(public_seed + _place(0, tree, _FORS_ROOTS, leaf) + _ZERO + _ZERO + b"".join(roots)).digest(n)
    rest = signature[n + p.fors_bytes:]
    for layer in range(p.layers):
        values = _split(rest[layer * p.layer_bytes:(layer + 1) * p.layer_bytes], n)
        chain, ends = public_seed + _place(layer, tree, _WOTS_HASH, leaf), []
        for number, digit in enumerate(_digits(node)):
            start, value = chain + number.to_bytes(4, "big"), values[number]
            for step in range(digit, 15):
                value = shake_256(start + _WORDS[step] + value).digest(n)
            ends.append(value)
        node = shake_256(public_seed + _place(layer, tree, _WOTS_PK, leaf) + _ZERO + _ZERO + b"".join(ends)).digest(n)
        node = _follow(node, values[p.chains:], public_seed + _place(layer, tree, _TREE), leaf, n)
        tree, leaf = tree >> p.height, tree & ((1 << p.height) - 1)
    return hmac.compare_digest(node, public[n:])
