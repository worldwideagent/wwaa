"""Check ML-DSA-65 signatures in plain Python: the pure mode of FIPS 204 with an empty context.

Checking handles public data only. Making ML-DSA signatures in Python would show parts
of the key through its timing, so this module cannot sign. `suites` signs with liboqs.
"""
from hashlib import shake_128, shake_256

PUBLIC_BYTES, SIGNATURE_BYTES = 1952, 3309

_Q = 8_380_417
_N = 256
_ROWS, _COLUMNS = 6, 5
_ONES = 49                    # tau, how many coefficients of the challenge are not zero
_CHALLENGE_BYTES = 48
_MASK = 1 << 19               # gamma1
_LOW = (_Q - 1) // 32         # gamma2
_BOUND = _MASK - 4 * _ONES    # gamma1 - beta
_HINTS = 55                   # omega
_DROPPED = 13                 # d

Polynomial = list[int]

_ROOTS = [pow(1753, int(f"{index:08b}"[::-1], 2), _Q) for index in range(_N)]


def _transform(values: Polynomial) -> Polynomial:
    values, step, index = values[:], 128, 0
    while step:
        for start in range(0, _N, 2 * step):
            index += 1
            root = _ROOTS[index]
            for place in range(start, start + step):
                other = root * values[place + step] % _Q
                values[place + step] = (values[place] - other) % _Q
                values[place] = (values[place] + other) % _Q
        step >>= 1
    return values


def _back(values: Polynomial) -> Polynomial:
    values, step, index = values[:], 1, _N
    while step < _N:
        for start in range(0, _N, 2 * step):
            index -= 1
            root = _Q - _ROOTS[index]
            for place in range(start, start + step):
                first, second = values[place], values[place + step]
                values[place] = (first + second) % _Q
                values[place + step] = root * (first - second) % _Q
        step <<= 1
    scale = pow(_N, -1, _Q)
    return [value * scale % _Q for value in values]


def _unpack(data: bytes, width: int) -> Polynomial:
    whole, mask = int.from_bytes(data, "little"), (1 << width) - 1
    return [whole >> (width * index) & mask for index in range(_N)]


def _matrix_entry(seed: bytes) -> Polynomial:
    size = 1024
    while True:
        data, result = shake_128(seed).digest(size), []
        for start in range(0, size - 2, 3):
            value = int.from_bytes(data[start:start + 3], "little") & 0x7FFFFF
            if value < _Q:
                result.append(value)
                if len(result) == _N:
                    return result
        size *= 2


def _challenge(seed: bytes) -> Polynomial:
    size = 512
    while True:
        data = shake_256(seed).digest(size)
        signs, place, result = int.from_bytes(data[:8], "little"), 8, [0] * _N
        for index in range(_N - _ONES, _N):
            while place < size and data[place] > index:
                place += 1
            if place == size:
                break
            result[index] = result[data[place]]
            result[data[place]] = _Q - 1 if signs & 1 else 1
            signs, place = signs >> 1, place + 1
        else:
            return result
        size *= 2


def _hints(data: bytes) -> list[set[int]] | None:
    """The places of the hints in each row. Only one encoding is right for each set."""
    rows, start = [], 0
    for end in data[_HINTS:]:
        places = data[start:end]
        if not start <= end <= _HINTS or any(a >= b for a, b in zip(places, places[1:])):
            return None
        rows.append(set(places))
        start = end
    return None if any(data[start:_HINTS]) else rows


def _high(value: int, hint: bool) -> int:
    low = value % (2 * _LOW)
    if low > _LOW:
        low -= 2 * _LOW
    if value - low == _Q - 1:
        high, low = 0, low - 1
    else:
        high = (value - low) // (2 * _LOW)
    if hint:
        high += 1 if low > 0 else -1
    return high % 16


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != PUBLIC_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    seed, challenge = public[:32], signature[:_CHALLENGE_BYTES]
    hints = _hints(signature[-(_HINTS + _ROWS):])
    if hints is None:
        return False
    answers = []
    for column in range(_COLUMNS):
        start = _CHALLENGE_BYTES + 640 * column
        answer = [_MASK - value for value in _unpack(signature[start:start + 640], 20)]
        if any(abs(value) >= _BOUND for value in answer):
            return False
        answers.append(_transform([value % _Q for value in answer]))
    point = _transform(_challenge(challenge))
    encoded = []
    for row in range(_ROWS):
        start = 32 + 320 * row
        key = _transform([value << _DROPPED for value in _unpack(public[start:start + 320], 10)])
        sums = [-a * b for a, b in zip(point, key)]
        for column, answer in enumerate(answers):
            entry = _matrix_entry(seed + bytes((column, row)))
            sums = [total + a * b for total, a, b in zip(sums, entry, answer)]
        values = _back([total % _Q for total in sums])
        high = [_high(value, place in hints[row]) for place, value in enumerate(values)]
        encoded.append(bytes(high[place] | high[place + 1] << 4 for place in range(0, _N, 2)))
    name = shake_256(shake_256(public).digest(64) + b"\x00\x00" + message).digest(64)
    return shake_256(name + b"".join(encoded)).digest(_CHALLENGE_BYTES) == challenge
