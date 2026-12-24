"""Known answers from other implementations, so liboqs is not compared with itself."""

import ctypes
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from wwaa_core import crypto
from wwaa_core.canonical import unb64

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = json.loads(
    (ROOT / "tests/vectors/slh_dsa_shake_128.json").read_text(encoding="utf8")
)["cases"]

# First FrodoKEM-640-SHAKE answer of the FrodoKEM submission, as pinned by liboqs 0.16.0:
# https://github.com/open-quantum-safe/liboqs/blob/0.16.0/tests/KATs/kem/kats.json
FRODO_640_SHAKE = "ceaa59032f4faa06a9d0040802282a391a3e6d91ffb17ce960eab7e988232299"


@pytest.mark.parametrize("case", SIGNATURES, ids=lambda case: case["id"])
def test_signatures_made_by_another_implementation(case):
    text = case["signature"].encode()
    assert hashlib.sha256(text).hexdigest() == case["signature_sha256"]
    kind = case["suite"].removeprefix("slh-dsa-shake-")
    pk, message = unb64(case["public_key"], 32), bytes.fromhex(case["message"])
    signature = unb64(case["signature"])
    assert crypto.verify(kind, pk, message, signature) is case["valid"]
    if case["valid"]:
        flipped = bytes([signature[0] ^ 1]) + signature[1:]
        assert not crypto.verify(kind, pk, message, flipped)
        assert not crypto.verify(kind, pk, message + b"\0", signature)
        assert not crypto.verify(kind, pk[::-1], message, signature)


class NistGenerator:
    """The AES-256-CTR generator that NIST uses to derive known answers."""

    def __init__(self, entropy):
        self.key, self.counter = bytes(32), 0
        self._update(entropy)

    def _blocks(self, count):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        cipher = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        out = b""
        for _ in range(count):
            self.counter = (self.counter + 1) % 2**128
            out += cipher.update(self.counter.to_bytes(16, "big"))
        return out

    def _update(self, data=bytes(48)):
        mixed = bytes(a ^ b for a, b in zip(self._blocks(3), data, strict=True))
        self.key, self.counter = mixed[:32], int.from_bytes(mixed[32:], "big")

    def random(self, size):
        out = self._blocks((size + 15) // 16)[:size]
        self._update()
        return out


def frodo_answer():
    """Replay the first known answer through the SDK wrapper and print its digest."""
    lib = ctypes.CDLL(crypto._library_name())
    generator = NistGenerator(bytes(range(48)))
    seed = generator.random(48)
    generator = NistGenerator(seed)

    @ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)
    def fill(target, size):
        ctypes.memmove(target, generator.random(size), size)

    lib.OQS_randombytes_custom_algorithm(fill)
    pk, sk = crypto.generate_keypair("kem")
    ct, ss = crypto.encapsulate(pk)
    assert crypto.decapsulate(sk, ct) == ss
    fields = {"seed": seed, "pk": pk, "sk": sk, "ct": ct, "ss": ss}
    text = "count = 0\n" + "".join(
        f"{name} = {value.hex().upper()}\n" for name, value in fields.items()
    )
    print(hashlib.sha256(text.encode()).hexdigest())


def test_frodokem_640_shake_known_answer():
    # A separate process, because the generator of the library is global.
    result = subprocess.run(
        [sys.executable, __file__],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == FRODO_640_SHAKE


def test_a_build_without_the_unused_historical_algorithm_still_loads(monkeypatch):
    crypto._bind.cache_clear()
    monkeypatch.setitem(crypto._SYMBOLS, "ml-dsa-65", "OQS_SIG_not_in_this_build")
    try:
        crypto.ensure_available()
        with pytest.raises(crypto.CryptoUnavailable, match="no ml-dsa-65"):
            crypto.verify("ml-dsa-65", bytes(1952), b"", bytes(3309))
    finally:
        crypto._bind.cache_clear()


def test_missing_library_names_a_way_to_get_it(monkeypatch, tmp_path):
    for name in ("WWAA_LIBOQS_PATH", "OQS_INSTALL_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.setattr(crypto, "find_library", lambda _: None)
    suffix = "dylib" if sys.platform == "darwin" else "so"
    installed = tmp_path / "native/lib" / f"liboqs.{suffix}"
    checkout = ROOT / ".build/pqc/native/lib" / installed.name
    if not checkout.exists():
        with pytest.raises(crypto.CryptoUnavailable, match="WWAA_LIBOQS_PATH"):
            crypto._library_name()
        installed.parent.mkdir(parents=True)
        installed.touch()
        assert crypto._library_name() == str(installed)


if __name__ == "__main__":
    frodo_answer()
