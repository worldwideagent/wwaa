"""Length-checked liboqs 0.16.0 ABI. Private operations belong in isolated signer processes.

FIPS 205 uses pure signing with empty context. ISO FrodoKEM-640-SHAKE has a
32-byte salt, unlike eFrodoKEM. Pass raw, unframed bytes to this module.
"""

import ctypes as c
import os
import sys
from ctypes.util import find_library
from functools import lru_cache
from pathlib import Path
from threading import Lock

VERSION = "0.16.0"
PUBLIC_BYTES = {"128s": 32, "128f": 32, "kem": 9616, "ml-dsa-65": 1952}
SECRET_BYTES = {"128s": 64, "128f": 64, "kem": 19888}
SIGNATURE_BYTES = {"128s": 7856, "128f": 17088, "ml-dsa-65": 3309}
CIPHERTEXT_BYTES = 9752
SHARED_BYTES = 16

_SYMBOLS = {
    "128s": "OQS_SIG_slh_dsa_pure_shake_128s",
    "128f": "OQS_SIG_slh_dsa_pure_shake_128f",
    "kem": "OQS_KEM_frodokem_640_shake",
    "ml-dsa-65": "OQS_SIG_ml_dsa_65",
}
_INIT_LOCK = Lock()


class CryptoUnavailable(RuntimeError):
    """A mandatory primitive or the pinned library is absent."""


def _library_name():
    if explicit := os.environ.get("WWAA_LIBOQS_PATH"):
        return explicit
    suffix = "dylib" if sys.platform == "darwin" else "so"
    if installed_root := os.environ.get("OQS_INSTALL_PATH"):
        return str(Path(installed_root) / "lib" / f"liboqs.{suffix}")
    directory = Path(__file__).resolve().parents[1] / ".build/pqc/native/lib"
    for parent in (directory, Path("/opt/liboqs/lib"), Path("/usr/local/lib")):
        candidate = parent / f"liboqs.{suffix}"
        if candidate.is_file():
            return str(candidate)
    if installed := find_library("oqs"):
        return installed
    raise CryptoUnavailable(
        "Build liboqs using scripts/build_oqs.py native or set WWAA_LIBOQS_PATH"
    )


@lru_cache(maxsize=1)
def _load_oqs():
    try:
        lib = c.CDLL(_library_name())
        lib.OQS_version.argtypes = []
        lib.OQS_version.restype = c.c_char_p
        if lib.OQS_version() != VERSION.encode("ascii"):
            raise CryptoUnavailable(f"WWAA requires liboqs {VERSION}")
        lib.OQS_init.argtypes = []
        lib.OQS_init.restype = None
        lib.OQS_init()
        ptr, size = c.c_void_p, c.c_size_t
        for kind, name in _SYMBOLS.items():
            if kind in SECRET_BYTES:
                getattr(lib, name + "_keypair").argtypes = [ptr, ptr]
            if kind in SIGNATURE_BYTES:
                getattr(lib, name + "_verify").argtypes = [ptr, size, ptr, size, ptr]
                if kind in SECRET_BYTES:
                    getattr(lib, name + "_sign").argtypes = [
                        ptr,
                        c.POINTER(size),
                        ptr,
                        size,
                        ptr,
                    ]
        lib.OQS_KEM_frodokem_640_shake_encaps.argtypes = [ptr, ptr, ptr]
        lib.OQS_KEM_frodokem_640_shake_decaps.argtypes = [ptr, ptr, ptr]
        return lib
    except (OSError, AttributeError) as exc:
        raise CryptoUnavailable(
            "Cannot load pinned liboqs with all WWAA algorithms"
        ) from exc


def _lib():
    with _INIT_LOCK:
        return _load_oqs()


def ensure_available() -> None:
    _lib()


def _require(data, label, size=None):
    if type(data) is not bytes:
        raise TypeError(f"{label} must be bytes")
    if size is not None and len(data) != size:
        raise ValueError(f"{label} must be {size} bytes")


def _check(code):
    if code != 0:
        raise RuntimeError("liboqs operation failed")


def _take_secret(buffer):
    try:
        return buffer.raw
    finally:
        c.memset(buffer, 0, c.sizeof(buffer))


def generate_keypair(kind: str) -> tuple[bytes, bytes]:
    if kind not in SECRET_BYTES:
        raise ValueError("Unsupported local key type")
    pk = c.create_string_buffer(PUBLIC_BYTES[kind])
    sk = c.create_string_buffer(SECRET_BYTES[kind])
    _check(getattr(_lib(), _SYMBOLS[kind] + "_keypair")(pk, sk))
    return pk.raw, _take_secret(sk)


def sign(kind: str, sk: bytes, msg: bytes) -> bytes:
    if kind not in ("128s", "128f"):
        raise ValueError("Expected a local SLH-DSA key")
    _require(sk, "secret key", SECRET_BYTES[kind])
    _require(msg, "message")
    sig = c.create_string_buffer(SIGNATURE_BYTES[kind])
    size = c.c_size_t()
    _check(
        getattr(_lib(), _SYMBOLS[kind] + "_sign")(sig, c.byref(size), msg, len(msg), sk)
    )
    if size.value != SIGNATURE_BYTES[kind]:
        raise RuntimeError("Unexpected liboqs signature size")
    return sig.raw


def verify(kind: str, pk: bytes, msg: bytes, sig: bytes) -> bool:
    if kind not in SIGNATURE_BYTES:
        return False
    try:
        _require(pk, "public key", PUBLIC_BYTES[kind])
        _require(msg, "message")
        _require(sig, "signature", SIGNATURE_BYTES[kind])
    except (TypeError, ValueError):
        return False
    return (
        getattr(_lib(), _SYMBOLS[kind] + "_verify")(msg, len(msg), sig, len(sig), pk)
        == 0
    )


def encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    _require(pk, "Frodo public key", PUBLIC_BYTES["kem"])
    ct = c.create_string_buffer(CIPHERTEXT_BYTES)
    ss = c.create_string_buffer(SHARED_BYTES)
    _check(_lib().OQS_KEM_frodokem_640_shake_encaps(ct, ss, pk))
    return ct.raw, _take_secret(ss)


def decapsulate(sk: bytes, ct: bytes) -> bytes:
    """Check the surrounding AEAD tag or challenge proof before trusting this secret."""
    _require(sk, "Frodo secret key", SECRET_BYTES["kem"])
    _require(ct, "Frodo ciphertext", CIPHERTEXT_BYTES)
    ss = c.create_string_buffer(SHARED_BYTES)
    _check(_lib().OQS_KEM_frodokem_640_shake_decaps(ss, ct, sk))
    return _take_secret(ss)
