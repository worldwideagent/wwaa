"""Length-checked liboqs 0.16.0 ABI. Private operations belong in isolated signer processes.

FIPS 205 uses pure signing with empty context. ISO FrodoKEM-640-SHAKE has a
32-byte salt, unlike eFrodoKEM. Pass raw, unframed bytes to this module.

These are the category 1 parameter sets of the v5.3 wire: SLH-DSA-SHAKE-128s,
SLH-DSA-SHAKE-128f and FrodoKEM-640-SHAKE. Chapter 38 selects larger sets for
new authority (WWAA-CRYPTO-PQ/0.2: SLH-DSA-SHAKE-256s, FrodoKEM-976 or 1344).
They are not implemented here, and v5.3 objects carry no suite identifier, so
never present a v5.3 signature as one of the larger sets.

The liboqs authors do not recommend that library for production use or for
protecting sensitive data. Its README states this.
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
    # Verification of historical records only. Never a key type for new authority.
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
    checkout = Path(__file__).resolve().parents[1] / ".build/pqc/native/lib"
    home = Path(os.environ.get("WWAA_HOME") or "~/.wwaa").expanduser()
    for parent in (
        checkout,
        home / "native/lib",
        Path("/opt/liboqs/lib"),
        Path("/usr/local/lib"),
    ):
        candidate = parent / f"liboqs.{suffix}"
        if candidate.is_file():
            return str(candidate)
    if installed := find_library("oqs"):
        return installed
    raise CryptoUnavailable(_build_hint())


def _build_hint():
    script = Path(__file__).resolve().parents[1] / "scripts/build_oqs.py"
    if script.is_file():
        return f"Build liboqs with: python {script} native. Or set WWAA_LIBOQS_PATH"
    return (
        "No liboqs library found. Run scripts/build_oqs.py native in a checkout of "
        "the SDK source, then set WWAA_LIBOQS_PATH to the library it built"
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
        return lib
    except (OSError, AttributeError) as exc:
        raise CryptoUnavailable("Cannot load the pinned liboqs library") from exc


def _signatures(kind):
    ptr, size = c.c_void_p, c.c_size_t
    if kind == "kem":
        return {
            "_keypair": [ptr, ptr],
            "_encaps": [ptr, ptr, ptr],
            "_decaps": [ptr, ptr, ptr],
        }
    calls = {"_verify": [ptr, size, ptr, size, ptr]}
    if kind in SECRET_BYTES:
        calls["_keypair"] = [ptr, ptr]
        calls["_sign"] = [ptr, c.POINTER(size), ptr, size, ptr]
    return calls


@lru_cache(maxsize=None)
def _bind(kind):
    """Bind one algorithm on first use, so a build may leave out the others."""
    lib, name = _load_oqs(), _SYMBOLS[kind]
    try:
        for suffix, argtypes in _signatures(kind).items():
            getattr(lib, name + suffix).argtypes = argtypes
    except AttributeError as exc:
        raise CryptoUnavailable(
            f"This liboqs build has no {kind}. Rebuild it with the SDK build script"
        ) from exc
    return lib


def _lib(kind):
    with _INIT_LOCK:
        return _bind(kind)


def ensure_available() -> None:
    """Check every algorithm that current WWAA objects need."""
    for kind in SECRET_BYTES:
        _lib(kind)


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
    _check(getattr(_lib(kind), _SYMBOLS[kind] + "_keypair")(pk, sk))
    return pk.raw, _take_secret(sk)


def sign(kind: str, sk: bytes, msg: bytes) -> bytes:
    if kind not in ("128s", "128f"):
        raise ValueError("Expected a local SLH-DSA key")
    _require(sk, "secret key", SECRET_BYTES[kind])
    _require(msg, "message")
    sig = c.create_string_buffer(SIGNATURE_BYTES[kind])
    size = c.c_size_t()
    _check(
        getattr(_lib(kind), _SYMBOLS[kind] + "_sign")(
            sig, c.byref(size), msg, len(msg), sk
        )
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
        getattr(_lib(kind), _SYMBOLS[kind] + "_verify")(
            msg, len(msg), sig, len(sig), pk
        )
        == 0
    )


def encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    _require(pk, "Frodo public key", PUBLIC_BYTES["kem"])
    ct = c.create_string_buffer(CIPHERTEXT_BYTES)
    ss = c.create_string_buffer(SHARED_BYTES)
    _check(_lib("kem").OQS_KEM_frodokem_640_shake_encaps(ct, ss, pk))
    return ct.raw, _take_secret(ss)


def decapsulate(sk: bytes, ct: bytes) -> bytes:
    """Check the surrounding AEAD tag or challenge proof before trusting this secret."""
    _require(sk, "Frodo secret key", SECRET_BYTES["kem"])
    _require(ct, "Frodo ciphertext", CIPHERTEXT_BYTES)
    ss = c.create_string_buffer(SHARED_BYTES)
    _check(_lib("kem").OQS_KEM_frodokem_640_shake_decaps(ss, ct, sk))
    return _take_secret(ss)
