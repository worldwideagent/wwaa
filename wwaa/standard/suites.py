"""The signature suites (WIR-014), by the names of the registry.

liboqs does the work when it is installed, because it is faster. Otherwise plain Python
does it. Both make and accept the same signatures, so agents can mix them.
"""
import ctypes
import os
import sys
import warnings
from ctypes.util import find_library
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from . import ml_dsa, slh_dsa
from .errors import Refused

_LIBOQS_VERSION = b"0.16.0"
_LIBOQS_NAMES = {
    "slh-dsa-shake-128s": "OQS_SIG_slh_dsa_pure_shake_128s",
    "slh-dsa-shake-128f": "OQS_SIG_slh_dsa_pure_shake_128f",
    "slh-dsa-shake-256s": "OQS_SIG_slh_dsa_pure_shake_256s",
    "slh-dsa-shake-256f": "OQS_SIG_slh_dsa_pure_shake_256f",
    "ml-dsa-65": "OQS_SIG_ml_dsa_65",
}


@dataclass(frozen=True)
class Suite:
    public_bytes: int
    secret_bytes: int
    signature_bytes: int


SUITES = {name: Suite(p.public_bytes, p.secret_bytes, p.signature_bytes) for name, p in slh_dsa.SETS.items()}
SUITES["ml-dsa-65"] = Suite(ml_dsa.PUBLIC_BYTES, 4032, ml_dsa.SIGNATURE_BYTES)


@dataclass(frozen=True)
class KeyPair:
    suite: str
    public: bytes
    secret: bytes = field(repr=False)


def _candidates() -> list[str]:
    if explicit := os.environ.get("WWAA_LIBOQS_PATH"):
        return [explicit]
    name = "liboqs.dylib" if sys.platform == "darwin" else "liboqs.so"
    if installed := os.environ.get("OQS_INSTALL_PATH"):
        return [str(Path(installed, "lib", name))]
    home = Path(os.environ.get("WWAA_HOME") or "~/.wwaa").expanduser()
    places = (Path(__file__).resolve().parents[2] / ".build/pqc/native/lib", home / "native/lib",
              Path("/opt/liboqs/lib"), Path("/usr/local/lib"))
    found = [str(place / name) for place in places if (place / name).is_file()]
    if not found and (system := find_library("oqs")):
        found.append(system)
    return found


@cache
def _liboqs() -> ctypes.CDLL | None:
    for path in _candidates():
        try:
            library = ctypes.CDLL(path)
            library.OQS_version.argtypes, library.OQS_version.restype = [], ctypes.c_char_p
            if library.OQS_version() != _LIBOQS_VERSION:
                continue
            library.OQS_init.argtypes, library.OQS_init.restype = [], None
            library.OQS_init()
            return library
        except (OSError, AttributeError):
            continue
    if os.environ.get("WWAA_LIBOQS_PATH"):
        warnings.warn("WWAA_LIBOQS_PATH does not name a usable liboqs 0.16.0. Plain Python is used instead",
                      RuntimeWarning, stacklevel=2)
    return None


@cache
def _bound(suite: str) -> dict[str, ctypes._CFuncPtr] | None:
    """The three functions of one suite, or None when this library lacks it."""
    library = _liboqs()
    if library is None:
        return None
    pointer, size = ctypes.c_void_p, ctypes.c_size_t
    forms = {"keypair": [pointer, pointer], "sign": [pointer, ctypes.POINTER(size), pointer, size, pointer],
             "verify": [pointer, size, pointer, size, pointer]}
    calls = {}
    for name, arguments in forms.items():
        call = getattr(library, f"{_LIBOQS_NAMES[suite]}_{name}", None)
        if call is None:
            return None
        call.argtypes, call.restype = arguments, ctypes.c_int
        calls[name] = call
    return calls


def backend(suite: str = "slh-dsa-shake-128f") -> str:
    """`"liboqs"` or `"python"`: what does the work for this suite."""
    return "liboqs" if supports(suite) and _bound(suite) else "python"


def supports(suite: str) -> bool:
    """Whether this package can check signatures of this suite."""
    return suite in SUITES


def can_sign(suite: str) -> bool:
    """Whether this installation can make keys and signatures of this suite."""
    return suite in slh_dsa.SETS or (suite in SUITES and _bound(suite) is not None)


def _for_signing(suite: str) -> Suite:
    if not supports(suite):
        raise Refused("UNSUPPORTED_SUITE", f"The suite {suite!r} is not implemented")
    if not can_sign(suite):
        raise Refused("UNSUPPORTED_SUITE", f"Signing with {suite} needs liboqs")
    return SUITES[suite]


def generate(suite: str) -> KeyPair:
    """A new key pair. The secret never appears in its `repr`."""
    sizes = _for_signing(suite)
    calls = _bound(suite)
    if calls is None:
        return KeyPair(suite, *slh_dsa.generate(suite))
    public, secret = ctypes.create_string_buffer(sizes.public_bytes), ctypes.create_string_buffer(sizes.secret_bytes)
    try:
        if calls["keypair"](public, secret) != 0:
            raise RuntimeError("liboqs could not make a key")
        return KeyPair(suite, public.raw, secret.raw)
    finally:
        ctypes.memset(secret, 0, sizes.secret_bytes)


def sign(suite: str, secret: bytes, message: bytes) -> bytes:
    """Sign `message`, which has to be `signed_bytes` of a record (WIR-014)."""
    sizes = _for_signing(suite)
    if len(secret) != sizes.secret_bytes:
        raise ValueError(f"A secret key of {suite} has {sizes.secret_bytes} bytes")
    calls = _bound(suite)
    if calls is None:
        return slh_dsa.sign(suite, secret, message)
    signature, size = ctypes.create_string_buffer(sizes.signature_bytes), ctypes.c_size_t()
    if calls["sign"](signature, ctypes.byref(size), message, len(message), secret) != 0:
        raise RuntimeError("liboqs could not sign")
    if size.value != sizes.signature_bytes:
        raise RuntimeError("liboqs returned a signature of the wrong size")
    return signature.raw


def verify(suite: str, public: bytes, message: bytes, signature: bytes) -> bool:
    """Check one signature. Ask `supports` first: an unknown suite is an error, not a bad signature."""
    if not supports(suite):
        raise Refused("UNSUPPORTED_SUITE", f"The suite {suite!r} is not implemented")
    sizes = SUITES[suite]
    if len(public) != sizes.public_bytes or len(signature) != sizes.signature_bytes:
        return False
    calls = _bound(suite)
    if calls is not None:
        return calls["verify"](message, len(message), signature, len(signature), public) == 0
    if suite in slh_dsa.SETS:
        return slh_dsa.verify(suite, public, message, signature)
    return ml_dsa.verify(public, message, signature)
