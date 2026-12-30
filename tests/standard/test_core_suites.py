"""The signature suites: plain Python and liboqs make and accept the same signatures (WIR-014).

The vectors have a signature of every suite that somebody else made. A build of liboqs can
lack a suite, and plain Python then does its work. Signing with an `s` set takes many
seconds, so these tests sign with the `f` sets, which run the same code.
"""
import secrets
import warnings

import pytest

from core_support import FAST, refused
from wwaa.standard import slh_dsa, suites

MESSAGE = b"wwap.request/1\x00{}"
needs_liboqs = pytest.mark.skipif(suites.backend() != "liboqs", reason="liboqs is not installed")


@pytest.fixture
def python_only(monkeypatch):
    monkeypatch.setattr(suites, "_bound", lambda suite: None)


def test_plain_python_signs_and_checks(python_only):
    assert suites.backend() == "python"
    pair = suites.generate(FAST)
    first, second = (suites.sign(FAST, pair.secret, MESSAGE) for _ in range(2))
    assert first != second, "each signature uses new randomness"
    assert suites.verify(FAST, pair.public, MESSAGE, first) and suites.verify(FAST, pair.public, MESSAGE, second)
    assert not suites.verify(FAST, pair.public, MESSAGE + b" ", first)
    assert not suites.verify(FAST, pair.public, MESSAGE, first[:-1])
    assert not suites.verify(FAST, pair.public[:-1], MESSAGE, first)
    spoiled = bytearray(first)
    spoiled[-1] ^= 1
    assert not suites.verify(FAST, pair.public, MESSAGE, bytes(spoiled))


def test_a_damaged_secret_key_signs_nothing(python_only):
    public, secret = slh_dsa.generate(FAST, bytes(48))
    assert public == secret[-32:]
    with pytest.raises(ValueError):
        suites.sign(FAST, secret[:-1], MESSAGE)
    with pytest.raises(ValueError):
        suites.sign(FAST, secret[:-1] + bytes([secret[-1] ^ 1]), MESSAGE)


def test_a_seed_has_one_size():
    with pytest.raises(ValueError):
        slh_dsa.generate(FAST, bytes(47))


def test_a_secret_is_never_printed(python_only):
    pair = suites.KeyPair(FAST, b"public", b"very secret")
    assert "secret" not in repr(pair) and "secret" not in f"{pair}"


def test_unknown_suites_are_an_error_and_not_a_bad_signature(python_only):
    name = "urn:example:future-suite/1"
    assert not suites.supports(name) and not suites.can_sign(name)
    refused("UNSUPPORTED_SUITE", suites.generate, name)
    refused("UNSUPPORTED_SUITE", suites.sign, name, b"", MESSAGE)
    refused("UNSUPPORTED_SUITE", suites.verify, name, b"", MESSAGE, b"")
    assert suites.backend(name) == "python"


def test_plain_python_only_checks_the_lattice_suite(python_only):
    assert suites.supports("ml-dsa-65") and not suites.can_sign("ml-dsa-65")
    refused("UNSUPPORTED_SUITE", suites.generate, "ml-dsa-65")
    refused("UNSUPPORTED_SUITE", suites.sign, "ml-dsa-65", bytes(4032), MESSAGE)


def test_the_sizes_are_those_of_the_registry():
    from wwaa.standard.data import registry
    entries = registry("suites")
    assert set(suites.SUITES) <= set(entries)
    for name, suite in suites.SUITES.items():
        entry = entries[name]
        assert (suite.public_bytes, suite.signature_bytes) == (entry["public_key"], entry["signature"])
    assert all(suites.supports(name) for name, entry in entries.items() if entry["verify"] == "required")


def test_a_library_that_cannot_be_used_is_reported(monkeypatch, tmp_path):
    monkeypatch.setenv("WWAA_LIBOQS_PATH", str(tmp_path / "missing.so"))
    suites._liboqs.cache_clear()
    try:
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            assert suites._liboqs() is None
        assert [entry.category for entry in seen] == [RuntimeWarning]
    finally:
        suites._liboqs.cache_clear()


def test_the_larger_set_signs_in_plain_python(python_only):
    pair = suites.generate("slh-dsa-shake-256f")
    signature = suites.sign(pair.suite, pair.secret, MESSAGE)
    assert suites.verify(pair.suite, pair.public, MESSAGE, signature)
    assert not suites.verify(pair.suite, pair.public, MESSAGE[1:], signature)


@needs_liboqs
@pytest.mark.parametrize("suite", ["slh-dsa-shake-128f", "ml-dsa-65"])
def test_plain_python_accepts_what_liboqs_signs(suite, monkeypatch):
    assert suites.backend(suite) == "liboqs"
    pair = suites.generate(suite)
    message = secrets.token_bytes(40)
    signature = suites.sign(suite, pair.secret, message)
    assert suites.verify(suite, pair.public, message, signature)
    monkeypatch.setattr(suites, "_bound", lambda suite: None)
    assert suites.verify(suite, pair.public, message, signature)
    assert not suites.verify(suite, pair.public, message[1:], signature)


@needs_liboqs
def test_liboqs_accepts_what_plain_python_signs():
    public, secret = slh_dsa.generate(FAST)
    signature = slh_dsa.sign(FAST, secret, MESSAGE)
    assert suites.verify(FAST, public, MESSAGE, signature)
    assert not suites.verify(FAST, public, MESSAGE[1:], signature)
    assert slh_dsa.verify(FAST, public, MESSAGE, suites.sign(FAST, secret, MESSAGE)), "a key can move"
