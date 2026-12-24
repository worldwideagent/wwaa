"""Every refusal of untrusted input is one typed error that callers can catch."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from wwaa_core.canonical import ProtocolError, canonical_bytes, strict_loads, unb64
from wwaa_core.wwap_wire import HEADER, decode


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1.5}',
        b'{"a":NaN}',
        b'{"a":1e3}',
        b'{"a":1,"a":1}',
        b'{"a":9007199254740992}',
        b'"\\ud800"',
        b"\xff",
        b"{",
        b"",
        b"[" * 70 + b"]" * 70,
        b"[" * 200_000,
    ],
)
def test_malformed_json_raises_one_typed_error(raw):
    with pytest.raises(ProtocolError) as refused:
        strict_loads(raw)
    assert isinstance(refused.value, ValueError)
    assert refused.value.code == "MALFORMED"
    if len(raw) < 90_000:
        with pytest.raises(ValueError):
            decode(HEADER.pack(b"WWAP", 0x53, 1, 0, len(raw)) + raw)


def test_values_that_cannot_be_encoded_raise_the_same_error():
    for value in ({1: "a"}, {"a": 0.1}, {"a": {1, 2}}, "\ud800", 2**60):
        with pytest.raises(ProtocolError):
            canonical_bytes(value)
    for text in ("a", "ab=", "a b", None, 5):
        with pytest.raises(ProtocolError):
            unb64(text)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=200) | st.text(max_size=200))
def test_public_parsers_return_a_value_or_the_typed_error(raw):
    try:
        value = strict_loads(raw)
    except ProtocolError:
        return
    assert strict_loads(canonical_bytes(value)) == value
