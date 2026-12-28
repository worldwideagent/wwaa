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


@pytest.mark.parametrize("center", [b"", b"0", b'"x"'])
def test_depth_counts_containers_including_empty_ones(center):
    raw = b"[" * 64 + center + b"]" * 64
    accepted = strict_loads(bytearray(raw))
    assert canonical_bytes(accepted) == raw
    with pytest.raises(ProtocolError, match="nesting"):
        strict_loads(b"[" + raw + b"]")
    with pytest.raises(ProtocolError, match="nesting"):
        canonical_bytes({"nested": accepted})


@pytest.mark.parametrize("value", [{2: "object"}, 0.5])
def test_existing_type_handlers_can_catch_unsupported_python_values(value):
    with pytest.raises(TypeError) as failure:
        canonical_bytes(value)
    assert isinstance(failure.value, ProtocolError)
    assert failure.value.code == "MALFORMED"


def test_wrong_input_type_keeps_type_error_compatibility():
    with pytest.raises(TypeError) as failure:
        strict_loads(None)
    assert isinstance(failure.value, ProtocolError)


def test_binary_and_text_agree_on_the_wire():
    text = '{"city":"Zürich","n":9007199254740991}'
    raw = text.encode()
    assert canonical_bytes(strict_loads(text)) == raw
    assert canonical_bytes(strict_loads(raw)) == raw
    assert unb64("AA", size=1) == bytes(1)
    for alias in ("AB", "AA=", "AA=="):
        with pytest.raises(ProtocolError):
            unb64(alias, size=1)
