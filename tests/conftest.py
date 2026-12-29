"""Test support shared by the Core rules, seller and wallet."""
import pytest


@pytest.fixture
def another_name(monkeypatch):
    """Enable the second name used only in the Core vectors."""
    from wwaa.standard import encoding
    from wwaa.standard.data import schema

    name = "test-shake256-512"
    monkeypatch.setattr(encoding, "_DIGEST_ALGORITHMS", encoding._DIGEST_ALGORITHMS | {name})
    monkeypatch.setattr(schema, "_DIGEST_SIZES", {**schema._DIGEST_SIZES, name: 64})
    return lambda record: encoding.digest(record, name)
