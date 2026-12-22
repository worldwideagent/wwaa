"""Keep the documented boundaries aligned with the installed offline command."""

import json
from pathlib import Path

import pytest

from wwaa_client import cli
from wwaa_client.scope import inventory


def test_offline_scope_does_not_open_network_or_key_state(monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected external dependency")

    monkeypatch.setattr(cli, "Remote", unexpected)
    monkeypatch.setattr(cli, "SignerClient", unexpected)
    monkeypatch.setattr(cli.receipts, "state_dir", unexpected)
    cli.main(["scope", "--chapter", "40"])
    out = json.loads(capsys.readouterr().out)
    assert out == inventory(40)
    assert out["production_qualified_bundles"] == []
    assert [c["number"] for c in out["chapters"]] == [40]
    assert out["chapters"][0]["kind"] == "local"


def test_scope_maps_every_chapter_and_never_invents_implementation():
    root = Path(__file__).resolve().parents[1]
    doc = (root / "SCOPE.md").read_text()
    chapters = inventory()["chapters"]
    assert [r["number"] for r in chapters] == list(range(1, 41))
    for row in chapters:
        assert row["kind"] in {"local", "client", "outside"}
        assert (row["kind"] == "outside") == (row["module"] is None)
        (line,) = (l for l in doc.splitlines() if l.startswith(f"| {row['number']}. "))
        for field in ("title", "kind", "available", "gap"):
            assert row[field] and row[field] in line
        for field in ("module", "test"):
            path = row[field]
            if path:
                assert path in line and (root / path).is_file()
        if row["test"]:
            assert "def test_" in (root / row["test"]).read_text()
    for chapter in (0, True, 41, -1):
        with pytest.raises(ValueError):
            inventory(chapter)
