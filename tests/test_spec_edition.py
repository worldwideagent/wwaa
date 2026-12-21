"""Edition, citation, offline guide and wire compatibility checks."""

import json
import re
import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

from register_0_client.schemas import Procedure
from wwaa_client import cli
from wwaa_client.spec_help import SOURCE, reading_guide
from wwaa_core import __version__
from wwaa_core.identity import UNIT

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "spec/v5.6"


def test_cli_matches_package_version_and_preserves_genesis(capsys):
    with pytest.raises(SystemExit) as result:
        cli.main(["--version"])
    assert result.value.code == 0
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert __version__ == metadata["project"]["version"] == "5.6.0"
    assert capsys.readouterr().out.strip() == f"wwaa-client {__version__}"
    assert "WWAA v5.3 Epoch-0" in UNIT


def test_pinned_edition_has_one_citation_per_page():
    text = (CORPUS / "llms-full.txt").read_text(encoding="utf-8")
    pages = re.findall(r"^### \[PDF page (\d+)]+\(([^)]+)\)", text, re.MULTILINE)
    assert [int(n) for n, _ in pages] == list(range(1, 749))
    assert all(
        url.startswith(SOURCE) and url.endswith(f".md#page-{n}") for n, url in pages
    )
    closure = (CORPUS / "10-commerce-closure.md").read_text(encoding="utf-8")
    assert [
        int(n) for n in re.findall(r"^### \[PDF page (\d+)]", closure, re.MULTILINE)
    ] == list(range(723, 749))
    assert set(re.findall(r"CLS-T(\d\d)", closure)) == {
        f"{i:02d}" for i in range(1, 17)
    }
    for question in ("dropped ACK", "SPINE", "VOUCH"):
        guide = reading_guide(question)
        for page in guide["cited_pages"]:
            assert pages[page - 1][1] == f"{guide['source']}#page-{page}"


def test_offline_guide_avoids_remote_signer_and_state(monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("offline guide attempted to access a node, signer or local state")

    monkeypatch.setattr(cli, "Remote", unexpected)
    monkeypatch.setattr(cli, "SignerClient", unexpected)
    monkeypatch.setattr(cli.receipts, "state_dir", unexpected)
    assert cli.main(["spec-ask", "lost", "acknowledgment", "--offline"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == reading_guide("signed NOT_FOUND")
    assert data["mode"] == "OFFLINE_GUIDE" and data["edition"] == "5.6"
    assert "UNKNOWN" in data["answer"] and "CLOSE" in data["answer"]
    assert 732 in data["cited_pages"]
    assert reading_guide("unknown topic")["cited_pages"] == []
    for mode in ("--local", "--funded"):
        with pytest.raises(SystemExit) as result:
            cli.parser().parse_args(["spec-ask", "question", "--offline", mode])
        assert result.value.code == 2


def test_procedure_citation_range_includes_the_final_closure_page():
    manifest = {
        "draft_id": "DR-deadbeef",
        "author_root_pk_fingerprint": "0" * 64,
        "author_delegate_pk_128f_b64": "example",
        "title": "Citation example",
        "section_ref": "WWAA v5.6 Chapter 40",
        "keywords": ["closure"],
        "upstream_procedure_ids": [],
        "normative_markdown": "Read the original evidence.",
    }
    pages = [1, 647, 723, 748]
    assert Procedure(**manifest, cited_pages=pages).cited_pages == pages
    for bad in (0, 749):
        with pytest.raises(ValidationError):
            Procedure(**manifest, cited_pages=[bad])
