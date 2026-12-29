"""The bundled copy of the standard and the script that makes it."""
import importlib.util
import json
import re
import shutil
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("sync_standard", ROOT / "scripts" / "sync_standard.py")
sync = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync)


def text(value):
    return json.dumps(value).encode()


@pytest.fixture
def published(tmp_path):
    """A small standard with one document, one schema, one registry and one group of vectors."""
    folder = tmp_path / "standard"
    vectors = text({"cases": [1]})
    files = {
        "core.md": ("# Core\n\n**Document** WWAP-CORE · **Version** 1, draft 1 · **Status** Proposed · "
                    "1 May 2027\n").encode(),
        "README.md": b"# Front page\n",
        "schemas/core.schema.json": text({"$id": "core"}),
        "registries/uses.json": text({"entries": [{"name": "read"}, {"name": "quote"}]}),
        "vectors/core/forms.json": vectors,
        "vectors/index.json": text({"files": [{"file": "core/forms.json", "digest": sync.raw_digest(vectors)}]}),
    }
    for name, raw in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(raw)
    stamp(folder)
    return folder


def stamp(folder):
    names = sorted(path for path in folder.rglob("*") if path.is_file() and path.name != "SHA256SUMS")
    lines = [f"{sync.sha256(path.read_bytes())}  {path.relative_to(folder).as_posix()}\n" for path in names]
    (folder / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


@pytest.fixture
def package(tmp_path, monkeypatch):
    data, vectors = tmp_path / "data", tmp_path / "vectors"
    monkeypatch.setattr(sync, "DATA", data)
    monkeypatch.setattr(sync, "VECTORS", vectors)
    monkeypatch.setattr(sync.check_copy, "__defaults__", (data, vectors))
    return data, vectors


def test_package_links_to_the_standard_in_the_guide():
    package = ROOT / "wwaa"
    project = tomllib.loads((package / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    url = project["urls"]["Specification"]
    assert re.fullmatch(r"https://github[.]com/worldwideagent/wwaa-spec/tree/[0-9a-f]{40}/standard", url)
    assert f"]({url})" in (package / "README.md").read_text(encoding="utf-8")


def test_the_bundled_copy_is_complete():
    sync.check_copy()


def test_the_bundled_copy_equals_a_checkout_beside_this_one(capsys):
    source = ROOT.parent / "wwaa-spec" / "standard"
    if not source.is_dir():
        pytest.skip("there is no checkout of the standard")
    documents = json.loads((sync.DATA / "VERSION.json").read_text(encoding="utf-8"))["documents"]
    if any(sync.sha256((source / f"{name.partition('-')[2].lower()}.md").read_bytes()) != entry["sha256"]
           for name, entry in documents.items()):
        pytest.skip("the checkout has another version of the text")
    present = [path.name for path in sync.VECTORS.iterdir() if path.is_dir()]
    assert sync.main([str(source), "--check", "--documents", *present]) == 0, capsys.readouterr().err


def test_copy_and_check(published, package, capsys):
    data, vectors = package
    assert sync.main([str(published)]) == 0
    assert "registries/uses.json" in capsys.readouterr().out
    version = json.loads((data / "VERSION.json").read_text(encoding="utf-8"))
    assert version["documents"] == {"WWAP-CORE": {"version": "1, draft 1", "status": "Proposed", "date": "1 May 2027",
                                                  "sha256": sync.sha256((published / "core.md").read_bytes())}}
    assert sync.main(["--check"]) == 0 and sync.main([str(published), "--check"]) == 0
    capsys.readouterr()
    sync.main([str(published)])
    assert "Nothing changed" in capsys.readouterr().out
    # A file that the standard no longer has disappears here too.
    (vectors / "core" / "old.json").write_bytes(b"{}")
    assert sync.main(["--check"]) == 1
    assert sync.main([str(published)]) == 0 and not (vectors / "core" / "old.json").exists()


@pytest.mark.parametrize("name", ["data/registries/uses.json", "data/schemas/core.schema.json",
                                  "vectors/core/forms.json"])
def test_a_changed_copy_is_found(published, package, tmp_path, name):
    sync.main([str(published)])
    (tmp_path / name).write_bytes((tmp_path / name).read_bytes() + b" ")
    assert sync.main(["--check"]) == 1 and sync.main([str(published), "--check"]) == 1


def test_a_missing_or_extra_schema_is_found(published, package):
    sync.main([str(published)])
    shutil.copy(package[0] / "schemas" / "core.schema.json", package[0] / "schemas" / "more.schema.json")
    assert sync.main(["--check"]) == 1


def test_a_source_that_does_not_match_its_own_list_is_refused(published, package):
    (published / "registries" / "uses.json").write_bytes(text({"entries": [{"name": "sell"}]}))
    assert sync.main([str(published)]) == 1 and not package[0].exists()


@pytest.mark.parametrize("key", ["name", "code", "asset_id"])
def test_a_registry_with_one_name_twice_is_refused(published, package, key):
    (published / "registries" / "uses.json").write_bytes(text({"entries": [{key: "read"}, {key: "read"}]}))
    stamp(published)
    assert sync.main([str(published)]) == 1 and not package[0].exists()


def test_only_the_named_documents_bring_vectors(published, package):
    assert sync.main([str(published), "--documents", "trade"]) == 0
    assert (package[1] / "index.json").exists() and not (package[1] / "core").exists()


def test_something_has_to_be_asked_for():
    with pytest.raises(SystemExit):
        sync.main([])
