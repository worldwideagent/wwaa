#!/usr/bin/env python3
"""Copy the published WWAP standard into this package, or check the copy.

    python scripts/sync_standard.py ../wwaa-spec/standard           copy
    python scripts/sync_standard.py ../wwaa-spec/standard --check   compare with a checkout
    python scripts/sync_standard.py --check                         check the copy by itself

The schemas and registries go to `wwaa/standard/data`, with a `VERSION.json` that names the
document versions and the SHA-256 of each file. The test vectors go to `tests/vectors`, one
folder for each document. `--documents core trade` limits the vectors to these documents.
The index must describe both the new files and the documents kept from a previous copy.
The standard decides. Never edit a copy: change the standard and copy again.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "wwaa" / "standard" / "data"
VECTORS = ROOT / "tests" / "vectors"
_TITLE = re.compile(r"\*\*Document\*\* (\S+) · \*\*Version\*\* (.+?) · \*\*Status\*\* (.+?) · (.+)")
_KEYS = ("name", "code", "asset_id")


class Fault(Exception):
    """The source or the copy is not what it says it is."""


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def raw_digest(raw: bytes) -> str:
    """The digest of WIR-012 for a file. Written out here, so that a check needs no package."""
    return "shake256-512:" + hashlib.shake_256(b"shake256-512\x00wwap.raw/1\x00" + raw).hexdigest(64)


def text_of(value: object) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def check_registry(name: str, raw: bytes) -> None:
    """Refuse a registry in which one name stands twice. A reader would take either entry."""
    entries = json.loads(raw)["entries"]
    for key in _KEYS:
        names = [entry[key] for entry in entries if key in entry]
        if len(set(names)) != len(names):
            raise Fault(f"{name} has the same {key} twice")


def read_source(source: Path) -> dict[str, bytes]:
    """The files of a published copy, by relative path, compared with its own list of digests."""
    listed = {}
    for line in (source / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        value, _, name = line.partition("  ")
        listed[name] = value
    found = {path.relative_to(source).as_posix(): path.read_bytes()
             for folder in ("schemas", "registries", "vectors") for path in (source / folder).rglob("*.json")}
    found |= {path.name: path.read_bytes() for path in source.glob("*.md")}
    for name, raw in found.items():
        if listed.get(name) != sha256(raw):
            raise Fault(f"{name} does not match SHA256SUMS of the standard")
    return found


def data_files(source: dict[str, bytes]) -> dict[str, bytes]:
    """What belongs into the package: schemas, registries and their VERSION.json."""
    files = {name: raw for name, raw in sorted(source.items()) if name.startswith(("schemas/", "registries/"))}
    for name, raw in files.items():
        if name.startswith("registries/"):
            check_registry(name, raw)
    documents = {}
    for name, raw in sorted(source.items()):
        title = _TITLE.search(raw.decode("utf-8")) if name.endswith(".md") else None
        if title:
            documents[title[1]] = {"version": title[2], "status": title[3], "date": title[4], "sha256": sha256(raw)}
    version = {"documents": documents, "files": {name: sha256(raw) for name, raw in files.items()}}
    return {**files, "VERSION.json": text_of(version)}


def vector_files(source: dict[str, bytes], documents: list[str] | None) -> dict[str, bytes]:
    files = {name.removeprefix("vectors/"): raw for name, raw in source.items() if name.startswith("vectors/")}
    if documents is None:
        return files
    return {name: raw for name, raw in files.items() if name == "index.json" or name.partition("/")[0] in documents}


def present(folder: Path, parts: tuple[str, ...]) -> set[str]:
    return {path.relative_to(folder).as_posix() for part in parts for path in (folder / part).rglob("*.json")}


def write(folder: Path, files: dict[str, bytes], parts: tuple[str, ...]) -> list[str]:
    """Write what changed and remove what the source no longer has. Returns the changed names."""
    changed = []
    for name in sorted(present(folder, parts) - set(files)):
        (folder / name).unlink()
        changed.append(name)
    for name, raw in files.items():
        path = folder / name
        if not path.exists() or path.read_bytes() != raw:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            changed.append(name)
    return changed


def compare(folder: Path, files: dict[str, bytes], parts: tuple[str, ...]) -> None:
    for name in sorted(present(folder, parts) | set(files)):
        path = folder / name
        if name not in files or not path.exists() or path.read_bytes() != files[name]:
            raise Fault(f"{path.name} in {path.parent.name} differs from the standard")


def check_vectors(folder: Path, incoming: dict[str, bytes] | None = None, documents: list[str] | None = None) -> None:
    """Check the proposed set before writing, or the installed groups alone."""
    if incoming is None:
        incoming = {"index.json": (folder / "index.json").read_bytes()}
        documents = []
    if "index.json" not in incoming:
        raise Fault("The vector index is missing")
    entries = json.loads(incoming["index.json"])["files"]
    listed = {entry["file"]: entry["digest"] for entry in entries}
    if len(listed) != len(entries):
        raise Fault("The vector index lists a file twice")
    indexed = {name.partition("/")[0] for name in listed}
    replacing = indexed if documents is None else indexed.intersection(documents)
    installed = {p.name for p in folder.iterdir() if p.is_dir()} if folder.is_dir() else set()
    kept = installed - replacing
    included = replacing | kept
    wanted = {name for name in listed if name.partition("/")[0] in included}
    found = (set(incoming) - {"index.json"}) | present(folder, tuple(kept))
    if wanted != found:
        raise Fault(f"The vector index and files disagree on {min(wanted ^ found)}")
    for name in sorted(wanted):
        raw = incoming[name] if name in incoming else (folder / name).read_bytes()
        if raw_digest(raw) != listed[name]:
            raise Fault(f"{name} does not match the index of the vectors")


def check_copy(data: Path = DATA, vectors: Path = VECTORS) -> None:
    """Compare the bundled files with VERSION.json, and the vectors with their index."""
    listed = json.loads((data / "VERSION.json").read_text(encoding="utf-8"))["files"]
    if set(listed) != present(data, ("schemas", "registries")):
        raise Fault("VERSION.json does not list exactly the bundled files")
    for name, value in listed.items():
        raw = (data / name).read_bytes()
        if sha256(raw) != value:
            raise Fault(f"{name} does not match VERSION.json")
        if name.startswith("registries/"):
            check_registry(name, raw)
    check_vectors(vectors)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", nargs="?", type=Path, help="the folder `standard` of the specification")
    parser.add_argument("--check", action="store_true", help="change nothing, and fail when the copy differs")
    parser.add_argument("--documents", nargs="+", metavar="NAME", help="copy the vectors of these documents only")
    options = parser.parse_args(arguments)
    if options.source is None and not options.check:
        parser.error("name the folder of the standard, or use --check")
    try:
        if options.source is not None:
            source = read_source(options.source)
            data, vectors = data_files(source), vector_files(source, options.documents)
            folders = tuple({name.partition("/")[0] for name in vectors if "/" in name})
            if options.check:
                compare(DATA, data, ("schemas", "registries"))
                compare(VECTORS, vectors, folders)
            else:
                check_vectors(VECTORS, vectors, options.documents)
                changed = write(DATA, data, ("schemas", "registries")) + write(VECTORS, vectors, folders)
                print("\n".join(changed) or "Nothing changed")
        check_copy()
    except (Fault, OSError) as error:
        print(f"The copy of the standard is not good: {error}", file=sys.stderr)
        return 1
    print("The copy of the standard is complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
