"""Read the schemas and registries that are bundled with this package.

They are copies of published files. `VERSION.json` names the document versions and
the SHA-256 of each file. `scripts/sync_standard.py` makes and checks the copies.
Nothing here is ever fetched over a network.
"""
import json
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any, Mapping


def _load(*parts: str) -> Any:
    return json.loads(files(__name__).joinpath(*parts).read_text(encoding="utf-8"))


@cache
def versions() -> Mapping[str, Any]:
    """Which documents and files this copy holds."""
    return MappingProxyType(_load("VERSION.json"))


@cache
def registry(name: str) -> Mapping[Any, Mapping[str, Any]]:
    """The entries of one registry, by name, code or asset identifier."""
    entries = _load("registries", f"{name}.json")["entries"]
    if not entries:
        return MappingProxyType({})
    key = next(k for k in ("name", "code", "asset_id") if k in entries[0])
    return MappingProxyType({entry[key]: MappingProxyType(entry) for entry in entries})


@cache
def schemas() -> Mapping[str, Mapping[str, Any]]:
    """Every bundled schema document, by its `$id`."""
    folder = files(__name__).joinpath("schemas")
    documents = (json.loads(item.read_text(encoding="utf-8"))
                 for item in sorted(folder.iterdir(), key=lambda item: item.name)
                 if item.name.endswith(".schema.json"))
    return MappingProxyType({document["$id"]: document for document in documents})
