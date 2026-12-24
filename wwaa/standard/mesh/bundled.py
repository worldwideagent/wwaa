"""The schema of mesh.md, its registry entries and its error codes.

The bundled registries and schemas of this package are copies of one edition of the
standard. While that edition does not contain WWAP Mesh, `data/mesh` holds its schema and
entries, and this module reads them from there. As soon as `data` has them itself, it
comes first, and `data/mesh` can go. Nothing else in the package knows the difference.
"""
import json
from functools import cache
from importlib.resources import files
from types import MappingProxyType
from typing import Any, Mapping

from .. import data, frames
from ..data import schema
from ..encoding import canonical
from ..errors import Refused

__all__ = ["entries", "form", "frame", "read_frame", "read_header", "read_problem", "refusal", "require"]

SCHEMA = "urn:wwap:schema:mesh:1"
_KEYS = ("name", "code")


def _read(name: str) -> Any:
    return json.loads(files(data.__name__).joinpath("mesh", name).read_text(encoding="utf-8"))


@cache
def _added() -> Mapping[str, Mapping[Any, Mapping[str, Any]]]:
    return {name: {next(entry[key] for key in _KEYS if key in entry): entry for entry in entries}
            for name, entries in _read("entries.json").items()}


@cache
def entries(registry: str) -> Mapping[Any, Mapping[str, Any]]:
    """The entries of a registry with those that mesh.md adds, by name or code (MSH-060)."""
    try:
        published = data.registry(registry)
    except (FileNotFoundError, IndexError):       # `roles` and `facts` are new, and one has no entry
        published = {}
    return MappingProxyType({**_added().get(registry, {}), **published})


# Errors

class _Added(Refused):
    """A refusal with a code that the bundled error registry does not have yet."""

    def __init__(self, code: str, detail: str = "", **members: Any):
        super().__init__("MALFORMED", detail, **members)
        self.code = code
        self.args = (code, detail)

    @property
    def status(self) -> int:
        return entries("errors")[self.code]["http"]


def refusal(code: str, detail: str = "", **members: Any) -> Refused:
    """The error for one code of the standard. mesh.md 12 adds three."""
    known = code in data.registry("errors") or code not in entries("errors")
    return (Refused if known else _Added)(code, detail, **members)


def require(holds: bool, code: str, detail: str) -> None:
    """Refuse with `code` unless `holds`."""
    if not holds:
        raise refusal(code, detail)


def read_problem(body: Mapping[str, Any]) -> Refused:
    """Read an error object of another node, as `Refused.from_problem` does."""
    code = body.get("code")
    if code in data.registry("errors") or code not in entries("errors"):
        return Refused.from_problem(body)
    title = body.get("title")
    return _Added(code, title if isinstance(title, str) else "")


# The schema

# `data.schema` does not know these. `forms` checks them in the two places where mesh.md has them.
CHECKED_IN_FORMS = {"maxProperties", "minProperties", "propertyNames"}


@cache
def _definitions() -> Mapping[str, Mapping[str, Any]]:
    published = data.schemas().get(SCHEMA)
    mesh = (published or _read("mesh.schema.json"))["$defs"]
    ledger = _read("ledger.schema.json")["$defs"]
    return MappingProxyType({**ledger, **mesh})


def _inlined(part: Any) -> Any:
    """The same schema with its own definitions in place of the references to them."""
    if isinstance(part, list):
        return [_inlined(value) for value in part]
    if not isinstance(part, dict):
        return part
    reference = part.get("$ref", "")
    if reference.startswith("#"):
        return _inlined(_definitions()[reference.removeprefix("#/$defs/")])
    return {name: _inlined(value) for name, value in part.items() if name not in CHECKED_IN_FORMS}


@cache
def form(name: str) -> schema.Check:
    """The check for one definition of the mesh schema, for example `wwap.node` or `body.put`."""
    return schema._compile(_inlined(_definitions()[name]), "")


# Frames 39 to 41

def frame(operation: str, body: Mapping[str, Any], *, response: bool = False) -> bytes:
    """One frame of WIR-045, also for `find`, `get` and `put` (MSH-022)."""
    if operation in data.registry("frame-operations"):
        return frames.encode(operation, body, response=response)
    entry = next(entry for entry in entries("frame-operations").values() if entry["name"] == operation)
    raw = canonical(body)
    require(len(raw) <= entry["max_body"], "TOO_LARGE", f"The limit of this operation is {entry['max_body']} bytes")
    return frames._HEADER.pack(frames._MAGIC, frames._VERSION, entry["code"], int(response), len(raw)) + raw


def read_header(raw: bytes) -> frames.Header:
    """The first 12 bytes of a frame, in the order of checks of WIR-045."""
    entry = next((entry for entry in _added()["frame-operations"].values()
                  if len(raw) == frames.HEADER_BYTES and entry["code"] == raw[5]), None)
    if entry is None or entry["name"] in data.registry("frame-operations"):
        return frames.read_header(raw)
    magic, version, _, flags, size = frames._HEADER.unpack(raw)
    require(size <= entry["max_body"], "TOO_LARGE", f"The limit of this operation is {entry['max_body']} bytes")
    require((magic, version) == (frames._MAGIC, frames._VERSION) and flags in (0, 1), "MALFORMED",
            "This is not a frame of WWAP")
    return frames.Header(entry["name"], bool(flags), size)


def read_frame(raw: bytes) -> frames.Frame:
    """One whole frame."""
    header = read_header(raw[:frames.HEADER_BYTES])
    return frames.Frame(header.operation, header.response, frames.read_body(header, raw[frames.HEADER_BYTES:]))
