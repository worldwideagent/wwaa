"""Mesh uses the shared schemas, operation registry and wire format of the SDK."""
from .. import data, frames
from ..data import schema
from ..errors import Refused
from ..records import require

__all__ = ["entries", "form", "frame", "read_frame", "read_header", "read_problem", "refusal", "require"]

SCHEMA = "urn:wwap:schema:mesh:1"
entries = data.registry
refusal = Refused
read_problem = Refused.from_problem
frame = frames.encode
read_header = frames.read_header
read_frame = frames.decode


def form(name: str) -> schema.Check:
    """Check a Mesh definition or one of the book records carried by Mesh."""
    base = SCHEMA if name in data.schemas()[SCHEMA]["$defs"] else "urn:wwap:schema:ledger:1"
    pointer = name.replace("~", "~0").replace("/", "~1")
    return schema.definition(f"{base}#/$defs/{pointer}")
