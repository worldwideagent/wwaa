"""A small checker for the bundled JSON Schemas.

It knows exactly the keywords that the schemas of the standard use, and refuses to
start with any other one. A keyword that is ignored would be a rule that is lost.
Two rules of WWAP Core are added where the schemas name the kind of value: what an
instant, a digest, a key and a signature are, and that lists of names are sorted.
"""
import re
from functools import cache
from typing import Any, Callable

from . import registry, schemas
from ..encoding import canonical, parse_time, raw_digest, unb64
from ..errors import Refused

Check = Callable[[Any, str], None]

CORE = "urn:wwap:schema:core:1"
_DIGEST_SIZES = {"shake256-512": 64}
_TYPES: dict[str, Callable[[Any], bool]] = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    "integer": lambda value: type(value) is int,
    "boolean": lambda value: isinstance(value, bool),
    "null": lambda value: value is None,
}
_NOTES = {"$schema", "$id", "$defs", "title", "description"}


def _fault(path: str, reason: str, code: str = "MALFORMED") -> Refused:
    return Refused(code, f"{path or 'The record'} {reason}")


def _instant(value: str, path: str) -> None:
    try:
        parse_time(value)
    except Refused as error:
        raise _fault(path, f"is not an instant. {error.detail}") from None


def _digest(value: str, path: str) -> None:
    algorithm, _, text = value.partition(":")
    if algorithm not in _DIGEST_SIZES:
        raise _fault(path, "uses a digest algorithm that is not implemented", "UNSUPPORTED_SUITE")
    if len(text) != 2 * _DIGEST_SIZES[algorithm]:
        raise _fault(path, "has the wrong length for its digest algorithm")


def _binary(value: str, path: str, suite: str, member: str) -> bytes:
    entry = registry("suites").get(suite)
    try:
        return unb64(value, entry[member] if entry else None)
    except Refused as error:
        raise _fault(path, f"does not fit its suite. {error.detail}") from None


def key_id(suite: str, public: bytes) -> str:
    """The short name of a key (WIR-015)."""
    whole = raw_digest(suite.encode("utf-8") + b"\x00" + public)
    return "k" + whole.partition(":")[2][:32]


def _key(value: dict[str, Any], path: str) -> None:
    public = _binary(value["public_key"], f"{path}.public_key", value["suite"], "public_key")
    if value["key_id"] != key_id(value["suite"], public):
        raise _fault(f"{path}.key_id", "is not the name of this key")


def _signatures(value: list[dict[str, Any]], path: str) -> None:
    for number, item in enumerate(value):
        _binary(item["value"], f"{path}[{number}].value", item["suite"], "signature")


def _sorted_names(value: list[str], path: str) -> None:
    if not strictly_sorted(value):
        raise _fault(path, "is not sorted, or names something twice")


def strictly_sorted(values: list[Any]) -> bool:
    """Sorted as section 3.1 says. For text, code point order is the order of the UTF-8 bytes."""
    return all(first < second for first, second in zip(values, values[1:]))


# What a definition of the core schema means beyond its pattern.
_MEANING: dict[str, Check] = {
    f"{CORE}#/$defs/instant": _instant,
    f"{CORE}#/$defs/digest": _digest,
    f"{CORE}#/$defs/key": _key,
    f"{CORE}#/$defs/signatures": _signatures,
    f"{CORE}#/$defs/critical_extensions": _sorted_names,
}


def _absolute(reference: str, base: str) -> str:
    return base + reference if reference.startswith("#") else reference


def _find(reference: str) -> tuple[dict[str, Any], str]:
    base, _, pointer = reference.partition("#")
    value: Any = schemas()[base]
    for step in pointer.strip("/").split("/"):
        value = value[step.replace("~1", "/").replace("~0", "~")]
    return value, base


def _in_order(checks: list[Check]) -> Check:
    def run(value: Any, path: str) -> None:
        for check in checks:
            check(value, path)
    return run


def _expect(holds: Callable[[Any], bool], reason: str) -> Check:
    def run(value: Any, path: str) -> None:
        if not holds(value):
            raise _fault(path, reason)
    return run


def _constant(values: list[Any]) -> Check:
    allowed = [(type(value), value) for value in values]
    return _expect(lambda value: (type(value), value) in allowed, "has a value that is not allowed here")


def _pattern(text: str) -> Check:
    if not (text.startswith("^") and text.endswith("$")):
        raise ValueError(f"The pattern {text!r} does not cover the whole text")
    # `$` alone would accept a line break at the end in Python.
    whole = re.compile(text[1:-1])
    return _expect(lambda value: whole.fullmatch(value) is not None, "does not have the right form")


def _any_of(checks: list[Check]) -> Check:
    def run(value: Any, path: str) -> None:
        refusal: Refused | None = None
        for check in checks:
            try:
                return check(value, path)
            except Refused as error:
                if refusal is None or refusal.code == "MALFORMED" != error.code:
                    refusal = error
        if refusal is not None:
            raise refusal
    return run


def _items(schema: dict[str, Any], base: str) -> Check:
    each = _compile(schema, base)

    def run(value: list[Any], path: str) -> None:
        for number, item in enumerate(value):
            each(item, f"{path}[{number}]")
    return run


def _members(schema: dict[str, Any], base: str) -> Check:
    known = {name: _compile(part, base) for name, part in schema.get("properties", {}).items()}
    names = _compile(schema["propertyNames"], base) if "propertyNames" in schema else None
    required = schema.get("required", [])
    rest = schema.get("additionalProperties", True)
    other = _compile(rest, base) if isinstance(rest, dict) else None

    def run(value: dict[str, Any], path: str) -> None:
        for name in required:
            if name not in value:
                raise _fault(path, f"has no member {name}")
        for name, item in value.items():
            if names is not None:
                names(name, path)
            if name in known:
                known[name](item, f"{path}.{name}" if path else name)
            elif other is not None:
                other(item, f"{path}.{name[:64]}" if path else name[:64])
            elif rest is False:
                raise _fault(path, f"has the unknown member {name[:64]!r}")
    return run


def _compile(schema: dict[str, Any], base: str) -> Check:
    if "$ref" in schema:
        if set(schema) - _NOTES != {"$ref"}:
            raise ValueError("A reference stands beside other rules")
        return definition(_absolute(schema["$ref"], base))
    checks: list[Check] = []
    rules = {name: value for name, value in schema.items() if name not in _NOTES}
    if (kind := rules.pop("type", None)) is not None:
        checks.append(_expect(_TYPES[kind], f"is not of the type {kind}"))
    if "const" in rules:
        checks.append(_constant([rules.pop("const")]))
    if "enum" in rules:
        checks.append(_constant(rules.pop("enum")))
    if "pattern" in rules:
        checks.append(_pattern(rules.pop("pattern")))
    for name, reason, smallest in (("minLength", "is too short", True), ("minItems", "has too few entries", True),
                                   ("maxLength", "is too long", False), ("maxItems", "has too many entries", False),
                                   ("minProperties", "has too few members", True), ("maxProperties", "has too many members", False)):
        if name in rules:
            bound = rules.pop(name)
            checks.append(_expect(lambda value, bound=bound, smallest=smallest:
                                  len(value) >= bound if smallest else len(value) <= bound, reason))
    if "minimum" in rules or "maximum" in rules:
        low, high = rules.pop("minimum", None), rules.pop("maximum", None)
        checks.append(_expect(lambda value: (low is None or value >= low) and (high is None or value <= high),
                              "is outside its bounds"))
    if rules.pop("uniqueItems", False):
        checks.append(_expect(lambda value: len({canonical(item) for item in value}) == len(value),
                              "has the same entry twice"))
    if "items" in rules:
        items = rules.pop("items")
        checks.append(_items(items, base))
        if _absolute(items.get("$ref", ""), base) == f"{CORE}#/$defs/name":
            checks.append(_sorted_names)
    members = {"properties", "required", "additionalProperties", "propertyNames"}
    if members.intersection(rules):
        checks.append(_members(rules, base))
        for name in members:
            rules.pop(name, None)
    if "anyOf" in rules:
        checks.append(_any_of([_compile(part, base) for part in rules.pop("anyOf")]))
    if rules:
        raise ValueError(f"The schema uses keywords that are not implemented: {', '.join(sorted(rules))}")
    return _in_order(checks)


@cache
def definition(reference: str) -> Check:
    """The check for one definition, for example `urn:wwap:schema:core:1#/$defs/money`."""
    schema, base = _find(reference)
    check = _compile(schema, base)
    meaning = _MEANING.get(reference)
    return _in_order([check, meaning]) if meaning else check


@cache
def record(kind: str) -> Check | None:
    """The check for one record type, or None when no bundled schema describes it."""
    for base, document in schemas().items():
        if kind in document["$defs"]:
            return definition(f"{base}#/$defs/{kind}")
    return None


@cache
def embedding(kind: str) -> tuple[str, ...]:
    """The members of a record type that hold whole other records."""
    for document in schemas().values():
        if kind in document["$defs"]:
            return tuple(name for name, part in document["$defs"][kind]["properties"].items()
                         if part.get("items") == {"type": "object"})
    return ()
