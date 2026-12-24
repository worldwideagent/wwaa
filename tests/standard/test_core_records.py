"""WWAP Core, sections 3, 4 and 10: bytes, digests, times, errors and the form of single records."""
import json
import random
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import rfc8785

from core_support import (KEEPER, NOW, PROVIDER, UNIT, acceptance, after, answer, at, content, delegation,
                          key_objects, limit, money, named, open_list, open_question, operation, person, promise,
                          quote, receipt, refused, request, revocation, row, successor, who)
from wwaa.standard import data, encoding, identity, records
from wwaa.standard.data import schema
from wwaa.standard.encoding import canonical, digest, parse
from wwaa.standard.errors import Contradiction, Refused


# Bytes

def test_the_size_is_checked_before_the_text(monkeypatch):
    monkeypatch.setattr(encoding, "json", None)
    refused("TOO_LARGE", parse, b"{" + b" " * 100, max_bytes=100)
    refused("TOO_LARGE", parse, b"\xff" * (encoding.MAX_MESSAGE_BYTES + 1))


def test_the_nesting_is_checked_before_the_objects_exist(monkeypatch):
    def nested(levels):
        return b'{"a":' + b"[" * (levels - 1) + b"]" * (levels - 1) + b"}"
    assert parse(nested(64)) and parse(nested(68), max_depth=encoding.MAX_MESSAGE_DEPTH)
    assert parse(json.dumps({"a": '[[["\\"[' * 99}).encode())
    assert parse(b'{"a":[' + b"[]," * 99 + b"[]]}"), "neighbours do not add up"
    monkeypatch.setattr(encoding, "json", None)
    refused("MALFORMED", parse, nested(65))
    refused("MALFORMED", parse, nested(1_000_000))
    refused("MALFORMED", parse, b'{"a":[],"b":' + b"[" * 64 + b"]" * 64 + b"}")


@pytest.mark.parametrize("text", [
    b"\xff{}", b"\xef\xbb\xbf{}", b"[]", b"1", b"{", b'{"a":1,"a":1}', b'{"a":1.0}', b'{"a":1e2}', b'{"a":-0}',
    b'{"a":NaN}', b'{"a":Infinity}', b'{"a":9007199254740992}', b'{"a":"\\ud800"}', b'{"\\ud800":1}',
    b'{"a":1' + b"0" * 5000 + b"}", b'{"a":"' + b"\\" * 9,
])
def test_text_that_is_refused(text):
    refused("MALFORMED", parse, text)


def test_text_that_is_accepted():
    assert parse(b' {"a" : [9007199254740991, -9007199254740991, null, true, "\\ud83d\\ude00"]} ') == {
        "a": [2**53 - 1, 1 - 2**53, None, True, "\U0001f600"]}


def test_canonical_bytes_agree_with_another_implementation():
    source = random.Random(1)
    letters = ["a", "Z", "\u20ac", "\U0001f600", "\ufb33", "\u0000", "\n", '"', "\\", "/", "\u007f", "\u2028"]

    def value(depth):
        kind = source.randrange(7 if depth else 5)
        if kind < 5:
            return [None, True, source.randint(1 - 2**53, 2**53 - 1), 0, "".join(source.choices(letters, k=4))][kind]
        items = [value(depth - 1) for _ in range(4)]
        return items if kind == 5 else {"".join(source.choices(letters, k=3)): item for item in items}
    for _ in range(300):
        sample = {"a": value(4)}
        assert canonical(sample) == rfc8785.dumps(sample)
        assert parse(canonical(sample)) == sample


@pytest.mark.parametrize("value", [1.0, float("nan"), 2**53, {1: 2}, {"a": b"x"}, "\ud800", {"\ud800": 1}, {1, 2}])
def test_values_without_canonical_bytes(value):
    refused("MALFORMED", canonical, value)


def test_the_largest_integers_have_canonical_bytes():
    assert canonical({"b": 2**53 - 1, "a": 1 - 2**53}) == b'{"a":-9007199254740991,"b":9007199254740991}'


def test_canonical_bytes_have_a_bounded_nesting():
    value = []
    for _ in range(encoding.MAX_MESSAGE_DEPTH):
        value = [value]
    refused("MALFORMED", canonical, value)
    assert canonical(value[0])


def test_a_digest_covers_type_and_version_and_no_signature():
    record = request()
    assert digest({**record, "signatures": [1]}) == digest(record)
    assert len({digest(record), digest({**record, "version": 2}), digest({**record, "type": "wwap.quote"})}) == 3
    for wrong in ({**record, "type": 1}, {**record, "type": "\u20ac"}, {**record, "version": True}, {}):
        refused("MALFORMED", digest, wrong)


@pytest.mark.parametrize("text", ["AA==", "AB", "A", "A+", "A/", "A A", "AA\n", 5, None])
def test_base64url_that_is_refused(text):
    refused("MALFORMED", encoding.unb64, text)


def test_base64url():
    for size in range(5):
        assert encoding.unb64(encoding.b64(bytes(size)), size) == bytes(size)
    refused("MALFORMED", encoding.unb64, "AAAA", 4)


def test_identifiers():
    made = {encoding.new_identifier() for _ in range(100)}
    assert len(made) == 100 and all(encoding.is_identifier(name) and len(name) == 22 for name in made)
    assert not any(map(encoding.is_identifier, ("", "a b", "a\n", "a" * 129, 5)))


def test_instants():
    assert encoding.parse_time("2026-12-22T10:00:00Z") == NOW
    assert encoding.format_time(datetime(2026, 12, 22, 11, 0, 0, 999, timezone(timedelta(hours=1)))) == at()
    with pytest.raises(ValueError):
        encoding.format_time(datetime(2026, 12, 22))
    for text in ("2026-12-22T10:00:00", "2026-12-22T10:00:00.0Z", "2026-02-29T00:00:00Z", "2026-12-22T10:00:60Z",
                 "2026-12-22T24:00:00Z", "2026-12-22T10:00:00Z\n", "\u0662026-12-22T10:00:00Z", None):
        refused("MALFORMED", encoding.parse_time, text)


# Errors

def test_errors_have_registered_codes_and_members():
    with pytest.raises(ValueError):
        Refused("TEAPOT")
    with pytest.raises(TypeError):
        Refused("BUSY", secret="x")
    error = Refused("NOT_CURRENT", "Too old", provider_time=at(), missing=None)
    assert (str(error), error.status) == ("NOT_CURRENT: Too old", 422)
    assert error.problem() == {"type": "about:blank", "title": "Too old", "status": 422, "code": "NOT_CURRENT",
                               "provider_time": at()}
    assert (str(Refused("BUSY")), Refused("BUSY").problem()["title"]) == ("BUSY", "BUSY")
    assert len(Refused("BUSY", "x" * 5000).problem()["title"]) <= 2048
    again = Refused.from_problem(error.problem())
    assert (again.code, again.detail, again.members) == (error.code, error.detail, error.members)
    assert Refused.from_problem({"code": "BUSY", "title": 5}).detail == ""
    assert isinstance(Contradiction("NOT_CURRENT", "Two", ({}, {})), Refused)


@pytest.mark.parametrize("body", [{}, {"code": 5}, {"code": []}, {"code": "TEAPOT"}])
def test_an_error_object_without_a_known_code_is_no_refusal(body):
    with pytest.raises(ValueError):
        Refused.from_problem(body)


# The bundled schemas and registries

def test_every_bundled_definition_can_be_used():
    for base, document in data.schemas().items():
        for name in document["$defs"]:
            assert schema.definition(f"{base}#/$defs/{name.replace('/', '~1')}")
    for kind, entry in data.registry("record-types").items():
        if entry["reference"].startswith("core.md") and entry["signer"]:
            assert schema.record(kind), kind


@pytest.mark.parametrize("rule", [{"format": "date"}, {"type": "string", "pattern": "a+"},
                                  {"$ref": "urn:wwap:schema:core:1#/$defs/name", "minLength": 1}])
def test_a_schema_rule_that_is_not_implemented_stops_the_program(rule):
    with pytest.raises(ValueError):
        schema._compile(rule, schema.CORE)


def test_true_is_not_the_number_one():
    assert schema._compile({"enum": [1]}, schema.CORE)(1, "") is None
    refused("MALFORMED", schema._compile({"const": 1}, schema.CORE), True, "")
    refused("MALFORMED", schema._compile({"type": "integer"}, schema.CORE), True, "")


def test_registries_cannot_be_changed_by_a_caller():
    with pytest.raises(TypeError):
        data.registry("errors")["BUSY"] = {}
    with pytest.raises(TypeError):
        data.registry("errors")["BUSY"]["http"] = 200
    assert data.versions()["documents"]["WWAP-CORE"]["version"]


# Records

def signed(record):
    return {**record, "signatures": [records._PLACEHOLDER]}


def test_build_makes_what_check_accepts():
    built = request()
    assert (built["type"], built["version"]) == ("wwap.request", 1)
    assert records.check(signed(built), "wwap.request") == signed(built)
    refused("MALFORMED", records.check, built, "wwap.request")
    refused("BINDING_MISMATCH", records.check, signed(built), "wwap.quote")
    refused("UNSUPPORTED_RECORD", records.build, "wwap.poem")
    with pytest.raises(TypeError):
        records.build("wwap.request", signatures=[])


@pytest.mark.parametrize("record", [None, [], {}, {"type": 1, "version": 1}, {"type": "", "version": 1},
                                    {"type": "x", "version": "1"}, {"type": "x"},
                                    {"type": "x", "version": True}, {"type": "x", "version": 65536}])
def test_a_label_that_cannot_be_read(record):
    refused("MALFORMED", records.check, record, "wwap.request")


def test_a_type_or_version_that_is_not_implemented():
    for wrong in ({"type": "wwap.poem"}, {"version": 2}, {"type": "wwap.key-set"}):
        refused("UNSUPPORTED_RECORD", records.check, {**signed(request()), **wrong}, "wwap.request")


def test_the_size_of_a_record_and_of_a_manifest(monkeypatch):
    record = signed(request())
    size = len(canonical(record))
    monkeypatch.setattr(records, "MAX_RECORD_BYTES", size)
    records.check(record, "wwap.request")
    monkeypatch.setattr(records, "MAX_RECORD_BYTES", size - 1)
    refused("TOO_LARGE", records.check, record, "wwap.request")
    # The records inside a manifest do not count for the smaller limit, and do for the larger one.
    manifest = named("manifests")["manifest"]
    inside = sum(len(canonical(item)) for item in (*manifest["identity_records"], *manifest["delegations"]))
    monkeypatch.setattr(records, "MAX_RECORD_BYTES", len(canonical(manifest)) - inside)
    monkeypatch.setattr(records, "MAX_MESSAGE_BYTES", len(canonical(manifest)))
    records.check(manifest, "wwap.manifest")
    monkeypatch.setattr(records, "MAX_MESSAGE_BYTES", len(canonical(manifest)) - 1)
    refused("TOO_LARGE", records.check, manifest, "wwap.manifest")


def test_periods():
    record = {"issued_at": at(300), "expires_at": at(600)}
    records.check_period(record, NOW)
    refused("NOT_CURRENT", records.check_period, record, after(-1))
    records.check_period(record, after(599))
    refused("NOT_CURRENT", records.check_period, record, after(600))
    refused("QUOTE_EXPIRED", records.check_period, record, after(600), "QUOTE_EXPIRED")
    records.check_period({"issued_at": at(9999), "not_before": at(), "expires_at": None}, NOW)


def test_amounts():
    assert records.money("fiat:EUR", 2, 150) == {"asset_id": "fiat:EUR", "exponent": 2, "amount": "150"}
    for wrong in (-1, 10**38, 1.0, True, "1"):
        refused("MALFORMED", records.counter, wrong)
    refused("MALFORMED", records.money, "", 2, 1)
    assert records.counter(10**38 - 1) == "9" * 38


def with_extension(record, name, value, critical=False):
    more = {"extensions": {name: value}, "critical_extensions": [name] if critical else []}
    return signed({**record, **{key: item for key, item in more.items() if item}})


def test_a_critical_extension_needs_a_program_that_applies_it():
    order = {"order_digest": who("order")}
    marked = with_extension(quote(), "order/1", order, critical=True)
    refused("UNSUPPORTED_CRITICAL", records.check, marked, "wwap.quote")
    records.check(marked, "wwap.quote", known_extensions=["order/1"])
    refused("MALFORMED", records.check, with_extension(quote(), "order/1", order), "wwap.quote")
    absent = {**signed(quote()), "critical_extensions": ["order/1"]}
    refused("UNSUPPORTED_CRITICAL", records.check, absent, "wwap.quote", ["order/1"])
    elsewhere = with_extension(request(), "order/1", order, critical=True)
    refused("UNSUPPORTED_CRITICAL", records.check, elsewhere, "wwap.request", ["order/1"])
    never = with_extension(receipt(acceptance(quote())), "charge-until/1", at(), critical=True)
    refused("MALFORMED", records.check, never, "wwap.receipt")
    records.check(with_extension(quote(), "urn:example:colour/1", "blue"), "wwap.quote")
    # A name that is known in another type is kept and has no effect here.
    records.check(with_extension(request(), "charge-until/1", {"any": "value"}), "wwap.request")


@pytest.mark.parametrize("name, value", [
    ("order/1", {}), ("order/1", {"order_digest": "x"}), ("order/1", []), ("order/1", ["order_digest"]),
    ("subject-to-availability/1", False), ("subject-to-availability/1", 1)])
def test_values_of_quote_extensions(name, value):
    refused("MALFORMED", records.check, with_extension(quote(), name, value, True), "wwap.quote", [name])


def test_values_of_other_extensions():
    first = person("ann")
    digests = sorted((who("a"), who("b")))
    for value in ("x", {}, ["x"], digests[::-1]):
        refused("MALFORMED", records.check, with_extension(first, "keep-delegations/1", value, True), "wwap.identity")
    records.check(with_extension(first, "keep-delegations/1", digests, True), "wwap.identity")
    for value in ([], {"algorithm": "shake256-512"}):
        refused("MALFORMED", records.check, with_extension(first, "rehash/1", value), "wwap.identity")
    wrong_history = with_extension(first, "rehash/1", {"algorithm": "shake256-512", "digests": digests})
    records.check(wrong_history, "wwap.identity")
    refused("BINDING_MISMATCH", identity.follow, [wrong_history])
    second = successor(first, "ann-1", ["ann-0"])

    def rehashed(algorithm, *names, **more):
        value = {"algorithm": algorithm, "digests": list(names), **more}
        return records.check(with_extension(second, "rehash/1", value), "wwap.identity")
    rehashed("shake256-512", who("a"))
    rehashed("shake256", who("a"))  # An unknown algorithm has no effect (WIR-052).
    for wrong in (("shake256-512", "sha256:00"), (5, who("a")), ("shake256-512", 5)):
        refused("MALFORMED", rehashed, *wrong)
    refused("MALFORMED", rehashed, "shake256-512", who("a"), more=1)
    for value in (["algorithm", "digests"], {"algorithm": "shake256-512", "digests": {who("a"): 1}}):
        refused("MALFORMED", records.check, with_extension(second, "rehash/1", value), "wwap.identity")
    booked = receipt(acceptance(quote()))
    records.check(with_extension(booked, "reversible-until/1", at()), "wwap.receipt")
    refused("MALFORMED", records.check, with_extension(booked, "reversible-until/1", "soon"), "wwap.receipt")
    records.check(with_extension(booked, "charge-until/1", at()), "wwap.receipt")
    refused("MALFORMED", records.check, with_extension(booked, "charge-until/1", 5), "wwap.receipt")


def test_what_is_still_allowed():
    """The last value on the good side of a rule that the list below breaks."""
    quote(expires_at=at(days=90))
    quote(0, terms={"retain_seconds": 0})
    operation(acceptance(quote()), "failed", code="COULD_NOT_COMPLETE")
    first = person("ann")
    eight = [f"key-{number}" for number in range(9)]
    person("bob", threshold=8, keys=eight[:8], next=promise(eight, 8))
    refused("MALFORMED", person, "bob", threshold=8, keys=eight[:8], next=promise(eight, 9))
    limits = [limit(), limit(keeper=min(KEEPER, PROVIDER)), limit(keeper=max(KEEPER, PROVIDER))]
    delegation(first, "bot", "spend", limits=limits)
    for wrong in (limits[::-1], [limits[1], limits[0]], [limits[1]] * 2):
        refused("MALFORMED", delegation, first, "bot", "spend", limits=wrong)
    papers = [{"title": title, "content": content(title.encode())} for title in ("Conditions", "Privacy")]
    papers.sort(key=lambda item: item["content"]["digest"])
    quote(terms={"documents": papers})
    for wrong in (papers[::-1], papers[:1] * 2):
        refused("MALFORMED", quote, terms={"documents": wrong})


def test_every_program_applies_a_lower_charge():
    given = answer(acceptance(quote()))
    records.check(with_extension(given, "charge/1", ["70", "0"], critical=True), "wwap.answer")
    refused("MALFORMED", records.check, with_extension(given, "charge/1", ["70", "0"]), "wwap.answer")
    for value in ("70", [70], ["070"], [None], {"amount": "70"}):
        refused("MALFORMED", records.check, with_extension(given, "charge/1", value, critical=True), "wwap.answer")


def test_a_manifest_can_say_that_records_are_lost():
    manifest = named("manifests")["manifest"]
    records.check(with_extension(manifest, "records-lost/1", at()), "wwap.manifest")
    refused("MALFORMED", records.check, with_extension(manifest, "records-lost/1", "today"), "wwap.manifest")


@pytest.mark.parametrize("code, make", [
    ("MALFORMED", lambda: request(expires_at=at())),
    ("MALFORMED", lambda: request(required_profiles=["wwap:provider/latest"])),
    ("MALFORMED", lambda: request(optional_profiles=["wwap:provider/01"])),
    ("MALFORMED", lambda: request(usage=["use-internally", "read"])),
    ("MALFORMED", lambda: request(caller="sha256:" + "0" * 63)),
    ("MALFORMED", lambda: request(caller="shake256-512:00")),
    ("MALFORMED", lambda: request(expires_at="tomorrow")),
    ("MALFORMED", lambda: quote(expires_at=at(days=90, seconds=1))),
    ("MALFORMED", lambda: quote(selected_profiles=["wwap:provider"])),
    ("MALFORMED", lambda: quote(terms={"retain_seconds": 86399})),
    ("BINDING_MISMATCH", lambda: quote(rail="none")),
    ("BINDING_MISMATCH", lambda: quote(payees=[{"identity": PROVIDER, "role": "provider", "amount": "99"}])),
    ("MALFORMED", lambda: operation(acceptance(quote()), "accepted", revision=0)),
    ("BINDING_MISMATCH", lambda: operation(acceptance(quote()), "accepted", answer_digest=who("answer"))),
    ("BINDING_MISMATCH", lambda: operation(acceptance(quote()), "ready", answer_digest=None)),
    ("BINDING_MISMATCH", lambda: operation(acceptance(quote()), "accepted", code="NO_CAPACITY")),
    ("MALFORMED", lambda: receipt(acceptance(quote()), revision="0")),
    ("ASSET_MISMATCH", lambda: receipt(acceptance(quote()), still_chargeable=money(0, (UNIT[0], 1)))),
    ("BINDING_MISMATCH", lambda: receipt(acceptance(quote()), revision="2")),
    ("BINDING_MISMATCH", lambda: receipt(acceptance(quote()), 10, returned=11)),
    ("BINDING_MISMATCH", lambda: receipt(acceptance(quote()), payees=[])),
    ("BINDING_MISMATCH", lambda: receipt(acceptance(quote()), status="reversed")),
    ("BINDING_MISMATCH", lambda: receipt(acceptance(quote()), returned=100, status="booked")),
])
def test_members_that_contradict_each_other(code, make):
    refused(code, make)


def test_identity_records_and_delegations():
    first = person("ann")
    fields = {name: value for name, value in first.items() if name not in ("type", "version", "signatures")}

    def identity(**members):
        return records.build("wwap.identity", **{**fields, **members})
    identity()
    refused("MALFORMED", identity, keys=key_objects("a", "b")[::-1])
    refused("MALFORMED", identity, keys=key_objects("a") * 2)
    refused("MALFORMED", identity, threshold=2)
    refused("MALFORMED", identity, next={**promise("ann-1"), "threshold": 16})
    refused("MALFORMED", identity, keys=[{**key_objects("a")[0], "key_id": "k" + "0" * 32}])
    refused("BINDING_MISMATCH", identity, identity=who("ann"))
    refused("BINDING_MISMATCH", identity, sequence="1", identity=who("ann"))
    refused("MALFORMED", delegation, first, "bot", "ask", expires_at=at(days=396))
    delegation(first, "bot", "recover", expires_at=at(days=25))
    refused("MALFORMED", delegation, first, "bot", "recover", expires_at=at(days=25, seconds=1))
    refused("MALFORMED", delegation, first, "bot", "spend", limits=[limit(keeper=KEEPER), limit()])
    refused("MALFORMED", delegation, first, "bot", "spend", limits=[limit(), limit()])
    delegation(first, "bot", "spend", limits=[limit(), limit(keeper=KEEPER)])
    refused("MALFORMED", revocation, first, delegation_ids=["b", "a"])


def test_the_content_of_an_answer_fits_into_a_message():
    accepted = acceptance(quote())
    most = {"media_type": "text/plain", "size": "2097152", "digest": who("large")}
    answer(accepted, content=most)
    refused("MALFORMED", answer, accepted, content={**most, "size": "2097153"})


def test_documents_and_goods_fit_into_one_reply():
    def documents(*sizes):
        files = [{"media_type": "text/plain", "size": str(size), "digest": who(str(size))} for size in sizes]
        found = [{"title": "Terms", "content": file} for file in files]
        return {"documents": sorted(found, key=lambda item: item["content"]["digest"])}
    full = quote(terms=documents(2097000, 152))
    refused("MALFORMED", quote, terms=documents(2097000, 153))
    goods = {"media_type": "text/plain", "size": "1", "digest": who("goods")}
    records.check_papers(quote(terms=documents(2097151)), {"goods": goods})
    refused("MALFORMED", records.check_papers, full, {"goods": goods})


def test_the_list_of_open_operations_is_sorted():
    question, (low, high) = open_question(), sorted(("a", "b"), key=who)
    debts = [{"type": "wwap.obligation", "digest": who(name), "open": money(1)} for name in (low, high)]
    free = [money(1, ("urn:example:a", 0)), money(1, ("urn:example:b", 0))]
    good = {"operations": [row(low), row(high)], "other": debts, "balances": free,
            "revocations": [who(low), who(high)]}
    open_list(question, **good)
    for name, value in good.items():
        refused("MALFORMED", open_list, question, **{**good, name: value[::-1]})
        refused("MALFORMED", open_list, question, **{**good, name: value[:1] * 2})
    refused("MALFORMED", open_list, question, balances=[money(0)])
    refused("MALFORMED", open_list, question, operations=[row(low, "refused")])


def test_the_rules_of_another_document(monkeypatch):
    event = next(kind for kind, entry in data.registry("record-types").items() if entry["reference"][:5] == "trade")
    entry = data.registry("record-types")[event]

    def rule(record):
        raise Refused("NOT_AVAILABLE", "seen")
    monkeypatch.setattr(records, "import_module", lambda name: SimpleNamespace(FORM_RULES={event: rule}))
    assert records._form_rule(event, entry) is rule

    def missing(name):
        raise ModuleNotFoundError(name=name)

    def broken(name):
        raise ModuleNotFoundError(name="numpy")
    monkeypatch.setattr(records, "import_module", missing)
    refused("UNSUPPORTED_RECORD", records._form_rule, event, entry)
    monkeypatch.setattr(records, "import_module", broken)
    with pytest.raises(ModuleNotFoundError):
        records._form_rule(event, entry)
