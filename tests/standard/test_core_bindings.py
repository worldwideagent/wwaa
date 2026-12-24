"""WWAP Core, sections 9 and 10: bodies and frames, beside what the vectors cover."""
import pytest

from core_support import (KEEPER, acceptance, answer, content, operation, order, quote, receipt, refused, request,
                          sells)
from wwaa.standard import bodies, frames
from wwaa.standard.encoding import b64, digest, raw_digest
from wwaa.standard.errors import Refused

EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}


def unreadable(code, operation_, body):
    with pytest.raises(bodies.Unreadable) as caught:
        bodies.read_reply(operation_, body)
    assert (caught.value.refusal and caught.value.refusal.code) == code


def outcome(**members):
    return {"operation": None, "answer": None, "content": None, "receipt": None, "with": [], "objects": [],
            "evidence": EVIDENCE, **members}


def test_operations_without_a_form():
    assert bodies.check_request("manifest", {}) == {}
    refused("MALFORMED", bodies.check_request, "manifest", {"revision": "1"})
    refused("UNSUPPORTED_RECORD", bodies.check_request, "gossip", {})
    refused("UNSUPPORTED_RECORD", bodies.read_reply, "gossip", {})
    assert set(bodies.OPERATIONS) == {"manifest", "quote", "accept", "lookup", "close", "open-operations", "submit"}


def test_requests():
    good = {"record": request(), "with": [], "evidence": EVIDENCE, "input": b64(b"data")}
    assert bodies.check_request("quote", good) == good
    refused("MALFORMED", bodies.check_request, "quote", {**good, "input": "AB"})
    refused("MALFORMED", bodies.check_request, "accept", good)


@pytest.mark.parametrize("operation_, members", [
    ("quote", {"record", "with", "input", "evidence"}), ("accept", {"record", "with", "evidence"}),
    ("lookup", {"record", "evidence"}), ("open-operations", {"record", "evidence"}),
    ("submit", {"record", "with", "objects", "evidence"}), ("close", {"record", "with", "evidence"})])
def test_a_request_has_exactly_its_members(operation_, members):
    every = {"record": request(), "with": [], "objects": [], "input": "", "evidence": EVIDENCE}
    good = {name: every[name] for name in members}
    assert bodies.check_request(operation_, good) == good
    for name in every:
        wrong = {**good, name: every[name]} if name not in members else {
            other: value for other, value in good.items() if other != name}
        refused("MALFORMED", bodies.check_request, operation_, wrong)


# Files in a message

def document(data):
    return {"title": "Terms", "content": content(data)}


def quoted(data=(), others=(), objects=None, **members):
    """The reply to a request with one document for each item of `data`."""
    documents = sorted(map(document, data), key=lambda item: item["content"]["digest"])
    return {"record": quote(terms={"documents": documents}, **members), "with": list(others),
            "objects": [b64(item) for item in (data if objects is None else objects)], "evidence": EVIDENCE}


def test_files_are_found_by_their_digest():
    body = quoted([b"Terms of the work", b"Privacy"])
    assert bodies.read_objects(bodies.read_reply("quote", body)) == {
        raw_digest(data): data for data in (b"Terms of the work", b"Privacy")}
    event = {"type": "wwap.event", "version": 1, "evidence": [raw_digest(b"A photo")]}
    sent = {"record": event, "with": [], "objects": [b64(b"A photo")], "evidence": EVIDENCE}
    assert bodies.read_objects(bodies.check_request("submit", sent)) == {raw_digest(b"A photo"): b"A photo"}
    refused("BINDING_MISMATCH", bodies.check_request, "submit", {**sent, "objects": [b64(b"Another photo")]})
    # Evidence shows who signed. It is not a place where a file belongs.
    hidden = {**EVIDENCE, "revocations": [event]}
    refused("BINDING_MISMATCH", bodies.check_request, "submit", {**sent, "record": request(), "evidence": hidden})


def test_nobody_accepts_a_quote_whose_documents_are_missing():
    unreadable("BINDING_MISMATCH", "quote", quoted([b"Terms of the work", b"Privacy"], objects=[b"Privacy"]))
    unreadable("MALFORMED", "quote", quoted([b"Privacy"], objects=[b"Privacy", b"Privacy"]))
    lying = quoted([b"Privacy"])
    lying["record"]["terms"]["documents"][0]["content"]["size"] = "8"
    unreadable("BINDING_MISMATCH", "quote", lying)


def test_a_quote_comes_with_its_order_and_the_goods():
    table = order()
    apart = {"rail": "clearing", "record_keeper": KEEPER, **sells(table)}
    body = quoted([b"Privacy"], [table], [b"Privacy", b"One oak table"], **apart)
    assert bodies.read_reply("quote", body) == body
    unreadable("BINDING_MISMATCH", "quote", quoted([b"Privacy"], [table], [b"Privacy"], **apart))
    unreadable("BINDING_MISMATCH", "quote", quoted([b"Privacy"], [], [b"Privacy"], **apart))
    unreadable("BINDING_MISMATCH", "quote", quoted([], [order(order_id="order-2")], [b"One oak table"], **apart))
    beside = {"type": "wwap.presentation", "version": 1, "signatures": []}
    bodies.read_reply("quote", quoted([b"Privacy"], [beside]))
    # A record that the caller does not need is ignored, so its goods are not asked for.
    bodies.read_reply("quote", quoted([], [order(order_id="order-2", goods=content(b"x")), table],
                                      [b"One oak table"], **apart))


def test_documents_and_goods_that_are_too_large_together(monkeypatch):
    monkeypatch.setattr(bodies, "MAX_CONTENT_BYTES", 20)
    apart = {"rail": "clearing", "record_keeper": KEEPER, **sells(order())}
    bodies.read_reply("quote", quoted([b"Privacy"], [order()], [b"Privacy", b"One oak table"], **apart))
    unreadable("MALFORMED", "quote", quoted([b"Privacy!"], [order()], [b"Privacy!", b"One oak table"], **apart))


@pytest.mark.parametrize("record", [
    {"type": "wwap.quote", "terms": {"documents": [5]}}, {"type": "wwap.quote", "terms": {"documents": [{}]}},
    {"type": "wwap.quote", "extensions": {"order/1": {"order_digest": 5}}}])
def test_a_hostile_quote_cannot_stop_the_reader(record):
    unreadable("BINDING_MISMATCH", "quote", {"record": record, "with": [], "objects": [], "evidence": EVIDENCE})


def test_other_records_of_a_strange_form_are_left_to_the_next_check():
    for record in ({"type": 5}, {"type": "wwap.quote", "terms": []}, {"type": "wwap.quote", "extensions": 5}):
        body = {"record": record, "with": [], "objects": [], "evidence": EVIDENCE}
        assert bodies.read_reply("quote", body) == body


def test_the_papers_of_an_operation_come_with_a_lookup():
    offer = quote(terms={"documents": [document(b"Privacy")]})
    accepted = acceptance(offer)
    papers = {"with": [offer, accepted], "objects": [b64(b"Privacy")]}
    body = outcome(operation=operation(accepted, "accepted"), **papers)
    assert bodies.read_reply("lookup", body) == body
    unreadable("BINDING_MISMATCH", "lookup", {**body, "with": [accepted]})
    # A receiver that lost the bytes leaves them out.
    assert bodies.read_reply("lookup", {**body, "objects": []})


def test_the_reply_to_a_manifest_request_is_a_record():
    assert bodies.read_reply("manifest", {"type": "wwap.manifest"}) == {"type": "wwap.manifest"}
    unreadable("MALFORMED", "manifest", [])
    with pytest.raises(Refused) as stated:
        bodies.read_reply("manifest", Refused("BUSY", retry_after_seconds=5).problem())
    assert stated.value.members == {"retry_after_seconds": 5}


def test_a_close_never_returns_the_answer():
    accepted = acceptance(quote())
    given = answer(accepted)
    ready = operation(accepted, "ready", answer_digest=digest(given))
    body = outcome(operation=ready, answer=given, content=b64(b"text"), receipt=receipt(accepted))
    assert bodies.read_reply("lookup", body) == body
    unreadable("MALFORMED", "close", body)
    assert bodies.read_reply("close", {**body, "answer": None, "content": None})


def test_an_answer_needs_the_operation_that_names_it():
    accepted = acceptance(quote())
    ready = operation(accepted, "ready")
    unreadable("BINDING_MISMATCH", "accept", outcome(operation=ready, answer=answer(accepted)))
    unreadable("BINDING_MISMATCH", "accept", outcome(operation=ready, content=""))
    unreadable("MALFORMED", "accept", outcome(operation=ready, content="AB"))
    named = digest(answer(accepted))
    waiting = {**ready, "state": "accepted", "answer_digest": named}
    unreadable("BINDING_MISMATCH", "accept", outcome(operation=waiting, answer=answer(accepted)))
    alone = outcome(receipt=receipt(accepted))
    assert bodies.read_reply("accept", alone) == alone, "a record keeper has no operation"
    unreadable("BINDING_MISMATCH", "accept", {**alone, "answer": answer(accepted)})
    unreadable("MALFORMED", "accept", outcome())


def test_the_status_of_a_reply_follows_the_state():
    accepted = acceptance(quote())
    for state, status in (("accepted", 202), ("unknown", 202), ("ready", 200), ("failed", 200), ("refused", 200)):
        assert bodies.status_of(outcome(operation=operation(accepted, state))) == status
    assert bodies.status_of(outcome(receipt=receipt(accepted))) == 200
    assert bodies.status_of({"type": "wwap.manifest"}) == 200


def test_an_error_object_is_told_apart_by_its_code():
    unreadable(None, "accept", {**Refused("BUSY").problem(), "code": "TEAPOT"})
    unreadable("MALFORMED", "accept", {"code": "BUSY"})
    unreadable("MALFORMED", "accept", None)


# Frames

def test_a_frame_goes_both_ways():
    raw = frames.encode("lookup", {"b": 1, "a": "\u20ac"}, response=True)
    assert raw == bytes.fromhex("575741505323000100000011") + '{"a":"\u20ac","b":1}'.encode()
    assert frames.decode(raw) == frames.Frame("lookup", True, {"a": "\u20ac", "b": 1})
    header = frames.read_header(raw[:frames.HEADER_BYTES])
    assert frames.read_body(header, raw[frames.HEADER_BYTES:]) == {"a": "\u20ac", "b": 1}


def test_faults_of_a_frame():
    raw = frames.encode("lookup", {"a": 1})
    for place, value in ((0, 0), (4, 0x54), (6, 1), (7, 2), (11, 99)):
        spoiled = bytearray(raw)
        spoiled[place] = value
        refused("MALFORMED", frames.decode, bytes(spoiled))
    for text in (b"", raw[:11], raw[:-1], raw + b" ", raw[:7] + b"\0\0\0\0\x08" + b'{"a": 1}'):
        refused("MALFORMED", frames.decode, text)


def test_a_body_can_have_the_size_of_the_limit():
    most = {"a": "x" * (98304 - len('{"a":""}'))}
    sent = frames.encode("ping", most, more=["ping"])
    assert sent[7] == 0 and frames.decode(sent, more=["ping"]) == frames.Frame("ping", False, most)


def test_a_body_above_the_limit_is_refused_by_its_header():
    header = bytearray(frames.encode("manifest", {}))[:12]
    header[8:12] = (4194304).to_bytes(4, "big")
    assert frames.read_header(bytes(header)).size == 4194304
    header[8:12] = (4194305).to_bytes(4, "big")
    refused("TOO_LARGE", frames.read_header, bytes(header))
    refused("TOO_LARGE", frames.encode, "ping", {"a": "x" * 98304}, more=["ping"])


def test_operations_that_were_deployed_before_need_an_application():
    ping = frames.encode("ping", {}, more=["ping"])
    refused("UNSUPPORTED_RECORD", frames.decode, ping)
    assert frames.decode(ping, more=["ping"]).operation == "ping"
    with pytest.raises(ValueError):
        frames.encode("ping", {})
    refused("MALFORMED", frames.encode, "lookup", [])


def test_a_body_can_carry_the_deepest_record():
    deep = value = {}
    for _ in range(67):
        value["a"] = {}
        value = value["a"]
    assert frames.decode(frames.encode("submit", deep)).body == deep
    value["a"] = {}
    refused("MALFORMED", frames.encode, "submit", deep)
