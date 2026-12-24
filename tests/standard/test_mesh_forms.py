"""Forms, bodies, names, lists and bundles: the edges that no published vector of WWAP Mesh shows."""
from datetime import timedelta

import pytest

from core_support import delegation, person, use_marks
from test_mesh_support import (NOW, digest, good, holder, later, listing, node, question, refused, shown, signed, under,
                               who, witness)
from wwaa.standard.encoding import b64, canonical, format_time, raw_digest
from wwaa.standard.identity import MAX_EVIDENCE, Evidence, Known, gather
from wwaa.standard.mesh import books, bundled, carrying, finding, forms, mailbox, names, rules, signing, tree
from wwaa.standard.mesh.names import WHOLE_SPACE, Region

NOTHING = {"identity_records": [], "delegations": [], "revocations": []}


# Forms, mesh.md 5

def test_another_version_and_a_too_large_record_are_refused():
    refused("UNSUPPORTED_RECORD", forms.check, {**node(), "version": 2}, "wwap.node")

    def large(size):
        record = {**node(), "extensions": {"urn:example:large/1": ""}}
        return record | {"extensions": {"urn:example:large/1": "a" * (size - len(canonical(record)))}}

    assert forms.check(large(262_144), "wwap.node")
    refused("TOO_LARGE", forms.check, large(262_145), "wwap.node")
    refused("BINDING_MISMATCH", forms.check, node(), "wwap.listing")


def test_values_of_a_filter_are_sorted():
    for name, first, second in (("kinds", "assistance", "compute"), ("languages", "de", "en")):
        refused("MALFORMED", question, "/0", extensions={"filter/1": {name: [second, first]}})
        assert question("/0", extensions={"filter/1": {name: [first, second]}})


def test_the_frame_of_a_parcel_has_at_most_190_000_bytes():
    def parcel(size):
        return mailbox.new_parcel(who("bob"), NOW, frame=bytes(size), seal="urn:example:seal/1")
    assert mailbox.check_parcel(parcel(190_000), NOW)
    refused("MALFORMED", parcel, 190_001)


def test_a_holder_of_parcels_checks_their_form():
    box = mailbox.Mailbox({who("bob"): 10_000}, order="o1")
    empty = {"type": "wwap.parcel", "version": 1, "to": who("bob"), "expires_at": format_time(later(60)), "frame": None,
             "file": None, "seal": None}
    refused("BINDING_MISMATCH", box.deliver, empty, "g", NOW)


# Bodies, MSH-021 and MSH-022

def put(*offered, objects=()):
    return {"records": list(offered), "objects": [b64(item) for item in objects], "evidence": NOTHING, "receipt": True}


def result(name, status="kept"):
    return {"name": name, "status": status, "code": "BUSY" if status == "refused" else None, "known": None}


def test_only_the_three_operations_are_known():
    refused("UNSUPPORTED_RECORD", forms.check_question, "quote", {})
    refused("MALFORMED", forms.check_question, "get", {"name": who("a"), "more": 1})


def test_the_answer_to_a_put_belongs_to_what_was_offered():
    offer = put(witness(1), witness(2), objects=[b"a piece"])
    there = forms.object_names(offer)
    results = [result(there[0]), result(there[1], "known"), result(there[2], "refused")]

    def reply(names_, **members):
        held = carrying.held_set(who("host"), names_, NOW)
        return {"results": results, "held": signed({**held, **members}), "evidence": NOTHING}

    assert forms.check_put_reply(offer, reply(there[:1])) and forms.check_put_reply(offer, reply(there[:2]))
    for wrong in ([there[1]], [there[0], there[2]], there):
        refused("BINDING_MISMATCH", forms.check_put_reply, offer, reply(wrong))
    refused("BINDING_MISMATCH", forms.check_put_reply, offer, reply(there[:1], count="2"))
    file = {"of": {"kind": "book", "name": who("book")}}
    refused("BINDING_MISMATCH", forms.check_put_reply, offer, reply(there[:1], **file))
    refused("BINDING_MISMATCH", forms.check_put_reply, put(witness(1)), reply(there[:1]))


def test_the_answer_to_a_get_has_the_name_and_the_bytes_that_were_asked_for():
    raw = b"a piece"
    name = raw_digest(raw)
    assert forms.check_get_reply(name, {"name": name, "bytes": b64(raw)}) == raw
    refused("BINDING_MISMATCH", forms.check_get_reply, name, {"name": who("other"), "bytes": b64(raw)})
    refused("BINDING_MISMATCH", forms.check_get_reply, name, {"name": name, "bytes": b64(b"another piece")})


def test_content_is_read_as_bytes_as_a_record_of_this_document_or_as_another_record():
    record = witness()
    assert forms.read_content(digest(record), canonical(record)) == record
    assert forms.read_content(raw_digest(b"bytes"), b"bytes") is None
    someone = person("seller")
    assert forms.read_content(digest(someone), canonical(someone)) == someone
    bad = {**record, "subjects": []}
    refused("MALFORMED", forms.read_content, digest(bad), canonical(bad))


# Frames and errors

def test_a_frame_of_the_mesh_has_at_most_2_mib():
    most = 2_097_152
    fits = {"a": "x" * (most - len('{"a":""}'))}
    raw = bundled.frame("find", fits)
    assert bundled.read_frame(raw).body == fits
    refused("TOO_LARGE", bundled.frame, "find", {"a": fits["a"] + "x"})
    header = raw[:8] + (most + 1).to_bytes(4, "big")
    refused("TOO_LARGE", bundled.read_header, header)
    assert bundled.read_header(raw[:12]).size == most


def test_a_code_that_nobody_defined_is_no_error_of_the_standard():
    for run in (lambda: bundled.refusal("NO_SUCH_CODE"), lambda: bundled.read_problem({"code": "NO_SUCH_CODE"})):
        with pytest.raises(ValueError):
            run()
    assert type(bundled.refusal("BUSY")) is bundled.Refused
    assert bundled.read_problem(bundled.refusal("BUSY", retry_after_seconds=7).problem()).members == {
        "retry_after_seconds": 7}


# Answers to a find, MSH-019

def answered(*items, types=(), **members):
    ask = question("/0", types=sorted(types))
    answer = finding.found(ask, who("host"), format_time(NOW), items=list(items), more=False, covers=True, near=[],
                           following=finding.next_of("o1", 0, ask), region=WHOLE_SPACE)
    return ask, {"record": {**answer, **members}, "with": [], "evidence": NOTHING}


def test_an_answer_has_the_form_of_its_table_and_only_types_that_were_asked_for():
    there, other = finding.item_of(listing()), finding.item_of(witness())
    ask, body = answered(there, types=["wwap.listing"])
    assert finding.check_found(ask, who("host"), body, NOW) == []
    ask, body = answered(there, other, types=["wwap.listing"])
    refused("BINDING_MISMATCH", finding.check_found, ask, who("host"), body, NOW)
    ask, body = answered(there, surprise=1)
    refused("MALFORMED", finding.check_found, ask, who("host"), body, NOW)


def test_a_fact_is_equal_only_to_the_same_value_of_the_same_kind():
    there = listing(facts={"urn:example:hours": "9 to 5", "urn:example:beds": 4})

    def fits(name, value, op="eq"):
        return finding.matches({"facts": [{"name": f"urn:example:{name}", "op": op, "value": value}]}, there)

    assert fits("hours", "9 to 5") and not fits("hours", "always") and not fits("beds", "4") and fits("beds", 4)
    assert not fits("hours", 3, "ge") and fits("beds", 4, "ge") and fits("beds", 4, "le") and not fits("beds", 3, "le")


def test_the_key_of_a_consent_comes_from_the_record_of_its_book():
    first = {"type": "wwap.book", "version": 1, "book": None}
    later_ = {"type": "wwap.book", "version": 1, "book": "the name"}
    assert finding._books_of([first, later_, witness()]) == {digest(first): digest(first), digest(later_): "the name"}
    consent = {"type": "wwap.book-consent", "book_record": "r"}
    assert names.keys_of(consent, "b") == [("object", "b")] and names.keys_of(first) == [("object", digest(first))]
    with pytest.raises(ValueError):
        names.keys_of(consent)
    assert finding._in_region(under("object", "b"), consent, {"r": "b"})
    assert not finding._in_region(under("object", "c"), consent, {"r": "b"})
    assert finding._in_region(under("object", "c"), consent, {})


# Evidence of many identities, MSH-022

def test_evidence_that_belongs_to_nobody_or_is_too_much_is_refused_whole(monkeypatch):
    use_marks(monkeypatch)
    alice = person("alice")
    worker = delegation(alice, "worker", "observe")
    nobody = {name: value for name, value in worker.items() if name != "identity"}
    refused("MALFORMED", signing.gather_each, Evidence([alice], [nobody]))
    refused("MALFORMED", signing.gather_each, Evidence([alice], [{**worker, "identity": 7}]))
    refused("MALFORMED", signing.gather_each, Evidence([alice, "no record"]))
    refused("TOO_LARGE", signing.gather_each, Evidence([alice] * (MAX_EVIDENCE + 1)))
    assert signing.gather_each(Evidence([alice] * MAX_EVIDENCE))
    assert set(signing.gather_each(Evidence([alice], [worker]))[0].states) == {digest(alice)}
    refused("EVIDENCE_MISSING", signing.clean, [witness()], gather(Evidence([alice])))
    refused("EVIDENCE_MISSING", signing.clean, [witness()], Known())


# What a holder keeps

def test_one_issuer_cannot_fill_the_places_under_one_object():
    place = holder()
    results = [place.offer(witness(number), NOW, good) for number in range(17)]
    assert [item.status for item in results] == ["kept"] * 16 + ["refused"] and results[-1].code == "BUSY"
    assert len(shown(place, WHOLE_SPACE)) == 16
    place.nodes_verified("a name that is not here", ["g"])


def test_a_record_goes_at_the_instant_when_it_expires():
    place = holder()
    place.offer(listing(days=1), NOW, good)
    place.drop_old(later(days=1) - timedelta(seconds=1))
    assert len(place) == 1
    place.drop_old(later(days=1))
    assert not len(place)


# A mailbox

def test_the_pages_of_a_mailbox_end_exactly_at_the_limits():
    box = mailbox.Mailbox({who("bob"): 100_000}, order="o1")
    sent = [mailbox.new_parcel(who("bob"), NOW, frame=bytes([number]), seal="urn:example:seal/1", inside_ends=later(60))
            for number in range(3)]
    for number, parcel in enumerate(sent):
        box.deliver(parcel, f"g{number}", NOW)
    size = sum(len(canonical(parcel)) for parcel in sent[:2])

    def page(**members):
        return box.find(question(under("to", who("bob")), issuer=who("bob"), **members), NOW)

    assert not page(limit=3).more and page(limit=2).more
    assert page(bytes=size).records == sent[:2] and page(bytes=size - 1).records == sent[:1]
    name = [digest(sent[0])]
    box.received(carrying.held_set(who("bob"), name, NOW, state="delivered"), NOW, name)
    box._boxes[who("bob")].forget(later(59))
    assert box._boxes[who("bob")].took(name[0])
    box._boxes[who("bob")].forget(later(60))
    assert not box._boxes[who("bob")].took(name[0])


# Names, lists and files

def test_a_region_has_a_neighbour_for_each_of_its_bits():
    region = Region.parse("68/5")
    assert [str(region.neighbour(i)) for i in range(5)] == ["8/1", "0/2", "4/3", "7/4", "60/5"]
    for i in (-1, 5):
        with pytest.raises(ValueError):
            region.neighbour(i)


def test_every_name_of_a_list_has_the_same_algorithm():
    refused("BINDING_MISMATCH", tree.Tree, [who("a"), "sha3-512:" + "0" * 128])


def test_positions_outside_a_list_have_no_path():
    listed = [raw_digest(b"%d" % number) for number in range(20)]
    whole = tree.Tree(listed)
    for index in (-1, 20):
        refused("BINDING_MISMATCH", tree.check_path, listed[0], index, 20, whole.path(0), whole.root)
        refused("BINDING_MISMATCH", tree.path_from, whole.tiles(), whole.root, 20, index)
        with pytest.raises(IndexError):
            whole.path(index)
    for old in (-1, 21):
        refused("BINDING_MISMATCH", tree.earlier_root, old, 20, whole.path(19), whole.root)
    refused("BINDING_MISMATCH", tree.check_path, listed[0], 0, 20, whole.path(0)[:-1], whole.root)
    refused("BINDING_MISMATCH", tree.check_path, listed[0], 0, 20, whole.path(0)[:64 * 16], whole.root)
    refused("BINDING_MISMATCH", tree.check_path, listed[0], 0, 20, whole.path(0) + b"\0", whole.root)


@pytest.mark.parametrize("count", [1, 15, 16, 17, 256, 257])
def test_a_path_can_be_joined_from_single_tiles(count):
    whole = tree.Tree(raw_digest(b"%d" % number) for number in range(count))
    tiles = whole.tiles()
    for index in {0, 15 % count, count // 2, count - 1}:
        assert tree.path_from(tiles, whole.root, count, index) == (whole.path(index), whole.root)
    assert tree.path_from({}, whole.root, count, 0) == (None, whole.root)
    if count > 1:
        # With another count, the last tile would have another length.
        wrong = (count + 1, count - 1) if count % 16 else (count - 1, count - 2)
        refused("BINDING_MISMATCH", tree.path_from, tiles, whole.root, *wrong)


def test_the_last_piece_of_a_file_is_shorter():
    size = 2 * rules.PIECE_BYTES + 5
    assert [tree.piece_size(size, index) for index in range(3)] == [262_144, 262_144, 5]
    for index in (-1, 3):
        refused("BINDING_MISMATCH", tree.piece_size, size, index)
    raw = bytes(rules.PIECE_BYTES)
    assert tree.summarize([raw, b"12", b"345"])[0] == tree.summarize(raw + b"12345")[0]


def test_impossible_parts_of_a_file_change_nothing():
    for held in ((5, 5), (6, 4), (-1, 3), (3, 11)):
        assert tree.rarest_first([held], 10) == [tree.Part(0, 0, 10)]
    assert tree.rarest_first([(0, 10)], 10) == [tree.Part(1, 0, 10)]


def test_only_positions_that_are_new_in_a_feed_can_be_missing():
    listed = [raw_digest(b"%d" % number) for number in range(5)]
    whole, old = tree.Tree(listed), tree.Tree(listed[:2])
    head = {"count": "5", "root": whole.root, "expires_at": format_time(later(60))}
    step = tree.feed_step(2, old.root, head, whole.path(1), [1, 2, 4, 5], NOW)
    assert step == tree.FeedStep(True, (2, 4), True)
    assert not tree.feed_step(2, old.root, head, whole.path(1), [1, 5], NOW).warn
    assert tree.feed_step(2, old.root, head, whole.path(1), [], later(60)).warn


def test_of_two_equal_heads_the_first_one_stays():
    first = {"type": "wwap.checkpoint", "version": 1, "size": "5", "root": "r", "term": "0", "epoch": "0",
             "issued_at": format_time(NOW)}
    heads = books.Heads()
    assert heads.report(first, "g") == "kept"
    refused("NOT_CURRENT", heads.report, {**first, "writer": "another"}, "g")
    assert heads.report({**first, "issued_at": format_time(later(1))}, "g") == "kept" and len(heads.listed) == 1


# Bundles, RFC 9171 and MSH-051

ME, YOU = who("bob"), who("alice")
PAYLOAD = b"".join(carrying.write_pack([{**put(witness()), "receipt": False}]))


def primary(**members):
    """The first block. Each member replaces one part of it."""
    parts = {"version": 7, "flags": 0, "crc": 2, "to": [1, carrying.endpoint(ME)[4:]],
             "sender": [1, carrying.endpoint(YOU, "")[4:]], "report": [1, 0], "created": [5, 6],
             "lifetime": 7, **members}
    return carrying._with_crc(list(parts.values()))


def block(kind, content, *, number=9, flags=0, crc=2):
    parts = [kind, number, flags, crc, content]
    if crc == 0:
        return carrying._write(parts)
    if crc == 2:
        return carrying._with_crc(parts)
    raw = carrying._write([*parts, bytes(2)])
    checksum = carrying.crc32c(raw[:-2] + bytes(2), 0x8408, 0xFFFF)
    return raw[:-2] + checksum.to_bytes(2, "big")


def read(*blocks, first=None, payload=None):
    raw = b"\x9f" + (first or primary()) + b"".join(blocks) + (payload or block(1, PAYLOAD, number=1)) + b"\xff"
    return carrying.read_bundle(raw, ME)


def test_a_bundle_can_have_further_blocks_and_other_numbers():
    plain = read()
    assert (plain.source, plain.created, plain.number, plain.lifetime) == (carrying.endpoint(YOU, ""), 5, 6, 7)
    assert plain.age is None and plain.hops is None and carrying.read_payload(plain.payload)
    for further in (block(200, b"x", crc=0), block(200, b"x", crc=1), block(200, b"x"), block(200, b"x", flags=1)):
        assert read(further, further, block(7, b"\x05"), block(10, b"\x82\x18\x20\x03")).hops == 3
    refused("MALFORMED", read, block(200, b"x", flags=4))
    assert read(block(7, b"\x05", flags=4)).age == 5


def test_the_blocks_may_use_the_checksums_of_rfc_9171_and_come_once():
    for wrong in (block(200, b"x", crc=3), carrying._with_crc([7, 2, 0, 2, b"\x05", 1]),
                  carrying._write([200, 9, 0, 0, b"x", b"yy"]),
                  carrying._write([7, 2, 0, 2, b"\x05", bytes(3)])):
        refused("MALFORMED", read, wrong)
    for kind, content in ((7, b"\x05"), (10, b"\x82\x18\x20\x03")):
        assert read(block(kind, content, crc=0))
        assert read(block(kind, content, crc=1))
        refused("MALFORMED", read, block(kind, content), block(kind, content))
    assert read(payload=block(1, PAYLOAD, crc=0))
    assert read(payload=block(1, PAYLOAD, crc=1))


def test_the_contents_of_the_small_blocks_have_nothing_behind_them():
    refused("MALFORMED", read, block(7, b"\x05\x05"))
    refused("MALFORMED", read, block(10, b"\x82\x18\x20\x03\x00"))
    refused("MALFORMED", read, block(10, b"\x83\x18\x20\x03\x00"))
    refused("NOT_CURRENT", read, block(10, b"\x82\x18\x20\x18\x21"))
    assert read(block(10, b"\x82\x18\x20\x18\x20")).hops == 32


def test_a_source_can_be_of_another_scheme_or_nobody():
    for sender in ([1, 0], [2, [5, 6]], [2, [4, 5, 6]]):
        assert read(first=primary(sender=sender)).source is None
    for sender in ([1, 5], [2, 0], [1, [5, 6]], [2, [1, 2, 3, 4]], [1, "//a", 3], [2, "//a"]):
        refused("MALFORMED", read, first=primary(sender=sender))
    refused("BINDING_MISMATCH", read, first=primary(to=[2, [5, 6]]))
    for wrong in ({"version": 6}, {"flags": 1}, {"crc": 1}, {"created": [1, 2, 3]}):
        refused("MALFORMED", read, first=primary(**wrong))


def test_numbers_have_one_encoding():
    for size, values in ((1, (0, 23)), (2, (24, 255)), (3, (256, 65_535)), (5, (65_536, 2**32 - 1)),
                         (9, (2**32, 2**64 - 1))):
        for value in values:
            raw = carrying._write(value)
            reader = carrying._Reader(raw)
            assert reader.value(0) == value and reader.at == len(raw) == size
    for wrong in (b"\x18\x17", b"\x19\x00\xff", b"\x1a\x00\x00\xff\xff", b"\x1b" + bytes(4) + b"\xff" * 4,
                  b"\x1c", b"\x1f"):
        refused("MALFORMED", carrying._Reader(wrong).value, 0)


def test_a_name_in_a_bundle_is_text():
    spoiled = primary(sender=[1, "//ab"]).replace(b"//ab", b"//\xff\xff")
    refused("MALFORMED", read, first=spoiled)
