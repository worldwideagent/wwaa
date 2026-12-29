"""Signatures from strangers, packs, bundles, parcels and books, where no published vector shows the rule."""
import json
from io import BytesIO
from pathlib import Path

import pytest

from core_support import attach, delegation, key, person, revocation, use_marks
from test_mesh_support import NOW, SIGNATURE, TOPIC, digest, holder, later, listing, question, refused, who, witness
from wwaa.standard import frames, records
from wwaa.standard.encoding import b64, canonical, format_time, raw_digest
from wwaa.standard.identity import Evidence, Known, gather
from wwaa.standard.mesh import books, bundled, carrying, forms, mailbox, names, rules, signing, tree
from wwaa.standard.mesh.names import Region

NOTHING = {"identity_records": [], "delegations": [], "revocations": []}
ALICE, BOB = person("alice"), person("bob")
WORKER = delegation(ALICE, "worker", "observe")


@pytest.fixture
def marks(monkeypatch):
    use_marks(monkeypatch)


def body(*offered, objects=()):
    return {"records": list(offered), "objects": [b64(item) for item in objects], "evidence": dict(NOTHING),
            "receipt": False}


def by(someone, *signers, **members):
    """A witness record of this identity with the marks of these keys."""
    record = {**witness(), "issuer": digest(someone), **members}
    del record["signatures"]
    return attach(record, *(key(name) for name in signers))


# Signatures, MSH-001, MSH-022, MSH-023

def test_every_kind_of_signer_is_checked(marks):
    known = gather(Evidence([ALICE], [WORKER]))
    assert signing.check_signed(by(ALICE, "alice-0"), known, NOW) is None
    assert signing.check_signed(by(ALICE, "worker"), known, NOW).records == (WORKER,)
    refused("SIGNATURE_INVALID", signing.check_signed,
            {**by(ALICE, "alice-0"), "recorded_at": format_time(later(1))}, known, NOW)
    refused("EVIDENCE_MISSING", signing.check_signed, by(BOB, "bob-0"), known, NOW)
    refused("UNSUPPORTED_RECORD", signing.check_signed, {**by(ALICE, "alice-0"), "version": 2}, known, NOW)


def test_a_working_key_needs_the_purpose_of_the_record(marks):
    known = gather(Evidence([ALICE], [delegation(ALICE, "worker", "mesh")]))
    refused("NOT_AUTHORIZED", signing.check_signed, by(ALICE, "worker"), known, NOW)


def test_evidence_records_prove_themselves(marks):
    assert signing.check_signed(ALICE, Known(), NOW) is None
    known = gather(Evidence([ALICE]))
    assert signing.check_signed(WORKER, known, NOW) is None
    assert signing.check_signed(revocation(ALICE, WORKER), known, NOW) is None
    refused("EVIDENCE_MISSING", signing.check_signed, WORKER, Known(), NOW)
    refused("SIGNATURE_INVALID", signing.check_signed, {**ALICE, "signatures": [SIGNATURE]}, Known(), NOW)


def test_added_and_spoiled_signatures_do_not_travel_on(marks):
    known = gather(Evidence([ALICE], [WORKER]))
    good, other = by(ALICE, "alice-0"), by(ALICE, "worker")
    spoiled = {**good, "signatures": [{**good["signatures"][0], "value": other["signatures"][0]["value"]}]}
    joined = signing.clean([{**spoiled, "signatures": [*spoiled["signatures"], SIGNATURE]}, good, other], known)
    assert joined["signatures"] == [*good["signatures"], *other["signatures"]]
    refused("SIGNATURE_INVALID", signing.clean, [spoiled], known)
    refused("BINDING_MISMATCH", signing.clean, [good, by(ALICE, "alice-0", witness_id="another")], known)


def test_a_fault_in_the_evidence_of_one_identity_harms_no_other(marks):
    broken = {**BOB, "signatures": [{**BOB["signatures"][0], "value": ALICE["signatures"][0]["value"]}]}
    known, faults = signing.gather_each(Evidence([broken, ALICE], [WORKER]))
    assert set(known.states) == {digest(ALICE)} and set(faults) == {digest(BOB)}
    assert faults[digest(BOB)].code == "SIGNATURE_INVALID"
    assert signing.check_signed(by(ALICE, "worker"), known, NOW).records == (WORKER,)
    more, faults = signing.gather_each(Evidence(revocations=[revocation(ALICE, WORKER)]), known)
    assert not faults and len(more.revocations) == 1 and more.states == known.states


def test_a_holder_with_real_checks(marks):
    place, verify = holder(), signing.verifier(gather(Evidence([ALICE], [WORKER])), NOW)
    record = by(ALICE, "worker")
    assert place.offer(by(BOB, "bob-0"), NOW, verify).code == "EVIDENCE_MISSING"
    assert place.offer(record, NOW, verify).status == "kept"
    assert place.offer(revocation(ALICE, WORKER), NOW, verify).status == "kept"
    assert place.get(digest(record), NOW) is None


# Packs, MSH-012, MSH-049

def complete_pack():
    bodies = [body(listing(), witness()), body(objects=[b"a piece"])]
    there = [name for item in bodies for name in forms.object_names(item)]
    held = {**carrying.held_set(who("carrier"), there, NOW), "signatures": [SIGNATURE]}
    return bodies, held, b"".join(carrying.write_pack(bodies, body(held)))


def test_a_pack_comes_back_as_it_was_written():
    bodies, held, raw = complete_pack()
    reader = carrying.PackReader(BytesIO(raw).read)
    assert list(reader) == bodies
    assert (reader.state, reader.code, reader.frames, reader.closing) == ("complete", None, 3, body(held))
    refused("MALFORMED", lambda: list(carrying.write_pack(bodies, bodies[0])))


def test_a_pack_that_is_cut_anywhere_is_never_complete():
    _, _, raw = complete_pack()
    for end in range(0, len(raw), 37):
        reader = carrying.PackReader(raw[:end])
        list(reader)
        assert reader.state == "unknown"


def test_a_reader_never_asks_for_more_than_a_frame_can_have():
    asked = []

    def read(size):
        asked.append(size)
        return raw.read(size)

    header = bytearray(bundled.frame("put", body(witness()))[:frames.HEADER_BYTES])
    header[8:12] = b"\xff" * 4
    raw = BytesIO(bytes(header) + bytes(100))
    reader = carrying.PackReader(read)
    assert list(reader) == [] and reader.code is not None
    assert max(asked) <= frames.HEADER_BYTES


def test_a_set_that_was_delivered():
    held = carrying.held_set(who("bob"), [digest(witness())], NOW, state="delivered")
    assert held["state"] == "delivered" and held["root"] == tree.Tree([digest(witness())]).root
    refused("BUSY", carrying.held_set, who("bob"), [], NOW, last_revision=int(NOW.timestamp()))


# Bundles, MSH-051

def bundle(**members):
    payload = b"".join(carrying.write_pack([body(witness())]))
    return carrying.write_bundle(who("bob"), who("alice"), payload, **{
        "created": carrying.dtn_time(NOW), "number": 7, "lifetime": 86_400_000, **members})


def test_a_bundle_comes_back_as_it_was_written():
    read = carrying.read_bundle(bundle(age=5, hops=3), who("bob"))
    assert (read.age, read.hops, read.number, read.lifetime) == (5, 3, 7, 86_400_000)
    assert carrying.read_payload(read.payload) == [body(witness())]
    assert read.copy_of == carrying.read_bundle(bundle(age=9, hops=4), who("bob")).copy_of
    refused("BINDING_MISMATCH", carrying.read_bundle, bundle(), who("carol"))


def test_every_damaged_byte_of_a_bundle_is_found():
    raw = bundle()
    for place in range(0, len(raw), 11):
        damaged = bytearray(raw)
        damaged[place] ^= 0x10
        with pytest.raises(signing.Refused):
            carrying.read_bundle(bytes(damaged), who("bob"))
    for end in range(0, len(raw), 53):
        refused("MALFORMED", carrying.read_bundle, raw[:end], who("bob"))


def test_a_payload_with_a_damaged_frame_is_refused_whole():
    raw = b"".join(carrying.write_pack([body(witness(1)), body(witness(2))]))
    refused("MALFORMED", carrying.read_payload, raw[:-1])


# Parcels and mailboxes, MSH-045, MSH-046

def parcel(number=0, to="bob", days=1, filling=0):
    inside = bundled.frame("put", body(witness(number), objects=[bytes(filling)] if filling else ()))
    return mailbox.new_parcel(who(to), NOW, frame=inside, inside_ends=later(days=days))


def box_question(asker="bob", at=NOW, **members):
    return question(Region.of(names.key_of("to", who("bob"))), at, issuer=who(asker), **members)


def test_a_parcel_lasts_no_longer_than_what_is_inside_and_no_longer_than_30_days():
    assert parcel(days=2)["expires_at"] == format_time(later(days=2))
    assert parcel(days=80)["expires_at"] == format_time(later(days=30))
    refused("NOT_CURRENT", mailbox.check_parcel, parcel(days=30), later(-301))
    refused("NOT_CURRENT", mailbox.check_parcel, parcel(days=1), later(days=1))


def test_a_mailbox_gives_parcels_to_their_recipient_in_pages():
    box = mailbox.Mailbox({who("bob"): 100_000}, order="o1")
    sent = [parcel(number) for number in range(5)]
    assert [box.deliver(item, f"group {number}", NOW) for number, item in enumerate(sent)] == ["kept"] * 5
    assert box.deliver(sent[0], "another group", NOW) == "known"
    seen, after = [], None
    while True:
        page = box.find(box_question(limit=2, after=after), NOW)
        seen, after = seen + page.records, page.following
        if not page.more:
            break
    assert seen == sent
    assert box.find(box_question(after=after), NOW).items == []
    refused("NOT_AUTHORIZED", box.find, box_question("carol"), NOW)
    refused("NOT_WANTED", box.find, box_question(mesh="another-mesh"), NOW)
    assert box.find(question(Region.of(names.key_of("topic", TOPIC)), issuer=who("bob")), NOW) is None
    assert box.get(digest(sent[0]), who("carol"), NOW) is None and box.get(digest(sent[0]), None, NOW) is None
    assert box.get(digest(sent[0]), who("bob"), NOW) == sent[0]
    refused("NOT_WANTED", box.deliver, parcel(to="carol"), "g", NOW)


def test_storage_counts_the_file_but_a_page_counts_only_the_parcel():
    piece = bytes(200_000)
    summary, tiles = tree.summarize(piece)
    tile = tiles.tiles()[summary.root]
    record = mailbox.new_parcel(who("bob"), NOW, file=summary.members())
    size = len(canonical(record))
    space = 4 * (size + len(tile) + len(piece))
    small = mailbox.Mailbox({who("bob"): space - 1}, order="o1")
    assert small.deliver(record, "g", NOW) == "kept"
    assert small.deliver_object(tile, NOW) == "kept"
    refused("BUSY", small.deliver_object, piece, NOW)
    box = mailbox.Mailbox({who("bob"): space}, order="o1")
    assert box.deliver(record, "g", NOW) == "kept"
    assert box.deliver_object(tile, NOW) == "kept"
    assert box.deliver_object(piece, NOW) == "kept"
    refused("BUSY", box.deliver, parcel(), "g", NOW)
    short = box.find(box_question(bytes=size - 1), NOW)
    full = box.find(box_question(bytes=size), NOW)
    assert short.items == full.items and not short.more and not full.more
    assert short.records == [] and full.records == [record]
    assert box.get_object(summary.name, NOW) == piece


def test_each_recipient_has_its_own_positions():
    box = mailbox.Mailbox({who("bob"): 100_000, who("carol"): 100_000}, order="o1")
    assert box.deliver(parcel(1), "a", NOW) == "kept"
    after = box.find(box_question(), NOW).following
    assert box.deliver(parcel(2, to="carol"), "a", NOW) == "kept"
    empty = box.find(box_question(after=after), NOW)
    assert empty.items == [] and empty.following == after
    assert box.deliver(parcel(3), "b", NOW) == "kept"
    assert box.find(box_question(after=after), NOW).records == [parcel(3)]


def test_a_received_parcel_goes_and_does_not_come_back():
    box, sent = mailbox.Mailbox({who("bob"): 100_000}, order="o1"), [parcel(number) for number in range(4)]
    for number, item in enumerate(sent):
        box.deliver(item, f"group {number}", NOW)
    got = [digest(item) for item in sent[1:3]]
    assert box.received(carrying.held_set(who("carol"), got[:1], NOW, state="delivered"), NOW) == []
    assert box.received(carrying.held_set(who("bob"), got, NOW), NOW) == []
    received = [name for name in got
                if box.received(carrying.held_set(who("bob"), [name], NOW, state="delivered"), NOW)]
    assert received == got
    assert box.deliver(sent[1], "g", NOW) == "known"
    assert [item["name"] for item in box.find(box_question(), NOW).items] == [digest(sent[0]), digest(sent[3])]
    assert box.find(box_question(at=later(days=1)), later(days=1)).items == []


# Books, MSH-044, MSH-065, LDG-047

HEADS = json.loads((Path(__file__).resolve().parents[1] / "vectors" / "mesh" / "heads.json")
                   .read_text(encoding="utf-8"))["records"]


def test_a_holder_says_which_tiles_it_misses():
    book = [raw_digest(str(number).encode()) for number in range(40)]
    whole = tree.Tree(book)
    heads = books.Heads()
    heads.report(HEADS["true-17"], "g1")
    assert heads.missing() == []
    heads.report(HEADS["true-40"], "g2")
    fetched = 0
    while missing := heads.missing():
        heads.fetched([whole.tiles()[name] for name in missing])
        fetched += len(missing)
    assert fetched and [item["size"] for item in heads.listed] == ["40"] and heads.proof is None
    again = books.Heads(heads.heads, heads.tiles, heads.proof)
    assert again.report(HEADS["true-40"], "g3") == "known"


def statement(signer, kind, epoch, size, at=0, **members):
    return {"type": "wwap.cosign", "version": 1, "issuer": signer, "statement": kind, "term": "0",
            "epoch": str(epoch), "size": str(size), "issued_at": format_time(later(at)), **members}


def turn(writer, epoch, size):
    return {"type": "wwap.turn", "version": 1, "writer": writer, "term": "0", "epoch": str(epoch),
            "start": {"size": str(size)}, "issued_at": format_time(NOW)}


def test_a_holder_keeps_the_newest_statement_of_each_signer_and_every_proof():
    old, new = statement("m1", "commit", 0, 5), statement("m1", "commit", 0, 9)
    other_kind, other_member = statement("m1", "seen", 0, 3), statement("m2", "commit", 0, 2)
    assert books.newest_of_each([old, new, other_kind, other_member]) == [new, other_kind, other_member]
    assert books.newest_of_each([old, new], needed={digest(old)}) == [old, new]
    turns = [turn("w1", 3, 5), turn("w1", 4, 9), turn("w2", 3, 6), turn("w2", 5, 9)]
    assert books.newest_of_each(turns) == [turns[0], turns[1], turns[2], turns[3]]
    assert books.newest_of_each([turns[0], turns[1]]) == [turns[1]]


def test_all_mesh_definitions_compile_with_the_shared_schema_reader():
    from wwaa.standard import data
    for name in data.schemas()[bundled.SCHEMA]["$defs"]:
        assert callable(bundled.form(name))
    refused("MALFORMED", listing, facts={f"urn:example:f{number}": True for number in range(33)})
    refused("MALFORMED", question, "/0", extensions={"filter/1": {}})


def test_an_unknown_error_code_of_another_node_is_no_failure_here():
    fault = bundled.refusal("NOT_HELD", "This node lacks the object")
    assert (fault.status, bundled.read_problem(fault.problem()).code) == (404, "NOT_HELD")
    assert {bundled.refusal(code).status for code in ("NOT_WANTED", "EVIDENCE_MISSING")} == {403, 422}
    assert rules.MAX_PUT_OBJECTS == 16 and records.DAY == 86_400 and canonical({})
