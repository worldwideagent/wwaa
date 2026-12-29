"""What a holder takes, keeps and returns, where no published vector shows it (mesh.md 4 to 6 and 8.3)."""
import random
from collections import Counter

import pytest

from core_support import person
from test_mesh_support import (NOW, SIGNATURE, TOPIC, digest, good, holder, later, listing, names_of, node, question,
                               refused, shown, signed, under, who, witness)
from wwaa.standard import records
from wwaa.standard.encoding import canonical, format_time
from wwaa.standard.mesh import finding, forms, rules, slots
from wwaa.standard.mesh.bundled import refusal
from wwaa.standard.mesh.names import WHOLE_SPACE, Region, key_of, keys_of


def refuse(code):
    def verify(record):
        raise refusal(code, "This check does not pass")
    return verify


def never(record):
    raise AssertionError("The signature was checked before the cheaper conditions")


def revocation(identity, *delegations, begins=NOW):
    return signed(records.build("wwap.revocation", identity=who(identity), identity_sequence="0",
                                delegation_ids=sorted(delegations), effective_at=format_time(begins), reason="Lost"))


# The order of MSH-023

def test_no_signature_is_checked_before_form_period_and_mark():
    place = holder()
    assert place.offer(listing(revision=9), NOW, good).status == "kept"
    for record, code in ((signed({"type": "wwap.quote", "version": 1}), "NOT_WANTED"),
                         ({**listing(number=1), "topics": ["/ops"]}, "MALFORMED"),
                         (listing(number=1, at=later(days=-91)), "NOT_CURRENT"),
                         (listing(number=1, at=later(301)), "NOT_CURRENT"),
                         (listing(revision=8), "NOT_CURRENT")):
        assert place.offer(record, NOW, never).code == code
    assert place.offer(listing(revision=9), NOW, never).status == "known"


@pytest.mark.parametrize("code", ["EVIDENCE_MISSING", "SIGNATURE_INVALID"])
def test_a_record_that_does_not_verify_leaves_nothing_behind(code):
    place = holder()
    result = place.offer(listing(revision=9), NOW, refuse(code))
    assert (result.status, result.code, result.known) == ("refused", code, None)
    assert not place.marks and not len(place) and place.bytes == 0
    assert place.offer(listing(revision=5), NOW, good).status == "kept"


def test_a_contradiction_is_kept_only_after_its_signature_was_checked():
    place, first, second = holder(), listing(revision=5), listing(revision=5, title="Another title")
    place.offer(first, NOW, good)
    assert place.offer(second, NOW, refuse("SIGNATURE_INVALID")).code == "SIGNATURE_INVALID"
    assert shown(place, under("topic", TOPIC)) == [digest(first)]
    result = place.offer(second, NOW, good)
    assert (result.code, result.known) == ("NOT_CURRENT", digest(first))
    assert shown(place, under("topic", TOPIC)) == [digest(first), digest(second)]


# Marks and the end of records

def test_a_reader_uses_neither_of_two_records_with_one_revision():
    first, second, newer = listing(revision=5), listing(revision=5, title="Another title"), listing(revision=6)
    assert slots.current([first, first]) == (first, None)
    assert slots.current([first, second]) == (None, (first, second))
    assert slots.current([second, newer, first]) == (newer, None)
    assert slots.current([]) == (None, None)


def test_an_issuer_never_uses_a_revision_twice():
    assert slots.next_revision(NOW) == int(NOW.timestamp())
    assert slots.next_revision(NOW, int(NOW.timestamp())) is None
    assert slots.next_revision(later(1), int(NOW.timestamp())) == int(NOW.timestamp()) + 1


def test_dropping_a_record_leaves_its_mark_until_90_days_are_over():
    place, record = holder(), listing(revision=9)
    place.offer(record, later(days=2), good)
    place.remove(digest(record))
    assert place.get(digest(record), NOW) is None and place.bytes == 0
    assert place.offer(listing(revision=8), later(days=3), good).code == "NOT_CURRENT"
    assert place.offer(record, later(days=3), good).status == "kept"
    until = later(days=2) + (later(days=90) - NOW)
    assert next(iter(place.marks.values())).until == until
    place.drop_old(until - (later(1) - NOW))
    assert len(place.marks) == 1 and not len(place)
    place.drop_old(until)
    assert not place.marks


def test_undated_records_go_90_days_after_they_were_last_offered_but_revocations_stay():
    place = holder()
    place.offer(witness(), NOW, good)
    place.offer(revocation("seller", "d1"), NOW, good)
    place.offer(witness(), later(days=50), good)
    place.drop_old(later(days=139))
    assert len(place) == 2
    place.drop_old(later(days=140))
    assert shown(place, WHOLE_SPACE, later(days=140)) == [digest(revocation("seller", "d1"))]


def test_a_revocation_hides_what_the_delegation_signed_and_a_new_signature_shows_it_again():
    place, record = holder(), listing()
    place.offer(record, NOW, lambda record: ["d1"])
    place.offer(revocation("somebody else", "d1"), NOW, good)
    assert place.get(digest(record), NOW) == record
    place.offer(revocation("seller", "d1", begins=later(60)), NOW, good)
    assert place.get(digest(record), later(59)) == record and place.get(digest(record), later(60)) is None
    assert digest(record) not in shown(place, WHOLE_SPACE, later(60))
    assert place.offer(record, later(61), refuse("SIGNATURE_INVALID")).code == "SIGNATURE_INVALID"
    assert place.offer(record, later(61), lambda record: ["d2"]).status == "kept"
    assert place.get(digest(record), later(61)) == record


def test_after_a_change_of_keys_only_records_whose_signer_has_the_right_stay():
    place = holder()
    mine, bad, other = listing(number=1), listing(number=2), listing("another", number=3)
    for record in (mine, bad, other):
        place.offer(record, NOW, good)

    assert place.check_again(who("seller"), lambda record: record["listing_id"] == "listing-1") == [digest(bad)]
    assert shown(place, WHOLE_SPACE) == [digest(mine), digest(other)]


# Places, MSH-039

def test_one_issuer_has_16_places_under_a_topic_and_more_under_its_own_key():
    place, made = holder(), [listing(number=number) for number in range(20)]
    assert {place.offer(record, NOW, good).status for record in made} == {"kept"}
    assert shown(place, under("topic", TOPIC)) == [digest(record) for record in made[:16]]
    assert len(shown(place, under("id", who("seller")))) == 20
    assert len(shown(place, WHOLE_SPACE)) == 20


def test_one_address_group_has_16_places_under_a_topic():
    place = holder()
    for number in range(20):
        place.offer(listing(f"seller {number}"), NOW, good, groups=["198.51.0.0/16"])
    place.offer(listing("elsewhere"), NOW, good, groups=["203.0.0.0/16"])
    assert len(shown(place, under("topic", TOPIC))) == 21


def test_a_listing_with_nodes_in_several_groups_counts_for_each():
    offered = [slots.Place(number, f"i{number}", number, ("a", "b") if number < 16 else ("b", "c"))
               for number in range(20)]
    assert len(slots.places_kept(offered, topic=True, own_key=False)) == 20


def test_a_full_key_keeps_those_held_longest_and_a_random_half():
    place = holder(places=8)
    made = [listing(f"seller {number}") for number in range(40)]
    for record in made:
        place.offer(record, NOW, good)
    first = shown(place, under("topic", TOPIC))
    assert len(first) == 8 and first[:4] == [digest(record) for record in made[:4]]
    another = holder(places=8, secret=b"another secret 2")
    for record in made:
        another.offer(record, NOW, good)
    # Nobody who does not know the secret can say which of the others stay.
    assert shown(another, under("topic", TOPIC))[4:] != first[4:]


def test_a_new_revision_keeps_the_place_of_its_slot():
    place = holder(places=4)
    for number in range(4):
        place.offer(listing(f"seller {number}", revision=5), NOW, good)
    newer = listing("seller 0", revision=6)
    place.offer(newer, NOW, good)
    for number in range(4, 40):
        place.offer(listing(f"seller {number}"), NOW, good)
    assert digest(newer) in shown(place, under("topic", TOPIC))


def test_verifying_nodes_adds_a_group_without_an_unknown_listing_preference():
    place, unknown = holder(places=3), [listing(f"new {number}") for number in range(2)]
    for record in unknown:
        place.offer(record, NOW, good, known=False)
    place.nodes_verified(digest(unknown[0]), ["198.51.0.0/16"])
    for number in range(2):
        place.offer(listing(f"seller {number}"), NOW, good)
    there = shown(place, under("topic", TOPIC))
    assert len(there) == 3 and all(digest(record) in there for record in unknown)
    assert slots.nodes_known(listing(), {who("host")}) and not slots.nodes_known(listing(), {who("stranger")})


def test_unknown_listings_have_the_same_places_as_known_ones():
    offered = [slots.Place(number, f"i{number}", number, known=number in (3, 4)) for number in range(7)]
    assert [place.slot for place in slots.places_kept(offered, topic=True, own_key=False, places=4)] == [0, 1, 2, 3]


def test_unknown_listings_also_have_16_places_for_one_issuer():
    offered = [slots.Place(number, "one issuer", number, known=False) for number in range(20)]
    assert len(slots.places_kept(offered, topic=True, own_key=False)) == 16


def test_records_of_a_book_have_other_rules_than_16_for_one_issuer():
    # The forms of these records come with WWAP Ledger. Only the limit is tested here.
    assert not holder()._limited("wwap.cosign", "object", 5_000)
    assert holder()._limited("wwap.witness", "object", 17) and not holder()._limited("wwap.witness", "object", 16)


def test_a_listing_goes_when_nobody_reached_its_nodes_for_7_days():
    assert not slots.unreachable(NOW, later(7 * 86_400 - 1)) and slots.unreachable(NOW, later(days=7))


def test_a_full_store_still_takes_revocations_and_withdrawals():
    place = holder(most=8)
    results = [place.offer(listing(f"seller {number}", revision=5), NOW, good) for number in range(9)]
    assert Counter(result.code for result in results) == {None: 7, "BUSY": 2}
    assert place.offer(listing("seller 0", revision=6), NOW, good).status == "kept"
    assert place.offer(revocation("seller 1", "d1"), NOW, good).status == "kept"
    assert place.offer(revocation("seller 2", "d1"), NOW, good).code == "BUSY"
    small = holder(most_bytes=8 * len(canonical(listing())))
    assert [small.offer(listing(f"s{number}"), NOW, good).status for number in range(8)].count("kept") == 7
    assert small.offer(listing("s8", withdrawn=True), NOW, good).status == "kept"


# Questions

def test_the_index_gives_the_same_answers_as_a_look_at_every_record():
    draw, place = random.Random(1), holder()
    made = [listing(f"i{number}", topics=[f"/ops/t{draw.randrange(30)}"]) for number in range(120)]
    made += [witness(number, f"i{number}", [f"s{draw.randrange(40)}"]) for number in range(60)]
    made += [node(f"n{number}") for number in range(40)]
    draw.shuffle(made)
    for record in made:
        assert place.offer(record, NOW, good).status == "kept"
    for record in draw.sample(made, 40):
        place.remove(digest(record))
        made.remove(record)
    keys = {digest(record): [Region.of(key_of(*key)) for key in keys_of(record)] for record in made}
    every = [region for regions in keys.values() for region in regions]
    for bits in (0, 1, 2, 4, 6, 9, 512):
        for region in {draw.choice(every).first(bits) for _ in range(12)}:
            for types in ([], ["wwap.listing"], ["wwap.node", "wwap.witness"]):
                expect = [digest(record) for record in made if (not types or record["type"] in types)
                          and any(region.contains(key) for key in keys[digest(record)])]
                assert shown(place, region, types=types) == expect


def test_pages_neither_lose_nor_repeat_a_record_when_others_come_and_go():
    place, made = holder(), [witness(number, f"i{number}") for number in range(50)]
    for record in made[:40]:
        place.offer(record, NOW, good)
    seen, after = [], None
    for step in range(20):
        page = place.find(question("/0", limit=7, after=after), NOW)
        seen, after = seen + names_of(page), page.following
        if step == 1:
            place.remove(seen[0])
            for record in made[40:]:
                place.offer(record, NOW, good)
        if not page.more:
            break
    assert seen == [digest(record) for record in made]
    assert names_of(place.find(question("/0", after=after), NOW)) == []
    place.offer(witness(99), NOW, good)
    assert names_of(place.find(question("/0", after=after), NOW)) == [digest(witness(99))]


def test_an_expired_record_is_not_returned_even_before_it_was_dropped():
    place, record = holder(), listing(days=1)
    place.offer(record, NOW, good)
    assert place.get(digest(record), later(86_399)) and shown(place, WHOLE_SPACE, later(86_399))
    assert place.get(digest(record), later(86_400)) is None and not shown(place, WHOLE_SPACE, later(86_400))


# Checking an answer

def answered(asked, records, evidence=None, asker=question, **members):
    ask = asker(under("topic", TOPIC), **members)
    answer = finding.found(ask, who(asked), format_time(NOW), items=[finding.item_of(record) for record in records],
                           following=finding.next_of("o1", len(records), ask), more=False, covers=True, near=[],
                           region=WHOLE_SPACE)
    nothing = {"identity_records": [], "delegations": [], "revocations": []}
    return ask, {"record": answer, "with": list(records), "evidence": {**nothing, **(evidence or {})}}


def test_the_evidence_of_listed_records_counts_and_that_of_the_answer_does_not():
    record, someone = listing(), person("seller")
    both = len(canonical(record)) + len(canonical(someone))
    for room, code in ((both, None), (both - 1, "BINDING_MISMATCH")):
        ask, body = answered("host", [record], {"identity_records": [someone]}, bytes=room)
        if code is None:
            assert finding.check_found(ask, who("host"), body, NOW) == [digest(record)]
        else:
            refused(code, finding.check_found, ask, who("host"), body, NOW)
    record["issuer"] = digest(someone)
    for sign in (True, False):
        ask, body = answered("host", [record], {"identity_records": [someone]},
                             sign=sign, bytes=len(canonical(record)))
        body["record"]["issuer"] = digest(someone)
        if sign:
            body["record"] = signed(body["record"])
            assert finding.check_found(ask, digest(someone), body, NOW) == [digest(record)]
        else:
            refused("BINDING_MISMATCH", finding.check_found, ask, digest(someone), body, NOW)


def test_a_listed_record_of_a_type_that_nobody_knows_yet_does_not_spoil_the_answer():
    ask, body = answered("host", [listing()])
    future = {"type": "wwap.future", "version": 1, "issuer": who("seller"), "signatures": [SIGNATURE]}
    body["with"].append(future)
    body["record"]["items"].append(finding.item_of(future))
    finding.check_found(ask, who("host"), body, NOW)
    body["with"][0] = {**body["with"][0], "topics": []}
    refused("BINDING_MISMATCH", finding.check_found, ask, who("host"), body, NOW)


def test_a_filter_restricts_what_the_items_may_be():
    ask, body = answered("host", [listing()], extensions={"filter/1": {"kinds": ["answer"]}})
    finding.check_found(ask, who("host"), body, NOW)
    ask, body = answered("host", [listing()], extensions={"filter/1": {"kinds": ["module"]}})
    refused("BINDING_MISMATCH", finding.check_found, ask, who("host"), body, NOW)
    ask, body = answered("host", [node(roles=["directory"])], extensions={"filter/1": {"kinds": ["answer"]}})
    refused("BINDING_MISMATCH", finding.check_found, ask, who("host"), body, NOW)


def test_a_filter_also_restricts_items_without_their_records():
    for types in ([], ["wwap.listing", "wwap.node"]):
        ask, body = answered("host", [listing()], types=types, bytes=0,
                             extensions={"filter/1": {"kinds": ["answer"]}})
        body["with"] = []
        assert finding.check_found(ask, who("host"), body, NOW) == []
        body["record"]["items"] = [finding.item_of(node(roles=["directory"]))]
        refused("BINDING_MISMATCH", finding.check_found, ask, who("host"), body, NOW)


def test_the_name_of_an_order_and_the_member_next():
    ask = question("/0")
    for name in ("", "a.b", "x" * 33, "ö"):
        with pytest.raises(ValueError):
            finding.next_of(name, 1, ask)
    following = finding.next_of("a-b_c", 17, ask)
    assert finding.start_of({**ask, "after": following}, "a-b_c") == 17
    forms.check({**ask, "after": following}, "wwap.find")
    assert rules.PLACES_FOR_ONE_KEY == 1_024
