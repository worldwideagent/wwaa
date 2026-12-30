"""Joining, contacts, lookups, publishing and upkeep, where no published vector shows the rule (mesh.md 7 and 8)."""
from datetime import timedelta

import pytest
from test_mesh_support import NOW, PIN, later, listing, node, refused, who, witness
from wwaa.standard.errors import Refused
from wwaa.standard.mesh import (
    addresses,
    books,
    contacts,
    joining,
    limits,
    lookup,
    names,
    publishing,
    rules,
    tree,
    upkeep,
)
from wwaa.standard.mesh.names import WHOLE_SPACE, Region

KEY = names.key_of("id", who("wanted"))


def region(bits, *, away=None):
    """The region of `bits` bits around KEY, or the one that differs first at bit `away`."""
    full = Region.of(KEY)
    return full.first(bits) if away is None else full.neighbour(away).first(bits)


def contact(name, group=None, *, where=None, since=0, answered=0, sources=("card",), **members):
    return contacts.Contact(name, group or f"group {name}", where, later(since), later(-answered),
                            frozenset(sources), **members)


def named(name, group=None, where=None):
    return lookup.Named(name, where, group or f"group {name}")


def locator(address="https://198.51.100.7", binding="https"):
    return {"binding": binding, "address": address}


# Attempts, MSH-028

def test_waits_are_random_between_nothing_and_the_limit():
    assert [joining.retry_limit(failures) for failures in (0, 1, 2, 7, 8, 500)] == [30, 30, 60, 1920, 3600, 3600]
    assert joining.retry_wait(2, 0) == 0 and joining.retry_wait(2, 0.5) == 30
    assert joining.first_attempt_wait(0) == 0 and joining.first_attempt_wait(0.5) == 30


def test_an_address_gets_three_attempts_a_day_and_600_seconds_between_them():
    hosts = joining.HostAttempts()
    for second in (0, 600, 1200):
        assert hosts.wait("198.51.100.7", later(second)) == 0
        attempt = hosts.begin("198.51.100.7", later(second))
        refused("BUSY", hosts.begin, "198.51.100.7", later(second + 599))
        hosts.end(attempt)
    assert hosts.wait("198.51.100.7", later(1800)) == 86_400 - 1800
    # The same host in another form is the same host.
    fault = refused("BUSY", hosts.begin, "::ffff:198.51.100.7", later(86_399))
    assert fault.members["retry_after_seconds"] == 2
    hosts.begin("198.51.100.7", later(86_400))


def test_a_node_that_was_proved_at_an_address_is_not_counted_there():
    hosts, here = joining.HostAttempts(), {"place": "https://a.example", "node": "a"}
    hosts.end(hosts.begin("198.51.100.7", NOW, **here))
    hosts.proved("198.51.100.7", **here, at=NOW)
    for _ in range(9):
        assert hosts.begin("198.51.100.7", NOW, **here) is None
        hosts.end()
    assert hosts.wait("198.51.100.7", NOW, **here) == 0 and len(hosts) == 0


def test_no_remote_record_leads_to_an_own_network_and_a_private_mesh_may():
    refused("NOT_WANTED", joining.HostAttempts().begin, "192.168.1.1", NOW)
    assert joining.HostAttempts().begin("192.168.1.1", NOW, given=True) is None   # A person may name one.
    joining.HostAttempts("a private mesh").begin("192.168.1.1", NOW)


def test_only_bindings_that_a_client_has_are_tried_and_no_second_mailbox():
    at = [locator(), locator(who("box"), "mailbox"), locator("somewhere", "urn:example:other")]
    assert addresses.usable(at, {"https", "mailbox"}) == at[:2]
    assert addresses.usable(at, {"https", "mailbox"}, from_mailbox=True) == at[:1]


# Cards and candidates, MSH-015, MSH-025, MSH-028

def test_a_card_is_its_canonical_bytes_and_an_old_one_may_be_tried():
    peers = [{"id": who("host"), "at": [locator()]}]
    raw = joining.write_card(peers, later(days=-1))
    assert joining.read_card(raw)["peers"] == peers
    refused("MALFORMED", joining.read_card, raw + b"\n")
    refused("NOT_WANTED", joining.read_card, raw, "another mesh")
    refused("MALFORMED", joining.write_card, [], NOW)


def test_outside_ways_wait_for_60_seconds_without_a_contact():
    assert joining.outside_wait(None, NOW) is None
    assert joining.outside_wait(NOW, later(20)) == 40 and joining.outside_wait(NOW, later(61)) == 0


def test_the_sources_take_turns_and_a_node_goes_after_three_failures():
    known = joining.Candidates()
    known.named({"loud"}, [{"id": f"loud-{number}", "at": [], "region": None} for number in range(50)])
    known.introduced("quiet", "card")
    first = [known.choose(lambda item: True).node for _ in range(2)]
    assert "quiet" in first
    assert [known.failed("quiet") for _ in range(3)] == [False, False, True] and "quiet" not in known
    assert known.choose(lambda item: False) is None


def test_candidates_of_a_region_are_those_that_say_so():
    known = joining.Candidates()
    known.named({"a"}, [{"id": "in", "at": [], "region": str(region(9))},
                        {"id": "wide", "at": [], "region": "/0"}, {"id": "none", "at": [], "region": None}])
    assert [item.node for item in known.inside(region(8))] == ["in"]
    assert known.choose(lambda item: True, region(8)).node == "in"


# Contacts, MSH-027, MSH-029, MSH-032

def test_a_contact_that_lost_its_place_comes_back_with_its_age_and_sources():
    known = contacts.Contacts(None, [contact("a", since=-1000, sources=["old card"], at=(locator(),)), contact("b")])
    for second in (0, 300):
        assert not known.failed("a", later(second))
    known.answered("b", later(500))
    assert known.failed("a", later(600)) and known.get("a") is None
    former, = known.former
    assert (former.node, former.address, former.since) == ("a", locator(), later(-1000))
    assert known.offer(contact("a", since=700, sources=["new card"]))[0]
    assert known.get("a").since == later(-1000) and known.get("a").sources == {"old card", "new card"}
    assert not known.former


def test_nobody_goes_while_no_contact_answers():
    known = contacts.Contacts(None, [contact("a"), contact("b")])
    for second in range(1, 4000, 600):
        assert not known.failed("a", later(second)) and not known.failed("b", later(second))
    assert len(known) == 2
    known.answered("b", later(4000))
    assert known.failed("a", later(4001))


@pytest.mark.parametrize("other", [100, 200, 400, 401, 699, 700])
def test_only_an_answer_between_the_last_two_failures_counts(other):
    known = contacts.Contacts(None, [contact("a"), contact("b")])
    assert not known.failed("a", later(100))
    if other <= 400:
        known.answered("b", later(other))
    assert not known.failed("a", later(400))
    if other > 400:
        known.answered("b", later(other))
    questions = [(later(second), None) for second in (100, 400, 700)]
    expected = 400 < other < 700
    assert contacts.loses_place(questions, [later(other)]) is expected
    assert known.failed("a", later(700)) is expected


def test_a_long_run_of_failures_keeps_its_count_and_only_three_instants():
    known = contacts.Contacts(None, [contact("a"), contact("b")])
    for second in range(1, 16):
        assert not known.failed("a", later(second))
    a = known.get("a")
    assert a.failures == (later(1), later(14), later(15))
    assert a.unanswered == 15
    known.answered("a", later(16))
    assert not known.get("a").failures and known.get("a").unanswered == 0


def test_confirmation_changes_only_future_contact_times():
    old = contact("old", since=-3600, answered=1800)
    future = contact("new", since=60, answered=-120, failures=(later(240),), unanswered=1)
    former = contacts.FormerContact("past", None, later(-30), later(15))
    known = contacts.Contacts(None, [old, future], [former])
    known.confirm_clock(NOW)
    assert known.get("old") == old
    assert known.get("new") == contact("new", failures=(NOW,), unanswered=1)
    assert known.former == (contacts.FormerContact("past", None, later(-30), NOW),)
    assert len(known.live(later(1799))) == 1
    assert not known.live(later(1800))


def test_former_contacts_are_forgotten_after_400_days():
    kept = contacts.FormerContact("a", None, NOW, NOW)
    known = contacts.Contacts(None, former=[kept])
    known.forget_former(later(days=400) - timedelta(seconds=1))
    assert known.former == (kept,)
    known.forget_former(later(days=400))
    assert not known.former


def test_contacts_are_kept_in_the_order_in_which_to_try_them():
    known = contacts.Contacts(None, [contact("young", since=5), contact("old", since=-5)])
    assert [item.node for item in known] == ["old", "young"]


def test_a_new_own_region_keeps_regionless_contacts_in_the_own_list():
    known = contacts.Contacts(None, [contact("in", where=region(4)), contact("aside", where=region(3, away=1)),
                                     contact("nowhere")])
    moved = known.with_region(region(2))
    assert [item.node for item in moved.in_list(-1)] == ["in", "nowhere"]
    assert [item.node for item in moved.in_list(1)] == ["aside"]
    assert not moved.former


def test_reading_back_counts_for_24_hours():
    returned = {"a": NOW, "b": later(1), "c": later(days=-1)}
    assert contacts.read_back_from(returned, later(days=1) - timedelta(microseconds=1)) == 2
    assert contacts.read_back_from(returned, later(days=1)) == 1
    assert contacts.read_back_from(returned, later(days=1) + timedelta(seconds=1)) == 0


# Lookup, MSH-033

def test_a_lookup_starts_with_contacts_of_different_sources():
    known = [contact(f"a{number}", since=number, sources=["one"]) for number in range(20)]
    known += [contact("b", since=50, sources=["two"]), contact("c", since=60, sources=["three"])]
    starts = [item.node for item in lookup.choose_starts(known, Region.of(KEY), 0)]
    assert len(starts) == 8 and starts[:3] == ["a0", "b", "c"]


def test_a_node_that_does_not_cover_the_key_learns_8_more_bits():
    assert lookup.region_to_ask(KEY, region(4)).bits == 512
    assert lookup.region_to_ask(KEY, region(4), bits=20).bits == 20
    assert lookup.region_to_ask(KEY, region(4, away=3)) == region(12)
    assert lookup.region_to_ask(KEY, None) == region(8)
    assert lookup.region_to_ask(KEY, region(510, away=509)).bits == 512


def test_open_questions_change_nothing_about_the_rules():
    everybody = {f"n{number}": named(f"n{number}", where=WHOLE_SPACE) for number in range(40)}
    search = lookup.Lookup(Region.of(KEY), 0, list(everybody.values())[:12], me="n39", wanted=1)
    first = [search.take().node for _ in range(8)]
    assert first == [f"n{number}" for number in range(8)] and search.take() is None
    search.silent("n3")
    assert search.take() is None and search.end is None      # The path of n3 has nobody left. The others wait.
    search.answered("n0", everybody.values())
    assert search.take().node == "n8" and search.take() is None
    assert "n39" not in search.asked


def test_an_empty_checked_answer_does_not_start_another_batch():
    used = []

    def starts():
        for number in range(22):
            used.append(number)
            yield named(f"n{number}")

    search = lookup.Lookup(Region.of(KEY), 0, starts())
    original = [search.take().node for _ in range(8)]
    assert search.take() is None and len(used) == 8
    for peer in original[:-1]:
        search.silent(peer)
    assert search.take() is None and len(used) == 8
    search.answered(original[-1])
    assert search.take() is None and search.end == "nobody left"
    assert search.report.answers == 1 and search.asked == original and len(used) == 8


def test_reserves_preserve_start_order_and_stop_at_the_question_limit():
    # One address group. L must rise before the next peer can be asked.
    contacts = [contact(f"n{i}", "same", since=i) for i in range(73)]
    contacts += [contact("other", "same", since=80, sources=["card 2"])]
    key = Region.of(KEY)
    expected = lookup.choose_starts(contacts, key, 0)
    search = lookup.Lookup(key, 0, lookup.start_order(contacts, key, 0))
    while (peer := search.take()) is not None:
        search.silent(peer.node)
    assert search.asked[:8] == [peer.node for peer in expected]
    assert search.asked == ["n0", "other", *(f"n{i}" for i in range(1, 63))]
    assert search.end == "64 asked" and not search.answers


def test_the_last_batch_does_not_retry_self_or_duplicates():
    peers = [named(f"n{i}") for i in range(10)]
    starts = [*peers[:8], peers[0], named("self"), *peers[8:], peers[-1]]
    search = lookup.Lookup(Region.of(KEY), 0, starts, me="self")
    while (peer := search.take()) is not None:
        search.silent(peer.node)
    assert search.end == "nobody left" and search.asked == [p.node for p in peers]


def test_silence_ends_with_no_answer_and_never_says_that_nothing_exists():
    search = lookup.Lookup(Region.of(KEY), 0, [named("a"), named("b")])
    while (asked := search.take()) is not None:
        search.silent(asked.node)
    assert search.end == "nobody left" and str(search.report) == "no answer"
    search = lookup.Lookup(Region.of(KEY), 0, [named("a", where=WHOLE_SPACE)])
    search.answered(search.take().node, covers=True)
    assert search.take() is None
    assert str(search.report) == ("not found by 1 nodes in 1 address groups, nor by 0 others. "
                                  "0 of them left something out by choice")


# Publishing, MSH-035

def publish(nodes, keeps=lambda named: True):
    work, asked = publishing.Publication(nodes, Region.of(KEY), 0), []
    while (choice := work.take()) is not None:
        asked.append(choice.node)
        if keeps(choice):
            work.kept(choice)
    return work, asked


def test_after_eight_covering_copies_only_further_groups_receive_an_offer():
    crowd = [named(f"a{number}", "one group", WHOLE_SPACE) for number in range(20)]
    others = [named(f"b{number}", where=WHOLE_SPACE) for number in range(5)]
    work, asked = publish(crowd + others)
    assert work.copies == 11 and asked == [f"a{number}" for number in range(8)] + ["b0", "b1", "b2"]
    work, asked = publish(crowd)
    assert work.copies == 8 and len(asked) == 8


def test_nodes_of_the_next_levels_follow_when_too_few_cover_the_key():
    far = [named(f"far{number}", where=region(3, away=0)) for number in range(9)]
    work, asked = publish([*far, named("a", where=WHOLE_SPACE), named("b", where=WHOLE_SPACE)],
                          keeps=lambda item: item.node != "a")
    assert asked[:2] == ["a", "b"] and work.copies == 8 and len(asked) == 9


def test_a_new_revision_also_goes_to_the_keys_that_only_the_old_one_had():
    old, new = listing(topics=["/ops/cryo"]), listing(topics=["/ops/heat"])
    keys = publishing.keys_to_publish(new, old)
    assert ("topic", "/ops/cryo") in keys and ("topic", "/ops/heat") in keys and len(keys) == len(set(keys))


def test_when_to_sign_and_to_publish_again():
    record = listing(days=80)
    assert publishing.sign_again_at(record, 0) == later(days=20)
    assert later(days=39) < publishing.sign_again_at(record, 0.999) < later(days=40)
    assert publishing.address_wait(None, NOW) == 0 and publishing.address_wait(NOW, later(100)) == 500


# The timer, MSH-036

def test_the_turn_of_a_former_contact_depends_on_elapsed_time():
    assert upkeep.tries_background(1, 1, 3599) == "candidate"
    assert upkeep.tries_background(0, 1, 3599) is None
    assert upkeep.tries_background(1, 1, 3600) == "former contact"
    assert upkeep.tries_background(1, 0, 3600) == "candidate"


def test_background_work_stays_below_2_per_cent_of_a_slow_link():
    shortest, longest = upkeep.wait_after(10_000, 8, capacity_bits=10_000)
    assert shortest == 400 and longest >= shortest
    assert 8 * 10_000 / shortest <= 0.02 * 10_000
    assert upkeep.wait_after(10_000, 8, capacity_bits=50_000) == (30, 90)


# Holding back and copying, MSH-037

def test_what_is_copied_first_when_a_network_meets_again():
    order = [upkeep.copy_first(record) for record in (
        {"type": "wwap.revocation"}, {"type": "wwap.identity"}, {"type": "wwap.checkpoint"}, node(),
        listing(withdrawn=True), listing(), witness())]
    assert order == [0, 0, 1, 2, 2, 3, 3]


def test_a_narrower_region_and_back_holds_back_only_the_new_part():
    coverage = upkeep.Coverage(region(4), NOW, held_back=())
    coverage.region_changed(region(5))
    assert coverage.held_back == () and coverage.covers(region(5), NOW)
    coverage.region_changed(region(4))
    assert coverage.held_back == (region(5, away=4),)
    assert coverage.covers(region(5), NOW) and not coverage.covers(region(4), NOW)
    coverage.region_changed(region(4, away=0))
    assert coverage.held_back == (region(4, away=0),)
    coverage.region_changed(None)
    assert not coverage.covers(region(5), NOW)


def test_shrinking_then_growing_keeps_the_wait_only_for_the_part_that_stayed():
    coverage = upkeep.Coverage(region(4), NOW)
    for second in range(900, 43_201, 900):
        coverage.contact(later(second))
    coverage.region_changed(region(5), later(43_200))
    assert coverage.held_back == (region(5),)
    coverage.region_changed(region(4), later(43_200))
    for second in range(44_100, 86_401, 900):
        coverage.contact(later(second))
    assert coverage.covers(region(5), later(86_400))
    assert coverage.held_back == (region(5, away=4),)
    assert not coverage.covers(region(4), later(86_400))


def test_one_finished_copy_and_24_hours_end_holding_back():
    coverage = upkeep.Coverage(region(4))
    coverage.copied(region(4), "a", at=NOW)
    assert not coverage.covers(region(4), NOW)
    for second in range(900, 86_401, 900):
        coverage.contact(later(second))
    assert coverage.covers(region(4), later(86_400))


# Healing, MSH-038

def test_whom_to_ask_about_a_neighbour():
    known = [contact("there new", where=region(5, away=2), answered=5),
             contact("there old", where=region(5, away=2), answered=50), contact("else", answered=500)]
    known += [contact(f"more {number}", answered=number) for number in range(9)]
    chosen = [item.node for item in upkeep.whom_to_ask(region(4), 2, known)]
    assert chosen[:3] == ["there old", "there new", "else"] and len(chosen) == 8


# Files, feeds and heads, MSH-013, MSH-043, MSH-044

def test_parts_that_too_few_hold_are_kept_first():
    held = [(0, 10), (0, 10), (0, 4), (6, 10)]
    assert [(part.first, part.end, part.holders) for part in tree.worth_keeping(held, 12)] == [(10, 12, 0), (4, 6, 2)]
    assert tree.worth_keeping([(0, 3)] * 3, 3) == []


def test_a_holder_keeps_the_newest_notices_of_a_feed():
    assert list(tree.notices_to_keep(3)) == [0, 1, 2] and tree.notices_to_keep(5000) == range(3976, 5000)


def test_a_writer_waits_between_heads_and_a_reader_asks_two_groups():
    assert books.head_wait(None, NOW) == 0 and books.head_wait(NOW, later(100)) == 500
    assert books.head_wait(NOW, later(1), new_term_or_turn=True) == 0
    assert not books.enough_holders(["a", "a"]) and books.enough_holders(["a", "b"])


# What one address may ask for, MSH-023

def test_an_allowance_comes_back_with_time_and_others_are_not_affected():
    allowance = limits.Allowance(10, 60)
    for _ in range(10):
        allowance.spend("a", "g", NOW)
    fault = refused("BUSY", allowance.spend, "a", "g", NOW)
    assert fault.members["retry_after_seconds"] == 7
    allowance.spend("b", "g", NOW)
    allowance.spend("a", "g", later(7))
    refused("BUSY", allowance.spend, "a", "g", later(7))


def test_many_addresses_of_one_group_do_not_get_more_than_four():
    allowance, passed = limits.Allowance(10, 60), 0
    for number in range(100):
        try:
            allowance.spend(f"a{number}", "g", NOW, cost=10)
            passed += 1
        except Refused as refusal:
            assert refusal.code == "BUSY"
    assert passed == rules.SHARE_OF_ONE_GROUP
    allowance.spend("elsewhere", "another", NOW, cost=10)


def test_what_is_open_at_once_is_counted_and_released():
    waits = limits.AtOnce(3, 2, 1)
    waits.begin("a", "g")
    refused("BUSY", waits.begin, "a", "g")
    waits.begin("b", "g")
    refused("BUSY", waits.begin, "c", "g")
    waits.begin("d", "h")
    refused("BUSY", waits.begin, "e", "i")
    waits.end("a", "g")
    waits.begin("e", "i")
    assert len(waits) == 3


def test_a_node_record_names_the_pins_that_a_contact_is_proven_with():
    record = node()
    proof = contacts.prove(record["at"][0]["pins"], PIN, records_verified=True, address_in_record=True,
                           signed_fresh_nonce=False, answered=True)
    assert proof == contacts.Proof(True, True)


# The exact limits

def test_eight_attempts_run_at_once():
    hosts = joining.HostAttempts()
    for number in range(8):
        hosts.begin(f"198.51.100.{number}", NOW)
    refused("BUSY", hosts.begin, "203.0.113.1", NOW)
    refused("BUSY", hosts.begin, "203.0.113.2", NOW, given=True)
    assert hosts.wait("203.0.113.1", NOW) == 0                      # What was refused is no attempt.
    hosts.end()
    hosts.begin("203.0.113.1", NOW)


def test_a_known_host_can_be_tried_again_when_the_table_is_full(monkeypatch):
    monkeypatch.setattr(rules, "HOSTS_REMEMBERED", 2)
    hosts = joining.HostAttempts()
    for address, second in (("198.51.100.1", 0), ("198.51.100.2", 1), ("198.51.100.1", 700)):
        hosts.end(hosts.begin(address, later(second)))
    refused("BUSY", hosts.begin, "198.51.100.3", later(701))


def test_the_last_byte_must_come_before_the_attempt_ends():
    assert [joining.attempt_ends([second]) for second in (9, 10, 11)] == [19, 10, 10]


def test_a_refresh_in_the_same_group_and_list_keeps_its_existing_place():
    known = contacts.Contacts(None)
    for i in range(6):
        assert known.offer(contact(f"c{i}", "one", since=-20))[0]
    for i in range(8):
        assert known.offer(contact(f"s{i}", since=-10))[0]
    assert known.limited and len(known) == 14
    assert known.offer(contact("c3", "one", sources=["second"], at=(locator(),))) == (True, ())
    assert known.get("c3").sources == {"card", "second"}
    assert known.get("c3").since == later(-20)
    assert len(known) == 14 and not known.former
    assert known.offer(contact("new", "one")) == (False, ())


def test_a_refresh_in_another_list_still_needs_a_place():
    own = region(4)
    other = own.neighbour(1)
    known = contacts.Contacts(own, [contact(f"s{i}", where=own) for i in range(8)])
    for node in ("left", "right"):
        assert known.offer(contact(node, "one", where=other))[0]
    assert known.offer(contact("moving", "one", where=own))[0]
    assert not known.offer(contact("moving", "one", where=other))[0]
    assert known.get("moving") is None
    assert [item.node for item in known.former] == ["moving"]


def test_widening_cannot_combine_two_lists_into_an_oversized_one():
    own = region(1)
    mine = [contact(f"m{i}", where=own, since=i) for i in range(48)]
    others = [contact(f"o{i}", where=own.neighbour(0), since=100 + i) for i in range(16)]
    known = contacts.Contacts(own, [*mine, *others]).with_region(own.first(0))
    assert known.in_list(-1) == mine
    assert {item.node for item in known.former} == {item.node for item in others}


def test_former_contacts_keep_the_recent_half_and_the_longest_earlier_contacts():
    # The oldest departure was a long-standing contact. The next is the shortest.
    old = [contacts.FormerContact(f"f{n}", None, later(-1000), later(-999 if n == 1 else -5))
           for n in range(1024)]
    known = contacts.Contacts(None, former=old)
    known.offer(contact("a"))
    known.offer(contact("b", answered=-500))
    for second in (0, 300, 600):
        known.failed("a", later(second))
    assert len(known.former) == 1024
    assert [item.node for item in known.former[:2]] == ["f0", "f2"]
    assert known.former[-1].node == "a"


def test_repeated_departures_protect_the_last_half_even_with_short_tenures(monkeypatch):
    monkeypatch.setattr(rules, "FORMER_CONTACTS", 4)
    known = contacts.Contacts(None)
    for i, duration in enumerate((50, 40, 40, 1, 0, 0)):
        known._remember(contact(str(i), since=-duration))
    assert [item.node for item in known.former] == ["0", "2", "4", "5"]


def test_a_regionless_node_takes_a_place_in_the_own_list():
    known = contacts.Contacts(region(4), [contact("a", where=region(4))])
    assert known.offer(contact("nowhere")) == (True, ()) and not known.former
    # Its new record names no region any more; it moves to the own list too.
    assert known.offer(contact("a")) == (True, ()) and not known.former


def test_an_introduction_adds_a_source_and_keeps_the_addresses():
    known = joining.Candidates()
    known.introduced("a", "one", [locator()])
    known.introduced("a", "two")
    assert known.sources("a") == {"one", "two"} and known.get("a").at == (locator(),)
    known.introduced("a", "two", [locator("https://203.0.113.9")])
    assert known.get("a").at == (locator("https://203.0.113.9"),)


def test_a_new_card_takes_the_last_place_of_the_largest_source():
    known = joining.Candidates()
    for source, count in (("small", 255), ("a", 256), ("b", 256), ("c", 256), ("small", 1)):
        known.named({source}, [{"id": f"{source}{number}{count}", "at": [], "region": None} for number in range(count)])
    known.remove("a0256")
    known.named({"d"}, [{"id": "d", "at": [], "region": None}])
    assert len(known) == 1024 and known.introduced("friend", "card")
    assert known.places_of("a") == 255 and len(known) == 1024
    assert [known.places_of(source) for source in ("small", "b", "c")].count(255) == 1


def test_the_group_of_a_node_that_was_only_named():
    mine = {"https", "mailbox", "frame-stream"}
    name = [locator("https://node.example:8443/path")]
    assert addresses.group_of_named([locator("x", "urn:example:other"), locator()], mine) == "198.51.0.0/16"
    assert addresses.group_of_named(name, mine) == "https"
    assert addresses.group_of_named(name, mine, {"node.example": "203.0.113.9"}) == "203.0.0.0/16"
    assert addresses.group_of_named([locator(who("box"), "mailbox"), locator()], mine) == "mailbox"
    assert addresses.group_of_named([locator("https://[2001:db8::1]")], mine) == "2001:db0::/28"
    assert addresses.group_of_named(name, {"mailbox"}) is None


def test_where_a_locator_leads():
    assert addresses.host_port("https", "https://node.example:8443/path") == addresses.HostPort("node.example", 8443,
                                                                                               "/path")
    assert addresses.host_port("https", "https://[2001:db8::1]") == addresses.HostPort("2001:db8::1", 443, "")
    assert addresses.host_port("mailbox", who("box")) is None
    with pytest.raises(ValueError):
        addresses.host_port("https", "https://user@node.example")


def test_the_clock_at_the_stored_instant_is_right():
    assert upkeep.ClockWatch(NOW, NOW, 0).look(NOW, 0).sign
    assert not upkeep.ClockWatch(later(1), NOW, 0).look(NOW, 0).sign


def test_24_hours_with_contacts_end_with_a_gap_of_more_than_30_minutes():
    for gap, complete in ((1799, True), (1800, False)):
        coverage, second = upkeep.Coverage(region(4)), 0
        while second < 86_400:
            coverage.contact(later(second))
            second += gap if second == 1800 else 900
        coverage.contact(later(86_400))
        assert coverage.covers(region(4), later(86_400)) is complete
