"""Young networks and what else the next edition of mesh.md changes (MSH-025, MSH-031, MSH-035, MSH-036, MSH-065).

The first half looks at each rule alone. The second half lets whole networks grow from one
node in virtual time, stops this node, and compares what is found with and without the rules.
"""
import heapq
import random
from collections import Counter

import pytest

from test_mesh_carrying import HEADS
from test_mesh_support import NOW, later, listing, node, question, refused, who
from wwaa.standard.encoding import canonical
from wwaa.standard.mesh import books, contacts, joining, lookup, names, publishing, rules, upkeep
from wwaa.standard.mesh.names import WHOLE_SPACE, Region
from wwaa.standard.mesh.upkeep import CANDIDATE, CHECK, COPY, EXPLORE, PUBLISH

KEY = Region.of(names.key_of("id", who("wanted")))
SEEDS = range(6)


def contact(name, sources=(), *, since=0, answered=0, region=WHOLE_SPACE):
    return contacts.Contact(name, f"group {name}", region, later(since), later(-answered), frozenset(sources), True)


def named(name, bits=0, *, away=False):
    region = KEY.first(bits)
    return lookup.Named(name, region.neighbour(bits - 1) if away else region, f"group {name}")


def near(*nodes):
    return [{"id": name, "at": [], "region": None} for name in nodes]


# A node that offers its own record becomes a candidate, MSH-025 and MSH-028

def test_a_node_that_offers_its_record_becomes_a_candidate_without_a_source():
    known = joining.Candidates()
    assert known.offered(node("a", region="/0"), "g1") and known.offered(node("a"), "g1")
    there = known.get(who("a"))
    assert (len(known), there.sources, there.region) == (1, frozenset(), WHOLE_SPACE)
    assert there.at == ({"binding": "https", "address": "https://198.51.100.7"},)
    assert known.choose(lambda item: True) == there


def test_a_node_without_an_address_or_with_a_withdrawal_is_no_candidate():
    known = joining.Candidates()
    for record in (node("a", withdrawn=True), {**node("b"), "at": []}):
        assert not known.offered(record, "g1")
    assert not len(known)


def test_all_nodes_that_offer_themselves_have_256_places_together():
    known, record = joining.Candidates(), node("a")
    known.introduced("friend", "card")
    known.named({"card"}, near(*(f"n{number}" for number in range(300))))
    for number in range(2000):
        known.offered({**record, "issuer": f"s{number}"}, f"g{number % 50}")
        assert known.places_of(rules.NO_SOURCE) <= 256
    assert known.places_of(rules.NO_SOURCE) == 100 and known.places_of("card") == 256


def test_they_never_take_a_place_from_nodes_that_were_introduced():
    known, record = joining.Candidates(), node("a")
    for source in "abcd":
        known.named({source}, near(*(f"{source}{number}" for number in range(256))))
    assert len(known) == rules.CANDIDATES and not known.offered(record, "g1")
    assert known.introduced("friend", "a new card") and len(known) == rules.CANDIDATES


def test_one_address_group_has_only_two_places():
    known, record = joining.Candidates(), node("a")
    for number in range(1000):
        known.offered({**record, "issuer": f"loud {number}"}, "loud")
    assert all(known.offered({**record, "issuer": f"quiet {number}"}, f"g{number}") for number in range(100))
    assert not known.offered({**record, "issuer": "loud again"}, "loud") and len(known) == 102
    groups = Counter(known.get(name).group for name in known._nodes)
    assert groups["loud"] == 2 and "loud 0" in known and "loud 2" not in known


def test_two_address_groups_keep_their_own_two_places():
    known, record = joining.Candidates(), node("a")
    for group, count in (("a", 100), ("b", 99), ("c", 57)):
        for number in range(count):
            known.offered({**record, "issuer": f"{group} {number}"}, group)
        assert {known.get(f"{group} {number}").group for number in range(2)} == {group}
    assert known.places_of(rules.NO_SOURCE) == 6
    assert not known.offered({**record, "issuer": "b more"}, "b")
    assert not known.offered({**record, "issuer": "c more"}, "c")


def test_strangers_do_not_count_as_a_source_for_joined():
    def reasons(*there):
        return contacts.node_state(True, there, True, 3, NOW).reasons
    card, strangers = contact("friend", ["card 1"]), [contact(f"s{number}") for number in range(9)]
    assert reasons(card, *strangers) == ("SINGLE_SOURCE",) == reasons(*strangers)
    assert reasons(card, contact("other", ["card 2"]), *strangers) == ()


def test_what_a_stranger_names_has_no_source_until_somebody_introduced_names_it():
    known = joining.Candidates()
    assert known.named(frozenset(), near("a", "b")) == ["a", "b"] and known.places_of(rules.NO_SOURCE) == 2
    known.named({"card 1"}, near("a"))
    known.named({"card 2"}, near("a"))
    assert (known.sources("a"), known.sources("b")) == ({"card 1"}, frozenset())
    known.introduced("b", "card 2")
    assert known.sources("b") == {"card 2"}
    with pytest.raises(ValueError):
        known.introduced("c", rules.NO_SOURCE)


def test_strangers_take_turns_with_the_other_sources():
    known, record = joining.Candidates(), node("a")
    for number in range(50):
        known.offered({**record, "issuer": f"s{number}"}, f"g{number}")
    known.named({"card"}, near("n1", "n2", "n3"))
    tried = []
    for _ in range(6):
        tried.append(known.choose(lambda item: True).node)
        known.remove(tried[-1])
    assert {"n1", "n2", "n3"} < set(tried)


def test_a_lookup_does_not_begin_with_strangers():
    strangers = [contact(f"s{number}", since=-number) for number in range(1, 20)]
    known = [*strangers, contact("a", ["card 1"]), contact("b", ["card 2"])]
    starts = [item.node for item in lookup.choose_starts(known, KEY, 0)]
    assert len(starts) == 8 and set(starts[:3]) == {"s19", "a", "b"}


# A new node hurries, MSH-036

def turns(timer, count, *, live=1, copies=0, work=(PUBLISH, COPY, CHECK, EXPLORE), at=NOW):
    """The next actions, and the waits after them."""
    made = []
    for _ in range(count):
        made.append((timer.next(work, live, at, copies), timer.wait(0, live, copies)))
    return made


def test_a_new_node_tries_and_publishes_in_its_first_12_actions():
    made = turns(upkeep.Timer(NOW), 17)
    # On first contact the node publishes even on the candidate turn.
    assert made[:2] == [(PUBLISH, (1, 3))] * 2
    assert made[2:12] == [(CANDIDATE, (1, 3)), (PUBLISH, (1, 3))] * 5
    # EXPLORE was last. PUBLISH still has its ordinary turn after startup.
    assert made[12:] == [(CANDIDATE, (5, 15)), (PUBLISH, (5, 15)), (CANDIDATE, (5, 15)), (COPY, (5, 15)),
                         (CANDIDATE, (5, 15))]


def test_a_node_with_enough_contacts_is_new_until_each_key_has_4_copies():
    made = turns(upkeep.Timer(NOW), 14, live=4, copies=3)
    assert made == [(PUBLISH, (1, 3))] * 12 + [(PUBLISH, (30, 90)), (COPY, (30, 90))]
    timer = upkeep.Timer(NOW)
    assert turns(timer, 3, live=4, copies=3) == [(PUBLISH, (1, 3))] * 3
    assert turns(timer, 2, live=4, copies=4) == [(PUBLISH, (30, 90)), (COPY, (30, 90))]
    # It is new again when copies are lost, but only until its twelfth action.
    assert [wait for _, wait in turns(timer, 9, live=4, copies=0)] == [(1, 3)] * 7 + [(30, 90)] * 2


def test_startup_publications_preserve_the_turn_of_a_waiting_repair():
    timer = upkeep.Timer(NOW, last=COPY)
    assert turns(timer, 2, live=4, copies=3) == [(PUBLISH, (1, 3))] * 2
    assert turns(timer, 2, live=4, copies=4) == [(CHECK, (30, 90)), (EXPLORE, (30, 90))]


def test_the_wait_is_short_only_while_the_node_is_still_new_after_the_action():
    timer = upkeep.Timer(NOW)
    timer.next([PUBLISH], 3, NOW, 3)
    assert timer.wait(0, 3, 9) == (1, 3) == timer.wait(0, 4, 3) and timer.wait(0, 4, 4) == (30, 90)
    assert timer.wait(2 * rules.ACTION_BYTES_FEW_CONTACTS, 3, 3) == (2, 6)
    assert timer.wait(10_000, 3, 3, capacity_bits=10_000) == (400, 400)


def test_a_node_without_a_record_of_its_own_takes_the_tasks_in_turn():
    made = turns(upkeep.Timer(NOW), 14, copies=None, work=(COPY, EXPLORE))
    assert [task for task, _ in made[1::2]] == [PUBLISH] * 6 + [COPY]
    assert [wait for _, wait in made] == [(1, 3)] * 12 + [(5, 15)] * 2
    assert turns(upkeep.Timer(NOW), 1, live=4, copies=None) == [(PUBLISH, (30, 90))]


def test_before_its_first_contact_a_node_only_tries_candidates_and_counts_nothing():
    timer = upkeep.Timer(NOW)
    for _ in range(100):
        assert timer.next([PUBLISH], 0, NOW, 0, met=False) == CANDIDATE and timer.wait(0, 0, 0) == (5, 15)
    assert timer.hurried == () and not timer.new
    assert timer.wait(0, 1, 0) == (0, 0)        # The last action made the first contact.
    # Once it has met somebody, being alone again counts like everything else.
    timer.next([PUBLISH], 1, NOW, 0)
    waits = [timer.wait(0, 1, 0)]
    for _ in range(12):
        timer.next([PUBLISH], 0, NOW, 0, met=False)
        waits.append(timer.wait(0, 0, 0))
    assert waits == [(1, 3)] + [(5, 15)] * 12 and len(timer.hurried) == 1
    again = upkeep.Timer(later(60), timer.hurried)
    again.next([PUBLISH], 0, later(60), 0, met=False)
    assert not again.new


def test_five_contacts_and_a_key_with_three_copies_still_make_a_node_hurry():
    timer = upkeep.Timer(NOW)
    timer.next([PUBLISH, COPY], 5, NOW, 3)
    assert timer.new and timer.wait(0, 5, 3) == (1, 3)
    assert timer.wait(0, 5, 4) == (30, 90)      # With the fourth copy it is no longer new.


def test_a_program_that_starts_again_within_an_hour_goes_on_counting():
    timer = upkeep.Timer(NOW)
    turns(timer, 5)
    assert timer.hurried == (NOW,) * 5
    again = upkeep.Timer(later(3599), timer.hurried)
    assert [wait for _, wait in turns(again, 8, at=later(3599))] == [(1, 3)] * 7 + [(5, 15)]
    assert upkeep.Timer(later(3600), timer.hurried).hurried == ()
    # A clock that was set back does not begin the hour again, and one that was years ahead does not last for years.
    assert len(upkeep.Timer(later(-60), timer.hurried).hurried) == 5
    assert not upkeep.Timer(later(days=-400), timer.hurried).hurried


@pytest.mark.parametrize("seed", SEEDS)
def test_nobody_hurries_more_than_12_times_in_an_hour(seed):
    draw, at, timer, hurried, waits = random.Random(seed), 0.0, upkeep.Timer(NOW), [], []
    for _ in range(3000):
        if draw.random() < 0.2:
            at += draw.choice((0, 1, 15, 1000, 3000))
            timer = upkeep.Timer(later(at), timer.hurried)
        live, copies = draw.randrange(6), draw.choice((None, 0, 3, 4, 9))
        timer.next([PUBLISH, COPY], live, later(at), copies)
        if timer.new:
            hurried.append(at)
        wait = timer.wait(0, draw.randrange(6), copies)
        waits.append(wait == (1, 3))
        assert timer.new or not waits[-1]
        assert len(timer.hurried) <= 12
        at += draw.uniform(*wait)
    assert all(later_ - first >= 3600 for first, later_ in zip(hurried, hurried[12:])) and len(hurried) > 24


# Which key is next, and who should have a copy, MSH-035 and MSH-036

def own(*records):
    mine = publishing.OwnRecords()
    for record in records:
        mine.publish(record)
    return mine


def test_a_new_node_publishes_the_key_with_the_fewest_copies():
    mine = own(node("me"), listing("me"))
    assert len(mine) == 3 and mine.fewest_copies == 0 and own().fewest_copies is None and own().next(True) is None
    first, second, third = (mine.next(True) for _ in range(3))
    assert len({first, second, third}) == 3                         # Equal ones take turns.
    for key, count in ((first, 2), (second, 1), (third, 3)):
        mine.shown(key, {f"n{number}" for number in range(count)})
    assert mine.next(True) == second == mine.next(True) and mine.fewest_copies == 1
    mine.kept(second, "n0")
    mine.kept(second, "n5")
    mine.kept(second, "n6")
    assert (mine.copies(second), mine.next(True), mine.fewest_copies) == (3, first, 2)
    mine.shown(third, ["n9"])                                       # Who kept it before does not show it any more.
    assert mine.copies(third) == 1 and mine.next(True) == third


def test_later_what_changed_comes_first_and_then_every_key_in_turn():
    mine = own(node("me"), listing("me"))
    keys = [mine.next() for _ in range(3)]
    assert all(mine.changed(key) for key in keys)
    for key in keys:
        mine.shown(key, ())
        mine.done(key)
    assert [mine.next() for _ in range(6)] == keys * 2 and not mine.changed(keys[0])
    mine.publish(listing("me", revision=5))
    changed = {mine.next(), mine.next()}
    assert {key.slot[0] for key in changed} == {"wwap.listing"} and all(map(mine.changed, changed))
    assert mine.forget(keys[0].slot) and keys[0] not in mine._keys


def test_a_new_revision_goes_once_to_a_key_that_only_an_old_one_had():
    mine = own(listing("me", topics=["/ops/cryo"]))
    for topic in ("/ops/heat", "/ops/water"):                       # The second change comes before the first went out.
        mine.publish(listing("me", topics=[topic]))
    assert {key.value for key in mine._keys} == {who("me"), "/ops/cryo", "/ops/heat", "/ops/water"}
    old = [key for key in mine._keys if key.value in ("/ops/cryo", "/ops/heat")]
    for key in mine._keys:
        if key not in old:
            mine.shown(key, range(4))
    assert mine.fewest_copies == 4 and mine.next(True) not in old   # An old key does not keep a node new.
    for key in old:
        mine.done(key)
    assert len(mine) == 2
    mine.publish(listing("me"), before=listing("me", topics=["/ops/before"]))
    assert "/ops/before" in {key.value for key in mine._keys} and mine.next().region.bits == 512


def test_after_reading_back_each_of_the_8_nearest_that_showed_nothing_gets_the_record():
    nearest = [(named(f"fit {number}", 4), 7) for number in range(6)]
    wide = [(named(name, bits), 7) for name, bits in (("all", 0), ("half", 1), ("other half", 1), ("also all", 0))]
    aside = [(named("aside", 4, away=True), None), (lookup.Named("nowhere", None, "g"), None)]
    answers = [*aside, *wide, *nearest]
    assert publishing.offer_again(answers, 7, KEY, 4) == []

    def without(*silent):
        there = [(who_, None if who_.node in silent else shown) for who_, shown in answers]
        return [item.node for item in publishing.offer_again(there, 7, KEY, 4)]

    # Eight others show it, and still the nearest ones have to have it.
    assert without("fit 3") == ["fit 3"]
    assert without("fit 0", "fit 5", "half", "other half") == ["fit 0", "fit 5", "half", "other half"]
    assert without("all", "also all") == []                         # These two are not among the 8 nearest.
    older = [(named("fit", 4), 6)]
    assert [item.node for item in publishing.offer_again(older, 7, KEY, 4)] == ["fit"]


def test_a_lookup_tells_who_answered_and_which_revision_it_showed():
    search = lookup.Lookup(KEY, 0, [named("a"), named("b"), named("c")])
    search.answered(search.take().node, revision=5)
    search.silent(search.take().node)
    search.answered(search.take().node)
    assert [(item.node, shown) for item, shown in search.answers] == [("a", 5), ("c", None)]
    assert [item.node for item in publishing.offer_again(search.answers, 5, KEY, 0)] == ["c"]


def test_an_offer_carries_the_other_own_records_that_the_node_may_list():
    first, others = node("me"), [listing("me", number) for number in range(20)]
    assert publishing.offer_with(first, [first, *others], WHOLE_SPACE) == [first, *others[:15]]
    assert publishing.offer_with(first, others, None) == [first]
    topic = Region.of(names.key_of(*names.keys_of(others[0])[-1]))
    assert publishing.offer_with(first, others[:2], topic.first(9)) == [first, *others[:2]]
    aside = topic.first(9).neighbour(8)
    assert publishing.offer_with(first, others[:2], aside) == [first]
    large = [listing("me", number, extensions={"urn:example:large/1": "a" * 200_000}) for number in range(6)]
    along = publishing.offer_with(first, [*large, *others[:1]], WHOLE_SPACE)
    assert along == [first, *large[:5], others[0]]                  # What is too large does not keep out a small one.
    assert sum(len(canonical(record)) for record in along) <= 1_048_576


def test_what_is_kept_along_counts_under_each_key_that_the_node_may_list():
    mine, record = own(node("me"), listing("me", topics=["/ops/cryo", "/ops/heat"])), listing("me")
    slot = publishing.slot_of(record)
    keys = {key.value: key for key in mine._keys if key.slot == slot}
    mine.kept_too(slot, lookup.Named("everywhere", WHOLE_SPACE, "g"))
    mine.kept_too(slot, lookup.Named("near", keys["/ops/cryo"].region.first(9), "g"))
    mine.kept_too(slot, lookup.Named("unknown", None, "g"))
    assert {value: mine.copies(key) for value, key in keys.items()} == {who("me"): 1, "/ops/cryo": 2, "/ops/heat": 1}
    assert mine.fewest_copies == 0 and mine.next(True).slot != slot
    assert all(mine.changed(key) for key in keys.values())          # Each key still gets its own turn.


def test_busy_is_an_answer_and_no_failed_attempt():
    assert joining.busy_wait(3, 0.5, 7) == 7
    assert [joining.busy_wait(times, 1) for times in (1, 2, 3, 99)] == [30, 60, 120, 3600]
    hosts = joining.HostAttempts()
    hosts.end(hosts.begin("198.51.100.7", NOW, place="https://a.example", node="a"))
    refused("BUSY", hosts.begin, "198.51.100.7", later(7), place="https://a.example", node="a")
    hosts.not_failed("198.51.100.7", "https://a.example", "a")
    hosts.begin("198.51.100.7", later(7), place="https://a.example", node="a")


# The clock of a node that was off for long, MSH-031

def test_a_node_that_was_off_for_more_than_a_day_waits_for_most_of_its_contacts():
    at = later(days=1)
    assert upkeep.ClockWatch(NOW, at, 0).look(at, 0) == upkeep.ClockState(False, True, True)
    at = later(days=1, seconds=1)
    waits = upkeep.ClockState(tell=True, sign=False, delete=False)
    watch = upkeep.ClockWatch(NOW, at, 0)
    assert watch.look(at, 0) == waits
    assert watch.look(at, 0, [at, later(days=2)]) == waits          # One of two is not most of them.
    assert watch.look(at, 0, [at, at, later(days=2)]) == upkeep.ClockState(False, True, True)
    assert watch.look(at, 0) == upkeep.ClockState(False, True, True)
    assert upkeep.ClockWatch(None, at, 0).look(at, 0).sign


def test_several_small_corrections_can_go_too_far_behind_the_stored_instant():
    watch = upkeep.ClockWatch(NOW, NOW, 0)
    waiting = upkeep.ClockState(tell=False, sign=False, delete=True)
    assert watch.look(later(-150), 1) == waiting
    assert watch.look(later(-300), 2) == waiting
    doubtful = upkeep.ClockState(tell=True, sign=False, delete=False)
    assert watch.look(later(-301), 3) == doubtful
    assert watch.stored == NOW
    assert watch.look(NOW, 304, [NOW]) == doubtful
    refused("BUSY", watch.answer_at, True)
    assert watch.answer_at(False) == NOW
    assert watch.look(later(1), 305, [later(1)]) == upkeep.ClockState(False, True, True)


def test_the_first_wall_reading_counts_after_a_restart():
    watch = upkeep.ClockWatch(NOW, NOW, 0)
    watch.starts_again(later(60), 0)
    assert watch.look(later(59), 1) == upkeep.ClockState(False, False, True)
    assert watch.stored == later(60)
    assert watch.look(later(60), 2).sign


def test_the_operator_can_confirm_the_time_without_any_contact():
    watch = upkeep.ClockWatch(NOW, later(days=9), 0)
    assert not watch.look(later(days=9), 0).delete
    watch.confirm()
    watch.starts_again(later(days=9), 0)
    assert watch.look(later(days=9), 0) == upkeep.ClockState(False, True, True)


def test_a_clock_that_is_ten_years_ahead_deletes_nothing_whatever_one_contact_says():
    wrong = later(days=3650)
    watch = upkeep.ClockWatch(NOW, wrong, 0)
    for times in ([], [NOW], [NOW, NOW, wrong]):
        state = watch.look(wrong, 0, times)
        assert state.tell and not state.sign and not state.delete


def test_two_nodes_that_were_both_off_help_each_other_with_unsigned_answers():
    at = later(days=3)
    one, other = (upkeep.ClockWatch(NOW, at, 0) for _ in range(2))
    state = one.look(at, 0)
    state.check_question(question(sign=False))
    refused("BUSY", state.check_question, question(sign=True))
    # The answer states the clock in `as_of`, and that is all the other one needs.
    state = other.look(at, 0, [at])
    state.check_question(question(sign=True))
    assert one.look(at, 0, [at]).sign


# Two heads that contradict each other, MSH-065

def test_two_heads_that_contradict_each_other_come_first_and_stay():
    heads = books.Heads()
    for number, name in enumerate(("true-17", "true-40", "other-40")):
        assert heads.report(HEADS[name], f"g{number}") == "kept"
    assert heads.proof == (HEADS["true-40"], HEADS["other-40"])
    assert heads.listed == (HEADS["true-40"], HEADS["other-40"], HEADS["true-17"])
    refused("BOOK_CONFLICT", heads.report, HEADS["true-60"], "g9")
    again = books.Heads(heads.heads, heads.tiles, heads.proof)
    assert again.listed == heads.listed


# Whole networks in virtual time

class Node:
    """A node that knows nobody but the first one. Its decisions are those of the package."""

    def __init__(self, net, name):
        self.net, self.name, self.group = net, who(name), f"group {name}"
        self.contacts, self.waiting = contacts.Contacts(WHOLE_SPACE), joining.Candidates()
        listings = [listing(name, number, topics=["/ops/cryo", "/ops/heat", "/ops/water"][:net.topics])
                    for number in range(net.listings)]
        self.records = {publishing.slot_of(record): record for record in (node(name), *listings)}
        self.mine, self.held = own(*self.records.values()), {}
        self.timer, self.asked = upkeep.Timer(net.at), 0

    def named(self, item):
        return lookup.Named(item.node, item.region, item.group)

    def meet(self, name, sources):
        """Connect to a node, and prove it with the first question."""
        self.asked += 1
        there = self.net.nodes.get(name)
        if there is None:
            self.waiting.failed(name)
            return
        self.waiting.remove(name)
        self.contacts.offer(contacts.Contact(name, there.group, WHOLE_SPACE, self.net.at, self.net.at, sources, True))
        self.learn(name, there.answer(None)[0])

    def learn(self, name, near_):
        mine = self.contacts.get(name)
        self.waiting.named(mine.sources if mine else (), [
            item for item in near_ if item["id"] != self.name and self.contacts.get(item["id"]) is None])

    def answer(self, key):
        """Whom this node names, and which revisions it shows under a key."""
        everybody = [item.node for item in self.contacts]
        drawn = self.net.draw.sample(everybody, len(everybody))
        target = None if key is None else Region.of(names.key_of(*key))
        chosen = lookup.near(self.contacts, target, 0, drawn, self.net.at)
        return [{"id": item.node, "at": [], "region": "/0"} for item in chosen], self.held.get(key, {})

    def look_up(self, key, region, slot):
        known = {item.node: item for item in self.contacts}
        search = lookup.Lookup(region, 0, lookup.choose_starts(self.contacts, region, 0), me=self.name)
        while (asked := search.take()) is not None:
            self.asked += 1
            there = self.net.nodes.get(asked.node)
            if there is None:
                self.contacts.failed(asked.node, self.net.at)
                search.silent(asked.node)
                continue
            near_, shown = there.answer(key)
            if asked.node in known:
                self.contacts.answered(asked.node, self.net.at)
            self.learn(asked.node, near_)
            search.answered(asked.node, [lookup.Named(item["id"], WHOLE_SPACE, self.net.group(item["id"]))
                                         for item in near_], revision=shown.get(slot))
        return search

    def take(self, records, sender):
        """Records come with `put`. Every node lists everything, because all regions are /0."""
        for record in records:
            for key in names.keys_of(record):
                self.held.setdefault(key, {})[publishing.slot_of(record)] = int(record["revision"])
            if record["type"] == "wwap.node" and self.contacts.get(sender.name) is None and self.net.strangers:
                self.waiting.offered(record, sender.group)

    def publish(self):
        key = self.mine.next(self.timer.new)
        record, place = self.records[key.slot], (key.kind, key.value)
        search = self.look_up(place, key.region, key.slot)
        revision = int(record["revision"])
        self.mine.shown(key, [item.node for item, shown in search.answers if shown == revision])
        if self.timer.new or self.mine.changed(key):
            work = publishing.Publication([item for item, _ in search.answers], key.region, 0,
                                          [item for item, shown in search.answers if shown == revision])
            targets = iter(work.take, None)
        else:
            work, targets = None, publishing.offer_again(search.answers, revision, key.region, 0)
        for item in targets:
            self.asked += 1
            others = self.records.values() if self.net.along else ()
            offered = publishing.offer_with(record, others, item.region)
            self.net.nodes[item.node].take(offered, self)
            self.mine.kept(key, item.node)
            if self.net.along:
                for other in offered:
                    self.mine.kept_too(publishing.slot_of(other), item)
            if work is not None:
                work.kept(item)
        self.mine.done(key)

    def act(self):
        live = len(self.contacts.live(self.net.at))
        copies = self.mine.fewest_copies
        self.asked, met = 0, not self.net.lone or len(self.contacts) > 0
        if not met and not len(self.waiting):
            return self.net.draw.uniform(*rules.NEW_NODE_WAIT)
        copies = copies if self.net.hurry else 9
        task = self.timer.next([PUBLISH, COPY, EXPLORE], live, self.net.at, copies, met=met)
        there = [item.node for item in self.contacts]
        if task == PUBLISH:
            self.publish()
        elif task == COPY and there:
            source = self.net.nodes.get(self.net.draw.choice(there))
            for key, slots in (source.held.items() if source else ()):
                self.held.setdefault(key, {}).update(slots)
        elif task in (CANDIDATE, EXPLORE):
            if task == EXPLORE and there:
                self.meet(self.net.draw.choice(there), frozenset())
            choice = self.waiting.choose(lambda item: self.contacts.get(item.node) is None)
            if choice is not None:
                self.meet(choice.node, choice.sources)
            elif self.timer.new:
                self.publish()
        wait = self.timer.wait(0, len(self.contacts.live(self.net.at)), self.mine.fewest_copies)
        self.net.questions += self.asked
        return self.net.draw.uniform(*wait) + self.asked * self.net.delay


class Net:
    """All nodes, one after another by the time of their next action."""

    def __init__(self, seed, *, strangers=True, hurry=True, lone=True, along=True, listings=1, topics=1,
                 delay=0.0):
        """The first four switch off one rule each. `delay` is the time for each question."""
        self.draw, self.at, self.nodes = random.Random(seed), NOW, {}
        self.strangers, self.hurry, self.lone, self.along = strangers, hurry, lone, along
        self.listings, self.topics, self.delay = listings, topics, delay
        self._due, self._count, self.questions = [], 0, 0

    def group(self, name):
        return self.nodes[name].group if name in self.nodes else f"group of {name}"

    def start(self, name, card=None):
        one = Node(self, name)
        if not self.hurry:
            one.timer = upkeep.Timer(self.at, [self.at] * rules.NEW_NODE_ACTIONS)
        self.nodes[one.name] = one
        if card is not None:
            one.waiting.introduced(card, "card")
            one.meet(card, frozenset({"card"}))
        self._later(one, 0)

    def _later(self, one, wait):
        self._count += 1
        heapq.heappush(self._due, ((self.at - NOW).total_seconds() + wait, self._count, one))

    def run(self, until):
        while self._due and self._due[0][0] <= until:
            second, _, one = heapq.heappop(self._due)
            self.at = later(second)
            if one.name in self.nodes:
                self._later(one, one.act())
        self.at = later(until)

    def found(self):
        """The share of listings that others show to a node, among those that still run. Own copies do not count."""
        results = []
        for one in self.nodes.values():
            for other in self.nodes.values():
                if one is not other:
                    place, slot = ("id", other.name), list(other.records)[1]
                    results.append(one.look_up(place, Region.of(names.key_of(*place)), slot).found is not None)
        return sum(results) / len(results)


def grown(count, seed, *, age=0, apart=2, stops_after=60, **options):
    """A network that grew from its first node, which stops then. Every newcomer has one card, with this node on it."""
    net = Net(seed, **options)
    net.start("first")
    for number in range(1, count):
        net.run(age + number * apart)
        net.start(f"n{number}", who("first"))
    net.run(age + (count - 1) * apart + stops_after)
    del net.nodes[who("first")]
    return net


# 9 keys for each node, time for each question, and a first node that was alone for an hour.
HARD = {"age": 3600, "listings": 2, "topics": 3, "delay": 0.3}


@pytest.mark.parametrize("stops_after", [15, 60])
@pytest.mark.parametrize("conditions", [{}, HARD], ids=["easy", "hard"])
def test_6_nodes_survive_the_loss_of_their_first_one(conditions, stops_after):
    assert [grown(6, seed, stops_after=stops_after, **conditions).found() for seed in SEEDS] == [1] * 6


@pytest.mark.parametrize("off", ["strangers", "hurry"])
def test_without_one_of_the_two_rules_records_are_lost(off):
    found = [grown(6, seed, stops_after=15, **{off: False}).found() for seed in SEEDS]
    assert min(found) == 0 and sum(found) / len(found) < 0.5


def test_actions_while_alone_do_not_use_up_the_new_node_actions():
    assert min(grown(6, seed, stops_after=15, **HARD, lone=False).found() for seed in SEEDS) >= 0.5


def test_offering_all_records_at_once_saves_questions():
    together, alone = (grown(6, 1, **HARD, along=along).questions for along in (True, False))
    assert together * 2 < alone


@pytest.mark.slow
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("conditions", [{}, HARD], ids=["easy", "hard"])
def test_22_nodes_survive_the_loss_of_their_first_one(conditions, seed):
    net = grown(22, seed, **conditions)
    assert net.found() == 1 and min(len(one.contacts) for one in net.nodes.values()) >= rules.FEW_CONTACTS
