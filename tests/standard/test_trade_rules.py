"""WWAP Trade: a test for each rule that no published vector covers."""
from datetime import timedelta
from functools import cache

import pytest

from core_support import attach as mark
from core_support import delegation, key, limit, person, use_marks
from trade_support import (FORMS, UNIT, an_order, confirmed, example, money, new_hold, part, refused, stored, time,
                           view, when, who)
from wwaa.standard import identity, records, slh_dsa, suites, trade
from wwaa.standard.encoding import canonical, digest, raw_digest
from wwaa.standard.errors import Contradiction

FAST = "slh-dsa-shake-128f"
DAY = 86_400


def states(hold):
    return {entry["slice_id"]: entry["state"] for entry in hold.slices}


# Numbers

def test_a_split_gives_away_every_unit_and_takes_only_whole_numbers():
    for amount in range(40):
        for weights in ([1, 1, 1], [5, 0, 2], [10**37, 1, 3]):
            shares = trade.split(amount, weights)
            assert sum(shares) == amount and all(share == 0 for share, weight in zip(shares, weights) if not weight)
    for amount, weights in ((-1, [1]), (1, [-1, 2]), (1.0, [1]), (True, [1])):
        with pytest.raises(ValueError):
            trade.split(amount, weights)


# Published work

def module(**members):
    first = {"issuer": who("author"), "edition": "1", "previous": None, "sources": []}
    return example("wwap.module", **{**first, **members})


def test_an_edition_follows_the_one_before_it():
    first = module()
    second = module(edition="2", previous=digest(first))
    trade.check_next_edition(first, second)
    for change in ({"issuer": who("other")}, {"module_id": "another"}, {"edition": "3"}, {"previous": who("x")}):
        refused("BINDING_MISMATCH", trade.check_next_edition, first, {**second, **change})


def test_the_first_edition_and_only_the_first_has_nothing_before_it():
    for change in ({"previous": who("x")}, {"edition": "2"}):
        refused("BINDING_MISMATCH", trade.check_record, module(**change), "wwap.module")
    refused("MALFORMED", trade.check_record, module(edition="0"), "wwap.module")


def notice(kind, subject, issuer="author", **members):
    return {"kind": kind, "subject": subject, "issuer": who(issuer), "replacement": None, "applies_from": None,
            **members}


def test_a_part_of_a_module_leads_back_to_the_module():
    source = module()
    text = source["parts"][0]["content"]["digest"]
    back = {"n": notice("corrected", text), "gone": notice("withdrawn", "answer"), "x": notice("disputed", "else")}
    assert trade.notices_about("answer", trade.Work(who("author"), (digest(source), text)), back) == ["gone", "n"]
    assert trade.notices_about("answer", trade.Work(who("author"), ()), back) == ["gone"]
    again = {**back, "back": notice("reinstated", "gone"), "other": notice("reinstated", "z")}
    assert trade.notices_about("answer", trade.Work(who("author"), ()), again) == ["back", "gone"]
    works = {digest(source): trade.work_of(source), "user": trade.Work(who("user"), (text,)),
             "reader": trade.Work(who("reader"), ("user",))}
    assert trade.needs_review(works, {"n": notice("corrected", digest(source))}) == {"user", "reader"}
    answer = {"type": "wwap.answer", "issuer": who("desk"), "content": source["parts"][0]["content"],
              "sources": [{"digest": "s"}]}
    assert trade.work_of(answer) == trade.Work(answer["issuer"], ("s",), (text,))
    itself = {"loop": trade.Work(who("author"), (text,), (text,))}
    assert trade.needs_review(itself, {"n": notice("corrected", "loop")}) == {"loop"}, "a work that names its own text"


def test_a_corrected_work_is_itself_in_doubt_when_its_own_source_was_corrected():
    works = {"a": trade.Work(who("author")), "b": trade.Work(who("author"), ("a",)),
             "c": trade.Work(who("user"), ("b",))}
    both = {"n1": notice("corrected", "b"), "n2": notice("corrected", "a")}
    assert trade.needs_review(works, both) == {"b", "c"}


def test_a_withdrawal_ends_new_use_until_its_issuer_takes_it_back():
    works = {"work": trade.Work(who("author"))}
    gone = {"n": notice("withdrawn", "work")}
    assert trade.withdrawn(works, gone) == {"work"}
    assert trade.withdrawn(works, {**gone, "c": notice("corrected", "work")}) == {"work"}
    assert trade.withdrawn(works, {**gone, "back": notice("reinstated", "n")}) == set()
    assert trade.withdrawn(works, {**gone, "back": notice("reinstated", "n", "other")}) == {"work"}
    assert trade.withdrawn(works, {"n": notice("withdrawn", "work", "other")}) == set()
    for kind in ("disputed", "confirmed"):
        assert trade.withdrawn(works, {**gone, "own": notice(kind, "n")}) == {"work"}
    assert trade.withdrawn({}, gone) == set(), "nobody here knows the issuer of the subject"
    assert trade.notices_in_force(works, {"r": notice("reinstated", "work"), "s": notice("reinstated", "x")}) == {}
    for kind in ("disputed", "confirmed"):
        assert set(trade.notices_in_force(works, {"n": notice(kind, "work", "other")})) == {"n"}, "from anybody"
    fixed = {"n": notice("corrected", "work"), "back": notice("reinstated", "n")}
    known = {**works, "use": trade.Work(who("user"), ("work",))}
    assert trade.needs_review(known, fixed) == {"use"}, "only a withdrawal can be taken back"


def test_the_issuer_sends_the_notices_about_a_work_and_what_takes_them_back():
    work = trade.Work(who("author"), sources=("source",))
    known = {"mark": notice("withdrawn", "work"), "about source": notice("disputed", "source", "reader"),
             "back": notice("reinstated", "mark"), "comment": notice("disputed", "mark", "reader"),
             "elsewhere": notice("withdrawn", "other"), "back elsewhere": notice("reinstated", "elsewhere")}
    assert trade.notices_about("work", work, known) == ["about source", "back", "mark"]


def test_a_notice_marks_the_uses_since_it_applies():
    uses = {"old": when(0), "same": when(5), "new": when(9)}
    assert trade.uses_to_review(notice("corrected", "work", applies_from=time(5)), uses) == ["new", "same"]
    assert trade.uses_to_review(notice("withdrawn", "work"), uses) == ["new", "old", "same"]
    assert trade.uses_to_review(notice("disputed", "work"), uses) == []


def some_terms(**members):
    payees = [{"identity": who("author"), "role": "author", "weight": "2"},
              {"identity": who("editor"), "role": "editor", "weight": "1"}]
    return example("wwap.work-terms", **{
        "issuer": who("author"), "module_id": module()["module_id"], "uses": ["build-on", "read"],
        "share_ppm": 100_000, "payees": payees, "record_keepers": [who("keeper")],
        "accept_until": time(100), **members})


def test_a_share_has_payees_and_payees_have_a_share():
    trade.check_record(some_terms(), "wwap.work-terms")
    trade.check_record(some_terms(share_ppm=0, payees=[]), "wwap.work-terms")
    for change in ({"share_ppm": 0}, {"payees": []}):
        refused("BINDING_MISMATCH", trade.check_record, some_terms(**change), "wwap.work-terms")
    nobody = [{**some_terms()["payees"][0], "weight": "0"}]
    for change in ({"payees": nobody}, {"uses": ["read", "build-on"]},
                   {"record_keepers": sorted([who("a"), who("b")], reverse=True)}):
        refused("MALFORMED", trade.check_record, some_terms(**change), "wwap.work-terms")


def test_terms_are_open_up_to_their_last_instant():
    trade.check_terms_open(some_terms(), when(100))
    trade.check_terms_open(some_terms(accept_until=None), when(10**6))
    refused("NOT_CURRENT", trade.check_terms_open, some_terms(), when(101))
    refused("NOT_CURRENT", trade.check_terms_open, some_terms(), when(5), ended=True)
    refused("NOT_CURRENT", trade.check_terms_open, some_terms(issued_at=time(400)), when(0))


def test_a_work_allows_no_use_that_a_source_does_not_allow():
    assert trade.allowed_uses(None) == {"read"}
    assert trade.uses_beyond_sources(["build-on", "quote", "read"], [some_terms()]) == ["quote"]
    assert trade.uses_beyond_sources(["build-on", "read"], [some_terms(), None]) == ["build-on"]
    assert trade.uses_beyond_sources("gfedcba", [None]) == list("abcdefg"), "in the order of a record"


def test_many_small_sales_pay_a_share():
    paid = 0
    for sale in range(1, 101):
        paid += trade.share_due(sale, paid, 100_000)
    assert paid == 10
    assert trade.share_due(5, 3, 100_000) == 0, "a share that was paid is never taken back"


def share_of(terms, modules=None, **members):
    values = {"total": 1000, "paid": 0, "record_keeper": who("keeper"), "at": when(5), **members}
    return trade.source_share(terms, [module()] if modules is None else modules, **values)


def test_the_payees_of_a_source_divide_its_share():
    share = share_of(some_terms(), [module(), module(edition="2", previous=digest(module()))])
    assert list(share.payees) == [{"identity": who("author"), "role": "author", "amount": "67"},
                                  {"identity": who("editor"), "role": "editor", "amount": "33"}]
    assert digest(module()) in share.names and module()["parts"][0]["content"]["digest"] in share.names
    assert [payee["amount"] for payee in share_of(some_terms(), paid=97).payees] == ["2", "1"]


def test_a_share_needs_terms_that_fit():
    refused("USE_NOT_OFFERED", share_of, some_terms(uses=["read"]))
    refused("BINDING_MISMATCH", share_of, some_terms(module_id="another"))
    refused("BINDING_MISMATCH", share_of, some_terms(), [module(), module(module_id="another")])
    refused("NOT_CURRENT", share_of, some_terms(), at=when(101))
    refused("NOT_CURRENT", share_of, some_terms(), ended=True)
    refused("BINDING_MISMATCH", share_of, some_terms(payees=[]))


def test_a_payee_accepts_the_record_keeper_in_its_terms_or_itself():
    refused("NOT_AUTHORIZED", share_of, some_terms(), record_keeper=who("other"))
    refused("NOT_AUTHORIZED", share_of, some_terms(), record_keeper=who("other"), consents=[who("author")])
    assert share_of(some_terms(), record_keeper=who("other"), consents=[who("author"), who("editor")]).payees


def test_a_quote_names_every_payee_and_never_cuts_a_share():
    own = [{"identity": who("seller"), "role": "author", "amount": "900"}]
    share = share_of(some_terms())
    payees = trade.quote_payees(1000, own, [share])
    assert records.total(payees) == 1000 and len(payees) == 3
    assert trade.quote_payees(1000, own, [share], most=100) == payees
    refused("NOT_AVAILABLE", trade.quote_payees, 1000, own, [share], most=99)
    refused("NOT_AVAILABLE", trade.quote_payees, 99, [], [share])
    refused("BINDING_MISMATCH", trade.quote_payees, 1001, own, [share])
    refused("BINDING_MISMATCH", trade.quote_payees, 1100, own, [share, share])


def test_a_source_is_paid_only_when_the_answer_lists_it():
    own = [{"identity": who("seller"), "role": "author", "amount": "900"}]
    share = share_of(some_terms())
    for name in (digest(module()), module()["parts"][0]["content"]["digest"]):
        assert trade.charge_amounts(own, [share], {"sources": [{"digest": name}]}) is None
    amounts = trade.charge_amounts(own, [share], {"sources": [{"digest": who("x")}]})
    assert amounts == ["900", "0", "0"] and len(amounts) == len(trade.quote_payees(1000, own, [share]))


def test_a_part_kept_for_sources_goes_to_the_provider_with_a_sentence():
    payee, sentence = trade.unclaimed_share(who("seller"), 40)
    assert payee == {"identity": who("seller"), "role": "provider", "amount": "40"} and "source" in sentence


# Orders

def table(**members):
    """A maker, a designer who waits for the maker, and a carrier who waits for the designer."""
    return an_order(part("a", "maker", 60), part("b", "designer", 30, "maker", 200, "a"),
                    part("c", "carrier", 10, "carrier", 300, "b", silent="release"), **members)


def test_an_order_is_checked_whole():
    good = table()
    trade.check_order(good)
    for change in ({"object_within_seconds": 31_622_401}, {"slices": []},
                   {"slices": [part(f"s{number:03}", "maker", 1) for number in range(65)]},
                   {"slices": [good["slices"][0], {**good["slices"][2], "depends_on": ["b", "a"]}]}):
        refused("MALFORMED", trade.check_record, {**good, **change}, "wwap.order")
    refused("BINDING_MISMATCH", trade.check_record, {**good, "price": money(99)}, "wwap.order")
    refused("BINDING_MISMATCH", trade.check_order, an_order(part("a", "maker", 1)) | {"slices": [
        part("a", "maker", 0), part("b", "maker", 1)]})
    refused("BINDING_MISMATCH", new_hold, {**good, "price": money(99)})
    late = [{**good["slices"][0], "amount": "100", "deadline": "9999-12-31T23:59:59Z"}]
    refused("MALFORMED", trade.check_order, {**good, "slices": late})


def test_an_order_for_a_person_without_a_device_is_an_order_first():
    good = an_order(part("a", "maker", 5), object_within_seconds=172_800)
    trade.check_assisted_order(good)
    refused("BINDING_MISMATCH", trade.check_assisted_order, {**good, "price": money(6)})


def statement(order):
    people = {order["caller"], order["issuer"], order["record_keeper"], *trade.people_to_ask(order)}
    people.discard(order["arbiter"])
    return {"ties": [{"identity": name, "relations": ["none-known"], "orders": "0"} for name in sorted(people)],
            "decided_by": "person", "contact": "mailto:disputes@example.org"}


def consent_to(order, name, **members):
    part = trade.part_of(order, who(name))
    if who(name) == order["arbiter"]:
        members.setdefault("extensions", {"arbiter-statement/1": statement(order)})
    return example("wwap.order-consent", **{"order_digest": digest(order), "issuer": who(name),
                                            "slice_ids": list(part.slice_ids), "events": list(part.events), **members})


def test_consents_name_the_order_and_can_be_withdrawn_in_time():
    order = table()
    consent = trade.check_record(consent_to(order, "maker"), "wwap.order-consent")
    assert trade.consented(order, [consent]) == {who("maker"): trade.Consent(("a",), ("b",))}
    assert trade.consented(order, [consent, consent], ended=[digest(consent)]) == {}
    refused("BINDING_MISMATCH", trade.consented, order, [{**consent, "order_digest": who("x")}])
    refused("BINDING_MISMATCH", trade.consented, order, [consent, {**consent, "events": []}])
    for change in ({"slice_ids": ["b", "a"]}, {"events": ["b", "a"]}, {"slice_ids": ["a", "a"]}):
        refused("MALFORMED", trade.check_record, {**consent, **change}, "wwap.order-consent")


def test_everyone_with_a_payment_or_a_duty_agrees_to_the_whole_of_it():
    order = an_order(part("a", "maker", 60, "judge"), part("b", "seller", 40, "buyer"))
    assert trade.people_to_ask(order) == [who("maker"), who("judge"), who("arbiter")]
    given = {who(name): trade.part_of(order, who(name)) for name in ("maker", "judge")}
    given[who("arbiter")] = trade.Consent(statement=statement(order))
    trade.check_consents(order, given, when(1))
    for name in given:
        less = {person: consent for person, consent in given.items() if person != name}
        refused("NOT_AUTHORIZED", trade.check_consents, order, less, when(1))
        # Somebody who agreed in advance to a duty needs no second consent. A payment always needs one.
        if name == who("maker"):
            refused("NOT_AUTHORIZED", trade.check_consents, order, less, when(1), agreed=[name])
        else:
            trade.check_consents(order, less, when(1), agreed=[name])


def terms_of(*names, ppm=100_000, **members):
    payees = [{"identity": who(name), "role": "source", "weight": "1"} for name in names]
    return some_terms(payees=payees, share_ppm=ppm, **members)


def as_source(name, amount):
    return {**part(name, name, amount), "role": "source"}


def test_terms_speak_only_for_the_share_of_a_source():
    def agree(terms, *slices, given=()):
        order = an_order(*slices, arbiter=None)
        known = {who(name): trade.part_of(order, who(name)) for name in given}
        trade.check_consents(order, known, when(5), terms=terms)
    agree([terms_of("ana")], as_source("ana", 10), part("rest", "seller", 90))
    refused("NOT_AUTHORIZED", agree, [terms_of("ana")], as_source("ana", 9), part("rest", "seller", 91))
    # A second payment in another role needs the consent of the person.
    refused("NOT_AUTHORIZED", agree, [terms_of("ana")], as_source("ana", 10), part("work", "ana", 90))
    # So does a duty to state an event.
    refused("NOT_AUTHORIZED", agree, [terms_of("ana")], as_source("ana", 10), part("rest", "seller", 90, "ana"))
    # Terms of somebody who signed a consent, or has no part in the order, ask for nothing here.
    agree([terms_of("ana"), terms_of("ben", ppm=900_000), terms_of("cem")],
          as_source("ana", 10), as_source("ben", 1), part("rest", "seller", 89), given=["ben"])
    # The terms still speak for one of two payees when the other one signed.
    agree([terms_of("ana", "ben")], as_source("ana", 5), as_source("ben", 5), part("rest", "seller", 90), given=["ben"])
    # Each payee gets at least its own part, also when the sum is right.
    uneven = {"payees": [{"identity": who(name), "role": "source", "weight": weight}
                         for name, weight in (("ana", "2"), ("ben", "1"))], "share_ppm": 90_000}
    agree([some_terms(**uneven)], as_source("ana", 6), as_source("ben", 3), part("rest", "seller", 91))
    refused("NOT_AUTHORIZED", agree, [some_terms(**uneven)], as_source("ana", 5), as_source("ben", 4),
            part("rest", "seller", 91))
    # Terms that name the person in another role are no consent to a payment as a source.
    author = {**terms_of("ana", ppm=1), "payees": [{"identity": who("ana"), "role": "author", "weight": "1"}]}
    refused("NOT_AUTHORIZED", agree, [author], as_source("ana", 10), part("rest", "seller", 90))


def test_each_source_gets_the_unit_that_rounding_left_over():
    two = [terms_of("ana", "ben", ppm=110_000), terms_of("cem", "dan", ppm=110_000)]

    def pay(*amounts):
        order = an_order(*map(as_source, ("ana", "ben", "cem", "dan"), amounts), part("rest", "seller", 78),
                         arbiter=None)
        trade.check_consents(order, {}, when(5), terms=two)
    # Each share is 11 for two people with the same weight, so either of them can have the last unit.
    pay(6, 5, 5, 6)
    refused("NOT_AUTHORIZED", pay, 6, 6, 5, 5)
    refused("NOT_AUTHORIZED", pay, 5, 5, 6, 6)


def test_an_arbiter_has_no_other_part_in_the_money():
    for person in ("buyer", "maker"):
        refused("BINDING_MISMATCH", trade.check_order, {**table(), "arbiter": who(person)})
    trade.check_order({**table(), "arbiter": who("keeper")})


def test_the_payee_sees_what_its_payment_depends_on():
    facts = trade.slice_facts(table(), "b")
    assert (facts.stated_by, facts.stated_by_caller, facts.stated_by_payees_of) == (who("maker"), False, ("a",))
    assert (facts.waits_for, facts.if_silent, facts.arbiter, facts.amount) == (("a",), "return", who("arbiter"), 30)
    assert trade.slice_facts(table(), "c").waits_for == ("a", "b"), "through every slice in between"
    assert trade.slice_facts(table(), "a").stated_by_caller
    many = an_order(*(part(name, "maker", 1) for name in "abcde"), part("f", "maker", 1, "buyer", 100, *"abcde"))
    assert trade.slice_facts(many, "f").waits_for == tuple("abcde")


def test_somebody_with_a_duty_sees_it_before_a_consent():
    order = an_order(part("a", "maker", 60, "judge", 100), part("b", "maker", 40, "judge", 300),
                     part("c", "maker", 1, "buyer", 500), object_within_seconds=7)
    judge, arbiter = trade.duty_facts(order, who("judge")), trade.duty_facts(order, who("arbiter"))
    assert [entry.slice_id for entry in judge.states] == ["a", "b"] and not judge.decides_disputes
    assert judge.latest == when(300 + 3 * DAY), "every dispute can stop the deadline once more"
    assert trade.duty_facts(table(arbiter=None), who("maker")).latest == when(200), "nothing stops this deadline"
    with pytest.raises(ValueError, match="no duty"):
        trade.duty_facts(table(), who("stranger"))
    assert (arbiter.states, arbiter.decides_disputes, arbiter.decide_within_seconds) == ((), True, DAY)
    assert arbiter.latest == trade.latest_hold(order) and arbiter.if_undecided == "caller"


def test_the_caller_sees_the_longest_wait_and_what_is_paid_without_the_last_part():
    facts = trade.order_facts(table(object_within_seconds=7))
    assert facts.latest_hold == when(300 + 7 + 3 * DAY) and not facts.seller_keeps_the_record
    assert trade.latest_hold(table(arbiter=None)) == when(300)
    assert facts.paid_without_last == 90 and len(facts.slices) == 3
    twins = an_order(part("a", "maker", 60, "buyer", 300), part("b", "designer", 30, "buyer", 300),
                     part("c", "carrier", 10, "buyer", 200, "a"))
    assert trade.paid_without_last(twins) == 70
    assert trade.order_facts(table(issuer=who("keeper"))).seller_keeps_the_record


# A whole purchase

def purchase(**changes):
    """Quote, order, consents and acceptance. The two records of Core have only the members that Trade compares."""
    order = table(**changes.get("order", {}))
    payees = [{"identity": item["payee"], "role": item["role"], "amount": item["amount"]} for item in order["slices"]]
    quote = {"type": "wwap.quote", "version": 1, "issuer": who("seller"), "caller": who("buyer"),
             "price": order["price"], "rail": "clearing",
             "record_keeper": who("keeper"), "terms": {"payees": payees}, "issued_at": time(0), "expires_at": time(20),
             "extensions": {"order/1": {"order_digest": digest(order)}}, **changes.get("quote", {})}
    acceptance = {"type": "wwap.acceptance", "version": 1, "quote_digest": digest(quote), "audience": who("seller"),
                  "caller": who("buyer"), "issued_at": time(1), "expires_at": time(15), "max_total": money(100),
                  "operation_key": "k" * 22,
                  **changes.get("acceptance", {})}
    consents = [consent_to(order, name) for name in ("maker", "designer", "carrier", "arbiter")]
    return quote, order, consents, acceptance


def reserve(papers, at=2, **members):
    return trade.reserve(*papers, at=when(at), **{"hold_id": "hold-1", "record_keeper": who("keeper"), **members})


def test_the_record_keeper_reserves_every_slice_of_a_whole_purchase():
    papers = purchase()
    hold = reserve(papers)
    record = hold.record()
    assert (record["subject"], record["acceptance_digest"]) == (digest(papers[1]), digest(papers[3]))
    assert (hold.state, hold.held, hold.released, record["revision"], record["recorded_at"]) == \
        ("reserved", 100, 0, "1", time(2))
    trade.check_hold(papers[1], record, digest(papers[3]))


@pytest.mark.parametrize("code, changes", [
    ("BINDING_MISMATCH", {"quote": {"record_keeper": who("other")}}),
    ("BINDING_MISMATCH", {"order": {"record_keeper": who("other")}}),
    ("BINDING_MISMATCH", {"quote": {"extensions": {}}}),
    ("BINDING_MISMATCH", {"quote": {"extensions": {"order/1": {"order_digest": who("x")}}}}),
    ("BINDING_MISMATCH", {"quote": {"issuer": who("other")}, "acceptance": {"audience": who("other")}}),
    ("BINDING_MISMATCH", {"quote": {"caller": who("other")}, "acceptance": {"caller": who("other")}}),
    ("BINDING_MISMATCH", {"quote": {"rail": "prepaid"}}),
    ("BINDING_MISMATCH", {"quote": {"price": money(99)}}),
    ("BINDING_MISMATCH", {"acceptance": {"quote_digest": who("x")}}),
    ("BINDING_MISMATCH", {"acceptance": {"caller": who("other")}}),
    ("LIMIT_TOO_LOW", {"acceptance": {"max_total": money(99)}}),
    ("NOT_CURRENT", {"order": {"issued_at": time(400), "expires_at": time(500)}}),
    ("NOT_CURRENT", {"acceptance": {"issued_at": time(400)}}),
])
def test_a_purchase_that_does_not_fit_reserves_nothing(code, changes):
    refused(code, reserve, purchase(**changes))


def test_a_quote_shows_the_same_payees_as_its_order():
    quote, order, _, _ = purchase()
    trade.check_order_quote(order, quote)
    payees = quote["terms"]["payees"]
    other = [{**payees[0], "amount": "61"}, {**payees[1], "amount": "29"}, payees[2]]
    refused("BINDING_MISMATCH", trade.check_order_quote, order, {**quote, "terms": {"payees": other}})


def test_only_the_named_record_keeper_reserves():
    refused("BINDING_MISMATCH", reserve, purchase(), record_keeper=who("other"))


def test_offers_and_consents_count_at_the_clock_of_the_record_keeper():
    longer = purchase(order={"confirm_by": time(50), "expires_at": time(50)})
    refused("QUOTE_EXPIRED", reserve, longer, at=20)
    refused("NOT_CURRENT", reserve, longer, at=15)
    refused("NOT_CURRENT", reserve, purchase(order={"confirm_by": time(50)}), at=10)
    refused("NOT_CURRENT", reserve, purchase(order={"expires_at": time(14)}), at=10)
    quote, order, consents, acceptance = papers = purchase()
    for ended in (quote, order):
        refused("NOT_CURRENT", reserve, papers, ended=[digest(ended)])
    refused("NOT_AUTHORIZED", reserve, papers, ended=[digest(consents[1])])
    refused("NOT_AUTHORIZED", reserve, (quote, order, consents[1:], acceptance))
    early = [{**consents[0], "issued_at": time(400)}, *consents[1:]]
    refused("NOT_CURRENT", reserve, (quote, order, early, acceptance))


def test_a_working_key_binds_no_more_than_its_limit():
    entry = {**UNIT, "record_keeper": None, "max_per_operation": "99", "max_total": "1000"}
    key = identity.Delegation(who("buyer"), "k", ({"limits": [entry]},))
    refused("NOT_AUTHORIZED", reserve, purchase(), delegation=key)
    enough = identity.Delegation(who("buyer"), "k", ({"limits": [{**entry, "max_per_operation": "100"}]},))
    assert reserve(purchase(), delegation=enough).held == 100


def test_a_record_keeper_takes_no_hold_that_can_outlast_its_service():
    last = trade.latest_hold(table())
    refused("NOT_AVAILABLE", reserve, purchase(), service_until=last - timedelta(seconds=1))
    everyone = [who(name) for name in ("buyer", "maker", "designer", "carrier")]

    def moved(hold, name, deadline):
        return hold.settle(when(4), signers=everyone, slice_id=name, to_payee=None, to_caller=None,
                           deadline=time(deadline))
    hold = reserve(purchase(), service_until=last).confirm(when(3))
    refused("NOT_AVAILABLE", moved, hold, "c", 301)
    refused("NOT_AVAILABLE", moved, hold, "a", 101)
    hold = reserve(purchase(), service_until=last + timedelta(seconds=50)).confirm(when(3))
    assert moved(hold, "a", 150).next_change == when(150)
    assert moved(confirmed(table()), "c", 10_000).next_change == when(100)
    # A slice that is final takes no more time.
    order = an_order(part("a", "maker", 1), part("b", "designer", 1, "buyer", 900))
    hold = confirmed(order, service_until=trade.latest_hold(order))
    refused("NOT_AVAILABLE", moved, hold, "a", 901)
    hold = hold.settle(when(3), signers=[who("buyer")], slice_id="b", to_payee="1", to_caller="0", deadline=None)
    assert moved(hold, "a", 900 + DAY).next_change == when(900 + DAY)
    refused("NOT_AVAILABLE", moved, hold, "a", 901 + DAY)


def test_terms_of_a_source_come_in_place_of_its_consent():
    pay = [part("a", "maker", 900), {**part("b", "author", 67), "role": "author"}]
    price = {"slices": pay, "price": money(967)}
    papers = quote, order, consents, acceptance = purchase(order=price, acceptance={"max_total": money(967)})
    known = [entry for entry in consents if entry["issuer"] != who("author")]
    sources = [{**pay[0]}, {**pay[1], "role": "source", "amount": "67"}]
    price = {"slices": sources, "price": money(967)}
    quote, order, consents, acceptance = purchase(order=price, acceptance={"max_total": money(967)})
    known = [entry for entry in consents if entry["issuer"] != who("author")]
    terms = some_terms(payees=[{"identity": who("author"), "role": "source", "weight": "1"}], share_ppm=60_000)
    papers = quote, order, known, acceptance
    refused("NOT_AUTHORIZED", reserve, papers)
    assert reserve(papers, terms=[terms]).held == 967
    refused("NOT_AUTHORIZED", reserve, papers, terms=[terms], ended=[digest(terms)])
    refused("NOT_CURRENT", reserve, papers, terms=[{**terms, "issued_at": time(400)}])


def test_the_seller_reads_the_first_revision_for_the_time_of_a_key():
    _, order, _, acceptance = papers = purchase()
    first = reserve(papers).record()
    for change in ({"revision": "2"}, {"acceptance_digest": who("x")}):
        refused("BINDING_MISMATCH", trade.check_accepted, acceptance, {**first, **change}, identity.Known())


# The signed hold and its receipt

def test_every_revision_has_a_hold_and_a_receipt_that_agree():
    papers = quote, order, _, acceptance = purchase()
    hold, previous, seen = reserve(papers), None, []
    steps = [lambda hold: hold.confirm(when(3)),
             lambda hold: hold.event(when(5), slice_id="a", issuer=who("buyer"), result="met"),
             lambda hold: hold.tick(when(200))]
    for number, step in enumerate([lambda hold: hold, *steps], 1):
        hold = step(hold)
        record = hold.record()
        trade.check_hold(order, record, digest(acceptance))
        receipt = hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=previous)
        sums = [sum(int(entry[name]) for entry in record["slices"]) for name in ("released", "held")]
        assert [receipt["charged"]["amount"], receipt["still_chargeable"]["amount"]] == [str(value) for value in sums]
        assert (receipt["returned"]["amount"], receipt["revision"]) == ("0", str(number))
        assert receipt["previous"] == (previous and digest(previous)) and receipt["status"] == "booked"
        previous = receipt
        seen.append((record["state"], *sums))
    assert seen == [("reserved", 0, 100), ("confirmed", 0, 100), ("confirmed", 60, 40), ("finished", 60, 0)]
    other = {**acceptance, "operation_key": "x" * 22}
    refused("BINDING_MISMATCH", hold.receipt, quote, other, receipt_id="r", previous=previous)
    plain = {**quote, "extensions": {}}
    refused("BINDING_MISMATCH", hold.receipt, plain, acceptance, receipt_id="r", previous=previous)


def test_a_refund_has_a_receipt_of_its_own_and_later_ones_keep_it():
    papers = quote, _, _, acceptance = purchase()
    hold = reserve(papers).confirm(when(3)).event(when(5), slice_id="a", issuer=who("buyer"), result="met")
    first = hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=None)
    second = trade.refunded(first, 20, when(90))
    assert (second["revision"], second["previous"], second["returned"]["amount"], second["recorded_at"]) == \
        ("2", digest(first), "20", time(90))
    # The next revision of the hold can be older than the refund. The receipts still follow each other.
    third = hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=second)
    assert (third["revision"], third["returned"]["amount"], third["recorded_at"]) == ("3", "20", time(90))
    whole = trade.refunded(second, 40, when(80))
    assert (whole["status"], whole["recorded_at"]) == ("reversed", time(90))
    assert hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=whole)["status"] == "reversed"
    refused("BINDING_MISMATCH", trade.refunded, second, 41, when(91))
    signed = {**first, "signatures": FORMS["wwap.module"]["signatures"]}
    assert trade.refunded(signed, 20, when(90)) == second, "the new revision needs a signature of its own"


def one_payee(order, amount):
    """What the quote and the acceptance of a small order have to say."""
    quote = {"terms": {"payees": [{"identity": who("maker"), "role": "maker", "amount": str(amount)}]},
             "extensions": {"order/1": {"order_digest": digest(order)}}}
    return quote, {"type": "wwap.acceptance", "version": 1, "operation_key": "k" * 22}


def test_a_receipt_is_reversed_from_the_first_unit_and_never_without_a_charge():
    order = an_order(part("a", "maker", 1))
    papers = _, acceptance = one_payee(order, 1)
    hold = confirmed(order, acceptance_digest=digest(acceptance))
    empty = hold.receipt(*papers, receipt_id="r", previous=None)
    assert trade.refunded(empty, 0, when(2))["status"] == "booked"
    hold = hold.event(when(2), slice_id="a", issuer=who("buyer"), result="met")
    back = trade.refunded(hold.receipt(*papers, receipt_id="r", previous=empty), 1, when(3))
    assert back["status"] == hold.receipt(*papers, receipt_id="r", previous=back)["status"] == "reversed"


def test_a_receipt_shows_two_slices_of_one_payee_in_the_order_of_the_quote():
    order = an_order(part("a", "maker", 6), part("b", "maker", 4))
    payees = [{"identity": who("maker"), "role": "maker", "amount": amount} for amount in ("7", "3")]
    quote = {"terms": {"payees": payees}, "extensions": {"order/1": {"order_digest": digest(order)}}}
    acceptance = {"type": "wwap.acceptance", "version": 1, "operation_key": "k" * 22}
    hold = confirmed(order, acceptance_digest=digest(acceptance))
    hold = hold.event(when(2), slice_id="a", issuer=who("buyer"), result="met")
    receipt = hold.receipt(quote, acceptance, receipt_id="r", previous=None)
    assert [payee["amount"] for payee in receipt["payees"]] == ["6", "0"]


def test_a_message_that_arrives_again_changes_nothing():
    order = table(object_within_seconds=20)
    hold = confirmed(order)
    assert hold.confirm(when(2)) is hold and hold.close(when(2)) is hold and hold.tick(when(2)) is hold
    stated = hold.event(when(3), slice_id="a", issuer=who("buyer"), result="met")
    assert stated.event(when(4), slice_id="a", issuer=who("buyer"), result="not-met") is stated
    claim = {"dispute_id": "d", "issuer": who("maker"), "slice_ids": ["a"], "record": who("claim")}
    stopped = stated.dispute(when(5), **claim)
    assert stopped.dispute(when(6), **claim) is stopped
    refused("OPERATION_KEY_CONFLICT", stopped.dispute, when(6), **{**claim, "record": who("other claim")})
    award = {"dispute_id": "d", "issuer": who("arbiter"),
             "awards": [{"slice_id": "a", "to_payee": "1", "to_caller": "59", "met": True}]}
    ended = stopped.decide(when(5 + DAY // 2), **award)
    assert ended.decide(when(6 + DAY // 2), **award) is ended
    other = {**award, "awards": [{**award["awards"][0], "met": False}]}
    refused("NOT_CURRENT", ended.decide, when(6 + DAY // 2), **other)
    assert [step.revision for step in (hold, stated, stopped, ended)] == [2, 3, 4, 5]


def test_nothing_is_confirmed_at_the_last_instant():
    refused("NOT_CURRENT", new_hold, table(), time(10))
    hold = new_hold(table())
    assert hold.next_change == when(10) and hold.confirm(when(9)).state == "confirmed"
    late = hold.confirm(when(10))
    assert (late.state, late.held, late.recorded_at, late.next_change) == ("lapsed", 0, when(10), None)
    assert late.confirm(when(11)) is late and late.close(when(11)) is late and late.ended


def test_only_a_confirmed_hold_moves_money():
    order = table()
    hold = new_hold(order)
    award = {"slice_id": "a", "to_payee": "60", "to_caller": "0", "met": True}
    refused("NOT_CURRENT", hold.decide, when(2), dispute_id="d", issuer=who("arbiter"), awards=[award])
    gift = {"slice_id": "a", "to_payee": "60", "to_caller": "0", "deadline": None}
    refused("NOT_CURRENT", hold.settle, when(2), signers=[who("buyer")], **gift)
    refused("NOT_CURRENT", hold.settlement, when(2), a_settlement(order, "buyer", to_payee="60", to_caller="0"))
    running = hold.confirm(when(2))
    refused("MALFORMED", running.event, when(3), slice_id="a", issuer=who("buyer"), result="perhaps")
    refused("BINDING_MISMATCH", running.settle, when(3), signers=[who("buyer")], **{**gift, "deadline": time(400)})
    with pytest.raises(ValueError):
        running.tick(when(3).replace(tzinfo=None))


def test_a_released_slice_frees_those_that_waited_for_it_at_once():
    hold = confirmed(table()).event(when(2), slice_id="b", issuer=who("maker"), result="met")
    assert states(hold) == {"a": "waiting", "b": "stated", "c": "waiting"}
    freed = hold.settle(when(3), signers=[who("buyer")], slice_id="a", to_payee="60", to_caller="0", deadline=None)
    assert freed.released == 90 and freed.revision == hold.revision + 1


def test_each_dispute_has_its_own_time():
    hold = confirmed(an_order(part("a", "maker", 5, deadline=900), part("b", "designer", 5, deadline=900)))
    for second, name in ((2, "a"), (5, "b")):
        hold = hold.dispute(when(second), dispute_id=name, issuer=who("buyer"), slice_ids=[name])
    assert states(hold.tick(when(2 + DAY))) == {"a": "final", "b": "stopped"}
    assert states(hold.tick(when(5 + DAY))) == {"a": "final", "b": "final"}


def test_the_clock_of_the_record_keeper_never_undoes_a_decision():
    hold = confirmed(table()).tick(when(150))
    assert states(hold)["a"] == "final"
    assert hold.tick(when(50)) is hold
    paid = confirmed(table()).event(when(50), slice_id="a", issuer=who("buyer"), result="met")
    stated = paid.event(when(20), slice_id="b", issuer=who("maker"), result="met")
    assert stated.recorded_at == when(50), "a later revision never has an earlier date"


def test_a_store_can_read_a_hold_again_and_keeps_no_signatures_in_it():
    order = table()
    hold = confirmed(order).receive(when(3), a_settlement(order, "buyer", to_payee="20", to_caller="40"))
    for state in (hold, a_cover(*first_job()), a_pledge("ana", money(20), 20)[0]):
        kept = state.to_dict()
        text = str(kept)
        assert type(state).from_dict(kept).to_dict() == kept and str(kept) == text
        assert "signatures" not in text, "they are large, and no digest needs them"


def test_a_late_tick_gives_the_same_result_as_one_in_time():
    order = table(object_within_seconds=30)
    hold = confirmed(order).event(when(90), slice_id="a", issuer=who("buyer"), result="met")
    slow, quick = hold.tick(when(500)), hold
    while quick.next_change is not None:
        quick = quick.tick(quick.next_change)
    assert slow.slices == quick.slices and (slow.state, slow.released) == ("finished", 60)
    assert hold.next_change == when(120)


def test_a_payee_waits_for_the_last_instant_of_the_time_for_objections():
    hold = confirmed(table(object_within_seconds=30)).event(when(50), slice_id="a", issuer=who("buyer"), result="met")
    assert states(hold.tick(when(79)))["a"] == "stated" and states(hold.tick(when(80)))["a"] == "final"


def test_everyone_whom_the_order_names_gets_the_hold_and_every_dispute():
    order = an_order(part("a", "maker", 60, "judge"), part("b", "seller", 40, "buyer"))
    names = ("buyer", "seller", "maker", "judge", "arbiter")
    assert confirmed(order).people == [who(name) for name in names]
    assert confirmed(table(arbiter=None)).people == [who(name) for name in (
        "buyer", "seller", "maker", "designer", "carrier")]
    hold = confirmed(order)
    for name in names:
        assert hold.ask(when(2), who(name)) is hold
        assert states(hold.ask(when(100), who(name))) == {"a": "final", "b": "final"}, "an answer is never old"
    refused("OPERATION_NOT_FOUND", hold.ask, when(2), who("keeper"))


def test_a_dispute_names_open_slices_once_and_its_name_is_used_once():
    hold = confirmed(table())
    claim = {"dispute_id": "d", "issuer": who("buyer"), "slice_ids": ["a"]}
    for names in ([], ["a", "a"]):
        refused("MALFORMED", hold.dispute, when(2), **{**claim, "slice_ids": names})
    refused("BINDING_MISMATCH", hold.dispute, when(2), **{**claim, "slice_ids": ["x"]})
    stopped = hold.dispute(when(2), **claim)
    refused("OPERATION_KEY_CONFLICT", stopped.dispute, when(3), **{**claim, "slice_ids": ["b"]})
    refused("NOT_CURRENT", stopped.dispute, when(3), **{**claim, "dispute_id": "e"})
    refused("NOT_CURRENT", hold.tick(when(100)).dispute, when(101), **claim)
    apart = confirmed(an_order(part("a", "maker", 5), part("b", "maker", 5, deadline=900))).tick(when(100))
    refused("NOT_CURRENT", apart.dispute, when(101), **{**claim, "slice_ids": ["a", "b"]})
    refused("BINDING_MISMATCH", stopped.decide, when(2 + DAY // 2), dispute_id="e", issuer=who("arbiter"), awards=[])
    refused("BINDING_MISMATCH", stopped.decide, when(2 + DAY // 2), dispute_id="d", issuer=who("arbiter"), awards=[])
    refused("BINDING_MISMATCH", stopped.answer, when(3), dispute_id="e", issuer=who("maker"), record="x")


def test_a_decision_and_its_dispute_can_list_the_slices_in_any_order():
    hold = confirmed(an_order(part("a", "maker", 5), part("b", "maker", 5)))
    hold = hold.dispute(when(2), dispute_id="d", issuer=who("buyer"), slice_ids=["b", "a"])
    awards = [{"slice_id": name, "to_payee": "5", "to_caller": "0", "met": True} for name in ("b", "a")]
    for given in (awards, awards[::-1]):
        assert hold.decide(when(2 + DAY // 2), dispute_id="d", issuer=who("arbiter"), awards=given).released == 10
    refused("BINDING_MISMATCH", hold.decide, when(2 + DAY // 2), dispute_id="d", issuer=who("arbiter"), awards=awards[:1] * 2)


def answered(hold, dispute, *names, at=3):
    for name in names:
        hold = hold.answer(when(at), dispute_id=dispute, issuer=who(name), record=who(f"{name} on {dispute}"))
    return hold


def test_an_arbiter_hears_everyone_or_waits_for_half_of_its_time():
    award = {"dispute_id": "d", "issuer": who("arbiter"),
             "awards": [{"slice_id": "b", "to_payee": "30", "to_caller": "0", "met": True}]}
    for time_to_decide, half in ((DAY, DAY // 2), (DAY + 1, DAY // 2 + 1)):
        hold = confirmed(table(decide_within_seconds=time_to_decide))
        stopped = hold.dispute(when(2), dispute_id="d", issuer=who("designer"), slice_ids=["b"])
        assert stopped.can_answer("d") == [who("buyer"), who("seller"), who("carrier")], "the carrier waits for it"
        assert stopped.next_decision("d") == when(2 + half)
        refused("NOT_CURRENT", stopped.decide, when(1 + half), **award)
        assert states(stopped.decide(when(2 + half), **award))["b"] == "final"
    some = answered(stopped, "d", "buyer", "seller")
    refused("NOT_CURRENT", some.decide, when(4), **award)
    heard = answered(some, "d", "carrier")
    assert heard.next_decision("d") is None and states(heard.decide(when(3), **award))["b"] == "final"


def test_somebody_whose_slice_is_final_has_nothing_to_answer():
    hold = confirmed(table()).settle(when(3), signers=[who("buyer"), who("carrier")], slice_id="c", to_payee="4",
                                     to_caller="6", deadline=None)
    hold = hold.dispute(when(4), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    assert hold.can_answer("d") == [who("seller"), who("maker"), who("designer")]


def test_an_answer_counts_once_and_shows_no_new_revision():
    stopped = confirmed(table()).dispute(when(2), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    heard = answered(stopped, "d", "maker")
    assert heard is not stopped and heard.revision == stopped.revision and view(heard) == view(stopped)
    assert answered(heard, "d", "maker") is heard and stored(heard).record() == heard.record()
    refused("NOT_CURRENT", heard.answer, when(4), dispute_id="d", issuer=who("maker"), record=who("second"))
    later = answered(heard, "d", "buyer")
    assert later.revision == heard.revision
    for name in ("arbiter", "stranger"):
        refused("NOT_AUTHORIZED", answered, heard, "d", name)
    ended = heard.tick(when(2 + DAY))
    assert answered(ended, "d", "maker", at=3 + DAY) is ended, "the same answer again gets the current hold"
    refused("NOT_CURRENT", answered, ended, "d", "seller", at=3 + DAY)


def test_what_a_payee_owes_stays_within_what_it_received():
    hold = confirmed(table()).event(when(2), slice_id="a", issuer=who("buyer"), result="met")
    hold = hold.dispute(when(3), dispute_id="d", issuer=who("buyer"), slice_ids=["b"])
    hold = hold.dispute(when(3), dispute_id="e", issuer=who("buyer"), slice_ids=["c"])

    def decide(hold, dispute, name, amount, *owed):
        entries = [{"from": who(payer), "to": who(to), "amount": str(value)} for payer, to, value in owed]
        return hold.decide(when(3 + DAY // 2), dispute_id=dispute, issuer=who("arbiter"), owed=entries,
                           awards=[{"slice_id": name, "to_payee": "0", "to_caller": str(amount), "met": True}])
    for owed in (("maker", "buyer", 61), ("maker", "seller", 1), ("designer", "buyer", 1), ("designer", "buyer", 0)):
        refused("BINDING_MISMATCH", decide, hold, "d", "b", 30, owed)
    refused("BINDING_MISMATCH", decide, hold, "d", "b", 30, ("maker", "buyer", 40), ("maker", "buyer", 21))
    first = decide(hold, "d", "b", 30, ("maker", "buyer", 40))
    refused("BINDING_MISMATCH", decide, first, "e", "c", 10, ("maker", "buyer", 21))
    last = decide(first, "e", "c", 10, ("maker", "buyer", 20))
    assert [entry["amount"] for entry in last.owed] == ["40", "20"] and last.released == 60


def test_each_payee_owes_no_more_than_its_own_share():
    order = an_order(part("a", "maker", 1), part("b", "designer", 2), part("c", "carrier", 5, "buyer", 900))
    hold = confirmed(order)
    for name in ("a", "b"):
        hold = hold.event(when(2), slice_id=name, issuer=who("buyer"), result="met")
    hold = hold.dispute(when(3), dispute_id="d", issuer=who("buyer"), slice_ids=["c"])
    award = [{"slice_id": "c", "to_payee": "0", "to_caller": "5", "met": False}]
    owed = [{"from": who(name), "to": who("buyer"), "amount": amount} for name, amount in (("maker", "1"),
                                                                                           ("designer", "2"))]
    done = hold.decide(when(3 + DAY // 2), dispute_id="d", issuer=who("arbiter"), awards=award, owed=owed)
    assert done.owed == owed


def test_a_slice_that_another_one_stopped_shows_the_latest_end_of_a_dispute():
    both = an_order(part("a", "maker", 1, "buyer", 900), part("b", "maker", 1, "buyer", 900),
                    part("c", "maker", 1, "buyer", 900, "a", "b"))
    hold = confirmed(both).dispute(when(2), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    hold = hold.dispute(when(9), dispute_id="e", issuer=who("buyer"), slice_ids=["b"])
    until = {entry["slice_id"]: entry["until"] for entry in hold.slices}
    assert until == {"a": time(2 + DAY), "b": time(9 + DAY), "c": time(9 + DAY)}
    own = hold.dispute(when(10), dispute_id="f", issuer=who("maker"), slice_ids=["c"])
    assert own.slices[2]["until"] == time(10 + DAY), "its own dispute decides"
    hold = hold.tick(when(2 + DAY))
    assert {entry["slice_id"]: entry["until"] for entry in hold.slices} == {"a": None, "b": time(9 + DAY), "c": time(9 + DAY)}
    assert hold.tick(when(9 + DAY)).cause("c") == "dependency", "the rules apply to it again when the last stop ends"


def test_an_event_during_a_dispute_can_still_be_disputed_afterwards():
    order = an_order(part("a", "maker", 5, deadline=900), part("b", "maker", 5, "buyer", 900, "a"),
                     object_within_seconds=100)
    hold = confirmed(order).dispute(when(2), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    hold = hold.event(when(10), slice_id="b", issuer=who("buyer"), result="met")
    assert (states(hold)["b"], hold.slices[1]["result"], hold.slices[1]["until"]) == ("stopped", "met", time(2 + DAY))
    hold = answered(hold, "d", "seller", "maker", at=11)
    award = [{"slice_id": "a", "to_payee": "5", "to_caller": "0", "met": True}]
    hold = stored(hold).decide(when(30), dispute_id="d", issuer=who("arbiter"), awards=award)
    assert (hold.slices[1]["state"], hold.slices[1]["until"]) == ("stated", time(130)), "the whole time begins now"


def test_a_failed_slice_returns_without_waiting_for_the_others():
    order = an_order(part("a", "maker", 5, "buyer", 900), part("b", "maker", 5, "buyer", 900, "a"),
                     object_within_seconds=10)
    hold = confirmed(order).event(when(5), slice_id="b", issuer=who("buyer"), result="not-met")
    assert hold.next_change == when(15)
    assert states(hold.tick(when(15))) == {"a": "waiting", "b": "final"}


def test_a_date_that_had_passed_before_a_dispute_does_not_move():
    order = an_order(part("a", "maker", 5, "buyer", 900), part("b", "maker", 5, "buyer", 900, "a"),
                     object_within_seconds=10)
    hold = confirmed(order).event(when(5), slice_id="b", issuer=who("buyer"), result="met")
    assert hold.slices[1]["until"] == time(15) and hold.next_change == when(900), "b waits for a"
    hold = hold.dispute(when(20), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    award = [{"slice_id": "a", "to_payee": "5", "to_caller": "0", "met": True}]
    assert answered(hold, "d", "seller", "maker", at=22).decide(when(45), dispute_id="d", issuer=who("arbiter"), awards=award).state == "finished"
    # The same when the dispute arrived at the last instant of that time.
    hold = confirmed(order).event(when(5), slice_id="b", issuer=who("buyer"), result="met")
    hold = hold.dispute(when(15), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    assert answered(hold, "d", "seller", "maker", at=22).decide(when(45), dispute_id="d", issuer=who("arbiter"), awards=award).state == "finished"
    # The slice still shows the old date while it waits for a third one.
    order = an_order(part("a", "maker", 5, "buyer", 900), part("b", "maker", 5, "buyer", 900, "a", "c"),
                     part("c", "maker", 5, "buyer", 900), object_within_seconds=10)
    for begins in (15, 20):
        hold = confirmed(order).event(when(5), slice_id="b", issuer=who("buyer"), result="met")
        hold = hold.dispute(when(begins), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
        hold = answered(hold, "d", "seller", "maker", at=22).decide(when(45), dispute_id="d", issuer=who("arbiter"), awards=award)
        assert (hold.slices[1]["state"], hold.slices[1]["until"]) == ("stated", time(15))


# Working keys at the record keeper

def working_key(per_operation, *purposes, keeper=None, total=None, **members):
    entry = {**UNIT, "record_keeper": keeper and who(keeper), "max_per_operation": str(per_operation),
             "max_total": str(per_operation if total is None else total)}
    return identity.Delegation(who("signer"), "k", ({"limits": [entry], "purposes": sorted(purposes), **members},))


def test_an_event_of_the_caller_pays_with_its_key():
    hold = confirmed(table())
    event = {"slice_id": "a", "issuer": who("buyer"), "result": "met"}
    for given in (working_key(60, "serve"), working_key(60, "spend"), working_key(59, "serve", "spend"),
                  working_key(60, "serve", "spend", keeper="other")):
        refused("NOT_AUTHORIZED", hold.event, when(2), **event, delegation=given)
        assert states(hold.event(when(2), **{**event, "result": "not-met"}, delegation=given))["a"] == "final"
    for given in (working_key(60, "serve", "spend"), working_key(60, "serve", "spend", keeper="keeper", total=0)):
        assert hold.event(when(2), **event, delegation=given).released == 60
    two = identity.Delegation(who("buyer"), "k", (*working_key(60, "serve").records,
                                                  *working_key(60, "spend").records))
    refused("NOT_AUTHORIZED", hold.event, when(2), **event, delegation=two)
    # The maker states an event of somebody else's money and gives up nothing, so its key needs no limit.
    given = working_key(0, "serve")
    assert states(hold.event(when(2), slice_id="b", issuer=who("maker"), result="met",
                             delegation=given))["b"] == "stated"


def test_a_settlement_spends_with_the_key_of_each_person():
    order = table()
    hold, halves = confirmed(order), {"to_payee": "20", "to_caller": "40"}
    refused("NOT_AUTHORIZED", hold.receive, when(3), a_settlement(order, "buyer", **halves), working_key(19, "spend"))
    refused("NOT_AUTHORIZED", hold.receive, when(3), a_settlement(order, "buyer", **halves), working_key(20, "serve"))
    first = hold.receive(when(3), a_settlement(order, "buyer", **halves), working_key(20, "spend"))
    refused("NOT_AUTHORIZED", first.receive, when(4), a_settlement(order, "maker", **halves), working_key(39, "spend"))
    done = first.receive(when(4), a_settlement(order, "maker", **halves), working_key(40, "spend"))
    assert (done.released, done.cause("a")) == (20, "settlement")
    nothing = a_settlement(order, "buyer", to_payee="0", to_caller="60")
    assert hold.receive(when(3), nothing, working_key(0, "serve")) is not hold, "the caller gives up nothing"
    later = a_settlement(order, "buyer", deadline=time(500))
    assert hold.receive(when(3), later, working_key(0, "serve")) is not hold, "a deadline costs nothing"
    assert first.settle(when(4), signers=[who("buyer"), who("maker")], slice_id="a", **halves, deadline=None,
                        delegations={who("buyer"): working_key(20, "spend")}).released == 20
    refused("NOT_AUTHORIZED", first.settle, when(4), signers=[who("buyer"), who("maker")], slice_id="a", **halves,
            deadline=None, delegations={who("maker"): working_key(39, "spend")})


# After a pause of the record keeper

HOUR = 3_600


def test_a_pause_gives_everybody_an_hour_more_than_it_lasted():
    order = an_order(part("a", "maker", 5, "buyer", 1000), part("b", "maker", 5, "maker", 1000),
                     part("c", "maker", 5, "buyer", 5000), object_within_seconds=500,
                     confirm_by=time(600))
    hold = confirmed(order).event(when(100), slice_id="b", issuer=who("maker"), result="met")
    hold = hold.dispute(when(200), dispute_id="d", issuer=who("buyer"), slice_ids=["c"])
    after = hold.pause(when(300), when(900))
    more = 600 + HOUR
    assert [entry["until"] for entry in after.slices] == [time(1000 + more), time(600 + more), time(200 + DAY + more)]
    assert after.next_decision("d") == when(200 + DAY // 2 + more)
    assert after.pause(when(300), when(900)) is after and after.revision == hold.revision + 1
    award = [{"slice_id": "c", "to_payee": "5", "to_caller": "0", "met": True}]
    ended = after.decide(when(200 + DAY // 2 + more), dispute_id="d", issuer=who("arbiter"), awards=award)
    assert ended.released == 10, "the time for objections to b has ended as well"
    assert hold.pause(when(250), when(550)) is hold and hold.next_change == when(600), "300 seconds are no pause"


def test_a_pause_does_not_move_what_had_passed_before_it():
    order = an_order(part("a", "maker", 5, "buyer", 100), part("b", "maker", 5, "buyer", 5000))
    equal = confirmed(order).pause(when(100), when(1000))
    assert equal.slices[0]["until"] == time(1000 + HOUR)
    hold = confirmed(order).pause(when(101), when(1000))
    assert states(hold) == {"a": "final", "b": "waiting"} and hold.recorded_at == when(1000)
    assert hold.slices[1]["until"] == time(5000 + 899 + HOUR)
    assert new_hold(order).pause(when(5), when(1000)).state == "lapsed", "confirm_by never moves"
    early = new_hold(an_order(part("a", "maker", 5, "buyer", 100), confirm_by=time(90))).pause(when(1), when(80))
    assert early.slices[0]["until"] == time(100)
    longer = an_order(part("a", "maker", 5, "buyer", 1000), confirm_by=time(900), expires_at=time(900))
    held = new_hold(longer).pause(when(1), when(800))
    assert (held.state, held.slices[0]["until"]) == ("reserved", time(1000 + 799 + HOUR))


def test_a_pause_moves_a_time_at_its_first_note_but_not_before():
    order = an_order(part("a", "maker", 5, "buyer", 5000), part("b", "maker", 5, "buyer", 5000, "a"),
                     object_within_seconds=10)
    for begins in (15, 16):
        hold = confirmed(order).event(when(5), slice_id="b", issuer=who("buyer"), result="met")
        hold = hold.pause(when(begins), when(1000))
        if begins == 15:
            assert hold.slices[1]["until"] == time(1000 + HOUR)
            continue
        assert hold.slices[1]["until"] == time(15)
        ended = hold.event(when(1010), slice_id="a", issuer=who("buyer"), result="met").tick(when(1020))
        assert ended.state == "finished", "b waited for a, and not for its objections"
    hold = confirmed(order).dispute(when(100), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    half = 100 + DAY // 2
    for start in (half, half + 1):
        after = hold.pause(when(start), when(start + 900))
        assert after.next_decision("d") == when(half + (900 + HOUR if start == half else 0))
        assert after.slices[0]["until"] == time(100 + DAY + 900 + HOUR)


def test_a_pause_that_ends_before_it_begins_does_not_let_time_pass():
    hold = confirmed(table())
    assert hold.pause(when(9000), when(50)) is hold


def test_an_event_in_a_dispute_with_a_pause_keeps_its_whole_time():
    order = an_order(part("a", "maker", 5, "buyer", 9000), object_within_seconds=500)
    hold = confirmed(order).dispute(when(100), dispute_id="d", issuer=who("buyer"), slice_ids=["a"])
    hold = hold.event(when(150), slice_id="a", issuer=who("buyer"), result="not-met").pause(when(200), when(700))
    award = [{"slice_id": "a", "to_payee": "5", "to_caller": "0", "met": True}]
    half = 150 + DAY // 2 + 500 + HOUR
    refused("NOT_CURRENT", hold.decide, when(half - 1), dispute_id="d", issuer=who("arbiter"), awards=award)
    assert hold.decide(when(half), dispute_id="d", issuer=who("arbiter"), awards=award).released == 5
    assert hold.slices[0]["until"] == time(150 + DAY + 500 + HOUR)
    assert hold.tick(when(150 + DAY + 500 + HOUR)).cause("a") == "undecided"


def test_a_hold_says_what_ended_each_slice():
    order = table(object_within_seconds=5)
    stated = confirmed(order).event(when(3), slice_id="b", issuer=who("maker"), result="met")
    assert (stated.cause("a"), stated.cause("b")) == (None, "event")
    silent = stated.tick(when(500))
    assert [silent.cause(name) for name in "abc"] == ["silence", "dependency", "dependency"]
    assert new_hold(order).close(when(1)).cause("a") == "unconfirmed"
    # Only "a" was due. The carrier stated nothing, and its slice would have been paid for silence.
    paid = confirmed(order).settle(when(3), signers=[who("buyer")], slice_id="a", to_payee="60", to_caller="0",
                                   deadline=None)
    assert paid.cause("a") == "settlement"
    refused("BINDING_MISMATCH", paid.cause, "x")

    def give_back(hold, name, payee, amount):
        return hold.settle(when(4), signers=[who(payee)], slice_id=name, to_payee="0", to_caller=str(amount),
                           deadline=None)
    done = give_back(stated, "b", "designer", 30)
    assert (done.cause("b"), done.slices[1]["result"]) == ("settlement", "met"), "the event was recorded already"
    failed = give_back(confirmed(order), "a", "maker", 60)
    assert (failed.cause("a"), failed.slices[0]["result"], failed.next_change) == ("settlement", "not-met", when(9))
    assert failed.tick(when(9)).cause("a") == "settlement"


# Signed records from the parties

def test_the_hold_takes_only_records_about_its_own_order():
    quote, order, _, acceptance = purchase()
    hold = reserve(purchase())
    name = digest(acceptance)
    operation = {"type": "wwap.operation", "issuer": who("seller"), "acceptance_digest": name, "state": "accepted"}
    close = {"type": "wwap.close", "caller": who("buyer"), "audience": who("seller"), "acceptance_digest": name,
             "issued_at": time(2)}
    confirm = lambda **change: hold.receive(when(3), full("wwap.operation", {**operation, **change}))
    assert confirm().state == "confirmed"
    refused("NOT_AUTHORIZED", confirm, issuer=who("keeper"))
    refused("BINDING_MISMATCH", confirm, acceptance_digest=who("x"))
    refused("BINDING_MISMATCH", confirm, state="unknown")
    end = lambda **change: hold.receive(when(3), full("wwap.close", {**close, **change}))
    assert end().state == "closed"
    refused("NOT_AUTHORIZED", end, caller=who("maker"))
    refused("BINDING_MISMATCH", end, audience=who("keeper"))
    refused("OPERATION_KEY_CONFLICT", end, acceptance_digest=who("x"))
    refused("NOT_CURRENT", end, issued_at=time(400))
    refused("UNSUPPORTED_RECORD", hold.receive, when(3), FORMS["wwap.module"])
    for kind, members in (("wwap.operation", operation), ("wwap.close", close)):
        refused("MALFORMED", hold.receive, when(3), {**full(kind, members), "more": "x"})
    running = confirm()
    event = example("wwap.event", issuer=who("buyer"), order_digest=digest(order), slice_id="a", event="delivered")
    assert states(running.receive(when(4), event))["a"] == "final"
    refused("BINDING_MISMATCH", running.receive, when(4), {**event, "order_digest": who("x")})
    refused("BINDING_MISMATCH", running.receive, when(4), {**event, "event": "installed"})
    refused("BINDING_MISMATCH", running.receive, when(4), {**event, "slice_id": "x"})
    dispute = example("wwap.dispute", issuer=who("buyer"), order_digest=digest(order), slice_ids=["a"])
    refused("NOT_CURRENT", running.receive, when(4), {**dispute, "issued_at": time(400)})
    stopped = running.receive(when(4), dispute)
    refused("MALFORMED", stopped.receive, when(5), {**dispute, "more": "x"})
    reply = trade.check_record(example("wwap.dispute-answer", dispute_digest=digest(dispute), issuer=who("maker")),
                               "wwap.dispute-answer")
    refused("BINDING_MISMATCH", stopped.receive, when(5), {**reply, "dispute_digest": who("x")})
    refused("NOT_CURRENT", stopped.receive, when(5), {**reply, "issued_at": time(400)})
    heard = stopped.receive(when(5), reply)
    for name in ("seller", "designer", "carrier"):
        heard = heard.receive(when(5), {**reply, "issuer": who(name)})
    award = {"slice_id": "a", "to_payee": "60", "to_caller": "0", "met": True}
    decision = example("wwap.decision", issuer=who("arbiter"), order_digest=digest(order), awards=[award], owed=[],
                       dispute_id=dispute["dispute_id"], issued_at=time(5))
    refused("NOT_CURRENT", stopped.receive, when(5), decision)
    refused("NOT_CURRENT", heard.receive, when(5), {**decision, "issued_at": time(3)})
    assert heard.receive(when(5), decision).released == 60


def full(kind, members):
    """A record of Core with the members that matter here. The others are filler of the right form."""
    filler = {"wwap.operation": {"operation_id": "o" * 22, "operation_key": "k" * 22, "caller": who("buyer"),
                                 "revision": "1", "code": None, "answer_digest": None, "receipt_digest": None,
                                 "recorded_at": time(2)},
              "wwap.close": {"operation_key": "k" * 22, "nonce": "n" * 22}}[kind]
    members = {name: value for name, value in {**filler, **members}.items() if name != "type"}
    return {**records.build(kind, **members), "signatures": FORMS["wwap.module"]["signatures"]}


def a_settlement(order, issuer, name="a", **members):
    values = {"issuer": who(issuer), "order_digest": digest(order), "slice_id": name, "to_payee": None,
              "to_caller": None, "deadline": None, "issued_at": time(2), "expires_at": time(50), **members}
    return example("wwap.settlement", **values)


def test_a_settlement_waits_until_everyone_who_is_needed_has_signed():
    order = table()
    hold = confirmed(order)
    divided = {"to_payee": "20", "to_caller": "40"}
    first = hold.receive(when(3), a_settlement(order, "buyer", **divided))
    assert first.revision == hold.revision and states(first)["a"] == "waiting"
    assert first.receive(when(4), a_settlement(order, "buyer", **divided)) is first
    other = first.receive(when(4), a_settlement(order, "maker", to_payee="30", to_caller="30"))
    assert states(other)["a"] == "waiting", "the two did not agree to the same"
    done = stored(first).receive(when(5), a_settlement(order, "maker", **divided))
    assert (done.released, states(done)["a"]) == (20, "final")
    refused("NOT_AUTHORIZED", hold.receive, when(3), a_settlement(order, "carrier", **divided))
    refused("BINDING_MISMATCH", hold.receive, when(3), a_settlement(order, "buyer", "x", **divided))
    refused("BINDING_MISMATCH", hold.receive, when(3), a_settlement(order, "buyer", to_payee="1", to_caller="1"))
    refused("NOT_CURRENT", first.receive, when(4), a_settlement(order, "buyer", to_payee="1", to_caller="59"))


def test_nobody_settles_at_the_cost_of_somebody_who_did_not_sign():
    hold = confirmed(table())

    def settle(*names, to_payee=None, to_caller=None, deadline=None):
        return hold.settle(when(3), signers=[who(name) for name in names], slice_id="a", to_payee=to_payee,
                           to_caller=to_caller, deadline=deadline)
    for names in (["maker"], ["maker", "designer", "carrier"]):
        refused("NOT_AUTHORIZED", settle, *names, to_payee="60", to_caller="0")
    for name in ("buyer", "designer"):
        refused("NOT_AUTHORIZED", settle, name, to_payee="0", to_caller="60")
    everyone = ["buyer", "maker", "designer", "carrier"]
    for missing in everyone:
        refused("NOT_AUTHORIZED", settle, *[name for name in everyone if name != missing], deadline=time(150))
    assert settle(*everyone, deadline=time(150)).next_change == when(150)
    unfit = a_settlement(table(), "buyer")
    refused("BINDING_MISMATCH", hold.settlement, when(3), unfit)


def test_an_event_after_a_settlement_changes_nothing():
    settled = confirmed(table()).settle(when(3), signers=[who("buyer")], slice_id="a", to_payee="60",
                                        to_caller="0", deadline=None)
    late = settled.event(when(4), slice_id="a", issuer=who("buyer"), result="not-met")
    assert late is settled and late.cause("a") == "settlement"


def test_an_old_offer_to_settle_loses_its_force():
    order = table()
    divided = {"to_payee": "20", "to_caller": "40"}
    hold = confirmed(order).receive(when(3), a_settlement(order, "buyer", **divided, expires_at=time(10)))
    late = hold.receive(when(10), a_settlement(order, "maker", **divided))
    assert states(late)["a"] == "waiting", "all of them are needed before the first one expires"
    refused("NOT_CURRENT", hold.receive, when(10), a_settlement(order, "maker", **divided, expires_at=time(10)))
    newer = hold.receive(when(4), a_settlement(order, "buyer", to_payee="1", to_caller="59", issued_at=time(4)))
    replaced = newer.receive(when(5), a_settlement(order, "maker", **divided))
    assert states(replaced)["a"] == "waiting", "the later offer of the buyer replaced the first one"
    refused("NOT_CURRENT", newer.receive, when(5), a_settlement(order, "buyer", **divided, expires_at=time(11)))


def test_a_settlement_divides_money_or_moves_a_deadline():
    order = table()
    both = {"to_payee": "60", "to_caller": "0"}
    for change in ({**both, "deadline": time(400)}, {}, {"to_payee": "60"}, {"to_payee": "1", "deadline": time(400)}):
        refused("BINDING_MISMATCH", trade.check_record, a_settlement(order, "buyer", **change), "wwap.settlement")
    trade.check_record(a_settlement(order, "buyer", **both), "wwap.settlement")
    moved = confirmed(order)
    for name in ("buyer", "maker", "designer"):
        moved = moved.receive(when(3), a_settlement(order, name, deadline=time(150)))
    assert states(moved)["a"] == "waiting" and moved.next_change == when(100), "the carrier waits for the maker too"
    moved = moved.receive(when(3), a_settlement(order, "carrier", deadline=time(150)))
    assert moved.next_change == when(150)
    refused("NOT_CURRENT", confirmed(order).receive, when(3), a_settlement(order, "buyer", deadline=time(100)))
    ring = confirmed(an_order(part("a", "maker", 1), part("b", "buyer", 1, "ben", 100, "a"),
                              part("c", "maker", 1, "ben", 100, "b")))
    assert ring.settle(when(3), signers=[who("buyer"), who("maker")], slice_id="a", to_payee=None, to_caller=None,
                       deadline=time(101)).revision == 3
    assert [entry["until"] for entry in moved.slices] == [time(150), time(250), time(350)], \
        "the others get the same time more"
    stated = moved.event(when(4), slice_id="b", issuer=who("maker"), result="met")
    everyone = [who(name) for name in ("buyer", "designer", "carrier")]
    refused("NOT_CURRENT", stated.settle, when(5), signers=everyone, slice_id="b", to_payee=None, to_caller=None,
            deadline=time(500))


# Holds that other people receive

def test_a_hold_has_to_fit_its_order():
    papers = quote, order, _, acceptance = purchase()
    hold = reserve(papers)
    record = hold.record()
    slices = record["slices"]
    trade.check_hold(order, record)
    trade.check_hold(order, {**record, "slices": [{**slices[0], "until": time(101)}, *slices[1:]]})
    wrong = [{"subject": who("x")}, {"issuer": who("other")}, {"caller": who("other")}, {"acceptance_digest": who("x")},
             {"slices": slices[1:]}, {"slices": [{**slices[0], "held": "59"}, *slices[1:]]},
             {"state": "finished"}, {"state": "lapsed"},
             {"state": "confirmed", "slices": [{**slices[0], "held": "50", "released": "10"}, *slices[1:]]},
             {"slices": [{**slices[0], "state": "stated"}, *slices[1:]]},
             {"slices": [{**slices[0], "until": time(99)}, *slices[1:]]}]
    for change in wrong:
        refused("BINDING_MISMATCH", trade.check_hold, order, {**record, **change}, digest(acceptance))
    refused("MALFORMED", trade.check_hold, order, {**record, "revision": "0"})
    paid = [{**entry, "state": "final", "held": "0", "released": entry["held"], "result": "met", "until": None}
            for entry in slices]
    trade.check_hold(order, {**record, "state": "finished", "slices": paid})
    back = [{**entry, "released": "0", "returned": entry["released"], "result": "not-met"} for entry in paid]
    trade.check_hold(order, {**record, "state": "closed", "slices": back})
    for ended in (paid, [{**back[0], "result": "met"}, *back[1:]],
                  [{**back[0], "released": back[0]["returned"], "returned": "0"}, *back[1:]]):
        for state in ("closed", "lapsed"):
            refused("BINDING_MISMATCH", trade.check_hold, order, {**record, "state": state, "slices": ended})
    refused("BINDING_MISMATCH", trade.check_hold, order, {**record, "state": "confirmed", "slices": paid})


def test_a_hold_can_list_its_slices_in_any_order():
    papers = _, order, _, _ = purchase()
    hold = reserve(papers).confirm(when(3))
    first, second = hold.record(), hold.event(when(4), slice_id="a", issuer=who("buyer"), result="met").record()
    turned = {**second, "slices": second["slices"][::-1], "signatures": FORMS["wwap.hold"]["signatures"]}
    trade.check_hold(order, trade.check_record(turned, "wwap.hold"))
    trade.check_hold_change(first, turned)
    refused("BINDING_MISMATCH", trade.check_hold, order, {**turned, "slices": [*turned["slices"], turned["slices"][0]]})
    paid_twice = {**turned, "revision": "9", "slices": [{**entry, "released": "0", "returned": "60"}
                                                        if entry["slice_id"] == "a" else entry
                                                        for entry in turned["slices"]]}
    with pytest.raises(Contradiction):
        trade.check_hold_change(turned, paid_twice)


def test_each_slice_of_a_hold_has_the_members_of_its_state():
    record = reserve(purchase()).record()
    trade.check_record({**record, "signatures": FORMS["wwap.hold"]["signatures"]}, "wwap.hold")
    signed, first = {**record, "signatures": FORMS["wwap.hold"]["signatures"]}, record["slices"][0]
    final = {"state": "final", "held": "0", "released": "60", "result": "met", "until": None}
    for change in ({"until": None}, {"result": "met"}, {"state": "stated"}, {**final, "until": time(5)},
                   {**final, "result": None}, {**final, "held": "60", "released": "0"}):
        refused("BINDING_MISMATCH", trade.check_record,
                {**signed, "slices": [{**first, **change}, *record["slices"][1:]]}, "wwap.hold")
    for change in ({}, {"slices": [first]}, {"slices": [{**first, "slice_id": "all"}], "state": "reserved"}):
        refused("BINDING_MISMATCH", trade.check_record, {**signed, "acceptance_digest": None, **change}, "wwap.hold")
    named = {"acceptance_digest": None, "slices": [{**first, "slice_id": "all"}], "state": "confirmed"}
    trade.check_record({**signed, **named}, "wwap.hold")


def test_two_holds_that_cannot_both_be_true_are_proof():
    hold = confirmed(table(object_within_seconds=5))
    stated = hold.event(when(3), slice_id="a", issuer=who("buyer"), result="met")
    first, second, third = hold.record(), stated.record(), stated.tick(when(10)).record()
    for later in (second, third, first):
        trade.check_hold_change(first, later)
        assert trade.hold_that_counts(later, first) == later
    open_again = {**third, "slices": [third["slices"][0], *first["slices"][1:]], "state": "confirmed", "revision": "4"}
    trade.check_hold_change(open_again, {**third, "revision": "5", "previous": digest(open_again)})  # a slice that was final stays the same
    dearer = {**third, "revision": "9", "slices": [{**third["slices"][0], "released": "61"}, *third["slices"][1:]]}
    assert trade.hold_that_counts(third, dearer) == third, "of two that contradict each other the lower one counts"
    taken_back = {**third, "revision": "9", "slices": first["slices"]}  # final slices never open again
    changed = {**third, "revision": "9", "slices": [{**third["slices"][0], "released": "0", "returned": "60"},
                                                    *third["slices"][1:]]}
    for one, other in ((first, {**second, "revision": first["revision"]}),
                       (first, {**first, "state": "closed", "revision": "3"}),
                       (first, {**second, "hold_id": "another"}), (second, {**first, "revision": "9"}),
                       (third, taken_back), (third, changed)):
        for pair in ((one, other), (other, one)):
            with pytest.raises(Contradiction) as caught:
                trade.check_hold_change(*pair)
            assert {digest(record) for record in caught.value.records} == {digest(one), digest(other)}
            assert caught.value.code == "BINDING_MISMATCH"
    assert trade.hold_that_counts(third, changed) == changed == trade.hold_that_counts(changed, third)


def test_the_states_of_a_hold_follow_each_other():
    later = {"reserved": ("confirmed", "lapsed", "closed", "finished"), "confirmed": ("finished",)}
    record = confirmed(table()).record()
    states = ("reserved", "confirmed", "lapsed", "closed", "finished")
    for one in states:
        for other in states:
            pair = {**record, "state": one}, {**record, "state": other, "revision": "7"}
            if one == other and one in ("reserved", "confirmed") or other in later.get(one, ()):
                trade.check_hold_change(*pair)
            else:
                with pytest.raises(Contradiction):
                    trade.check_hold_change(*pair)


def test_the_caller_replaces_only_a_purchase_that_cannot_cost_anything():
    hold = new_hold(table())
    for safe in (hold.tick(when(10)), hold.close(when(1)), confirmed(table()).tick(when(500))):
        assert trade.may_replace(safe.record()) and trade.seller_state(safe.record()) == "failed" and safe.ended
        refused("NOT_CURRENT", trade.order_answer, safe.record())
    paid = confirmed(table()).event(when(3), slice_id="a", issuer=who("buyer"), result="met")
    for open_ in (hold, confirmed(table()), paid):
        assert not trade.may_replace(open_.record()) and trade.seller_state(open_.record()) == "accepted"
        assert not open_.ended
    record = hold.record()
    nothing = [{**entry, "held": "0"} for entry in record["slices"]]
    assert not trade.may_replace({**record, "slices": nothing}), "only a hold that has ended is safe"
    finished = paid.tick(when(500)).record()
    assert not trade.may_replace(finished) and trade.seller_state(finished) == "ready"
    content, data = trade.order_answer(finished)
    assert data == canonical(finished) and content["digest"] == raw_digest(data) and content["size"] == str(len(data))
    assert content["media_type"] == "application/json"


# Payments

def a_payment_for(what=None, amount=30, **members):
    return trade.check_record(example("wwap.payment", **{
        "issuer": who("shop"), "record_keeper": who("keeper"), "payee": who("ana"), "amount": money(amount),
        "for": what, "expires_at": time(50), **members}), "wwap.payment")


def paid(payment, at=10, free=100, used=0, **members):
    return trade.decide_payment(payment, record_keeper=who("keeper"), at=when(at), free=free, used=used, **members)


def test_a_payment_is_decided_once_and_in_time():
    payment = a_payment_for()
    assert paid(payment, free=30) == "booked" and paid(payment, at=49) == "booked"
    refused("FUNDS_NOT_AVAILABLE", paid, payment, free=29)
    refused("NOT_CURRENT", paid, a_payment_for(issued_at=time(400), expires_at=time(500)))
    for result in ("booked", "refused"):
        assert paid(payment, at=99, free=0, earlier=(digest(payment), result)) == result
    refused("OPERATION_KEY_CONFLICT", paid, payment, at=99, earlier=(who("another one"), "booked"))
    assert paid(payment, at=50) == "refused", "its last instant is too late"
    refused("BINDING_MISMATCH", paid, a_payment_for(who("something")), pays=None)


def test_a_late_payment_is_refused_for_good_whatever_else_is_wrong():
    decision = example("wwap.decision", owed=[{"from": who("maker"), "to": who("buyer"), "amount": "5"}])
    payment = a_payment_for(digest(decision))
    wrong = trade.payable_award(decision, table(), who("shop"))
    refused("NOT_AUTHORIZED", paid, payment, pays=wrong)
    assert paid(payment, at=50, pays=wrong) == paid(payment, at=50, pays=None) == "refused"
    assert paid(payment, at=50, free=0, delegation=working_key(1, "serve")) == "refused"


def test_a_decision_is_paid_by_each_person_that_it_names():
    owed = [{"from": who(name), "to": who("buyer"), "amount": amount}
            for name, amount in (("maker", "5"), ("carrier", "7"), ("maker", "6"))]
    decision = example("wwap.decision", owed=owed)
    assert trade.payable_award(decision, table(), who("maker"), booked=4).open == 7
    assert trade.payable_award(decision, table(), who("carrier")).open == 7
    assert trade.payable_award({**decision, "owed": []}, table(), who("maker")) is None
    pays = trade.payable_award(decision, table(), who("maker"))
    good = {"issuer": who("maker"), "payee": who("buyer")}
    assert paid(a_payment_for(digest(decision), 11, **good), pays=pays) == "booked"
    refused("BINDING_MISMATCH", paid, a_payment_for(digest(decision), 12, **good), pays=pays)
    refused("BINDING_MISMATCH", paid, a_payment_for(digest(decision), 11, **{**good, "payee": who("x")}), pays=pays)


def test_a_payment_with_a_working_key_keeps_to_its_limits():
    payment = a_payment_for()
    enough = working_key(30, "spend", total=100)
    assert paid(payment, delegation=enough, used=70) == "booked"
    refused("NOT_AUTHORIZED", paid, payment, delegation=enough, used=71)
    refused("NOT_AUTHORIZED", paid, payment, delegation=working_key(29, "spend", total=100))
    refused("NOT_AUTHORIZED", paid, payment, delegation=working_key(30, "serve", total=100))
    refused("NOT_AUTHORIZED", paid, payment, delegation=working_key(30, "spend", keeper="other", total=100))
    with pytest.raises(ValueError, match="has used"):
        paid(payment, delegation=enough, used=None)
    assert paid(payment, used=None) == "booked", "identity keys have no limit"


# Set-off of debts

def debt(debtor, creditor, amount, amount_unit=0, **members):
    unit = {**UNIT, "exponent": amount_unit}
    return example("wwap.obligation", **{"debtor": who(debtor), "creditor": who(creditor),
                                         "amount": money(amount, unit),
                                         "matures_at": time(5), "source": who("agreement"), **members})


def proposal(*debts, reduce, issued_at=10):
    """A proposal that takes `reduce` from each debt, with the right positions."""
    entries = sorted(({"obligation_digest": digest(item), "debtor": item["debtor"], "creditor": item["creditor"],
                       **UNIT, "open": item["amount"]["amount"], "reduce": str(reduce)} for item in debts),
                     key=lambda entry: entry["obligation_digest"])
    change = {}
    for entry in entries:
        change[entry["debtor"]] = change.get(entry["debtor"], 0) + reduce
        change[entry["creditor"]] = change.get(entry["creditor"], 0) - reduce
    positions = [{"party": party, "changes": [{**UNIT, "delta": str(delta)}] if delta else []}
                 for party, delta in change.items()]
    return example("wwap.clearing-proposal", decider=who("decider"), entries=entries, positions=positions,
                   decide_by=time(60), issued_at=time(issued_at))


CIRCLE = [debt("ana", "ben", 50), debt("ben", "cem", 70), debt("cem", "ana", 40)]


def own_books(party, **changes):
    return {digest(item): trade.OwnDebt(**{
        "debtor": item["debtor"], "creditor": item["creditor"], **UNIT, "open": int(item["amount"]["amount"]),
        "due": trade.is_due(item, when(10)), **changes})
        for item in CIRCLE if who(party) in (item["debtor"], item["creditor"])}


def test_a_debt_is_due_at_the_instant_of_the_proposal():
    late = debt("ana", "ben", 5, matures_at=time(11))
    assert trade.is_due(late, when(11)) and not trade.is_due(late, when(10))
    assert trade.is_due(late, when(10), agreed_earlier=True)


def test_one_set_off_reduces_a_debt_once():
    owed = debt("ana", "ben", 50)
    first, again = trade.Reduction("d", 20, when(20)), trade.Reduction("d", 10, when(20))
    assert trade.open_part(owed, {}, [first, first]) == 30, "the same entry twice is one entry"
    refused("BINDING_MISMATCH", trade.open_part, owed, {}, [first, again])
    paid = {"p": {"issuer": who("ben"), "sequence": "1", "previous": None, "kind": "paid", "amount": "5", "open": "25",
                  "recorded_at": time(20)}}
    assert trade.open_part(owed, paid, [first]) == 25, "at one instant the set-off comes first"
    refused("BINDING_MISMATCH", trade.open_part, owed, {}, [trade.Reduction("d", 51, when(20))])
    late = {"p": {**paid["p"], "kind": "expired", "open": "45"}}
    refused("BINDING_MISMATCH", trade.open_part, owed, late)
    assert trade.open_part(owed, late, can_expire=True) == 45


def test_a_proposal_is_checked_whole():
    trade.check_record(proposal(*CIRCLE, reduce=1), "wwap.clearing-proposal")
    good = proposal(*CIRCLE, reduce=40)
    trade.check_record(good, "wwap.clearing-proposal")
    assert sorted(trade.clearing_parties(good)) == sorted(who(name) for name in ("ana", "ben", "cem"))
    chain = proposal(CIRCLE[0], reduce=5)
    entry = {**UNIT, "asset_id": "energy:kwh", "delta": "0"}
    for number, position in enumerate(chain["positions"]):
        changed = [*chain["positions"]]
        changed[number] = {**position, "changes": [entry, *position["changes"]]}
        refused("BINDING_MISMATCH", trade.check_clearing, {**chain, "positions": changed})
        changed[number] = {**position, "changes": [*position["changes"], entry]}
        refused("MALFORMED", trade.check_clearing, {**chain, "positions": changed})
        for delta in ("+5", "05", "-0", 5):
            changed[number] = {**position, "changes": [{**UNIT, "delta": delta}]}
            refused("MALFORMED", trade.check_clearing, {**chain, "positions": changed})
    twice = {**good, "positions": [*good["positions"], good["positions"][0]]}
    refused("BINDING_MISMATCH", trade.check_clearing, twice)
    entries = [{**good["entries"][0], "exponent": 2}, *good["entries"][1:]]
    refused("ASSET_MISMATCH", trade.check_clearing, {**good, "entries": entries})


def test_a_party_compares_a_proposal_with_its_own_books():
    good = proposal(*CIRCLE, reduce=40)
    trade.check_own_entries(good, who("ana"), own_books("ana"))
    refused("BINDING_MISMATCH", trade.check_own_entries, good, who("dan"), own_books("ana"))
    refused("BINDING_MISMATCH", trade.check_own_entries, good, who("ana"), {})
    for change in ({"debtor": who("x")}, {"creditor": who("x")}, {"asset_id": "x"}, {"exponent": 3}, {"open": 39},
                   {"reserved": 11}):
        refused("BINDING_MISMATCH", trade.check_own_entries, good, who("ana"), own_books("ana", **change))
    more = {**good, "entries": [{**entry, "open": str(int(entry["open"]) + 1)} for entry in good["entries"]]}
    refused("BINDING_MISMATCH", trade.check_own_entries, more, who("ana"), own_books("ana"))
    for change in ({"disputed": True}, {"set_off_allowed": False}):
        refused("NOT_AUTHORIZED", trade.check_own_entries, good, who("ana"), own_books("ana", **change))
    refused("NOT_CURRENT", trade.check_own_entries, good, who("ana"), own_books("ana", due=False))
    wrong = [position if position["party"] == who("ana") else {**position, "changes": [{**UNIT, "delta": "1"}]}
             for position in good["positions"]]
    refused("BINDING_MISMATCH", trade.check_own_entries, {**good, "positions": wrong}, who("ana"), own_books("ana"))


def test_a_consent_shows_the_own_position_and_gives_up_the_own_claims():
    plan = proposal(CIRCLE[0], CIRCLE[1], reduce=30)
    own = {position["party"]: position for position in plan["positions"]}
    consent = example("wwap.clearing-consent", proposal_digest=digest(plan), issuer=who("ana"),
                      position=own[who("ana")])
    trade.check_record(consent, "wwap.clearing-consent")
    trade.check_clearing_consent(plan, consent)
    refused("BINDING_MISMATCH", trade.check_clearing_consent, plan, {**consent, "proposal_digest": who("x")})
    refused("BINDING_MISMATCH", trade.check_clearing_consent, plan, {**consent, "position": own[who("cem")]})
    refused("NOT_AUTHORIZED", trade.check_clearing_consent, plan, {**consent, "issuer": who("dan")})
    refused("BINDING_MISMATCH", trade.check_record, {**consent, "issuer": who("ben")}, "wwap.clearing-consent")
    unsorted = {**own[who("ana")], "changes": [{**UNIT, "delta": "1"}, {**UNIT, "asset_id": "a:b", "delta": "1"}]}
    refused("MALFORMED", trade.check_record, {**consent, "position": unsorted}, "wwap.clearing-consent")
    asset = (UNIT["asset_id"], UNIT["exponent"])
    assert [trade.set_off_amounts(plan, who(name)) for name in ("ana", "ben", "cem")] == [{}, {asset: 30}, {asset: 30}]


def test_the_decider_commits_only_with_every_consent_in_time():
    plan = proposal(*CIRCLE, reduce=40)
    everyone = {who(name): when(20) for name in ("ana", "ben", "cem")}
    assert trade.clearing_result(plan, everyone, when(21)) == "committed"
    assert trade.clearing_result(plan, everyone, when(90)) == "committed"
    two = {who("ana"): when(20), who("ben"): when(20)}
    assert trade.clearing_result(plan, two, when(59)) is None
    assert trade.clearing_result(plan, two, when(60)) == "abandoned"
    assert trade.clearing_result(plan, {**everyone, who("cem"): when(60)}, when(60)) == "abandoned"


def test_a_decision_without_every_consent_changes_nothing():
    plan = proposal(*CIRCLE, reduce=40)
    name = digest(plan)
    consents = [example("wwap.clearing-consent", proposal_digest=name, issuer=position["party"], position=position)
                for position in plan["positions"]]
    decision = example("wwap.clearing-decision", proposal_digest=name, issuer=who("decider"), result="committed")
    assert trade.check_clearing_decision(plan, decision, consents) == "committed"
    assert trade.check_clearing_decision(plan, {**decision, "result": "abandoned"}) == "abandoned"
    refused("NOT_AUTHORIZED", trade.check_clearing_decision, plan, decision, consents[1:])
    refused("BINDING_MISMATCH", trade.check_clearing_decision, plan, decision,
            [*consents[1:], {**consents[0], "proposal_digest": who("x")}])
    refused("NOT_AUTHORIZED", trade.check_clearing_decision, plan, {**decision, "issuer": who("ana")}, consents)
    elsewhere = {**decision, "proposal_digest": who("x")}
    refused("BINDING_MISMATCH", trade.check_clearing_decision, plan, elsewhere, consents)


def test_payments_lower_a_debt_like_a_set_off():
    owed = debt("ana", "ben", 50)
    change = {"issuer": who("ben"), "sequence": "1", "previous": None, "kind": "paid", "amount": "5", "open": "35",
              "recorded_at": time(20)}
    booked, later = trade.Reduction("payment", 10, when(19)), trade.Reduction("offline payment", 35, when(21))
    assert trade.open_part(owed, {"c": change}, [later, booked]) == 0
    gap = {**change, "sequence": "3", "previous": "c", "amount": "1", "open": "34"}
    refused("BINDING_MISMATCH", trade.open_part, owed, {"c": change, "e": gap}, [booked])
    assert trade.open_part(owed, {"c": change, "e": {**gap, "sequence": "2"}}, [booked]) == 34
    refused("BINDING_MISMATCH", trade.open_part, owed, {"c": change}, [later, booked, trade.Reduction("x", 1, when(9))])


def test_a_passed_debt_is_owed_once():
    old = debt("ben", "ana", 100)
    new = debt("ben", "cem", 30, source=digest(old))
    assert trade.passed_on(old, new, 100, 30) == {who("ana"): 70, who("cem"): 30}
    assert trade.passed_on(old, new, 100, 0) == {who("ana"): 100}, "until ana releases, she alone is paid"
    refused("BINDING_MISMATCH", trade.passed_on, old, new, 100, 29)
    refused("BINDING_MISMATCH", trade.passed_on, old, new, 29, 30)
    other = debt("ben", "cem", 30, source=digest(old), amount_unit=2)
    refused("ASSET_MISMATCH", trade.passed_on, old, other, 100, 30)


def test_a_decider_that_signed_both_results_voids_the_set_off():
    start = trade.Reservation("me", ("me", "ana", "ben"))
    for results in (("committed", "abandoned"), ("abandoned", "committed")):
        one = start.decided(results[0])
        both = one.decided(results[1])
        assert both.decider_contradicted_itself and not one.decider_contradicted_itself
        assert (one.state, both.state) == ("reduced" if results[0] == "committed" else "free", "free")
    with pytest.raises(ValueError):
        start.decided("perhaps")
    with pytest.raises(ValueError):
        trade.Reservation("dan", ("me", "ana"))


def test_a_party_that_lost_answers_waits_for_every_other_party():
    start = trade.Reservation("me", ("me", "ana", "ben")).restored()
    assert start.missing == {"ana", "ben"} and stored(start) == start
    assert trade.Reservation("me", ("me", *"edcba")).restored().to_dict()["missing"] == list("abcde")
    first = start.reminded("ana", {"1": "refuse"})
    assert first.release("2") is first and first.decided("abandoned").state == "reserved"
    done = first.decided("abandoned").reminded("ben", {"1": "refuse"})
    assert (done.state, done.answers) == ("free", {"1": "refuse"})
    # Ana got an agreement and Ben a refusal. Only the agreement can have ended the set-off for somebody.
    for order in ("ana", "ben"), ("ben", "ana"):
        state = start
        for party in order:
            state = state.reminded(party, {"1": "agree" if party == "ana" else "refuse"})
        assert state.answers == {"1": "agree"}
    for party in ("me", "dan"):
        refused("NOT_AUTHORIZED", start.reminded, party, {})
    refused("MALFORMED", start.reminded, "ana", {"0": "agree"})
    refused("MALFORMED", start.reminded, "ana", {"1": "perhaps"})


def test_an_answer_to_a_number_never_changes():
    agreed = trade.Reservation("me", ("me", "ana", "ben")).release("1")
    assert agreed.release("1", willing=False) is agreed and agreed.answers == {"1": "agree"}
    refused_one = agreed.answered("1", "ben", "refuse")
    assert refused_one.contradicting_parties == set()
    assert refused_one.answered("1", "ben", "agree").contradicting_parties == {"ben"}
    for number in ("0", "01", "x", "1" * 39):
        refused("MALFORMED", agreed.release, number)
        refused("MALFORMED", agreed.answered, number, "ana", "agree")
    refused("MALFORMED", agreed.answered, "1", "ana", "perhaps")
    for party in ("dan", "me"):
        refused("NOT_AUTHORIZED", agreed.answered, "1", party, "agree")
    one = agreed.answered("1", "ana", "agree")
    assert one.state == "reserved", "Ben has not agreed yet"
    assert one.answered("1", "ben", "agree").state == "free"


def test_no_decision_applies_while_an_own_agreement_stands():
    agreed = trade.Reservation("me", ("me", "ana", "ben")).release("1")
    for result, state in (("committed", "reduced"), ("abandoned", "free")):
        waiting = agreed.decided(result)
        assert waiting.state == "reserved"
        assert waiting.answered("1", "ben", "refuse").state == state
        assert waiting.release("2").answered("1", "ben", "refuse").state == "reserved", "it agreed to the next number"
    both = agreed.decided("committed").decided("abandoned")
    assert both.state == "reserved" and both.answered("1", "ben", "refuse").state == "free"


def test_the_agreement_of_all_ends_a_reservation_in_any_order():
    early = trade.Reservation("me", ("me", "ana", "ben")).answered("1", "ana", "agree").answered("1", "ben", "agree")
    assert early.state == "reserved" and early.release("1").state == "free"
    assert early.release("1", willing=False).state == "reserved"
    reduced = early.decided("committed")
    assert (reduced.state, reduced.release("1").answers) == ("reduced", {"1": "refuse"})


def test_a_set_off_keeps_a_bounded_number_of_answers(monkeypatch):
    monkeypatch.setattr(trade, "MAX_RELEASE_NUMBERS", 2)
    full = trade.Reservation("me", ("me", "ana")).answered("1", "ana", "refuse").release("2", willing=False)
    refused("TOO_LARGE", full.answered, "3", "ana", "refuse")
    refused("TOO_LARGE", full.release, "3")
    assert full.release("1").answers["1"] == "agree"


# Payments while offline

@cache
def holder_key(seed=b"h"):
    return suites.KeyPair(FAST, *slh_dsa.generate(FAST, seed * (3 * slh_dsa.SETS[FAST].n)))


def an_allowance(**members):
    return example("wwap.allowance", **{
        "holder": identity.key_object(holder_key()), "payee": None, "ceiling": money(100), "not_before": time(0),
        "expires_at": time(50), "present_by": time(90), **members})


def a_payment(allowance, **members):
    values = {"allowance_digest": digest(allowance), "payee": who("baker"), "amount": money(30), "sequence": "1",
              "previous": None, "issued_at": time(20), **members}
    return example("wwap.offline-payment", **values)


def test_an_offline_payment_is_signed_by_the_holder():
    allowance = an_allowance()
    record = a_payment(allowance)
    unsigned = {name: value for name, value in record.items() if name != "signatures"}
    signed = identity.attach(unsigned, holder_key())
    trade.check_offline_payment(allowance, trade.check_record(signed, "wwap.offline-payment"))
    signature = signed["signatures"][0]
    another = identity.key_object(holder_key(b"x"))["key_id"]
    damaged = ("B" if signature["value"][0] == "A" else "A") + signature["value"][1:]
    for signatures in ([{**signature, "value": damaged}], [{**signature, "key_id": another}],
                       [{**signature, "suite": "slh-dsa-shake-128s"}], [signature, {**signature, "key_id": another}]):
        refused("SIGNATURE_INVALID", trade.check_offline_payment, allowance, {**record, "signatures": signatures})
    unknown = an_allowance(holder={**allowance["holder"], "suite": "urn:example:suite"})
    refused("UNSUPPORTED_SUITE", trade.check_offline_payment, unknown, {**record, "allowance_digest": digest(unknown)})


def test_an_offline_payment_keeps_to_its_allowance(monkeypatch):
    monkeypatch.setattr(trade, "_check_holder_signature", lambda holder, payment: None)
    allowance, named = an_allowance(), an_allowance(payee=who("baker"))
    trade.check_offline_payment(allowance, a_payment(allowance, amount=money(100), issued_at=time(0)))
    trade.check_offline_payment(named, a_payment(named))
    trade.check_offline_payment(allowance, a_payment(allowance, amount=money(1)))
    for code, change in (("BINDING_MISMATCH", {"allowance_digest": who("x")}),
                         ("MALFORMED", {"amount": money(0)}),
                         ("BINDING_MISMATCH", {"amount": money(101)}), ("NOT_CURRENT", {"issued_at": time(-1)}),
                         ("NOT_CURRENT", {"issued_at": time(50)}),
                         ("ASSET_MISMATCH", {"amount": money(5, {**UNIT, "exponent": 2})})):
        refused(code, trade.check_offline_payment, allowance, a_payment(allowance, **change))
    refused("BINDING_MISMATCH", trade.check_offline_payment, named, a_payment(named, payee=who("other")))


def test_the_first_offline_payment_has_nothing_before_it():
    for change in ({"previous": who("x")}, {"sequence": "2"}):
        refused("BINDING_MISMATCH", trade.check_record, a_payment(an_allowance(), **change), "wwap.offline-payment")
    refused("MALFORMED", trade.check_record, a_payment(an_allowance(), sequence="0"), "wwap.offline-payment")


def test_a_payee_can_present_a_payment_after_the_last_offline_moment():
    trade.check_record(an_allowance(), "wwap.allowance")
    refused("BINDING_MISMATCH", trade.check_record, an_allowance(present_by=time(50)), "wwap.allowance")


def test_a_payee_sees_what_it_relies_on():
    named = an_allowance(payee=who("baker"), overflow="first")
    facts = trade.offline_facts(named, a_payment(named, sequence="3", previous=who("x")))
    assert facts == trade.OfflineFacts(30, 100, 3, when(90), "first", True)
    assert not trade.offline_facts(an_allowance(), a_payment(an_allowance())).names_payee


def test_a_payee_of_a_named_allowance_refuses_what_does_not_follow(monkeypatch):
    monkeypatch.setattr(trade, "_check_holder_signature", lambda holder, payment: None)
    named = an_allowance(payee=who("baker"))
    first = a_payment(named)
    second = a_payment(named, sequence="2", previous=digest(first), amount=money(70))
    trade.check_offline_payment(named, first, before=(None, 0))
    trade.check_offline_payment(named, second, before=(digest(first), 1), spent=30)
    refused("BINDING_MISMATCH", trade.check_offline_payment, named, second, before=(digest(first), 1), spent=31)
    refused("BINDING_MISMATCH", trade.check_offline_payment, named, second, before=(None, 0))


def test_a_record_keeper_signs_an_allowance_that_the_owner_can_pay():
    allowance = an_allowance(issuer=who("keeper"), owner=who("shop"))
    asked = {"record_keeper": who("keeper"), "at": when(5), "free": 100}
    trade.accept_allowance(allowance, {who("shop"): None}, **asked)
    refused("BINDING_MISMATCH", trade.accept_allowance, allowance, {who("shop"): None},
            **{**asked, "record_keeper": who("other")})
    refused("FUNDS_NOT_AVAILABLE", trade.accept_allowance, allowance, {who("shop"): None}, **{**asked, "free": 99})
    refused("NOT_CURRENT", trade.accept_allowance, allowance, {who("shop"): None}, **{**asked, "at": when(50)})
    refused("NOT_CURRENT", trade.accept_allowance, allowance, {who("shop"): None}, **{**asked, "at": when(-301)})
    both_signed = {who("shop"): None, who("keeper"): None}
    trade.check_allowance(allowance, both_signed)
    refused("BINDING_MISMATCH", trade.check_allowance, {**allowance, "present_by": time(50)}, both_signed)
    key_until_the_end = working_key(100, "spend", expires_at=time(90), total=150)
    trade.accept_allowance(allowance, {who("shop"): key_until_the_end}, **asked, used=50)
    refused("NOT_AUTHORIZED", trade.accept_allowance, allowance, {who("shop"): key_until_the_end}, **asked, used=51)
    # With several delegations of one key the longest one with the purpose has to last long enough.
    short = working_key(100, "spend", expires_at=time(89))
    refused("NOT_AUTHORIZED", trade.accept_allowance, allowance, {who("shop"): short}, **asked)
    both = identity.Delegation(who("shop"), "k", (*short.records, *key_until_the_end.records))
    trade.accept_allowance(allowance, {who("shop"): both}, **asked, used=0)
    with pytest.raises(ValueError, match="has used"):
        trade.accept_allowance(allowance, {who("shop"): both}, **asked)


@pytest.fixture
def marks(monkeypatch):
    use_marks(monkeypatch)


def test_owner_and_record_keeper_sign_an_allowance_with_different_purposes(marks):
    shop, keeper, stranger = person("shop"), person("keeper"), person("stranger")
    spend = delegation(shop, "shop-agent", "spend", limits=[limit(100, 1000, unit=(UNIT["asset_id"], 0))],
                       expires_at=time(9000), not_before=time(-900))
    book = delegation(keeper, "keeper-agent", "record-payment", expires_at=time(9000), not_before=time(-900))
    known = identity.gather(identity.Evidence([shop, keeper, stranger], [spend, book]))
    unsigned = an_allowance(issuer=digest(keeper), owner=digest(shop), signatures=[])
    asked = mark(unsigned, key("shop-agent"))
    given = trade.allowance_signers(asked, known, when(5))
    assert given.keys() == {digest(shop)} and given[digest(shop)].records == (spend,)
    refused("SIGNATURE_INVALID", trade.check_allowance, asked, given)
    alone = identity.gather(identity.Evidence([shop], [spend]))
    assert trade.allowance_signers(asked, alone, when(5)) == given, "nobody has asked the record keeper yet"
    refused("BINDING_MISMATCH", trade.allowance_signers, asked, identity.Known(), when(5))
    whole = mark(asked, key("keeper-agent"))
    given = trade.allowance_signers(whole, known, when(5))
    assert {name: found.records for name, found in given.items()} == {digest(shop): (spend,), digest(keeper): (book,)}
    trade.check_allowance(whole, given)
    by_identity_keys = mark(unsigned, key("shop-0"), key("keeper-0"))
    trade.check_allowance(whole, trade.allowance_signers(by_identity_keys, known, when(5)))
    refused("SIGNATURE_INVALID", trade.allowance_signers, mark(whole, key("stranger-0")), known, when(5))
    refused("SIGNATURE_INVALID", trade.allowance_signers, mark(unsigned, key("keeper-agent")), known, when(5))
    # A record keeper that pays with its own money signs once, for both.
    own = an_allowance(issuer=digest(shop), owner=digest(shop), signatures=[])
    alone = mark(own, key("shop-0"))
    trade.check_allowance(alone, trade.allowance_signers(alone, known, when(5)))
    refused("NOT_AUTHORIZED", trade.allowance_signers, mark(own, key("shop-agent")), known, when(5))
    refused("NOT_AUTHORIZED", trade.check_allowance, own, {digest(shop): working_key(
        100, "spend", expires_at=time(90))})
    trade.check_allowance(own, {digest(shop): working_key(100, "record-payment", "spend", expires_at=time(90))})
    swapped = delegation(shop, "shop-agent", "record-payment", expires_at=time(9000), not_before=time(-900))
    known = identity.gather(identity.Evidence([shop, keeper], [swapped, book]))
    refused("NOT_AUTHORIZED", trade.allowance_signers, whole, known, when(5))


def test_a_payment_offline_takes_the_place_of_a_charge_between_the_same_two():
    allowance = an_allowance(owner=who("shop"))
    payment = a_payment(allowance, pays=who("purchase"))
    asked = {"caller": who("shop"), "provider": who("baker")}
    names = [who("acceptance"), who("purchase")]
    refused("BINDING_MISMATCH", trade.check_not_charged, allowance, payment, names, **asked)
    refused("BINDING_MISMATCH", trade.check_not_paid_offline, [(allowance, payment)], names, **asked)
    trade.check_not_paid_offline([], names, **asked)
    for change in ({"caller": who("x")}, {"provider": who("x")}):
        trade.check_not_charged(allowance, payment, names, **{**asked, **change})
        trade.check_not_paid_offline([(allowance, payment)], names, **{**asked, **change})
    trade.check_not_charged(allowance, payment, names[:1], **asked)
    trade.check_not_charged(allowance, {**payment, "pays": None}, names, **asked)


def presented(name, sequence, amount, at=5):
    return trade.Presented(name, sequence, amount, when(at))


def test_the_settlement_shows_everyone_the_same_sum():
    payments = [presented("c", 2, 60), presented("d", 1, 60), presented("e", 3, 90, at=90)]
    first = trade.settle_allowance(100, "first", when(90), payments)
    assert (first.paid, first.total, first.returned) == ({"d": 60, "c": 40, "e": 0}, 120, 0)
    shared = trade.settle_allowance(100, "share", when(90), payments)
    assert (shared.paid, shared.total) == ({"c": 50, "d": 50, "e": 0}, 120)
    again = [presented("d", 1, 60, at=95), *payments]
    assert trade.settle_allowance(100, "first", when(90), again) == first, "the first time counts"
    with pytest.raises(ValueError):
        trade.settle_allowance(100, "last", when(90), payments)
    members = {"record_keeper": who("keeper"), "presented_at": when(5), "present_by": when(90)}
    names = {name: who(name) for name in "cde"}
    named = trade.AllowanceSettlement(first.total, {names[name]: paid for name, paid in first.paid.items()}, 0)
    before = trade.presented_statement(names["c"], **members)
    after = trade.presented_statement(names["c"], **members, settlement=named)
    assert (before["total"], before["paid"], after["total"], after["paid"]) == (None, None, "120", "40")
    assert trade.presented_statement(names["e"], **members, settlement=named)["paid"] == "0"
    signed = {**after, "signatures": FORMS["wwap.payment-presented"]["signatures"]}
    for change in ({"total": None}, {"paid": None}):
        refused("BINDING_MISMATCH", trade.check_record, {**signed, **change}, "wwap.payment-presented")


def test_the_owner_owes_late_payments_up_to_the_ceiling():
    assert [trade.owner_still_owes(100, paid, [30, 50]) for paid in (0, 20, 70, 100, 120)] == [80, 80, 30, 0, 0]


def test_a_second_use_of_the_same_place_is_proof():
    allowance = an_allowance()
    first = a_payment(allowance)
    second = a_payment(allowance, sequence="2", previous=digest(first))
    assert trade.double_uses(100, [first, second, first]) == []
    same_number = a_payment(allowance, payee=who("other"))
    same_parent = a_payment(allowance, sequence="3", previous=digest(first))

    def names(*records):
        return sorted(digest(record) for record in records)
    assert trade.double_uses(100, [first, second, same_number]) == names(first, same_number)
    assert trade.double_uses(100, [first, second, same_parent]) == names(second, same_parent)
    assert trade.double_uses(59, [first, second]) == names(first, second), "a clean chain above the ceiling"


# First jobs and reputation

def test_an_observation_is_about_one_job():
    one = example("wwap.observation", acceptance_digest=who("a"), order_digest=None)
    trade.check_record(one, "wwap.observation")
    assert trade.job_of(one) == trade.job_of({**one, "acceptance_digest": None, "order_digest": who("a")}) == who("a")
    for change in ({"order_digest": who("b")}, {"acceptance_digest": None}):
        refused("BINDING_MISMATCH", trade.check_record, {**one, **change}, "wwap.observation")


def test_one_more_observation_never_lowers_the_number():
    pairs = [("ana", "1"), ("ben", "2"), ("cem", "2"), ("ben", "3"), ("dan", "4"), ("ana", "4"), ("cem", "1")]
    numbers = [len(trade.independent(pairs[:length])) for length in range(len(pairs) + 1)]
    assert numbers == sorted(numbers) and numbers[-1] == 4
    # Each owner has to move on for the last one, through the whole chain.
    chain = [(f"o{number}", f"j{job}") for number in range(3000) for job in (number, number + 1)]
    assert len(trade.independent([*chain, ("last", "j0")])) == 3001
    assert trade.independent([("ana", "1"), ("ben", "1"), ("ana", "2")]) == [1, 2], "places in the list, in order"


def observation(issuer="ana", **members):
    return example("wwap.observation", **{"issuer": who(issuer), "subject": who("maker"), "order_digest": who("job"),
                                          "acceptance_digest": None, **members})


def test_a_reader_goes_by_the_newest_correction_and_shows_them_all():
    old, new, newer = observation(), observation(result="fail"), observation(result="unresolved")
    others = {who("new"): new, who("newer"): newer}

    def about(kind, issuer="ana", at=0, replacement=None, subject="old"):
        return {"kind": kind, "issuer": who(issuer), "subject": subject, "replacement": replacement,
                "issued_at": time(at)}
    notices = {"b": about("corrected", at=9, replacement=who("newer")),
               "a": about("corrected", at=5, replacement=who("new")), "c": about("withdrawn", subject="else")}
    found = trade.reported("old", old, notices, others)
    assert found.use == who("newer") and set(found.show) == {"old", who("new"), who("newer")} and not found.disputed
    refused("BINDING_MISMATCH", trade.reported, "old", old, {"a": about("corrected", replacement=who("x"))}, others)
    # Two corrections of one instant have the same order for every reader, also when one is incomplete.
    pair = [("a", about("corrected", replacement=who("new"))), ("b", about("corrected", replacement=who("newer")))]
    assert trade.reported("old", old, dict(pair), others) == trade.reported("old", old, dict(pair[::-1]), others)
    refused("BINDING_MISMATCH", trade.reported, "old", old, {"a": about("corrected"), **dict(pair[1:])}, others)
    refused("NOT_AUTHORIZED", trade.reported, "old", old, {"a": about("withdrawn", "ben")}, others)
    another = {who("new"): {**new, "type": "wwap.attestation"}}
    refused("BINDING_MISMATCH", trade.reported, "old", old, {"a": about("corrected", replacement=who("new"))}, another)


def test_a_withdrawn_permission_holds_again_when_its_issuer_says_so():
    licence = example("wwap.attestation", issuer=who("board"), issued_at=time(0), period_end=time(500))
    gone = {"kind": "withdrawn", "issuer": who("board"), "subject": "licence", "replacement": None,
            "issued_at": time(5)}
    assert trade.reported("licence", licence, {"n": gone}, {}).use is None
    for issuer, use in (("board", "licence"), ("other", None)):
        back = {**gone, "kind": "reinstated", "issuer": who(issuer), "subject": "n"}
        assert trade.reported("licence", licence, {"n": gone, "back": back}, {}).use == use
        assert trade.reported("licence", licence, {"n": gone, "back": {**back, "kind": "disputed"}}, {}).use is None
    past = {**licence, "period_end": time(0)}
    assert trade.reported("licence", past, {"n": gone}, {}) == trade.Reported("licence", ("licence",), True)


def test_a_permission_counts_from_its_issue_to_the_end_of_its_period():
    licence = example("wwap.attestation", issuer=who("board"), criterion=who("rule"), population=who("rule"),
                      issued_at=time(400), period_start=time(0), period_end=time(900), expires_at=time(900),
                      unresolved="0", claims=[{"name": "Nurse", "unit": "person", "exponent": None, "count": "1",
                                               "out_of": None}])

    def check(at, record=licence, **members):
        trade.check_permission(record, at=when(at), **{"issuers": [who("board")], "criterion": who("rule"), **members})
    check(400)
    check(899)
    check(0, {**licence, "issued_at": time(0)})
    for at in (50, 900):
        refused("NOT_CURRENT", check, at)
    refused("NOT_CURRENT", check, 500, withdrawn=True)
    refused("NOT_AUTHORIZED", check, 500, issuers=[who("other")])
    refused("BINDING_MISMATCH", check, 500, criterion=who("other rule"))
    for change in ({"unresolved": "1"}, {"population": who("x")}, {"expires_at": None},
                   {"claims": [{**licence["claims"][0], "count": "2"}]}, {"claims": licence["claims"] * 2}):
        refused("BINDING_MISMATCH", check, 500, {**licence, **change})


def test_totals_are_never_added():
    claim = {"name": "delivered", "unit": "job", "exponent": None, "count": "12", "out_of": None}
    first = example("wwap.attestation", subject=who("maker"), criterion=who("test"), claims=[claim],
                    expires_at=None)
    second = {**first, "claims": [{**claim, "count": "20"}, {**claim, "unit": "hour", "count": "99"},
                                  {**claim, "name": "other", "count": "99"}]}
    others = [{**second, "subject": who("x")}, {**second, "criterion": who("x")}]
    for record in others:
        record["claims"] = [{**claim, "count": "500"}]
    asked = {"subject": who("maker"), "criterion": who("test"), "name": "delivered", "unit": "job"}
    assert trade.reliable_count([first, second, *others], **asked) == 20
    assert trade.reliable_count(others, **asked) is None
    trade.check_record(first, "wwap.attestation")
    backwards = {**first, "period_start": time(9), "period_end": time(8)}
    refused("BINDING_MISMATCH", trade.check_record, backwards, "wwap.attestation")
    paid = {**first, "claims": [{**claim, "unit": "fiat:EUR", "exponent": 2, "count": "700"},
                                {**claim, "unit": "fiat:EUR", "exponent": 3, "count": "9000"}]}
    trade.check_record(paid, "wwap.attestation")
    assert trade.reliable_count([paid], **{**asked, "unit": "fiat:EUR"}, exponent=2) == 700
    assert trade.reliable_count([paid], **{**asked, "unit": "fiat:EUR"}) is None
    for unit in ("job", "person", "hour", "item"):
        trade.check_record({**first, "claims": [{**claim, "unit": unit}]}, "wwap.attestation")
    for unit, exponent in (("job", 0), ("person", 0), ("hour", 0), ("item", 0), ("TOKEN-A", None)):
        refused("BINDING_MISMATCH", trade.check_record,
                {**first, "claims": [{**claim, "unit": unit, "exponent": exponent}]}, "wwap.attestation")


def test_records_are_shown_by_their_subject_to_one_reader():
    shown = [example("wwap.observation", subject=who("maker"), acceptance_digest=who(name), order_digest=None)
             for name in "abcde"]
    names = sorted(digest(record) for record in shown)
    good = example("wwap.presentation", issuer=who("maker"), audience=who("reader"), nonce="n" * 22, records=names,
                   expires_at=time(600))
    asked = {"audience": who("reader"), "nonce": "n" * 22, "at": when(5)}
    trade.check_presentation(trade.check_record(good, "wwap.presentation"), shown, **asked)
    refused("BINDING_MISMATCH", trade.check_presentation, good, shown, **{**asked, "audience": who("x")})
    refused("BINDING_MISMATCH", trade.check_presentation, good, shown, **{**asked, "nonce": "m" * 22})
    refused("NOT_CURRENT", trade.check_presentation, good, shown, **{**asked, "at": when(600)})
    refused("BINDING_MISMATCH", trade.check_presentation, good, shown[1:], **asked)
    foreign = [{**shown[0], "subject": who("x")}, *shown[1:]]
    renamed = {**good, "records": sorted(digest(record) for record in foreign)}
    for given in (foreign, iter(foreign)):
        refused("BINDING_MISMATCH", trade.check_presentation, renamed, given, **asked)
    refused("MALFORMED", trade.check_record, {**good, "expires_at": time(601)}, "wwap.presentation")
    refused("MALFORMED", trade.check_record, {**good, "records": names[::-1]}, "wwap.presentation")


def first_job(order=None, trial=None, **people):
    """The trial and the order of its work. `people` renames somebody in both."""
    name = {name: who(people.get(name, name)) for name in ("worker", "buyer", "sponsor", "judge")}
    pay = [part("rest", "worker", 80, "judge", 200, event="approved"),
           part("sure", "worker", 20, "judge", 100, silent="release")]
    pay = [{**item, "payee": name["worker"], "event_by": name["judge"]} for item in pay]
    work = an_order(*pay, **{"object_within_seconds": 172_800, "if_undecided": "payee", "caller": name["buyer"],
                             **(order or {})})
    return example("wwap.trial", **{
        "order_digest": digest(work), "worker": name["worker"], "caller": name["buyer"],
        "underwriter": name["sponsor"], "evaluator": name["judge"], "max_loss": money(30),
        "worker_pay_on_fail": money(20), "worker_owes_on_fail": money(5), "expires_at": time(9), **(trial or {})}), work


def test_the_two_records_of_a_first_job_fit_together():
    trade.check_trial(*first_job())
    trade.check_trial(*first_job(), at=when(8))
    refused("NOT_CURRENT", trade.check_trial, *first_job(), at=when(9))
    for change in ({"max_loss": money(19)}, {"worker_owes_on_fail": money(21)}, {"evaluator": who("worker")},
                   {"evaluator": who("buyer")}, {"evaluator": who("sponsor")}):
        refused("BINDING_MISMATCH", trade.check_record, first_job(trial=change)[0], "wwap.trial")
    for change in ({"order_digest": who("x")}, {"caller": who("x")}, {"max_loss": money(19)}, {"worker": who("x")},
                   {"worker_pay_on_fail": money(19)}, {"worker_owes_on_fail": money(21)}, {"evaluator": who("x")}):
        refused("BINDING_MISMATCH", trade.check_trial, *first_job(trial=change))
    other = {**UNIT, "exponent": 2}
    for name in ("max_loss", "worker_pay_on_fail", "worker_owes_on_fail"):
        refused("ASSET_MISMATCH", trade.check_trial, *first_job(trial={name: money(20, other)}))
    every = {name: money(5, other) for name in ("max_loss", "worker_pay_on_fail", "worker_owes_on_fail")}
    refused("ASSET_MISMATCH", trade.check_trial, *first_job(trial=every))


def test_the_order_of_a_first_job_protects_the_worker():
    rest, sure = first_job()[1]["slices"]
    helper = part("tools", "helper", 7, "buyer", 100)
    trade.check_trial(*first_job(order={"slices": [rest, sure, helper], "price": money(107)}))
    for slices in ([rest, {**sure, "if_silent": "return"}], [{**rest, "if_silent": "release"}, sure],
                   [rest, {**sure, "event_by": who("buyer")}], [{**rest, "event_by": who("buyer")}, sure],
                   [{**rest, "event": "installed"}, sure], [{**rest, "event": "delivered"}, sure],
                   [{**rest, "depends_on": ["sure"]}, sure], [rest, {**sure, "depends_on": ["rest"]}],
                   [rest, sure, part("third", "worker", 1, "judge")], [rest],
                   [rest, sure, part("third", "worker", 1, "judge", event="approved")]):
        price = money(sum(int(item["amount"]) for item in slices))
        refused("BINDING_MISMATCH", trade.check_trial, *first_job(order={"slices": slices, "price": price}))
    refused("BINDING_MISMATCH", first_job, order={"arbiter": who("judge")})
    for change in ({"arbiter": None}, {"arbiter": who("sponsor")},
                   {"object_within_seconds": 172_799}, {"if_undecided": "caller"}):
        refused("BINDING_MISMATCH", trade.check_trial, *first_job(order=change))
    trial, work = first_job()
    work = {**work, "price": money(101)}
    refused("BINDING_MISMATCH", trade.check_trial, {**trial, "order_digest": digest(work)}, work)


def a_cover(trial, order, at=2):
    return trade.CoverHold.reserve(trial, order, hold_id="cover", record_keeper=who("keeper"), at=when(at))


def test_a_buyer_accepts_a_first_job_only_with_its_cover():
    trial, work = first_job()
    cover = a_cover(trial, work)
    trade.check_trial_ready(trial, work, cover.record(), when(5))
    trade.check_record({**cover.record(), "signatures": FORMS["wwap.hold"]["signatures"]}, "wwap.hold")
    refused("NOT_CURRENT", trade.check_trial_ready, trial, work, cover.record(), when(9))
    for change in ({"subject": who("x")}, {"issuer": who("x")}, {"caller": who("buyer")},
                   {"acceptance_digest": who("x")}, {"slices": [{**cover.slices[0], "held": "29"}]}):
        refused("BINDING_MISMATCH", trade.check_trial_ready, trial, work, {**cover.record(), **change}, when(5))
    refused("NOT_CURRENT", trade.check_trial_ready, trial, work, cover.follow(None, when(10)).record(), when(5))


def test_a_hold_without_an_order_keeps_the_whole_amount():
    trial, work = first_job()
    record = a_cover(trial, work).record()
    asked = {"subject": digest(trial), "record_keeper": who("keeper"), "owner": who("sponsor"), "amount": money(30)}
    trade.check_single_hold(record, **asked)
    entry = record["slices"][0]
    for change in ({"slice_id": "a"}, {"held": "29"}, {"released": "1"}, {"returned": "1"}):
        refused("BINDING_MISMATCH", trade.check_single_hold, {**record, "slices": [{**entry, **change}]}, **asked)
    refused("BINDING_MISMATCH", trade.check_single_hold, {**record, "slices": [entry, {**entry, "slice_id": "b"}]},
            **asked)
    for change in ({"amount": money(31)}, {"owner": who("x")}, {"record_keeper": who("x")}, {"subject": who("x")}):
        refused("BINDING_MISMATCH", trade.check_single_hold, record, **{**asked, **change})


def test_a_cover_is_set_aside_where_the_work_is():
    trial, work = first_job()
    refused("BINDING_MISMATCH", trade.CoverHold.reserve, trial, work, hold_id="h", record_keeper=who("x"), at=when(2))
    refused("NOT_CURRENT", a_cover, trial, work, at=9)
    short, soon = first_job(trial={"expires_at": time(300)})
    refused("NOT_CURRENT", a_cover, short, soon, at=10)


def test_a_failed_first_job_pays_the_worker_once_and_the_buyer_from_the_cover():
    days = 172_800
    for result, paid_out, covered, owed in (("pass", 100, 0, 0), ("fail", 20, 30, 5), ("unresolved", 20, 0, 0)):
        trial, work = first_job()
        cover, job = a_cover(trial, work), confirmed(work)
        cover = cover.follow(job, when(2))
        stated = trade.trial_event(result)
        if stated is not None:
            job = job.event(when(5), slice_id="rest", issuer=who("judge"), result=stated)
            cover = cover.follow(job, when(5))
            assert cover.next_change == when(5 + days)
        job = job.tick(when(200 + days))
        cover = stored(cover.follow(job, when(200 + days)))
        assert (job.released, cover.released, cover.returned) == (paid_out, covered, 30 - covered)
        assert trade.trial_debt(trial, cover.record()) == owed and cover.state == "finished"
        assert cover.follow(job, when(999_999)) is cover
        refused("BINDING_MISMATCH", trade.trial_debt, {**trial, "trial_id": "other"}, cover.record())


def test_a_cover_follows_only_its_own_order_and_its_clock():
    trial, work = first_job()
    cover, job = a_cover(trial, work), confirmed(work)
    refused("BINDING_MISMATCH", cover.follow, new_hold(work, subject=who("x")), when(3))
    assert cover.follow(None, when(9)) is cover and cover.follow(None, when(10)).returned == 30
    returned = cover.follow(None, when(10))
    assert returned.follow(job, when(11)) is returned, "a final slice never changes again"
    waiting = new_hold(work, subject=digest(work))
    assert cover.follow(waiting, when(3)) is cover
    assert cover.follow(waiting, when(10)).returned == 30, "nobody confirmed in time, also when nobody ticked the hold"
    failed = job.event(when(5), slice_id="rest", issuer=who("judge"), result="not-met")
    assert cover.follow(failed, when(6)).until == when(5 + 172_800)


def test_two_people_sign_a_trial_each_with_its_own_limit(marks):
    sponsor, worker = person("sponsor"), person("worker")

    def agent(who_signs, name, amount, keeper):
        entry = limit(amount, amount, unit=(UNIT["asset_id"], 0), keeper=keeper)
        return delegation(who_signs, name, "spend", limits=[entry], expires_at=time(9000), not_before=time(-900))
    trial, work = first_job()
    trial = {**trial, "underwriter": digest(sponsor), "worker": digest(worker), "signatures": []}
    signed = mark(trial, key("sponsor-agent"), key("worker-agent"))

    def signers(first, second):
        known = identity.gather(identity.Evidence([sponsor, worker], [
            agent(sponsor, "sponsor-agent", first, who("keeper")), agent(worker, "worker-agent", second, None)]))
        return trade.trial_signers(signed, work, known, when(5))
    assert signers(30, 5).keys() == {digest(sponsor), digest(worker)}
    refused("NOT_AUTHORIZED", signers, 29, 5)
    refused("NOT_AUTHORIZED", signers, 30, 4)


# Funding something together

GIVERS = {"kwh": {"asset_id": "energy:kwh", "exponent": 3}}


def a_round(**members):
    rate = {**GIVERS["kwh"], "numerator": "1", "denominator": "3"}
    return example("wwap.funding-round", **{
        "issuer": who("steward"), "decider": who("decider"), "record_keepers": [who("keeper")], "count_asset": UNIT,
        "rates": [rate], "minimum": "20", "closes_at": time(50), "decide_by": time(60),
        "give_up_at": time(70), **members})


def a_pledge(giver, amount, counted, at=5):
    held = trade.PledgeHold.reserve(a_round(), giver=who(giver), amount=amount, record_keeper=who("keeper"),
                                    hold_id="hold-" + giver, at=when(at))
    return held, example("wwap.pledge", round_digest=digest(a_round()), issuer=who(giver), amount=amount,
                         counted=str(counted), hold_digest=digest(held.record()))


def a_result(*pledges, **members):
    whole = sum(int(pledge["counted"]) for pledge in pledges)
    return example("wwap.funding-result", **{
        "round_digest": digest(a_round()), "issuer": who("decider"), "result": "met" if whole >= 20 else "not-met",
        "counted_total": str(whole), "pledges": sorted(map(digest, pledges)), "recorded_at": time(55), **members})


def test_a_round_has_three_instants_and_no_rate_for_its_own_asset():
    trade.check_record(a_round(), "wwap.funding-round")
    rate = a_round()["rates"][0]
    for change in ({"rates": [rate, rate]}, {"rates": [{**rate, "numerator": "0"}]},
                   {"rates": [{**rate, "denominator": "0"}]}, {"record_keepers": [who("keeper")] * 2}):
        refused("MALFORMED", trade.check_record, a_round(**change), "wwap.funding-round")
    for change in ({"decide_by": time(50)}, {"give_up_at": time(60)}):
        refused("BINDING_MISMATCH", trade.check_record, a_round(**change), "wwap.funding-round")
    assert not trade.record_keepers_can_differ(a_round())
    two = sorted([who("keeper"), who("bank")])
    assert trade.record_keepers_can_differ(a_round(record_keepers=two))
    trade.check_record(a_round(record_keepers=two[::-1]), "wwap.funding-round")  # no rule puts them in an order
    refused("BINDING_MISMATCH", trade.check_record, a_round(rates=[{**rate, **UNIT}]), "wwap.funding-round")


def test_a_pledge_fits_its_round_and_its_money():
    held, pledge = a_pledge("ana", money(20, GIVERS["kwh"]), 6)
    record = held.record()
    trade.check_pledge(a_round(), pledge, record)
    for change in ({"round_digest": who("x")}, {"hold_digest": who("x")}, {"issuer": who("x")}, {"counted": "7"},
                   {"amount": money(19, GIVERS["kwh"])}):
        refused("BINDING_MISMATCH", trade.check_pledge, a_round(), {**pledge, **change}, record)
    ended = held.tick(when(70)).record()
    refused("NOT_CURRENT", trade.check_pledge, a_round(),
            {**pledge, "hold_digest": digest({**ended, "revision": "1", "previous": None})}, {**ended, "revision": "1", "previous": None})
    for change in ({"subject": who("x")}, {"issuer": who("x")}, {"revision": "2"}, {"acceptance_digest": who("x")}):
        other = {**record, **change}
        refused("BINDING_MISMATCH", trade.check_pledge, a_round(), {**pledge, "hold_digest": digest(other)}, other)


def test_money_for_a_round_is_held_before_it_closes():
    def reserve_for(amount=money(5), **change):
        hold = {"giver": who("ana"), "record_keeper": who("keeper"), "hold_id": "h", "at": when(5), **change}
        return trade.PledgeHold.reserve(a_round(), amount=amount, **hold)
    assert reserve_for(at=when(49)).state == "confirmed"
    refused("NOT_CURRENT", reserve_for, at=when(50))
    refused("NOT_CURRENT", reserve_for, at=when(-400))
    refused("BINDING_MISMATCH", reserve_for, record_keeper=who("other"))
    refused("ASSET_MISMATCH", reserve_for, money(5, {**UNIT, "exponent": 2}))


def test_the_result_of_a_round_releases_the_listed_pledges_only():
    (ana, first), (ben, second) = a_pledge("ana", money(20), 20), a_pledge("ben", money(9), 9)
    result = a_result(first)
    paid, returned = (hold.result(when(56), result, [first, second]) for hold in (ana, ben))
    assert (paid.released, returned.released, paid.state, paid.revision) == (20, 0, "finished", 2)
    slices = [hold.record()["slices"][0] for hold in (ana, paid, returned)]
    assert [(entry["state"], entry["held"], entry["released"], entry["returned"]) for entry in slices] == [
        ("waiting", "20", "0", "0"), ("final", "0", "20", "0"), ("final", "0", "0", "9")]
    assert paid.result(when(57), result, []) is paid and paid.tick(when(99)) is paid and paid.next_change is None
    failed = a_result(second)
    assert ben.result(when(56), failed, [second]).returned == 9, "a round that missed its goal returns the money"
    refused("BINDING_MISMATCH", ana.result, when(56), result, [second])
    refused("NOT_AUTHORIZED", ana.result, when(56), {**result, "issuer": who("ana")}, [first])
    assert stored(paid) == paid and stored(ana) == ana
    assert paid.tick(when(999)) is paid and paid.pause(when(60), when(1000)) is paid
    trade.check_record({**paid.record(), "signatures": FORMS["wwap.hold"]["signatures"]}, "wwap.hold")


def test_a_pledge_returns_when_nobody_decides():
    hold, pledge = a_pledge("ana", money(20), 20)
    assert hold.next_change == when(70) and hold.tick(when(69)) is hold
    assert (hold.tick(when(70)).returned, hold.tick(when(70)).recorded_at) == (20, when(70))
    assert hold.result(when(70), a_result(pledge), [pledge]).returned == 20


def test_a_pause_gives_a_pledge_more_time_too():
    hold, pledge = a_pledge("ana", money(20), 20)
    later = hold.pause(when(60), when(1000))
    assert (later.until, later.revision, later.slices[0]["until"]) == (when(70 + 940 + HOUR), 2, time(4610))
    assert later.pause(when(60), when(1000)) is later and later.first == hold.first
    assert later.result(when(4609), a_result(pledge), [pledge]).released == 20, "the pledge names the first revision"
    assert hold.pause(when(71), when(1000)).returned == 20 and hold.pause(when(1), when(60)) is hold
    edge = stored(hold.pause(when(70), when(1000)))
    assert edge.until == when(1000 + HOUR)
    assert edge.pause(when(1200), when(1600)).until == when(1400 + HOUR)


def test_only_the_decider_decides_a_round_and_in_time():
    _, pledge = a_pledge("ana", money(20), 20)
    good = a_result(pledge)
    trade.check_funding_result(a_round(), trade.check_record(good, "wwap.funding-result"))
    for code, change in (("BINDING_MISMATCH", {"round_digest": who("x")}), ("NOT_AUTHORIZED", {"issuer": who("x")}),
                         ("NOT_CURRENT", {"recorded_at": time(60)}), ("BINDING_MISMATCH", {"counted_total": "19"}),
                         ("BINDING_MISMATCH", {"result": "not-met"})):
        refused(code, trade.check_funding_result, a_round(), {**good, **change})
    twice = {**good, "pledges": good["pledges"] * 2}
    refused("MALFORMED", trade.check_record, twice, "wwap.funding-result")


# Help for a person who cannot sign

def test_somebody_else_can_confirm_what_a_person_said():
    good = example("wwap.assisted-action", recorder=who("nurse"), second_observer=None, follow_up_by=time(90),
                   recorded_at=time(5))
    trade.check_record(good, "wwap.assisted-action")
    trade.check_record({**good, "second_observer": who("friend")}, "wwap.assisted-action")
    refused("BINDING_MISMATCH", trade.check_record, {**good, "second_observer": who("nurse")}, "wwap.assisted-action")
    refused("MALFORMED", trade.check_record, {**good, "follow_up_by": None}, "wwap.assisted-action")


def test_a_paid_provider_is_not_the_only_witness_of_its_delivery():
    def said(recorder, observer=None, action="acknowledge"):
        return {"recorder": who(recorder), "second_observer": observer and who(observer), "action": action}

    def seen(actions, *notices):
        return trade.delivery_confirmed(who("carrier"), actions, notices)
    saw = {"kind": "confirmed", "subject": "one", "issuer": who("friend")}
    assert not seen({}) and not seen({"one": said("carrier")}) and not seen({"one": said("nurse", action="complain")})
    assert seen({"one": said("carrier"), "two": said("nurse")})
    alone = {"one": said("carrier", "friend")}
    assert seen(alone, saw) and not seen(alone), "a name in the record of the carrier proves nothing"
    for change in ({"subject": "two"}, {"issuer": who("carrier")}, {"kind": "disputed"}):
        assert not seen(alone, {**saw, **change})
    assert not seen({"one": said("carrier", "friend", "complain")}, saw)
    assert trade.delivery_confirmed(who("carrier"), {"none": said("carrier", "friend"), **alone}, iter([saw]))
    assert not seen({"one": said("carrier", "carrier")}, {**saw, "issuer": who("carrier")})


# Limits of a working key

def test_what_a_record_promises_counts_against_a_working_key():
    trial, _ = first_job()
    assert trade.promised(trial, who("sponsor")) == [money(30)] and trade.promised(trial, who("worker")) == [money(5)]
    assert trade.promised(trial, who("buyer")) == []
    assert trade.promised(debt("ana", "ben", 50), who("ana")) == [money(50)]
    assert trade.promised(debt("ana", "ben", 50), who("ana"), table()) == [money(50)]
    assert trade.promised(a_pledge("ana", money(20), 20)[1], who("ana")) == [money(20)]
    payment = a_payment_for()
    assert trade.promised(payment, who("shop")) == [money(30)] and not trade.promised(payment, who("ana"))
    allowance = an_allowance(owner=who("shop"))
    assert trade.promised(allowance, who("shop")) == [money(100)] and not trade.promised(allowance, who("keeper"))
    order = table()
    divided = {"to_payee": "20", "to_caller": "40"}
    assert trade.promised(a_settlement(order, "maker", **divided), who("maker"), order) == [money(40)]
    assert trade.promised(a_settlement(order, "buyer", **divided), who("buyer"), order) == []
    assert trade.promised(a_settlement(order, "maker", deadline=time(500)), who("maker"), order) == []
    for record, about in ((order, None), (a_settlement(order, "maker", **divided), None)):
        with pytest.raises(ValueError):
            trade.promised(record, who("maker"), about)


def test_the_caller_sees_what_its_record_pays_out():
    order = table()
    event = example("wwap.event", issuer=who("buyer"), slice_id="a", result="met")
    assert trade.paid_out(event, order) == money(60)
    assert trade.paid_out({**event, "result": "not-met"}, order) is None
    assert trade.paid_out({**event, "issuer": who("maker"), "slice_id": "b"}, order) is None
    assert trade.paid_out(a_settlement(order, "buyer", to_payee="20", to_caller="40"), order) == money(20)
    assert trade.paid_out(a_settlement(order, "buyer", deadline=time(500)), order) is None
    with pytest.raises(ValueError):
        trade.paid_out(a_payment_for(issuer=who("buyer")), order)


def test_every_record_that_somebody_acts_on_has_a_receiver():
    without = {"wwap.module", "wwap.work-terms", "wwap.order-consent", "wwap.hold", "wwap.obligation",
               "wwap.obligation-change", "wwap.funding-round", "wwap.presentation", "wwap.request"}
    assert set(trade.SUBMIT_TO) | without == set(FORMS) and not without & set(trade.SUBMIT_TO)
    assert trade.SUBMIT_TO["wwap.pledge"] == trade.SUBMIT_TO["wwap.clearing-consent"] == ("decider",)
    for receiver, kinds in (("payee", ["payment-presented"]), ("caller", ["trial"]), ("evaluator", ["trial"]),
                            ("subject", ["observation", "attestation"])):
        assert [kind for kind, to in trade.SUBMIT_TO.items() if receiver in to] == [f"wwap.{kind}" for kind in kinds]


def test_the_forms_of_this_document_are_checked_with_its_rules():
    assert set(trade.FORM_RULES) <= set(FORMS)
    for kind, change in (("wwap.hold", {"revision": "0"}), ("wwap.clearing-release", {"number": "0"}),
                         ("wwap.obligation-change", {"sequence": "0"})):
        refused("MALFORMED", trade.check_record, example(kind, **change), kind)
    first = example("wwap.obligation-change", sequence="1")
    refused("BINDING_MISMATCH", trade.check_record, first, "wwap.obligation-change")
