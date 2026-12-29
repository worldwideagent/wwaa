"""WWAP Core, sections 6 to 8: the rules about one purchase that the vectors do not cover alone."""
from dataclasses import replace

import pytest

from core_support import (ANSWER, CALLER, KEEPER, NOW, PROVIDER, QUESTION, SOURCE, UNIT, acceptance, after,
                          answer, at, attach, changed, close, delegation, key, limit, lookup, money, open_list,
                          open_question, operation, order, person, quote, receipt, refused, request, revocation,
                          row, sells, successor, use_marks, who)
from wwaa.standard import exchange, identity, records
from wwaa.standard.encoding import canonical, digest
from wwaa.standard.errors import Contradiction
from wwaa.standard.exchange import MemoryBook, OperationRules, RecordKeeperRules, set_aside
from wwaa.standard.identity import Evidence, gather

ASSETS = [{"asset_id": UNIT[0], "exponent": UNIT[1]}]
APART = {"rail": "clearing", "record_keeper": KEEPER}
BOTH = [{"identity": PROVIDER, "role": "provider", "amount": "70"},
        {"identity": SOURCE, "role": "source", "amount": "30"}]


def charging(*amounts_):
    """The members of an answer that charges less than its quote."""
    return {"extensions": {"charge/1": [str(amount) for amount in amounts_]}, "critical_extensions": ["charge/1"]}


@pytest.fixture(autouse=True)
def marks(monkeypatch):
    use_marks(monkeypatch)


def amounts(result):
    return result.spent, result.held, result.free


def pay(rail, keeper=PROVIDER):
    return {"rail": rail, "record_keeper": keeper}


# The manifest

def service(name="beams", **members):
    return {"service_id": name, "kind": "answer", "title": "Beams", "description": "Finds the beam",
            "input_types": ["text/plain"], "output_types": ["text/plain"], "rights": ["read"], **members}


def manifest(first, **members):
    record = records.build("wwap.manifest", **{
        "issuer": digest(first), "identity_records": [first], "delegations": [], "revocations": [],
        "revision": "7", "issued_at": at(), "expires_at": at(days=30), "profiles": ["wwap:provider/1"],
        "services": [service()], "endpoints": {"https": ["https://provider.example"]},
        "suites": ["slh-dsa-shake-128f"], "assets": ASSETS,
        "payment": [pay("prepaid", digest(first))],
        "limits": {"max_body_bytes": "4194304", "max_operation_seconds": 600}, **members})
    return attach(record, key("shop-0"))


@pytest.mark.parametrize("members", [
    {"services": [service(), service()]}, {"assets": ASSETS * 2}, {"profiles": ["wwap:provider/0"]},
    {"revision": "1797933601"}, {"expires_at": at(days=90, seconds=1)},
    {"limits": {"max_body_bytes": "1048575", "max_operation_seconds": 600}},
    *({"endpoints": {name: [locator]}} for name, locator in (
        ("https", "http://provider.example"), ("https", "https://provider.example/path"),
        ("https", "https://name@provider.example"), ("frame-websocket", "ws://provider.example"),
        ("frame-stream", "tls://provider.example:port")))])
def test_members_of_a_manifest(members):
    refused("MALFORMED", manifest, person("shop"), **members)


def test_a_price_hint_has_the_exponent_of_its_asset():
    def hinted(asset_id, exponent):
        return manifest(person("shop"), services=[service(price_hint=money(5, (asset_id, exponent)))])
    hinted(*UNIT)
    refused("ASSET_MISMATCH", hinted, UNIT[0], UNIT[1] + 1)
    hinted("urn:example:another-unit", 2)


def test_locators():
    manifest(person("shop"), revision="1797933600", limits={
        "max_body_bytes": "1048576", "max_operation_seconds": 1}, endpoints={
        "https": ["https://provider.example:8443", "https://[2001:db8::1]:8443", "https://192.0.2.1"],
        "frame-websocket": ["wss://provider.example"], "frame-stream": ["tls://provider.example:9754"],
        "urn:example:pigeon/1": ["coop 7"]})


def test_a_manifest_belongs_to_the_provider_that_was_meant():
    record = manifest(person("shop"))
    assert exchange.check_manifest(record, NOW, identity=record["issuer"]).state(record["issuer"]).sequence == 0
    refused("BINDING_MISMATCH", exchange.check_manifest, record, NOW, identity=who("another shop"))


def test_a_manifest_brings_the_whole_history_of_its_issuer_and_of_nobody_else():
    first = person("shop", "shop-1")
    second = successor(first, "shop-1", ["shop-0", "shop-1"])
    held = gather(Evidence([first, second]))
    late = changed(manifest(first), key("shop-1"), identity_records=[second])
    refused("BINDING_MISMATCH", exchange.check_manifest, late, NOW, None, held)
    guest = manifest(first, identity_records=[first, person("guest")])
    refused("BINDING_MISMATCH", exchange.check_manifest, guest, NOW)
    stranger = manifest(first, identity_records=[person("guest")])
    refused("BINDING_MISMATCH", exchange.check_manifest, stranger, NOW, None, held)
    refused("MALFORMED", exchange.check_manifest, {"type": "wwap.manifest", "version": 1}, NOW)


def test_two_manifests_with_one_revision_are_kept_as_evidence():
    held, other = (manifest(person("shop"), services=[service(title=title)]) for title in ("Beams", "Walls"))
    error = refused("NOT_CURRENT", exchange.check_manifest, other, NOW, held)
    assert isinstance(error, Contradiction) and error.records == (held, other)
    exchange.check_manifest(held, NOW, held)
    exchange.check_manifest(manifest(person("shop"), revision="8"), NOW, held)
    older = refused("NOT_CURRENT", exchange.check_manifest, manifest(person("shop"), revision="6"), NOW, held)
    assert not isinstance(older, Contradiction)
    refused("BINDING_MISMATCH", exchange.check_manifest, held, NOW, {**held, "issuer": who("another shop")})


def test_the_terms_of_an_account_are_shown_before_anybody_pays_in():
    terms = service("account", kind="action", description="Pay in by transfer. Money goes out within a day.")
    assert exchange.account_terms({"services": [service(), terms]}) == terms["description"]
    assert exchange.account_terms({"services": [service()]}) is None
    assert exchange.account_terms({"services": [service("account")]}) is None, "that is a service of another kind"
    assert exchange.account_terms({"services": [service(kind="action")]}) is None, "that is another service"


def test_a_service_of_an_unknown_kind_is_not_used():
    offered = {"services": [service(), service("lathe", kind="urn:example:machine/1")]}
    assert exchange.find_service(offered, "beams") == service()
    refused("BINDING_MISMATCH", exchange.find_service, offered, "walls")
    refused("UNSUPPORTED_CRITICAL", exchange.find_service, offered, "lathe")
    kinds = {"implemented": ["urn:example:machine/1"]}
    assert exchange.find_service(offered, "lathe", **kinds)["service_id"] == "lathe"
    shop = {**manifest(person("shop")), "issuer": PROVIDER, **offered}
    asked = request(service_id="lathe")
    refused("UNSUPPORTED_CRITICAL", exchange.check_request, asked, shop, QUESTION, NOW)
    assert exchange.check_request(asked, shop, QUESTION, NOW, **kinds)["service_id"] == "lathe"


def test_a_caller_signs_with_a_suite_of_the_manifest():
    own = ["ml-dsa-65", "slh-dsa-shake-128f", "slh-dsa-shake-128s"]
    listed = {"suites": ["slh-dsa-shake-128f", "slh-dsa-shake-128s"]}
    assert exchange.usable_suites(listed, own) == own[1:]
    refused("UNSUPPORTED_SUITE", exchange.usable_suites, listed, own[:1])
    # Without a digest in the list only this one is accepted. With another one alone, nothing here fits.
    assert exchange.usable_suites({"suites": ["ml-dsa-65", "shake256-512"]}, own) == own[:1]
    refused("UNSUPPORTED_SUITE", exchange.usable_suites, {"suites": ["ml-dsa-65", "sha256"]}, own)
    refused("UNSUPPORTED_SUITE", exchange.usable_suites, {"suites": ["ml-dsa-65", "shake256-512"]}, ["shake256-512"])


# Request and quote

def test_the_quote_answers_this_request():
    asked, offer = request(), quote()
    exchange.check_quote(asked, offer, NOW, ASSETS)
    for wrong in ({"issuer": SOURCE, "record_keeper": SOURCE}, {"caller": SOURCE}, {"request_digest": who("x")},
                  {"service_id": "x"}):
        refused("BINDING_MISMATCH", exchange.check_quote, asked, {**offer, **wrong}, NOW, ASSETS)


def test_without_a_list_only_registered_assets_pass():
    refused("ASSET_MISMATCH", exchange.check_quote, request(), quote(), NOW)
    exchange.check_quote(request(), quote(), NOW, ASSETS)
    refused("ASSET_MISMATCH", exchange.check_quote, request(), quote(), NOW, [{**ASSETS[0], "exponent": 1}])


def test_an_application_can_implement_more_names():
    offer = quote(rail="urn:example:tokens/1")
    refused("UNSUPPORTED_CRITICAL", exchange.check_quote, request(), offer, NOW, ASSETS)
    exchange.check_quote(request(), offer, NOW, ASSETS, implemented=["urn:example:tokens/1"])


def test_the_rail_says_who_keeps_the_record():
    exchange.check_quote(request(), quote(**APART), NOW, ASSETS)
    refused("BINDING_MISMATCH", exchange.check_quote, request(), quote(rail="clearing"), NOW, ASSETS)
    refused("BINDING_MISMATCH", exchange.check_quote, request(), quote(record_keeper=KEEPER), NOW, ASSETS)


def test_a_separate_record_keeper_must_be_reachable():
    keeper = {"issuer": KEEPER, "endpoints": {"https": ["https://keeper.example"]}}
    exchange.check_record_keeper(quote(), None)
    exchange.check_record_keeper(quote(**APART), keeper)
    for manifest_ in (None, {**keeper, "issuer": SOURCE}, {**keeper, "endpoints": {}}):
        refused("BINDING_MISMATCH", exchange.check_record_keeper, quote(**APART), manifest_)


def test_missing_profiles_are_named():
    asked = request(required_profiles=["wwap:provider/1", "wwap:set-off/1"])
    offer = {"issuer": PROVIDER, "services": [service()], "profiles": ["wwap:provider/1"], "payment": []}
    error = refused("UNSUPPORTED_PROFILE", exchange.check_request, asked, offer, QUESTION, NOW)
    assert error.members == {"missing": ["wwap:set-off/1"]}
    assert exchange.check_request(request(), offer, QUESTION, NOW) == service()


def test_a_caller_says_how_it_can_pay():
    offer = {"issuer": PROVIDER, "services": [service()], "profiles": ["wwap:provider/1"],
             "payment": [pay("prepaid"), pay("clearing", KEEPER)]}
    for ways in ([], [pay("clearing", KEEPER)], [pay("clearing", SOURCE), pay("prepaid")]):
        assert exchange.check_request(request(payment=ways), offer, QUESTION, NOW) == service()
    other = request(payment=[pay("clearing", SOURCE)])
    refused("NOT_AVAILABLE", exchange.check_request, other, offer, QUESTION, NOW)
    exchange.check_request(other, offer, QUESTION, NOW, free=True)
    unpaid = request(payment=[pay("none")])
    both = {**offer, "payment": sorted([*offer["payment"], pay("none")], key=canonical)}
    refused("NOT_AVAILABLE", exchange.check_request, unpaid, both, QUESTION, NOW)
    exchange.check_request(other, {**offer, "payment": []}, QUESTION, NOW)


def test_the_quote_uses_a_way_of_the_request():
    asked = request(payment=[pay("clearing", KEEPER)])
    same = {"request_digest": digest(asked)}
    exchange.check_quote(asked, quote(**APART, **same), NOW, ASSETS)
    exchange.check_quote(asked, quote(0, **same), NOW, ASSETS)
    refused("BINDING_MISMATCH", exchange.check_quote, asked, quote(**same), NOW, ASSETS)
    refused("BINDING_MISMATCH", exchange.check_quote, asked, quote(**{**APART, "record_keeper": SOURCE}, **same), NOW,
            ASSETS)


def test_a_quote_is_signed_again_while_it_lasts():
    signed = {**quote(), "signatures": ["old"]}
    assert exchange.record_to_sign_again(signed, after(599)) == quote()
    refused("QUOTE_EXPIRED", exchange.record_to_sign_again, signed, after(600))
    refused("BINDING_MISMATCH", exchange.record_to_sign_again, signed, NOW, withdrawn=True)
    refused("BINDING_MISMATCH", exchange.record_to_sign_again, None, NOW)
    refused("NOT_CURRENT", exchange.record_to_sign_again, {**order(), "issued_at": at(-9), "expires_at": at()}, NOW)


# Acceptance

def test_the_period_and_the_limit_of_an_acceptance():
    offer = quote()
    good = acceptance(offer)
    exchange.check_acceptance(offer, good, after(299))
    refused("NOT_CURRENT", exchange.check_acceptance, offer, good, after(300))
    exchange.check_acceptance(offer, acceptance(offer, expires_at=offer["expires_at"]), NOW)
    refused("BINDING_MISMATCH", exchange.check_acceptance, offer, acceptance(offer, expires_at=at(601)), NOW)
    refused("BINDING_MISMATCH", exchange.check_acceptance, quote(number=2), good, NOW)
    refused("BINDING_MISMATCH", exchange.check_acceptance, offer, {**good, "audience": SOURCE}, NOW)
    refused("BINDING_MISMATCH", exchange.check_acceptance, offer, {**good, "caller": SOURCE}, NOW)
    first = person("ann")
    small = identity.Delegation(digest(first), "k", (delegation(first, "bot", "spend", limits=[limit(99)]),))
    refused("NOT_AUTHORIZED", exchange.check_acceptance, offer, good, NOW, small)


# Replies

def test_a_reply_is_a_record_of_the_exchange():
    offer = quote()
    accepted = acceptance(offer)
    exchange.check_reply(offer, accepted, answer(accepted), at=NOW, content=ANSWER)
    exchange.check_reply(offer, accepted, answer(accepted), at=NOW)
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, answer(accepted), at=NOW, content=ANSWER[1:])
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, answer(accepted), at=NOW, content=ANSWER[::-1])
    sized = answer(accepted, content={**answer(accepted)["content"], "size": "1"})
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, sized, at=NOW, content=ANSWER)
    refused("UNSUPPORTED_RECORD", exchange.check_reply, offer, accepted, lookup(accepted), at=NOW)
    refused("NOT_CURRENT", exchange.check_reply, offer, accepted, answer(accepted, issued_at=at(400)), at=NOW)


@pytest.mark.parametrize("code, make, members", [
    ("BINDING_MISMATCH", operation, {"operation_key": "another"}),
    ("BINDING_MISMATCH", operation, {"acceptance_digest": who("another")}),
    ("BINDING_MISMATCH", operation, {"caller": SOURCE}),
    ("BINDING_MISMATCH", operation, {"issuer": SOURCE}),
    ("BINDING_MISMATCH", receipt, {"issuer": SOURCE}),
    ("BINDING_MISMATCH", receipt, {"provider": SOURCE}),
    ("BINDING_MISMATCH", receipt, {"caller": SOURCE}),
    ("BINDING_MISMATCH", receipt, {"rail": "clearing"}),
    ("ASSET_MISMATCH", receipt, {"unit": (UNIT[0], 1)}),
    ("BINDING_MISMATCH", answer, {"issuer": SOURCE}),
    ("BINDING_MISMATCH", answer, {"audience": SOURCE}),
])
def test_a_reply_belongs_to_this_purchase(code, make, members):
    offer = quote()
    accepted = acceptance(offer)
    record = make(accepted, *(["accepted"] if make is operation else []), **members)
    refused(code, exchange.check_reply, offer, accepted, record, at=NOW)
    if make is not answer:
        assert set_aside(offer, accepted, [record]).errors == (code,)


def test_the_first_record_is_not_later_than_the_acceptance():
    offer = quote()
    accepted = acceptance(offer)
    exchange.check_reply(offer, accepted, operation(accepted, "accepted", recorded_at=at(300)), at=NOW)
    late = operation(accepted, "accepted", recorded_at=at(301))
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, late, at=NOW)
    for later in ({"revision": 2}, {"state": "unknown"}):
        record = operation(accepted, **{"state": "accepted", "recorded_at": at(301), **later})
        exchange.check_reply(offer, accepted, record, at=NOW)


def test_the_work_begins_when_the_money_is_held():
    offer = quote(**APART)
    accepted = acceptance(offer)
    held = receipt(accepted, 0, still=100, issuer=KEEPER, rail="clearing")
    exchange.check_money_is_held(offer, accepted, held)
    moved = {**held, "revision": "2", "previous": digest(held), "extensions": {"charge-until/1": at(9000)}}
    exchange.check_money_is_held(offer, accepted, moved)
    for wrong in (receipt(accepted, 0, still=99, issuer=KEEPER, rail="clearing"),
                  receipt(accepted, issuer=KEEPER, rail="clearing"), {**held, "issuer": PROVIDER},
                  {**held, "acceptance_digest": who("another")}, operation(accepted, "accepted")):
        refused("BINDING_MISMATCH", exchange.check_money_is_held, offer, accepted, wrong)


def test_who_may_say_what_about_the_state():
    offer = quote(**APART)
    accepted = acceptance(offer)

    def reply(state, **members):
        exchange.check_reply(offer, accepted, operation(accepted, state, **members), at=NOW)
    reply("refused", issuer=KEEPER)
    refused("BINDING_MISMATCH", reply, "accepted", issuer=KEEPER)
    # The provider can fail alone when nobody could charge. An answer always has a receipt.
    reply("failed")
    refused("BINDING_MISMATCH", reply, "ready")
    reply("ready", receipt_digest=who("receipt"))


def test_payees_receive_no_more_than_agreed():
    offer = quote(payees=BOTH)
    accepted = acceptance(offer)
    exchange.check_reply(offer, accepted, receipt(accepted, payees=BOTH), at=NOW)
    exchange.check_reply(offer, accepted, receipt(accepted, 50, payees=[{**BOTH[0], "amount": "50"}]), at=NOW)
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, receipt(accepted), at=NOW)


def test_an_answer_can_charge_less_for_each_payee():
    offer = quote(payees=BOTH)
    accepted = acceptance(offer)
    assert exchange.asked_amounts(answer(accepted), (70, 30)) == (70, 30)
    assert exchange.asked_amounts(answer(accepted, **charging(70, 0)), (70, 30)) == (70, 0)
    exchange.check_reply(offer, accepted, answer(accepted, **charging(0, 30)), at=NOW)
    for wrong in ((70,), (70, 30, 0), (71, 0), (0, 31)):
        given = answer(accepted, **charging(*wrong))
        refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, given, at=NOW)


def test_receipt_limits_follow_each_payee_even_when_the_total_matches():
    offer = quote(payees=BOTH)
    accepted = acceptance(offer)
    lower = answer(accepted, **charging(70, 0))

    def paid(*parts):
        rows = [dict(BOTH[i], amount=str(value)) for i, value in parts]
        return receipt(accepted, sum(n for _, n in parts), answer_digest=digest(lower), payees=rows)

    for valid in (paid((1, 0), (0, 70)), paid((0, 31), (0, 39))):
        exchange.check_reply(offer, accepted, valid, answer=lower, at=NOW)
    shifted = paid((0, 69), (1, 1))
    exchange.check_reply(offer, accepted, shifted, at=NOW)
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, shifted, answer=lower, at=NOW)
    for replies in ([shifted, lower], [lower, shifted]):
        result = set_aside(offer, accepted, replies)
        assert result.errors == ("BINDING_MISMATCH",)
        assert amounts(result) == (0, 100, 0)
    too_much = paid((1, 15), (0, 69), (1, 16))
    refused("BINDING_MISMATCH", exchange.check_reply, offer, accepted, too_much, at=NOW)


def test_changes_of_an_operation():
    accepted = acceptance(quote())
    first, unknown, ready = (operation(accepted, state, revision=number + 1)
                             for number, state in enumerate(("accepted", "unknown", "ready")))
    for pair in ((first, unknown), (first, ready), (ready, first), (ready, ready), (unknown, unknown)):
        exchange.check_operation_change(*pair)
    exchange.check_operation_change(operation(accepted, "refused"), operation(accepted, "refused", recorded_at=at(9)))
    for before, later in ((ready, operation(accepted, "failed", revision=4)),
                          (unknown, operation(accepted, "accepted", revision=3)),
                          (ready, operation(accepted, "failed", revision=3))):
        error = refused("BINDING_MISMATCH", exchange.check_operation_change, before, later)
        assert isinstance(error, Contradiction) and error.records == (before, later)
    with pytest.raises(ValueError):
        exchange.check_operation_change(first, {**ready, "issuer": KEEPER})


@pytest.mark.parametrize("after_, holds", [
    ({"charged": 100}, True),
    ({"charged": 100, "returned": 40}, True),
    ({"charged": 50}, False),
    ({"charged": 60, "still": 41}, False),
    ({"charged": 60, "receipt_id": "receipt-2"}, False),
    ({"charged": 60, "returned": 0}, False),
])
def test_changes_of_a_receipt(after_, holds):
    accepted = acceptance(quote())
    first = receipt(accepted, 60, returned=10, still=40)
    second = receipt(accepted, **{"returned": 10, **after_}, previous=first)
    if holds:
        exchange.check_receipt_change(first, second)
    else:
        assert refused("BINDING_MISMATCH", exchange.check_receipt_change, first, second).records == (first, second)


def test_missed_revisions_of_a_receipt():
    accepted = acceptance(quote())
    first = receipt(accepted, 0, still=100)
    second = receipt(accepted, 60, still=40, previous=first)
    third = receipt(accepted, 100, previous=second)
    exchange.check_receipt_change(first, third)
    refused("BINDING_MISMATCH", exchange.check_receipt_change, first, first)
    refused("BINDING_MISMATCH", exchange.check_receipt_change, second, {**third, "previous": digest(first)})
    assert amounts(set_aside(quote(), accepted, [third, first])) == (100, 0, 0)


# What the caller may use again

def test_two_receipts_with_one_revision_free_the_smaller_amount():
    offer = quote()
    accepted = acceptance(offer)
    low, high = receipt(accepted, 20), receipt(accepted, 90)
    for evidence in ([low, high], [high, low]):
        found = set_aside(offer, accepted, evidence)
        assert amounts(found) == (90, 0, 10) and len(found.contradictions) == 1
    assert set_aside(offer, accepted, [low, low]).contradictions == ()


def test_a_correction_cannot_name_a_receipt_of_its_own_revision():
    offer = quote()
    accepted = acceptance(offer)
    first = receipt(accepted, 100)
    second = receipt(accepted, 100, returned=20, previous=first)
    wrong = receipt(accepted, 100, returned=50, previous=second, revision="2")
    for evidence in ([first, second, wrong], [wrong, second, first], [wrong, first, second]):
        found = set_aside(offer, accepted, evidence)
        assert amounts(found) == (80, 0, 20)
        assert found.errors == ("BINDING_MISMATCH",)
        assert found.contradictions == ((second, wrong),)
        assert exchange.newest_receipts(evidence) == [second]


def test_a_charge_beside_a_refusal_is_a_contradiction():
    offer = quote()
    accepted = acceptance(offer)
    refusal, charge = operation(accepted, "refused"), receipt(accepted, 20)
    found = set_aside(offer, accepted, [refusal, charge])
    assert amounts(found) == (20, 0, 80) and found.contradictions == ((refusal, charge),)


def test_several_acceptances_with_one_key_count_once():
    offers = [quote(number=1), quote(150, number=2)]
    sent = [acceptance(offer) for offer in offers]
    more = {"others": [(offers[1], sent[1])]}
    assert amounts(set_aside(offers[0], sent[0], [], **more)) == (0, 150, 0)
    assert amounts(set_aside(offers[0], sent[0], [receipt(sent[1], 150)], **more)) == (150, 0, 0)
    assert amounts(set_aside(offers[0], sent[0], [operation(sent[1], "refused")], **more)) == (0, 0, 150)
    refused("BINDING_MISMATCH", set_aside, offers[0], sent[0], [], [(offers[1], acceptance(offers[1], number=2))])
    kept = quote(number=3, **APART)
    refused("BINDING_MISMATCH", set_aside, offers[0], sent[0], [], [(kept, acceptance(kept))])
    cents = {**sent[1], "max_total": money(150, (UNIT[0], 2))}
    refused("ASSET_MISMATCH", set_aside, offers[0], sent[0], [], [(offers[1], cents)])


def test_every_line_of_receipts_counts_until_one_is_proven_wrong():
    offer = quote()
    accepted = acceptance(offer)
    first = receipt(accepted, 0, still=100)
    low, high = receipt(accepted, 20, previous=first), receipt(accepted, 90, previous=first)
    lower = receipt(accepted, 20, returned=20, previous=low)
    # The line of the higher charge goes on, although the other one has a newer receipt.
    assert amounts(set_aside(offer, accepted, [first, low, lower, high])) == (90, 0, 10)
    back = receipt(accepted, 90, returned=90, previous=high)
    found = set_aside(offer, accepted, [back, lower, high, low, first])
    assert amounts(found) == (0, 0, 100) and len(found.contradictions) == 2


def test_a_receipt_that_could_belong_to_two_lines_ends_neither():
    offer = quote()
    accepted = acceptance(offer)
    first = receipt(accepted, 0, still=100)
    low, high = receipt(accepted, 20, still=70, previous=first), receipt(accepted, 90, previous=first)
    missing = receipt(accepted, 90, returned=10, previous=high)
    last = receipt(accepted, 90, returned=90, previous=missing)
    assert amounts(set_aside(offer, accepted, [first, low, high, last])) == (90, 0, 10)
    assert amounts(set_aside(offer, accepted, [first, low, high, missing, last])) == (20, 70, 10)
    assert amounts(set_aside(offer, accepted, [first, last])) == (0, 0, 100), "with one line there is no doubt"


def test_two_records_with_one_number_contradict_each_other():
    accepted = acceptance(quote())
    first, second = (operation(accepted, "accepted", recorded_at=at(seconds)) for seconds in (1, 2))
    error = refused("BINDING_MISMATCH", exchange.check_operation_change, first, second)
    assert error.records == (first, second)
    paid = receipt(accepted, 50)
    refused("BINDING_MISMATCH", exchange.check_receipt_change, paid, {**paid, "previous": digest(paid)})
    after_it = receipt(accepted, 50, previous=paid)
    exchange.check_receipt_change(paid, after_it)
    exchange.check_receipt_change(paid, receipt(accepted, 50, previous=after_it))
    refused("BINDING_MISMATCH", exchange.check_receipt_change, paid, {**after_it, "revision": "3"})


def test_only_a_final_state_frees_the_amount_of_a_free_service():
    offer = quote(0)
    accepted = acceptance(offer, max_total=money(5))
    assert amounts(set_aside(offer, accepted, [operation(accepted, "accepted"), answer(accepted)])) == (0, 5, 0)
    assert amounts(set_aside(offer, accepted, [operation(accepted, "ready")])) == (0, 0, 5)


def test_a_receipt_follows_the_line_that_it_belongs_to():
    offer = quote()
    accepted = acceptance(offer)
    first = receipt(accepted, 0, still=100)
    one, other = receipt(accepted, 50, still=50, previous=first), receipt(accepted, 60, previous=first)
    third = receipt(accepted, 50, still=20, previous=one)
    fourth = receipt(accepted, 50, returned=50, previous=third)
    # `fourth` names `third`, although it could also be a later correction of `other`.
    found = set_aside(offer, accepted, [first, one, other, third, fourth])
    assert (amounts(found), found.errors) == ((60, 0, 40), ())
    # Without `third`, it charges less than `other` and so belongs to `one`.
    found = set_aside(offer, accepted, [first, one, other, fourth])
    assert (amounts(found), found.errors) == ((60, 0, 40), ())
    # The same receipt twice is not a second line.
    assert amounts(set_aside(offer, accepted, [first, one, one, third, fourth])) == (0, 0, 100)


def test_a_broken_correction_is_kept_as_evidence():
    offer = quote()
    accepted = acceptance(offer)
    first = receipt(accepted, 90)
    lower = receipt(accepted, 80, previous=first)
    found = set_aside(offer, accepted, [lower, first])
    assert (amounts(found), found.errors) == ((90, 0, 10), ("BINDING_MISMATCH",))
    assert found.contradictions == ((first, lower),)


# What the provider owes

def owed(*evidence, seconds=0, has_content=False, offer=None):
    offer = offer or quote()
    accepted = acceptance(offer)
    return exchange.owed_by_provider(offer, accepted, [make(accepted) for make in evidence],
                                     asked_at=after(seconds), has_content=has_content)


def test_a_charge_goes_back_when_nothing_was_delivered():
    def paid(accepted):
        return receipt(accepted, 80, returned=10)

    def state(name, **members):
        return lambda accepted: operation(accepted, name, **{"receipt_digest": who("receipt"), **members})
    assert owed(paid, state("failed")) == owed(state("failed", revision=3), paid, state("accepted")) == 70
    assert owed(paid, state("failed"), has_content=True) == 70, "the signed state counts"
    assert owed(state("failed")) == 0, "nothing was charged"
    # Without a final state the delivery time counts: 60 seconds from the first record.
    first = state("accepted", recorded_at=at(5), receipt_digest=None)
    again = state("accepted", recorded_at=at(50), receipt_digest=None, revision=2)
    assert (owed(paid, first, again, seconds=64), owed(paid, first, again, seconds=65)) == (0, 70)
    assert owed(paid, first, seconds=65, has_content=True) == 0
    # The first record is missing, so it could be as late as the end of the acceptance.
    assert (owed(paid, again, seconds=359), owed(paid, again, seconds=360)) == (0, 70)
    # The content has to come for a day after the state ready.
    ready = state("ready", revision=2)
    assert owed(paid, first, ready, seconds=29 + 86400) == 70
    assert owed(paid, first, ready, seconds=30 + 86400) == owed(paid, ready, seconds=40, has_content=True) == 0


def test_a_debt_needs_records_of_this_purchase():
    failed = {"receipt_digest": who("receipt")}
    assert owed(receipt, lambda accepted: operation(accepted, "failed", issuer=SOURCE, **failed)) == 0
    assert owed(receipt, lambda accepted: operation(accepted, "failed", acceptance_digest=who("x"), **failed)) == 0
    apart = quote(**APART)
    paid = {"issuer": KEEPER, "rail": "clearing"}
    # What the record keeper says about the state is not the word of the provider.
    assert owed(lambda accepted: receipt(accepted, **paid),
                lambda accepted: operation(accepted, "refused", issuer=KEEPER), offer=apart) == 0
    with pytest.raises(ValueError):
        owed(offer=quote(**APART, **sells(order())))


# The list for an owner after a loss

def test_a_list_says_whether_the_change_of_keys_is_applied():
    question = open_question()
    ann = person("ann")
    given = delegation(ann, "bot", "ask")
    ends = revocation(ann, given)
    reply = open_list(question, identity_sequence="1", revocations=[digest(ends)])

    def applied(reply_, **options):
        return exchange.check_open_operations(question, reply_, **options).change_applied
    assert applied(reply) and applied(reply, sequence=1, revocations=[ends])
    assert not applied(reply, sequence=2)
    assert not applied({**reply, "revocations": []}, sequence=1, revocations=[ends])
    later = revocation(ann, given, effective_at=at(31))
    known = {**reply, "revocations": [digest(later)]}
    assert not applied(known, revocations=[later])
    assert applied({**known, "recorded_at": at(31)}, revocations=[later])


def test_a_list_answers_this_question():
    low, high = sorted(("a", "b"), key=who)
    question = open_question(after=who(low))
    debt = {"type": "wwap.obligation", "digest": who(high), "open": money(1)}
    for members in ({"operations": [row(high)]}, {"other": [debt]}):
        found = exchange.check_open_operations(question, open_list(question, more=True, **members))
        assert found.ask_after == who(high)
        assert exchange.check_open_operations(question, open_list(question, **members)).ask_after is None
    for wrong in ({"issuer": KEEPER}, {"caller": SOURCE}, {"nonce": "other"}, {"operations": [row(low)]},
                  {"other": [{**debt, "digest": who(low)}]}, {"more": True}):
        refused("BINDING_MISMATCH", exchange.check_open_operations, question, open_list(question, **wrong))


# Pauses

def test_a_pause_moves_dates_that_had_not_passed():
    assert exchange.pause_extension(NOW, after(300)) == 0
    assert exchange.pause_extension(NOW, after(301)) == 3901
    pause = after(100), after(500)
    assert exchange.after_pauses(after(101), [pause]) == after(4101)
    assert exchange.after_pauses(after(100), [pause]) == after(4100), "a date at the beginning moves too (WIR-057)"
    assert exchange.after_pauses(after(101), [(after(4100), after(4600)), pause]) == after(4601), "one hour per day"


# The provider

def lister(question, sequence=0, revocations=()):
    """What a party knows of somebody who asks for the list of open operations."""
    state = identity.IdentityState(question["caller"], ({},) * (sequence + 1))
    return identity.Known({question["caller"]: state}, (), tuple(revocations))


class Shop:
    """A provider with one caller."""

    def __init__(self, *offers, balance=1000, others=None, **options):
        self.offers = offers or (quote(),)
        self.book = MemoryBook(self.offers, {(CALLER, *UNIT): balance}, others)
        self.rules = OperationRules(PROVIDER, self.book, **options)
        self.accepted = [acceptance(offer, number=number + 1) for number, offer in enumerate(self.offers)]

    def accept(self, number=0, seconds=0, delegation=None):
        return self.rules.accept(self.accepted[number], after(seconds), delegation, identity_sequence=0)

    def finish(self, state, seconds=30, key="operation-1", **options):
        return self.rules.finish(CALLER, key, state, after(seconds), **options)

    def free(self):
        return self.book.available(CALLER, *UNIT)

    def list(self, seconds=30, room=exchange.MAX_OPEN_OPERATIONS, **members):
        question = open_question(seconds, **members)
        return self.rules.open_operations(question, after(seconds), lister(question), room)


def test_one_decision_moves_the_money_once():
    shop = Shop()
    refused("NOT_CURRENT", shop.accept, seconds=300)
    assert (shop.accept().state, shop.free()) == ("accepted", 900)
    ready = shop.finish("ready")
    assert (ready.charged, ready.still_chargeable, ready.revision, shop.free()) == (100, 0, 2, 900)
    assert shop.accept(seconds=5000) == ready


def test_a_failed_operation_returns_the_money():
    shop = Shop()
    shop.accept()
    failed = shop.finish("failed", code="COULD_NOT_COMPLETE")
    assert (failed.used, failed.code, shop.free()) == (0, "COULD_NOT_COMPLETE", 1000)


def test_a_smaller_charge_frees_the_rest():
    shop = Shop(quote(payees=BOTH))
    shop.accept()
    refused("BINDING_MISMATCH", shop.finish, "ready", answer=answer(shop.accepted[0], **charging(71, 0)))
    refused("BINDING_MISMATCH", shop.finish, "ready", answer=answer(acceptance(quote(number=2))))
    ready = shop.finish("ready", answer=answer(shop.accepted[0], **charging(40, 0)))
    assert (ready.charged, ready.charged_to, ready.still_chargeable, shop.free()) == (40, (40, 0), 0, 960)


def test_the_answer_is_stored_before_a_charge():
    shop = Shop(quote(payees=BOTH))
    shop.accept()
    shop.rules.store_answer(CALLER, "operation-1", NOW, answer(shop.accepted[0], **charging(70, 0)))
    waiting = shop.finish("unknown", code="WAITING_FOR_RECORD_KEEPER")
    assert (waiting.charged, waiting.still_chargeable, shop.free()) == (0, 100, 900)
    assert shop.finish("ready").charged_to == (70, 0), "the stored answer says what is charged"
    assert shop.rules.store_answer(CALLER, "operation-1", NOW).state == "ready"


def test_every_change_of_an_amount_is_a_receipt():
    shop = Shop()
    assert shop.accept().receipt_revision == 1
    assert shop.finish("unknown").receipt_revision == 1, "the amounts are the same"
    ready = shop.finish("ready", seconds=40)
    assert (ready.receipt_revision, ready.booked_at) == (2, after(40))
    back = shop.rules.give_back(CALLER, "operation-1", 30, after(50))
    assert back.revision == ready.revision + 1
    assert (back.receipt_revision, back.booked_at, back.recorded_at) == (3, after(50), after(40))
    free = Shop(quote(0))
    free.accept()
    assert free.finish("ready").receipt_revision == 0


def test_the_delivery_time_ends_an_operation_without_an_answer():
    shop = Shop()
    shop.accept()
    assert shop.rules.lookup(lookup(shop.accepted[0], 59), after(59)).state == "accepted"
    late = shop.rules.lookup(lookup(shop.accepted[0], 60), after(60))
    assert (late.state, late.code, shop.free()) == ("failed", "NOT_DELIVERED_IN_TIME", 1000)


def test_a_stored_answer_can_still_be_charged_after_the_delivery_time():
    shop = Shop()
    shop.accept()
    foreign = answer(shop.accepted[0], issuer=SOURCE)
    refused("BINDING_MISMATCH", shop.rules.store_answer, CALLER, "operation-1", after(59), foreign)
    shop.rules.store_answer(CALLER, "operation-1", after(59))
    assert shop.finish("unknown", seconds=60).still_chargeable == 100
    assert shop.finish("ready", seconds=70).charged == 100


def test_after_the_delivery_time_an_unknown_operation_charges_nothing():
    shop = Shop()
    shop.accept()
    shop.finish("unknown", code="WAITING_FOR_SUBCONTRACTOR")
    waiting = shop.rules.close(close(shop.accepted[0], 60), after(60))
    assert (waiting.state, waiting.still_chargeable, shop.free()) == ("unknown", 0, 1000)
    refused("NOT_AUTHORIZED", shop.finish, "ready", seconds=70)
    assert shop.finish("ready", seconds=70, answer=answer(shop.accepted[0], **charging(0))).charged == 0


def test_codes_come_from_the_registry():
    shop = Shop()
    shop.accept()
    with pytest.raises(ValueError):
        shop.finish("failed", code="TIRED")
    with pytest.raises(ValueError):
        shop.finish("ready", code="COULD_NOT_COMPLETE")


def test_the_changes_of_a_state():
    allowed = {(before, later) for before in exchange._CHANGES for later in exchange._CHANGES
               if OperationRules.can_change(before, later)}
    assert allowed == {("accepted", "ready"), ("accepted", "failed"), ("accepted", "unknown"),
                       ("unknown", "ready"), ("unknown", "failed")}
    shop = Shop()
    shop.accept()
    refused("BINDING_MISMATCH", shop.finish, "lost")
    refused("BINDING_MISMATCH", shop.finish, "refused")
    shop.finish("ready")
    refused("BINDING_MISMATCH", shop.finish, "failed")
    assert shop.accept().state == "ready"


def test_money_comes_back_only_up_to_the_charge():
    shop = Shop()
    shop.accept()
    refused("BINDING_MISMATCH", shop.rules.give_back, CALLER, "operation-1", 1, NOW)
    shop.finish("ready")
    assert shop.rules.give_back(CALLER, "operation-1", 30, after(40)).returned == 30
    refused("BINDING_MISMATCH", shop.rules.give_back, CALLER, "operation-1", 71, after(40))
    assert shop.rules.give_back(CALLER, "operation-1", 70, after(40)).used == 0 and shop.free() == 1000
    refused("OPERATION_NOT_FOUND", shop.rules.give_back, CALLER, "operation-9", 1, after(40))


def test_another_party_that_keeps_the_payment_record():
    def shop():
        made = Shop(quote(**APART), balance=0)
        assert made.accept().still_chargeable == 0
        return made
    kept = {"issuer": KEEPER, "rail": "clearing"}
    one = shop()
    refused("BINDING_MISMATCH", one.finish, "ready")
    refused("BINDING_MISMATCH", one.finish, "ready", receipt=receipt(one.accepted[0]))
    refused("BINDING_MISMATCH", one.finish, "ready", receipt=receipt(one.accepted[0], 0, still=100, **kept))
    refused("BINDING_MISMATCH", one.finish, "ready", receipt=receipt(acceptance(quote(number=2)), **kept))
    done = one.finish("ready", receipt=receipt(one.accepted[0], **kept))
    assert (done.charged, done.answer_stored, done.receipt_revision) == (100, True, 0)
    assert one.rules.lookup(lookup(one.accepted[0]), after(30)) == done
    assert shop().finish("failed").state == "failed", "the answer was never sent, so nobody can charge"
    two = shop()
    two.rules.store_answer(CALLER, "operation-1", NOW)
    refused("BINDING_MISMATCH", two.finish, "failed")
    assert two.finish("unknown").state == "unknown"
    assert two.finish("failed", receipt=receipt(two.accepted[0], 0, **kept)).state == "failed"
    three = shop()
    assert three.finish("unknown", receipt=receipt(three.accepted[0], 0, still=100, **kept)).state == "unknown"
    failed = three.finish("failed", receipt=receipt(three.accepted[0], **kept))
    assert (failed.charged, failed.returned) == (100, 0), "only the record keeper can return it"
    free = Shop(quote(0, **APART), balance=0)
    free.accept()
    assert free.finish("ready").state == "ready", "without a price nobody waits for a receipt"


def test_answer_under_a_second_name_charges_once(another_name):
    shop = Shop()
    shop.accept()
    accepted = shop.accepted[0]
    wrong = another_name(dict(accepted, operation_key="other"))
    refused("BINDING_MISMATCH", shop.finish, "ready", answer=answer(accepted, acceptance_digest=wrong))
    done = shop.finish("ready", answer=answer(accepted, acceptance_digest=another_name(accepted)))
    assert done.charged == 100 and shop.free() == 900
    assert shop.accept() == done and shop.free() == 900


@pytest.mark.parametrize("wrong", [{"operation_key": "other"}, {"audience": SOURCE}])
def test_answer_must_still_name_the_operation_and_caller(wrong):
    shop = Shop()
    before = shop.accept()
    other = answer(shop.accepted[0], **wrong)
    refused("BINDING_MISMATCH", shop.rules.store_answer, CALLER, "operation-1", NOW, other)
    refused("BINDING_MISMATCH", shop.finish, "ready", answer=other)
    assert shop.accept() == before and not before.answer_stored


@pytest.mark.parametrize("wrong", [{"operation_key": "other"}, {"caller": SOURCE}, {"provider": SOURCE}])
def test_the_keepers_receipt_must_still_name_the_operation_and_parties(wrong):
    shop = Shop(quote(**APART), balance=0)
    before = shop.accept()
    other = receipt(shop.accepted[0], issuer=KEEPER, rail="clearing", **wrong)
    refused("BINDING_MISMATCH", shop.finish, "ready", receipt=other)
    assert shop.accept() == before and not before.charged


@pytest.mark.parametrize("charged", [False, True])
def test_settle_with_the_keepers_second_name_for_the_acceptance(another_name, charged):
    shop = Shop(quote(**APART), balance=0)
    shop.accept()
    accepted = shop.accepted[0]
    shop.rules.store_answer(CALLER, "operation-1", NOW)
    state, field = ("ready", "receipt") if charged else ("failed", "refusal")
    record = (receipt(accepted, issuer=KEEPER, rail="clearing") if charged else
              operation(accepted, "refused", issuer=KEEPER))
    wrong = another_name(dict(accepted, operation_key="other"))
    refused("BINDING_MISMATCH", shop.finish, state, **{field: dict(record, acceptance_digest=wrong)})
    settled = shop.finish(state, **{field: dict(record, acceptance_digest=another_name(accepted))})
    assert settled.state == state and settled.charged == (100 if charged else 0)


def test_a_released_hold_does_not_confirm_an_answer_for_zero(another_name):
    shop = Shop(quote(payees=BOTH, **APART), balance=0)
    shop.accept()
    accepted = shop.accepted[0]
    stored = answer(accepted, **charging(0, 0))
    shop.rules.store_answer(CALLER, "operation-1", after(30), stored)
    before = shop.finish("unknown")
    closed = receipt(accepted, 0, issuer=KEEPER, rail="clearing")
    refused("BINDING_MISMATCH", shop.finish, "ready", receipt=closed)
    other = answer(accepted, data=b"another result", **charging(0, 0))
    refused("BINDING_MISMATCH", shop.finish, "ready", receipt=dict(closed, answer_digest=another_name(other)))
    assert shop.accept() == before
    final = shop.finish("ready", receipt=dict(closed, answer_digest=another_name(stored)))
    assert (final.state, final.charged, final.still_chargeable) == ("ready", 0, 0)


@pytest.mark.parametrize("wrong", ["answer", "payee"])
@pytest.mark.parametrize("second", [False, True])
def test_finish_checks_the_answer_stored_before_waiting(another_name, second, wrong):
    shop = Shop(quote(payees=BOTH, **APART), balance=0)
    shop.accept()
    accepted = shop.accepted[0]
    stored = answer(accepted, **charging(70, 0))
    name = another_name if second else digest
    shop.rules.store_answer(CALLER, "operation-1", after(30), stored)
    before = shop.finish("unknown")
    # A later call gets just the keeper's receipt. The seller has already stored the answer.
    shop.rules = OperationRules(PROVIDER, shop.book)
    right = receipt(accepted, 70, issuer=KEEPER, rail="clearing", answer_digest=name(stored))
    if wrong == "answer":
        other = answer(accepted, data=b"another result", **charging(70, 0))
        bad = dict(right, answer_digest=name(other))
    else:
        bad = dict(right, payees=[dict(BOTH[0], amount="69"), dict(BOTH[1], amount="1")])
    refused("BINDING_MISMATCH", shop.finish, "ready", receipt=bad)
    assert shop.accept() == before
    assert shop.finish("ready", receipt=right).charged == 70


def test_a_refusal_of_the_record_keeper_lets_the_provider_end_the_operation():
    shop = Shop(quote(**APART), balance=0)
    shop.accept()
    shop.rules.store_answer(CALLER, "operation-1", NOW)
    refusal = operation(shop.accepted[0], "refused", issuer=KEEPER)
    for wrong in ({"issuer": PROVIDER}, {"state": "failed"}, {"acceptance_digest": who("another")}):
        refused("BINDING_MISMATCH", shop.finish, "failed", refusal={**refusal, **wrong})
    refused("BINDING_MISMATCH", shop.finish, "ready", refusal=refusal)
    assert shop.finish("failed", refusal=refusal).state == "failed"


def test_the_key_of_a_used_quote_is_shown_to_its_caller_only():
    shop = Shop()
    shop.accept()
    again = acceptance(shop.offers[0], number=2)
    error = refused("OPERATION_KEY_CONFLICT", shop.rules.accept, again, NOW, identity_sequence=0)
    assert error.members == {"operation_key": "operation-1"}
    stranger = {**again, "caller": SOURCE}
    assert refused("BINDING_MISMATCH", shop.rules.accept, stranger, NOW, identity_sequence=0).members == {}


def test_a_message_for_another_provider_changes_nothing():
    shop = Shop()
    for run, record in ((shop.rules.lookup, lookup), (shop.rules.close, close), (shop.rules.decline, None)):
        sent = record(shop.accepted[0], audience=KEEPER) if record else {**shop.accepted[0], "audience": KEEPER}
        refused("BINDING_MISMATCH", run, sent, after(30))
    refused("BINDING_MISMATCH", shop.rules.accept, {**shop.accepted[0], "audience": KEEPER}, NOW, identity_sequence=0)
    refused("BINDING_MISMATCH", shop.list, audience=KEEPER)
    assert shop.book.entries == {}
    shop.accept()
    refused("BINDING_MISMATCH", shop.rules.accept, {**shop.accepted[0], "audience": KEEPER}, NOW, identity_sequence=0)


def test_a_question_is_answered_once():
    shop = Shop()
    shop.accept()
    question = lookup(shop.accepted[0])
    shop.rules.lookup(question, after(30))
    refused("OPERATION_KEY_CONFLICT", shop.rules.lookup, lookup(shop.accepted[0], 29, acceptance_digest=who("x")), NOW)
    error = refused("NOT_CURRENT", shop.rules.lookup, question, after(31))
    assert error.members == {"provider_time": at(31)}
    late = refused("NOT_CURRENT", shop.rules.lookup, lookup(shop.accepted[0], 40), after(341))
    assert late.members == {"provider_time": at(341)}
    assert shop.rules.lookup(lookup(shop.accepted[0], 41), after(341)).state == "failed"


def test_only_a_quote_that_says_so_can_be_declined():
    marked = {"extensions": {"subject-to-availability/1": True}, "critical_extensions": ["subject-to-availability/1"]}
    shop = Shop(quote(), quote(number=2, **marked))
    refused("NOT_AUTHORIZED", shop.rules.decline, shop.accepted[0], NOW)
    refused("NOT_CURRENT", shop.rules.decline, shop.accepted[1], after(300))
    entry = shop.rules.decline(shop.accepted[1], NOW)
    assert (entry.state, entry.code) == ("refused", "NO_CAPACITY")
    assert shop.accept(1) == entry == shop.rules.decline(shop.accepted[1], after(5))
    refused("BINDING_MISMATCH", shop.rules.decline, acceptance(quote(number=9), number=9), NOW)
    refused("OPERATION_KEY_CONFLICT", shop.rules.decline, {**shop.accepted[0], "operation_key": "operation-2"}, NOW)
    with pytest.raises(ValueError):
        shop.rules.decline(shop.accepted[1], NOW, "TIRED")


def test_a_refusal_is_kept_while_an_acceptance_could_arrive():
    shop = Shop()
    entry = shop.rules.close(close(shop.accepted[0]), after(30))
    assert entry.keep_until == after(1200) and shop.accept().state == "refused"
    last = Shop()
    assert last.rules.close(close(last.accepted[0], 1200), after(1200)) == last.accept()
    late = Shop()
    assert late.rules.close(close(late.accepted[0], 1201), after(1201)).state == "refused"
    # Somebody who never had a quote cannot fill the book.
    assert late.rules.close(close(late.accepted[0], caller=SOURCE), after(30)).state == "refused"
    assert late.book.entries == {}
    shop.accept()
    refused("OPERATION_KEY_CONFLICT", shop.rules.close, close(shop.accepted[0], acceptance_digest=who("x")), after(30))
    refused("NOT_CURRENT", late.rules.close, close(late.accepted[0], 301), NOW)


def test_a_repeated_acceptance_is_checked_with_the_keys_of_its_decision():
    first = person("ann", "ann-1")
    given = delegation(first, "bot", "spend", limits=[limit()], expires_at=at(100))
    offer = quote(caller=digest(first))
    accepted = attach(acceptance(offer, caller=digest(first)), key("bot"))
    book = MemoryBook([offer], {(digest(first), *UNIT): 1000})
    keeper_book = MemoryBook([], {(digest(first), *UNIT): 1000})
    apart = quote(caller=digest(first), **APART)
    reserved = attach(acceptance(apart, caller=digest(first)), key("bot"))
    rules, keeper = OperationRules(PROVIDER, book), RecordKeeperRules(KEEPER, keeper_book)
    known = gather(Evidence([first], [given]))
    assert rules.decided(accepted, known, NOW) is None
    entry = rules.accept(accepted, NOW, identity.check_statement(accepted, "wwap.acceptance", known, NOW),
                         identity_sequence=0)
    held = keeper.reserve(apart, reserved, NOW, identity_sequence=0)
    later = gather(Evidence([first, successor(first, "ann-1", ["ann-0", "ann-1"])], [], [
        revocation(first, given, effective_at=at(50))]), known)
    refused("NOT_AUTHORIZED", identity.check_statement, accepted, "wwap.acceptance", later, after(200))
    assert rules.decided(accepted, later, after(59)) == entry and keeper.decided(reserved, later, after(59)) == held
    # A revocation that arrives after the decision cancels nothing, also when it names an earlier instant.
    dated_back = gather(Evidence([], [], [revocation(first, given, effective_at=at(hours=-1))]), known)
    refused("NOT_AUTHORIZED", identity.check_statement, accepted, "wwap.acceptance", dated_back, NOW)
    assert rules.decided(accepted, dated_back, after(59)) == entry
    assert keeper.decided(reserved, dated_back, after(59)) == held
    copied = {**accepted, "signatures": attach(request(), key("bot"))["signatures"]}
    refused("SIGNATURE_INVALID", rules.decided, copied, later, NOW)
    assert rules.decided({**accepted, "max_total": money(200)}, later, NOW) is None
    assert rules.decided(accepted, later, after(200)).state == "failed", "the delivery time has passed"
    book.save(exchange.replace(entry, state="refused"))
    assert rules.decided(accepted, later, NOW) is None
    book.save(exchange.replace(entry, identity_sequence=5))
    assert rules.decided(accepted, later, NOW) is None


def test_after_a_restored_backup():
    fresh = {"issued_at": at(20)}
    shop = Shop(quote(), quote(0, number=2, **fresh), quote(number=3, **fresh), quote(number=4, **APART, **fresh),
                restored_at=after(10), complete=False)
    refused("QUOTE_EXPIRED", shop.accept)
    same_second = Shop(quote(issued_at=at(10)), restored_at=after(10))
    refused("QUOTE_EXPIRED", same_second.accept, seconds=30)
    assert shop.accept(1, 30).state == shop.accept(3, 30).state == "accepted"
    refused("BUSY", shop.accept, 2, 30)
    refused("QUOTE_EXPIRED", shop.rules.accept, acceptance(quote(number=9), number=9), after(30), identity_sequence=0)
    refused("QUOTE_EXPIRED", shop.rules.decline, acceptance(quote(number=9), number=9), after(30))
    assert shop.rules.lookup(lookup(shop.accepted[1]), after(30)).state == "accepted"
    for run in (lambda: shop.rules.lookup(lookup(shop.accepted[0], 31), after(30)), shop.list,
                lambda: shop.rules.close(close(shop.accepted[0]), after(30))):
        assert refused("BUSY", run).members["retry_after_seconds"] > 0
    shop.rules.rebuilt()
    refused("OPERATION_NOT_FOUND", shop.rules.lookup, lookup(shop.accepted[0], 32), after(32))
    refused("QUOTE_EXPIRED", shop.accept)
    assert shop.accept(2, 32).state == "accepted"
    assert shop.rules.close(close(shop.accepted[0]), after(32)).state == shop.accept().state == "refused"


def test_after_a_loss_no_older_quote_is_accepted():
    """The provider has the quotes and not the decisions, and nobody said when it started again."""
    lost = manifest(person("shop"), extensions={"records-lost/1": at(-5)}, issued_at=at(10))
    lost = {**lost, "issuer": PROVIDER}
    offers = quote(0), quote(0, number=2, issued_at=at(20))
    told = Shop(*offers)
    told.rules.announce(lost)
    for shop in (told, Shop(*offers, announced_at=after(10), complete=False)):
        refused("QUOTE_EXPIRED", shop.accept, seconds=30)
        assert shop.accept(1, 30).state == "accepted"
    known = Shop(*offers, restored_at=after(-1), complete=False)
    known.rules.announce(lost)
    assert known.accept(seconds=30).state == "accepted", "the quote is from after the restart"
    with pytest.raises(ValueError):
        Shop(*offers, complete=False)


# The list of open operations

def test_the_list_of_open_operations():
    shop = Shop(*(quote(number=number) for number in range(1, 5)))
    for number in range(4):
        shop.accept(number)
    shop.finish("ready", key="operation-2")
    shop.finish("failed", key="operation-3")
    shop.rules.close(close(acceptance(quote(number=9), number=9)), after(30))
    found = shop.list(31)
    names = [item["acceptance_digest"] for item in found["operations"]]
    assert names == sorted(digest(shop.accepted[number]) for number in (0, 1, 3)) and not found["more"]
    listed = {item["operation_key"]: item for item in found["operations"]}
    assert listed["operation-1"] == row("operation-1", still=100, acceptance_digest=digest(shop.accepted[0]))
    assert (listed["operation-2"]["state"], listed["operation-2"]["still_chargeable"]) == ("ready", money(0))
    first = shop.list(32, room=2)
    assert [item["acceptance_digest"] for item in first["operations"]] == names[:2] and first["more"]
    rest = shop.list(33, after=names[1])
    assert [item["acceptance_digest"] for item in rest["operations"]] == names[2:] and not rest["more"]
    assert shop.list(86430)["operations"] == [], "nothing is owed, and the content can be deleted"
    apart = Shop(quote(**APART))
    apart.accept()
    assert len(apart.list()["operations"]) == 1, "it is not final"
    shop.book.save(entry("held", "failed", still_chargeable=1))
    assert [item["operation_key"] for item in shop.list(86431)["operations"]] == ["held"]


def test_a_finished_purchase_is_seen_before_it_is_bought_again():
    shop = Shop(quote(terms={"retain_seconds": 86400}))
    shop.accept()
    shop.finish("ready", seconds=30)
    late = 100000
    assert shop.list(late)["operations"] == [] == shop.list(late + 1, since=at(31))["operations"]
    assert len(shop.list(late + 2, since=at(30))["operations"]) == 1
    shop.rules.give_back(CALLER, "operation-1", 5, after(late))
    assert len(shop.list(late + 3, since=at(late))["operations"]) == 1, "the receipt is newer"


def test_the_list_shows_what_else_is_held_or_owed():
    debts = [{"type": "wwap.obligation", "digest": who(name), "open": money(5)} for name in "abcdef"]
    shop = Shop(quote(), quote(number=2), others={CALLER: debts}, balance=250)
    shop.accept(0)
    shop.accept(1)
    everything = shop.list(30)
    assert everything["other"] == sorted(debts, key=lambda item: item["digest"])
    assert everything["balances"] == [money(50)] and shop.list(31, caller=SOURCE)["balances"] == []
    names, place = [], None
    for seconds in range(32, 36):
        part = shop.list(seconds, room=3, after=place)
        both = [item["acceptance_digest"] for item in part["operations"]] + [item["digest"] for item in part["other"]]
        assert min(both) > (place or ""), "both lists are cut at the same digest"
        names, place = names + sorted(both), max(both)
        if not part["more"]:
            break
    assert names == sorted([*map(digest, shop.accepted), *(who(name) for name in "abcdef")])
    full = Shop(balance=100)
    full.accept()
    assert full.list()["balances"] == [], "an asset without a free amount is left out"


def test_a_list_fits_into_one_record():
    debts = [{"type": "wwap.obligation", "digest": who(f"debt-{number}"), "open": money(10**30)}
             for number in range(1024)]
    shop = Shop(others={CALLER: debts})
    found = shop.list()
    size = len(canonical(found))
    assert found["more"] and 0 < records.MAX_RECORD_BYTES - exchange._SIGNATURE_ROOM - size < 300


def test_the_list_names_the_state_of_the_keys_and_of_the_delegation():
    first = person("ann")
    given = delegation(first, "bot", "spend", limits=[limit()])
    shop = Shop()
    shop.accept(delegation=identity.Delegation(CALLER, "k1", (given,)))
    question, ends = open_question(), [revocation(first, given, identity=name) for name in (CALLER, SOURCE)]
    found = shop.rules.open_operations(question, after(30), lister(question, 3, ends))
    assert (found["identity_sequence"], found["revocations"]) == ("3", [digest(ends[0])])
    assert found["operations"][0]["delegation"] == digest(given)


# Records that are gone for good

def lost(issuer=PROVIDER, issued_at=NOW):
    return {"issuer": issuer, "issued_at": exchange.format_time(issued_at),
            "extensions": {"records-lost/1": exchange.format_time(issued_at)}}


def final(accepted, state, **members):
    """A final operation. It names a receipt, which its holder may have lost."""
    return operation(accepted, state, **{"receipt_digest": who("receipt"), **members})


class Loss:
    """A party that lost everything about one purchase and asks the others for it."""

    def __init__(self, rules, offer, accepted, order_=None):
        self.rules, self.offer, self.accepted, self.order = rules, offer, accepted, order_
        rules.announce(lost(rules.issuer))

    def show(self, *shown, by=CALLER, seconds=30, **options):
        shown = [dict(record) for record in shown]
        receipts = [record for record in shown if record["type"] == "wwap.receipt"]
        for record in shown:
            if record["type"] == "wwap.operation" and record["receipt_digest"] is not None and receipts:
                record["receipt_digest"] = digest(max(receipts, key=lambda item: int(item["revision"])))
        question = lookup(self.accepted, seconds, caller=by, audience=self.rules.issuer)
        return self.rules.take_back(question, shown, self.offer, self.accepted, after(seconds), order=self.order,
                                    **options)

    def entry(self):
        return self.rules.book.find(PROVIDER, CALLER, self.accepted["operation_key"])


def test_a_lost_operation_comes_back_from_its_caller():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    refused("BUSY", shop.rules.lookup, lookup(shop.accepted[0], 29), after(29))
    charged = receipt(shop.accepted[0], 70)
    entry = loss.show(final(shop.accepted[0], "ready", revision=2), charged)
    assert (entry.state, entry.revision, entry.charged, entry.receipt_revision) == ("ready", 2, 70, 1)
    assert shop.free() == 930 and shop.accept() == entry
    assert shop.rules.lookup(lookup(shop.accepted[0], 31), after(31)) == entry
    # An older record that comes later changes nothing.
    assert loss.show(operation(shop.accepted[0], "accepted"), seconds=32).state == "ready"


def test_the_amounts_follow_from_the_state_when_no_receipt_comes_back():
    for state, spent, still in (("accepted", 0, 100), ("unknown", 0, 100), ("ready", 100, 0), ("failed", 0, 0),
                                ("refused", 0, 0)):
        shop = Shop()
        shown = receipt(shop.accepted[0], 0, still=100) if state in ("accepted", "unknown") else \
            receipt(shop.accepted[0], 100 if state == "ready" else 0)
        entry = Loss(shop.rules, shop.offers[0], shop.accepted[0]).show(final(shop.accepted[0], state), shown)
        assert (entry.charged - entry.returned, entry.still_chargeable) == (spent, still), state
        assert shop.free() == 1000 - spent - still
    shop = Shop()
    first = receipt(shop.accepted[0], 0, still=100)
    entry = Loss(shop.rules, shop.offers[0], shop.accepted[0]).show(final(shop.accepted[0], "failed"), first)
    assert (entry.still_chargeable, entry.receipt_revision) == (0, 2), "the next receipt says that nothing is left"


def test_the_newest_record_of_each_kind_comes_back():
    shop = Shop()
    accepted = shop.accepted[0]
    loss = Loss(shop.rules, shop.offers[0], accepted)
    first = receipt(accepted, 0, still=100)
    loss.show(operation(accepted, "unknown", revision=2), first)
    assert not loss.entry().answer_stored
    paid = receipt(accepted, 80, previous=first)
    assert loss.show(paid, seconds=31).answer_stored, "a charge needs the answer"
    twin = receipt(accepted, 90, previous=first)
    assert loss.show(twin, seconds=32).charged == 80, "a second receipt with this number is a fault"
    returned = receipt(accepted, 80, previous=paid, answer_digest=None)
    assert loss.show(returned, seconds=33).answer_stored

    # Of two records with one number the issuer is bound by the one that charges less.
    failed = loss.show(final(accepted, "failed", revision=3), paid, seconds=34)
    assert failed.state == "failed" and failed.answer_stored
    assert loss.show(final(accepted, "ready", revision=3), paid, seconds=35).state == "failed"
    assert loss.show(final(accepted, "failed", revision=4), paid, seconds=36).revision == 4
    other = Shop()
    ready = Loss(other.rules, other.offers[0], other.accepted[0]).show(final(other.accepted[0], "ready"),
                                                                       receipt(other.accepted[0]))
    assert ready.answer_stored


def test_the_charge_of_a_ready_operation_and_a_later_receipt():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    first = receipt(shop.accepted[0])
    ready = loss.show(final(shop.accepted[0], "ready"), first)
    assert (ready.charged, ready.receipt_revision) == (100, 1)
    assert loss.show(receipt(shop.accepted[0], 70, previous=first), seconds=31).charged == 70
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    ready = loss.show(final(shop.accepted[0], "ready"), receipt(shop.accepted[0], 0, still=100))
    assert (ready.charged, ready.still_chargeable, ready.receipt_revision) == (100, 0, 2)
    apart = Shop(quote(**APART))
    kept = receipt(apart.accepted[0], issuer=KEEPER, rail="clearing")
    ready = Loss(apart.rules, apart.offers[0], apart.accepted[0]).show(final(apart.accepted[0], "ready"), kept)
    assert (ready.charged, ready.receipt_revision) == (100, 1), "the provider learns the record keeper's amounts"


def test_the_rest_of_a_charge_that_came_back_is_the_limit():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    loss.show(operation(shop.accepted[0], "accepted"), receipt(shop.accepted[0], 50, still=30))
    refused("BINDING_MISMATCH", shop.finish, "ready")
    assert shop.finish("ready", answer=answer(shop.accepted[0], **charging(80))).charged == 80


def test_what_comes_back_belongs_together():
    shop = Shop()
    offer, accepted = shop.offers[0], shop.accepted[0]
    loss = Loss(shop.rules, offer, accepted)

    def show(record, asked=accepted, seconds=30, papers=accepted, offer=offer, **options):
        shown = [record]
        if record["type"] == "wwap.operation" and record["receipt_digest"] is not None:
            given = receipt(papers, issuer=offer["record_keeper"], rail=offer["rail"])
            shown = [{**record, "receipt_digest": digest(given)}, given]
        return shop.rules.take_back(lookup(asked, seconds), shown, offer, papers, after(seconds), **options)
    other = acceptance(offer, number=2)
    refused("BINDING_MISMATCH", show, final(accepted, "ready"), other, 40)
    refused("BINDING_MISMATCH", show, final(accepted, "ready"), {**accepted, "operation_key": "operation-2"}, 41)
    for wrong in ({"operation_key": "operation-2"}, {"acceptance_digest": who("x"), "nonce": "another"}):
        refused("BINDING_MISMATCH", shop.rules.take_back, lookup(accepted, 42, **wrong), [final(accepted, "ready")],
                offer, accepted, after(42))
    for seconds, member in ((43, "audience"), (44, "caller")):
        wrong = {**accepted, member: SOURCE}
        refused("BINDING_MISMATCH", show, final(wrong, "ready"), wrong, seconds, wrong)
    table = order()
    sale = quote(record_keeper=KEEPER, rail="clearing", **sells(table))
    refused("BINDING_MISMATCH", show, final(acceptance(sale), "ready"), acceptance(sale), 45, acceptance(sale), sale)
    apart = quote(**APART)
    foreign = receipt(acceptance(apart), 0, still=100, issuer=KEEPER, rail="clearing")
    refused("BINDING_MISMATCH", show, foreign, acceptance(apart), 46, acceptance(apart), apart)
    assert shop.book.entries == {}
    loss.show(final(accepted, "ready"), receipt(accepted), seconds=47)
    twin = {**accepted, "issued_at": at(1)}
    refused("OPERATION_KEY_CONFLICT", show, final(twin, "ready"), twin, 48, twin)


def test_what_does_not_come_back():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    refused("BINDING_MISMATCH", loss.show)
    refused("BINDING_MISMATCH", loss.show, operation(shop.accepted[0], "refused", issuer=KEEPER), seconds=31)
    refused("BINDING_MISMATCH", loss.show, operation(acceptance(quote(number=2)), "ready"), seconds=32)
    refused("UNSUPPORTED_RECORD", loss.show, answer(shop.accepted[0]), seconds=33)
    refused("NOT_CURRENT", loss.show, final(shop.accepted[0], "ready"), seconds=33)
    loss.offer = quote(number=2)
    refused("BINDING_MISMATCH", loss.show, final(shop.accepted[0], "ready"), seconds=34)
    refused("BINDING_MISMATCH", shop.rules.announce, lost(KEEPER))
    refused("BINDING_MISMATCH", shop.rules.announce, {**lost(), "extensions": {}})
    assert shop.book.entries == {}


def test_a_stranger_cannot_start_an_old_operation_again():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    refused("NOT_AUTHORIZED", loss.show, operation(shop.accepted[0], "accepted"), by=SOURCE)
    refused("BUSY", shop.rules.lookup, lookup(shop.accepted[0], 31), after(31))
    assert loss.show(final(shop.accepted[0], "ready", revision=2), receipt(shop.accepted[0]),
                     seconds=32).state == "ready"


def test_a_stranger_cannot_stop_an_operation_that_was_not_lost():
    shop = Shop()
    shop.accept()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    refused("NOT_AUTHORIZED", loss.show, operation(shop.accepted[0], "accepted"), by=SOURCE)
    assert shop.rules.lookup(lookup(shop.accepted[0], 31), after(31)).shown_by == ()


def test_after_ninety_days_the_issuer_goes_on():
    wait = 90 * 86400
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    shop.rules.announce(lost(issued_at=after(5000)))
    refused("BUSY", shop.rules.lookup, lookup(shop.accepted[0], wait - 1), after(wait - 1))
    refused("OPERATION_NOT_FOUND", shop.rules.lookup, lookup(shop.accepted[0], wait), after(wait))
    assert shop.list(wait + 1)["operations"] == []
    again = OperationRules(PROVIDER, shop.book, complete=False, announced_at=shop.rules.announced_at)
    refused("OPERATION_NOT_FOUND", again.lookup, lookup(shop.accepted[0], wait + 2), after(wait + 2))
    assert loss.show(final(shop.accepted[0], "ready"), receipt(shop.accepted[0]),
                     seconds=wait + 3).charged == 100, "it is still bound"


def test_a_charge_for_a_key_that_was_barred_goes_back():
    shop = Shop()
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0])
    shop.rules.rebuilt()
    assert shop.rules.close(close(shop.accepted[0]), after(30)).state == "refused"
    entry = loss.show(final(shop.accepted[0], "ready"), receipt(shop.accepted[0]))
    assert (entry.state, entry.charged, entry.returned, entry.receipt_revision) == ("refused", 100, 100, 2)


# The total of a working key

def test_the_total_counts_what_is_charged_or_can_be():
    first = person("ann")
    given = identity.Delegation(CALLER, "k1", (delegation(first, "bot", "spend", limits=[limit(100, 250)]),))
    shop = Shop(*(quote(number=number) for number in range(1, 5)))
    shop.accept(0, delegation=given)
    shop.accept(1, delegation=given)
    refused("NOT_AUTHORIZED", shop.accept, 2, delegation=given)
    shop.finish("failed", key="operation-2")
    assert shop.accept(2, delegation=given).working_key == "k1"
    assert shop.accept(3).working_key is None, "identity keys have no limit"
    assert Shop(balance=99).book.available(CALLER, *UNIT) == 99
    refused("FUNDS_NOT_AVAILABLE", Shop(balance=99).accept)
    assert Bank(quote(0, **APART), balance=-1).reserve().state == "accepted", "a price of 0 needs no balance"


@pytest.mark.parametrize("other, fits", [
    ({}, False), ({"caller": SOURCE, "provider": CALLER}, True), ({"asset": ("urn:example:other", 0)}, True),
    ({"working_key": "k2"}, True), ({"working_key": None}, True)])
def test_the_total_counts_one_key_of_one_caller_in_one_asset(other, fits):
    given = identity.Delegation(CALLER, "k1", (delegation(person("ann"), "bot", "spend", limits=[limit(100, 150)]),))
    shop = Shop()
    shop.book.save(replace(entry("earlier", still_chargeable=60, kept_here=True, working_key="k1"), **other))
    if fits:
        assert shop.accept(delegation=given).state == "accepted"
    else:
        refused("NOT_AUTHORIZED", shop.accept, delegation=given)


# A record keeper that is not the provider

class Bank:
    def __init__(self, *offers, balance=1000, order_=None, **options):
        self.offers = offers or (quote(**APART),)
        self.book = MemoryBook([], {(CALLER, *UNIT): balance})
        self.rules = RecordKeeperRules(KEEPER, self.book, **options)
        self.accepted = [acceptance(offer, number=number + 1) for number, offer in enumerate(self.offers)]
        self.order = order_

    def reserve(self, number=0, seconds=0, delegation=None, **options):
        return self.rules.reserve(self.offers[number], self.accepted[number], after(seconds), delegation,
                                  identity_sequence=0, **{"order": self.order, **options})

    def charge(self, number=0, seconds=30, **members):
        return self.rules.charge(answer(self.accepted[number], **members), after(seconds))

    def close(self, seconds=30, ended=None, number=0):
        return self.rules.close(close(self.accepted[number], seconds), after(seconds), ended)

    def lookup(self, seconds=30, number=0, **members):
        return self.rules.lookup(lookup(self.accepted[number], seconds, **{"audience": KEEPER, **members}),
                                 after(seconds))

    def free(self):
        return self.book.available(CALLER, *UNIT)

    def list(self, seconds=30, **members):
        question = open_question(seconds, audience=KEEPER, **members)
        return self.rules.open_operations(question, after(seconds), lister(question))["operations"]


def test_a_record_keeper_sets_the_price_aside_and_charges_once():
    bank = Bank(quote(payees=BOTH, **APART))
    reserved = bank.reserve()
    assert (reserved.still_chargeable, reserved.receipt_revision, bank.free()) == (100, 1, 900)
    entry = bank.charge(**charging(70, 0))
    assert (entry.charged, entry.charged_to, entry.still_chargeable, bank.free()) == (70, (70, 0), 0, 930)
    assert entry.receipt_revision == 2
    assert bank.charge(seconds=9999) == entry == bank.reserve()
    back = bank.rules.give_back(PROVIDER, CALLER, "operation-1", 70, after(40))
    assert (back.used, back.receipt_revision, bank.free()) == (0, 3, 1000)
    refused("BINDING_MISMATCH", bank.rules.give_back, PROVIDER, CALLER, "operation-1", 1, after(40))
    refused("OPERATION_NOT_FOUND", bank.rules.give_back, PROVIDER, CALLER, "operation-9", 1, after(40))
    assert Bank(quote(0, **{**APART, "rail": "clearing"})).reserve().receipt_revision == 1, "a price of 0 has one too"


def test_what_a_record_keeper_refuses():
    bank = Bank()
    refused("BINDING_MISMATCH", bank.rules.reserve, quote(), acceptance(quote()), NOW, identity_sequence=0)
    refused("BINDING_MISMATCH", RecordKeeperRules(PROVIDER, bank.book).reserve, quote(), acceptance(quote()), NOW,
            identity_sequence=0)
    refused("BINDING_MISMATCH", bank.rules.reserve, bank.offers[0], acceptance(quote(number=2)), NOW,
            identity_sequence=0)
    refused("BINDING_MISMATCH", bank.rules.reserve, bank.offers[0], {**bank.accepted[0], "caller": SOURCE}, NOW,
            identity_sequence=0)
    refused("BINDING_MISMATCH", bank.rules.reserve, bank.offers[0], {**bank.accepted[0], "audience": SOURCE}, NOW,
            identity_sequence=0)
    refused("NOT_CURRENT", bank.reserve, seconds=300)
    used = Bank()
    used.reserve()
    error = refused("OPERATION_KEY_CONFLICT", used.rules.reserve, used.offers[0],
                    acceptance(used.offers[0], number=2), NOW, identity_sequence=0)
    assert error.members == {"operation_key": "operation-1"}
    twin = {**used.accepted[0], "issued_at": at(1)}
    refused("OPERATION_KEY_CONFLICT", used.rules.reserve, used.offers[0], twin, NOW, identity_sequence=0)
    stranger = acceptance(used.offers[0], number=2, caller=SOURCE)
    refused("BINDING_MISMATCH", used.rules.reserve, used.offers[0], stranger, NOW, identity_sequence=0)
    refused("FUNDS_NOT_AVAILABLE", Bank(balance=99).reserve)
    refused("NOT_AUTHORIZED", bank.charge)
    bank.reserve()
    refused("OPERATION_KEY_CONFLICT", bank.charge, acceptance_digest=who("another"))
    refused("BINDING_MISMATCH", bank.charge, **charging(101))
    assert bank.charge(seconds=359).charged == 100
    late = Bank()
    late.reserve()
    refused("NOT_AUTHORIZED", late.charge, seconds=360)


def test_a_record_keeper_applies_every_critical_extension():
    name = "urn:example:escrow/1"
    marked = {"extensions": {name: {}}, "critical_extensions": [name]}
    refused("UNSUPPORTED_CRITICAL", Bank(quote(**APART, **marked)).reserve)
    assert Bank(quote(**APART, **marked), extensions=[name]).reserve().still_chargeable == 100
    waiting = {"extensions": {"subject-to-availability/1": True},
               "critical_extensions": ["subject-to-availability/1"]}
    assert Bank(quote(**APART, **waiting)).reserve().still_chargeable == 100
    sale = sells(order())
    both = {"extensions": {**sale["extensions"], **waiting["extensions"]},
            "critical_extensions": ["order/1", "subject-to-availability/1"]}
    assert Bank(quote(**APART, **both), order_=order()).reserve().still_chargeable == 100


def test_a_record_keeper_frees_what_the_provider_gave_up():
    bank = Bank()
    bank.reserve()
    failed = operation(bank.accepted[0], "failed")
    assert bank.close().state == "accepted"
    for wrong in ({"state": "unknown"}, {"issuer": SOURCE}, {"caller": SOURCE}, {"operation_key": "other"},
                  {"acceptance_digest": who("other")}):
        refused("BINDING_MISMATCH", bank.close, ended={**failed, **wrong})
    assert (bank.close(ended=failed).state, bank.free()) == ("refused", 1000)
    assert bank.close(40, ended=failed).recorded_at == after(30), "it was ended before"
    refused("NOT_AUTHORIZED", bank.charge)
    assert bank.reserve().state == "refused" and bank.free() == 1000
    other = Bank()
    other.reserve()
    assert other.rules.provider_ended(failed, after(30)).state == "refused" and other.free() == 1000
    early = Bank()
    ended = early.rules.provider_ended(failed, after(30))
    assert (ended.state, ended.code) == ("refused", None), "the caller has closed nothing"
    assert early.reserve() == ended
    assert Bank().close().code == "CLOSED_BY_CALLER"


def test_close_can_only_link_different_names_with_the_acceptance_in_hand(another_name):
    bank = Bank()
    accepted = bank.accepted[0]
    ended = operation(accepted, "failed", acceptance_digest=another_name(accepted))
    refused("BINDING_MISMATCH", bank.close, ended=ended)
    bank.reserve()
    wrong = another_name(dict(accepted, operation_key="other"))
    refused("BINDING_MISMATCH", bank.close, ended=dict(ended, acceptance_digest=wrong))
    assert bank.free() == 900
    assert bank.close(ended=ended).state == "refused" and bank.free() == 1000
    assert bank.close(ended=ended).state == "refused" and bank.free() == 1000


def test_a_close_after_the_charge_and_after_the_delivery_time():
    bank = Bank(quote(**APART), quote(number=2, **APART))
    bank.reserve()
    bank.reserve(1)
    charged = bank.charge()
    assert bank.close(seconds=9999, ended=operation(bank.accepted[0], "failed")) == charged
    assert bank.close(359, number=1).state == "accepted" and bank.close(360, number=1).state == "refused"
    refused("NOT_CURRENT", bank.rules.close, close(bank.accepted[0], 301), NOW)
    other = {**close(bank.accepted[0]), "acceptance_digest": who("x")}
    refused("OPERATION_KEY_CONFLICT", bank.rules.close, other, NOW)


def test_only_the_parties_see_what_a_record_keeper_has():
    bank = Bank()
    reserved = bank.reserve()
    assert bank.lookup(caller=CALLER) == bank.lookup(caller=PROVIDER) == reserved
    refused("OPERATION_NOT_FOUND", bank.lookup, caller=SOURCE)
    refused("OPERATION_NOT_FOUND", bank.lookup, 31, acceptance_digest=who("another"))
    refused("BINDING_MISMATCH", bank.lookup, 32, audience=PROVIDER)
    refused("NOT_CURRENT", bank.lookup)
    bank.close(ended=operation(bank.accepted[0], "failed"))
    assert bank.lookup(33, caller=PROVIDER).state == "refused", "so the provider can end its operation too"


def test_a_stranger_cannot_hide_an_operation_behind_its_digest():
    bank = Bank()
    # Somebody bars a key of its own and names the digest of an acceptance that it has seen.
    bank.rules.close({**close(bank.accepted[0]), "caller": SOURCE}, after(30))
    reserved = bank.reserve(seconds=31)
    assert bank.lookup(32) == reserved and bank.lookup(32, caller=SOURCE).state == "refused"


def test_a_pause_of_the_record_keeper_moves_the_delivery_time():
    bank = Bank(*(quote(number=number, **APART) for number in range(1, 4)))
    for number in range(3):
        bank.reserve(number)
    bank.charge(2)
    assert bank.rules.pause(after(100), after(400)) == [], "300 seconds are no pause"
    moved = bank.rules.pause(after(359), after(959))
    assert {entry.operation_key for entry in moved} == {"operation-1", "operation-2"}
    entry = bank.lookup(960)
    assert (entry.charge_until, entry.receipt_revision, entry.booked_at) == (after(360 + 600 + 3600), 2, after(959))
    assert bank.charge(seconds=4559).charge_until is None
    refused("NOT_AUTHORIZED", bank.charge, 1, 4560)
    late = Bank()
    late.reserve()
    assert len(late.rules.pause(after(360), after(5000))) == 1, "a date at the pause beginning moves (WIR-057)"
    assert late.charge(seconds=5000).charged == 100


# Orders. The hold itself belongs to WWAP Trade.

def test_a_record_keeper_checks_the_order_of_a_quote():
    table = order()
    offer = quote(**APART, **sells(table))
    refused("BINDING_MISMATCH", Bank(offer).reserve)
    refused("BINDING_MISMATCH", Bank(offer).reserve, order=order(order_id="order-2"))
    refused("BINDING_MISMATCH", Bank(offer).reserve, order=order(record_keeper=SOURCE))
    refused("BINDING_MISMATCH", Bank().reserve, order=table)
    elsewhere = order(record_keeper=SOURCE)
    refused("BINDING_MISMATCH", Bank(quote(**APART, **sells(elsewhere))).reserve, order=elsewhere)
    large = order(goods={"media_type": "text/plain", "size": "2097153", "digest": who("goods")})
    refused("MALFORMED", Bank(quote(**APART, **sells(large))).reserve, order=large)
    entry = Bank(offer, order_=table).reserve()
    assert (entry.order_digest, entry.deliver_until, entry.still_chargeable) == (digest(table), None, 100)


def test_the_hold_decides_about_the_money_of_an_order():
    table = order()
    bank = Bank(quote(payees=BOTH, **APART, **sells(table)), order_=table)
    reserved = bank.reserve()
    refused("NOT_AUTHORIZED", bank.charge)
    assert bank.close(9999, ended=operation(bank.accepted[0], "failed")) == reserved
    assert bank.rules.pause(after(10), after(5000)) == []
    first = receipt(bank.accepted[0], 0, still=100, issuer=KEEPER, rail="clearing")
    part = receipt(bank.accepted[0], 70, still=30, previous=first, issuer=KEEPER, rail="clearing",
                   payees=[BOTH[0], {**BOTH[1], "amount": "0"}])
    assert bank.rules.follow_hold(first, after(40)) == reserved
    entry = bank.rules.follow_hold(part, after(40))
    assert (entry.charged_to, entry.still_chargeable, entry.receipt_revision, bank.free()) == ((70, 0), 30, 2, 900)
    assert bank.rules.follow_hold(first, after(41)) == entry, "an older receipt changes nothing"
    twin = {**part, "charged": money(80), "still_chargeable": money(20)}
    assert bank.rules.follow_hold(twin, after(41)) == entry
    for wrong in ({"issuer": PROVIDER}, {"acceptance_digest": who("another")}, {"operation_key": "operation-9"}):
        refused("BINDING_MISMATCH", bank.rules.follow_hold, {**part, **wrong}, after(40))
    plain = Bank()
    plain.reserve()
    other = {**part, "acceptance_digest": digest(plain.accepted[0])}
    refused("BINDING_MISMATCH", plain.rules.follow_hold, other, after(40))


def test_everybody_whom_an_order_names_can_ask_about_it():
    table = order()
    bank = Bank(quote(**APART, **sells(table)), order_=table)
    reserved = bank.reserve()
    for seconds, name in enumerate((CALLER, PROVIDER, SOURCE, who("arbiter"), who("witness")), 30):
        assert bank.lookup(seconds, caller=name) == reserved
        only_the_order = {"operation_key": "order-1", "acceptance_digest": digest(table)}
        assert bank.lookup(seconds + 10, caller=name, **only_the_order) == reserved
        assert [item["order_digest"] for item in bank.list(seconds, caller=name)] == [digest(table)]
    refused("OPERATION_NOT_FOUND", bank.lookup, 50, caller=who("somebody"), acceptance_digest=digest(table))
    alone = order(arbiter=None)
    entry = Bank(quote(**APART, **sells(alone)), order_=alone).reserve()
    assert set(entry.parties) == {PROVIDER, CALLER, SOURCE, who("witness")}


def test_a_seller_that_keeps_the_record_of_its_order():
    table = order(record_keeper=PROVIDER)
    offer = quote(payees=BOTH, **sells(table))

    def shop():
        made = Shop(offer)
        made.rules.accept(made.accepted[0], NOW, identity_sequence=0, order=table)
        return made
    refused("BINDING_MISMATCH", Shop(offer).accept)
    one, two = shop(), shop()
    waiting = one.rules.lookup(lookup(one.accepted[0], 9999, caller=SOURCE), after(9999))
    assert (waiting.state, waiting.still_chargeable) == ("accepted", 100), "the time in the quote does not end it"
    assert not waiting.shows_answer_to(SOURCE)
    refused("BINDING_MISMATCH", one.finish, "ready")
    refused("BINDING_MISMATCH", one.finish, "failed")
    assert one.finish("unknown").state == "unknown"
    first = receipt(one.accepted[0], 0, still=100)
    one.rules.follow_hold(receipt(one.accepted[0], 70, previous=first, payees=BOTH[:1]), after(60))
    refused("BINDING_MISMATCH", one.finish, "failed")
    ready = one.finish("ready", seconds=70)
    assert (ready.charged, ready.shows_answer_to(CALLER), ready.shows_answer_to(SOURCE)) == (70, True, False)
    part = shop()
    part.rules.follow_hold(receipt(part.accepted[0], 70, still=30, previous=first, payees=BOTH[:1]), after(60))
    assert part.finish("unknown").state == "unknown"
    two.rules.follow_hold(receipt(two.accepted[0], 0, previous=first), after(60))
    refused("BINDING_MISMATCH", two.finish, "ready")
    assert two.finish("failed").state == "failed"
    refused("OPERATION_NOT_FOUND", Shop(offer).rules.lookup, lookup(one.accepted[0], caller=SOURCE), after(30))


def test_a_seller_with_lost_records_tells_nobody_about_an_order():
    table = order(record_keeper=PROVIDER)
    shop = Shop(quote(payees=BOTH, **sells(table)))
    loss = Loss(shop.rules, shop.offers[0], shop.accepted[0], table)
    first = receipt(shop.accepted[0], 0, still=100)
    refused("BUSY", loss.show, first)
    refused("BUSY", shop.rules.lookup, lookup(shop.accepted[0], 31, caller=SOURCE), after(31))
    for seconds, name in enumerate((SOURCE, who("arbiter")), 32):
        refused("BUSY", loss.show, first, by=name, seconds=seconds)
    assert loss.show(first, by=who("witness"), seconds=34).still_chargeable == 100
    assert shop.rules.lookup(lookup(shop.accepted[0], 35, caller=SOURCE), after(35)).state == "accepted"


def test_a_seller_waits_for_the_hold_at_another_record_keeper():
    table = order()
    shop = Shop(quote(**APART, **sells(table)), balance=0)
    shop.rules.accept(shop.accepted[0], NOW, identity_sequence=0, order=table)
    refused("BINDING_MISMATCH", shop.finish, "failed")
    refused("OPERATION_NOT_FOUND", shop.rules.lookup, lookup(shop.accepted[0], caller=SOURCE), after(30))
    kept = {"issuer": KEEPER, "rail": "clearing"}
    refused("BINDING_MISMATCH", shop.finish, "ready", receipt=receipt(shop.accepted[0], 0, **kept))
    assert shop.finish("failed", receipt=receipt(shop.accepted[0], 0, **kept)).state == "failed"


# A record keeper after a loss

def test_a_record_keeper_that_lost_records_signs_nothing():
    bank = Bank(complete=False)
    for run in (bank.reserve, bank.charge, bank.close, bank.lookup, bank.list,
                lambda: bank.rules.provider_ended(operation(bank.accepted[0], "failed"), NOW),
                lambda: bank.rules.give_back(PROVIDER, CALLER, "operation-1", 1, NOW)):
        assert refused("BUSY", run).members["retry_after_seconds"] > 0


def test_a_record_keeper_waits_for_every_party():
    table = order()
    kept = {"issuer": KEEPER, "rail": "clearing"}
    bank = Bank(quote(payees=BOTH, **APART, **sells(table)), order_=table)
    loss = Loss(bank.rules, bank.offers[0], bank.accepted[0], table)
    first = receipt(bank.accepted[0], 0, still=100, **kept)
    second = receipt(bank.accepted[0], 70, still=30, previous=first, **kept, payees=BOTH[:1])
    named = [CALLER, PROVIDER, SOURCE, who("arbiter"), who("witness")]
    for seconds, name in enumerate(named[:-1], 30):
        refused("BUSY", loss.show, second if name == SOURCE else first, by=name, seconds=seconds)
    entry = loss.show(first, by=named[-1], seconds=40)
    assert (entry.charged, entry.still_chargeable, entry.receipt_revision) == (70, 30, 2), "the newest one counts"
    assert bank.lookup(41, caller=SOURCE) == entry == bank.reserve() and bank.free() == 900
    refused("BUSY", bank.lookup, 42, acceptance_digest=who("another"))


def test_an_operation_in_the_backup_of_a_record_keeper_waits_too():
    bank = Bank()
    bank.reserve()
    loss = Loss(bank.rules, bank.offers[0], bank.accepted[0])
    refused("BUSY", bank.charge)
    assert bank.lookup(29) == bank.close(29) == bank.book.find(PROVIDER, CALLER, "operation-1")
    kept = {"issuer": KEEPER, "rail": "clearing"}
    first = receipt(bank.accepted[0], 0, still=100, **kept)
    refused("BUSY", loss.show, first)
    entry = loss.show(receipt(bank.accepted[0], previous=first, **kept), by=PROVIDER, seconds=31)
    assert bank.charge(seconds=40) == entry and entry.charged == 100, "the charge that the backup lacks"
    assert bank.lookup(41) == entry


def test_a_moved_delivery_time_comes_back():
    kept = {"issuer": KEEPER, "rail": "clearing"}
    bank = Bank()
    loss = Loss(bank.rules, bank.offers[0], bank.accepted[0])
    moved = receipt(bank.accepted[0], 0, still=100, extensions={"charge-until/1": at(9000)}, **kept)
    refused("BUSY", loss.show, moved)
    assert loss.show(moved, by=PROVIDER, seconds=31).charge_until == after(9000)
    later = receipt(bank.accepted[0], 0, still=90, previous=moved, **kept)
    assert loss.show(later, seconds=32).charge_until == after(9000)
    assert bank.charge(seconds=8999).charged == 100


def test_the_list_of_a_record_keeper_has_only_what_is_set_aside():
    bank = Bank(*(quote(number=number, **APART) for number in range(1, 4)))
    for number in range(3):
        bank.reserve(number)
    bank.charge(1)
    bank.close(ended=operation(bank.accepted[2], "failed"), number=2)

    def seen(seconds, **members):
        return {(item["operation_key"], item["state"], item["still_chargeable"]["amount"])
                for item in bank.list(seconds, **members)}
    held, charged = ("operation-1", "accepted", "100"), ("operation-2", "accepted", "0")
    assert seen(30) == {held} == seen(31, caller=PROVIDER)
    assert seen(32, since=at(30)) == {held, charged} and seen(33, since=at(31)) == {held}
    refused("BINDING_MISMATCH", bank.rules.open_operations, open_question(35), after(35), lister(open_question(35)))


# One entry and the book in memory

def entry(key="operation-1", state="accepted", **members):
    return exchange.Entry(PROVIDER, CALLER, key, who(key), state, NOW, after(30),
                          **{"asset": UNIT, "record_keeper": PROVIDER, **members})


def test_what_an_entry_says_about_itself():
    paid = entry(charged=7, returned=2, still_chargeable=5, deliver_until=after(60), kept_here=True)
    assert paid.used == 10 and replace(paid, kept_here=False).used == 0
    assert paid.charge_until is None, "the caller knows this date from its quote"
    moved = replace(paid, delivery_moved=True)
    assert moved.charge_until == after(60) and replace(moved, still_chargeable=0).charge_until is None
    assert paid.last_record_at == replace(paid, booked_at=after(29)).last_record_at == after(30)
    assert replace(paid, booked_at=after(31)).last_record_at == after(31)
    ready = replace(paid, state="ready", retain_seconds=10)
    assert ready.content_available(after(39)) and not ready.content_available(after(40))
    assert not replace(paid, retain_seconds=10).content_available(after(39))
    assert ready.shows_answer_to(CALLER) and not ready.shows_answer_to(SOURCE) and not paid.shows_answer_to(CALLER)


def test_the_book_in_memory():
    stranger, other = who("stranger"), ("urn:example:other", 0)
    book = MemoryBook([quote(), quote(number=2, caller=SOURCE, expires_at=at(900))],
                      {(CALLER, *UNIT): 100, (CALLER, *other): 50, (SOURCE, *UNIT): 9})
    mine = entry(quote_digest=who("quote"), state="refused")
    book.save(mine)
    assert book.accepted(who("quote")) is None
    held = {"still_chargeable": 30, "kept_here": True}
    book.save(entry("operation-2", quote_digest=who("quote"), parties=(KEEPER,), **held))
    book.save(replace(entry("operation-3", **held), asset=other))
    book.save(replace(entry("operation-4", **held), caller=SOURCE))
    assert book.accepted(who("quote")).operation_key == "operation-2"
    assert [len(book.of_party(name)) for name in (CALLER, PROVIDER, KEEPER, stranger)] == [3, 4, 1, 0]
    assert book.balances(CALLER) == [(*UNIT, 70), (*other, 20)] and book.balances(SOURCE) == [(*UNIT, -21)]
    assert (book.last_quote_end(CALLER), book.last_quote_end(stranger)) == (after(600), None)


def test_a_book_forgets_a_nonce_after_its_period():
    book = MemoryBook()
    assert book.use_nonce(CALLER, "n", after(10), NOW)
    assert not book.use_nonce(CALLER, "n", after(10), after(10))
    assert book.use_nonce(SOURCE, "n", after(10), NOW)
    assert book.use_nonce(CALLER, "n", after(20), after(11)) and len(book._nonces) == 1
