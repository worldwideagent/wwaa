"""Market use across several records and messages."""

import json
from pathlib import Path

import pytest

from wwaa.standard import identity, market, records, suites
from wwaa.standard.encoding import canonical, digest, parse_time
from wwaa.standard.errors import Refused
from wwaa.standard.market import board, budgets


def sample(group, name):
    obj = json.loads((Path(__file__).parents[1] / "vectors" / "market" / (group + ".json")).read_bytes())
    return obj.get("records", {}), next(case for case in obj["cases"] if case["id"] == name)


def test_signed_call_entry_result_and_one_acceptance():
    templates, case = sample("offers", "known-worker")
    starts = []

    def party(nonce):
        key = suites.generate("slh-dsa-shake-128f")
        first = records.build(
            "wwap.identity",
            sequence="0",
            previous=None,
            identity=None,
            threshold=1,
            keys=[identity.key_object(key)],
            next=None,
            nonce=nonce,
            issued_at="2027-03-01T00:00:00Z",
        )
        starts.append(identity.attach(first, key))
        return digest(first), key

    buyer, buyer_key = party("buyer")
    worker, worker_key = party("worker")
    decider, decider_key = party("decider")
    known = identity.gather(identity.Evidence(starts))

    def signed(data, key, at, kind):
        message = identity.attach(dict(data, signatures=[]), key)
        identity.check_statement(message, kind, known, parse_time(at), known_extensions={"call/1"})
        return message

    base = templates["friends"]
    call = signed(
        dict(base, issuer=buyer, decider=decider, open_to=[worker]), buyer_key, base["issued_at"], "wwap.call"
    )
    market.check_call(call)
    at, end = case["at"], call["offers_close"]
    quote = signed(
        dict(case["offer"], issuer=worker, record_keeper=worker, caller=buyer, request_digest=digest(call)),
        worker_key,
        at,
        "wwap.quote",
    )
    pending = market.OfferList(call)
    row = pending.submit(quote, at)
    assert row.number == 1 and row.firm and row.name == digest(quote)
    entry = signed(
        records.build(
            "wwap.offer-entry",
            issuer=decider,
            call_digest=digest(call),
            offer_digest=row.name,
            number=str(row.number),
        ),
        decider_key,
        at,
        "wwap.offer-entry",
    )
    market.check_entry(call, quote, entry)
    entries = [dict(item, score_ppm=None, evidence_digest=None) for item in pending.entries()]
    result = signed(
        records.build(
            "wwap.call-result",
            issuer=decider,
            call_digest=digest(call),
            recorded_at=end,
            entries=entries,
            draw_digest=None,
            ranking=[row.name],
        ),
        decider_key,
        end,
        "wwap.call-result",
    )
    pending.note_result()
    assert pending.submit(quote, call["decide_by"]) == row
    observed = {row.name: dict(price=str(row.price), code=None)}
    market.check_result(call, result, observed, entry=entry)
    market.check_acceptance(call, quote, [result, result], end, ended=set(), accepted=set())
    for ended, used, when, code in [
        (set(), {row.name}, end, "OPERATION_KEY_CONFLICT"),
        ({row.name}, set(), end, "QUOTE_EXPIRED"),
        (set(), set(), call["decide_by"], "QUOTE_EXPIRED"),
    ]:
        with pytest.raises(Refused) as error:
            market.check_acceptance(call, quote, [result], when, ended=ended, accepted=used)
        assert error.value.code == code
    with pytest.raises(Refused):
        identity.check_statement(dict(result, ranking=[]), "wwap.call-result", known, parse_time(end))


def test_withdrawal_returns_original_entry_without_reopening_a_full_list():
    _, case = sample("lists", "cheaper-offers-replace-the-dearest")
    call = case["call"]
    pending = market.OfferList(call)
    at = call["issued_at"]
    first = pending.offer("a", "worker", 11, at, firm=False)
    for i in range(call["rule"]["max_offers"]):
        pending.offer(str(i), str(i), 10, at, firm=True)
    listing = pending.entries()
    assert pending.full and all(row["offer_digest"] != "a" for row in listing)
    assert pending.withdraw("a", "worker", at) is first
    with pytest.raises(Refused) as error:
        pending.offer("a2", "worker", 1, at, firm=True)
    assert error.value.code == "NOT_CURRENT"
    pending.note_result()
    assert pending.withdraw("a", "worker", call["decide_by"]) is first
    assert pending.entries() == listing


def test_a_draw_needs_its_own_list_and_must_support_the_ranking():
    calls, c = sample("draws", "belong-together")
    call, result = calls[c["call"]], c["result"]
    local = {row["offer_digest"]: {"price": "1", "code": None} for row in result["entries"]}
    market.check_result(call, result, local, offer_list=c["offer_list"], draw=c["draw"])
    for params in (
        {},
        {"draw": c["draw"]},
        {"offer_list": c["offer_list"], "draw": dict(c["draw"], secret="A" * 43)},
    ):
        with pytest.raises(Refused):
            market.check_result(call, result, local, **params)
    with pytest.raises(Refused):
        market.check_result(
            call,
            dict(result, ranking=result["ranking"][::-1]),
            local,
            offer_list=c["offer_list"],
            draw=c["draw"],
        )


def test_evidence_policy_is_named_before_offers_are_ranked():
    calls, c = sample("draws", "with-evidence")
    _, example = sample("policies", "usual")
    call, policy = calls[c["call"]], example["policy"]
    call = dict(call, rule=dict(call["rule"], policy_digest=digest(policy)))
    listing = dict(c["offer_list"], call_digest=digest(call))
    draw = dict(c["draw"], call_digest=digest(call), list_digest=digest(listing))
    result = dict(c["result"], call_digest=digest(call), draw_digest=digest(draw))
    local = {
        row["offer_digest"]: dict(
            price="1", known=True, score_ppm=row["score_ppm"], evidence_digest=row["evidence_digest"], code=None
        )
        for row in result["entries"]
    }

    def repeat(policy):
        market.check_result(call, result, local, offer_list=listing, draw=draw, policy=policy)

    repeat(policy)
    with pytest.raises(Refused) as error:
        repeat(dict(policy, near_ppm=policy["near_ppm"] + 1))
    assert error.value.code == "BINDING_MISMATCH"


def test_budget_carry_refund_after_expiry_and_retry():
    _, case = sample("budgets", "left-over-units-go-round")
    terms = case["budget"]
    days = [f"2027-01-0{i}T00:00:00Z" for i in range(1, 6)]
    assert [budgets.shares(terms, q)[member] for q, member in enumerate(("ann", "bob", "cid"))] == [34] * 3
    book = budgets.Budget(terms)
    terms["per_period"]["amount"] = "999"
    price = dict(terms["per_period"], amount="100")
    book.use(days[1], "job", "ann", "ann", "worker", price, 60)
    book.use(days[1], "job", "ann", "ann", "worker", price, 60)
    assert book.account("ann")["left"] == "7"
    with pytest.raises(Refused):
        book.credit(days[1], "job", returned_in_total=90, decision=-1)
    book.credit(days[2], "job", returned_in_total=50)
    book.credit(days[2], "job", returned_in_total=50)
    # The later period gets its 26 units first. Four have already lapsed.
    assert book.account("ann") == dict(periods_started=3, allotted="100", used="30", left="66", lapsed="4")
    book.advance(days[4])
    last = book.slice()
    assert (last["held"], last["released"], last["returned"]) == ("0", "30", "270")
    book.credit(days[4], "job", returned_in_total=100)
    assert book.slice() == last
    assert book.account()["lapsed"] == "300"
    assert book.account("ann")["left"] == "0"


def test_working_key_is_for_the_issuer_and_counts_no_second_price_for_a_budget_use():
    data, case = sample("working-keys", "held-call-at-the-limit")
    called = data[case["record"]]
    delegation = identity.Delegation(called["issuer"], "checked", (case["delegation"],))
    assert market.check_amount({"type": "wwap.budget-use", "issuer": called["issuer"]}, delegation) == 0
    with pytest.raises(Refused) as error:
        market.check_amount(dict(called, issuer=called["decider"]), delegation)
    assert error.value.code == "NOT_AUTHORIZED"


def test_board_reuses_the_last_position_without_publishing_private_information():
    data, case = sample("pages", "page-with-16384-bytes")

    def read(after):
        return board.page(data[case["received"]], case["at"], case["topic"], after, case["max"])

    exact = read(case["after"])
    assert len(canonical(exact)) == 16384
    assert all(set(row) == set(board.FIELDS) for row in exact["calls"])
    assert not exact["more"]
    tail = read(exact["after"])
    assert tail["calls"] == [] and not tail["more"] and tail["after"] == exact["after"]
