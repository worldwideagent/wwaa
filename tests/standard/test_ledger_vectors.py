"""Caller decisions from the Ledger draft, independent of the reference checker."""
import json
from pathlib import Path

import pytest
from wwaa.standard import identity, records
from wwaa.standard.encoding import digest, parse_time, raw_digest
from wwaa.standard.errors import Refused
from wwaa.standard.ledger import authority, certificates, forms, groups, purchases, results, routes

ROOT = Path(__file__).parents[1] / "vectors" / "ledger"


def assumed(case):
    """Symbolic signature inputs in the unsigned fixtures."""
    def check(item):
        name = digest(item)
        if name in case.get("not_checked", ()):
            return None
        return groups.Signature(name not in case.get("not_accepted", ()), name not in case.get("working", ()))
    return check


def certificate(case):
    def paper(value):
        return GROUPS["certificates"]["records"][value] if isinstance(value, str) else value
    verify = assumed(case)
    if "identities" in case:
        evidence = identity.Evidence([paper(k) for k in case["identities"]], [paper(k) for k in case["delegations"]])
        verify = groups.current_keys(identity.gather(evidence), parse_time(case["at"]))
    return certificates.coverage(paper(case["certificate"]), case["accepted"], known=paper(case["known"]),
                                 verify=verify, trusted_term=case.get("trusted_term")).summary()


def record(case):
    forms.check(case["record"], case["expected_type"])
    return {"accepted": True}


def quorums(case):
    if "old_members" in case:
        return groups.after_rescue(case["members"], case["quorum"], case["old_members"])
    return groups.tolerance(case["members"], case["quorum"], case.get("places"),
                            case.get("standby"), case.get("standby_quorum"))


def limits(case):
    if "position" in case:
        return {"counts": authority.authority_counts(case["by_core"], position=case["position"], ended=case["ended"])}
    one, total = authority.spending_limit(case["limits"], case["writers"], case["asset_id"], case["exponent"])
    return {"max_per_operation": str(one), "max_total": str(total)}


def ways(case):
    if "price" in case:
        free = None if case["free"] is None else int(case["free"])
        return {"amount": str(routes.transfer_amount(int(case["price"]), free, int(case["opens_with"])))}
    if "value" in case:
        routes.check_ways(case["value"], case["critical_extensions"])
        return {"accepted": True}
    found = routes.routes(case["stated"], case["clearing"], case["first"], case["last"],
                          case["asset_id"], case["exponent"])
    return {"ways": [list(via) for via in found]}


def quotes(case):
    if "order" in case:
        return {"fee": str(purchases.order_fee(case["order"], case["book"], case["writers"]))}
    quote = case["quote"]
    if "body" in case:
        found = results.prove_reply(quote, case["body"], quote["extensions"]["book/1"]["book"], verify=assumed(case))
        return {"positions": list(map(str, found))}
    if "certificate" in case:
        proof = case["certificate"]
        covered = certificates.coverage(proof, proof["book"], verify=assumed(case))
        return {"position": str(results.position(quote, case["record"], covered))}
    term = GROUPS["quotes"]["records"][case["book_record"]]
    if "request" in case:
        purchases.check_purchase(case["request"], case["quote"], case["acceptance"], term,
                                 parse_time(case["at"]), case["assets"])
    else:
        purchases.check_book(case["quote"], term, understood=case.get("understood", ()))
    return {"accepted": True}


RUN = {"certificates": certificate, "forms": record, "quorums": quorums, "quotes": quotes, "ways": ways, "key-limits": limits}
GROUPS = {key: json.loads((ROOT / f"{key}.json").read_bytes()) for key in RUN}
CASES = [(key, case) for key, group in GROUPS.items() for case in group["cases"]]


def test_selection():
    assert len(CASES) == len({(name, c["id"]) for name, c in CASES}) == 347


@pytest.mark.parametrize(("name", "case"), [pytest.param(key, c, id=f"{key}-{c['id']}") for key, c in CASES])
def test_case(name, case):
    try:
        actual = RUN[name](case)
    except Refused as error:
        actual = {"error": error.code}
    assert actual == case["expect"]


def test_core_alone_cannot_accept_ledger_evidence():
    case = next(c for c in GROUPS["quotes"]["cases"] if c["id"] == "a-core-purchase-from-a-book")
    with pytest.raises(Refused) as refusal:
        records.check(case["quote"], "wwap.quote")
    assert refusal.value.code == "UNSUPPORTED_CRITICAL"


def test_full_list_can_omit_a_way_but_a_shorter_list_decides():
    case = next(c for c in GROUPS["ways"]["cases"] if c["id"] == "direct")
    first, last = case["first"], case["last"]
    # 1,024 entries, all in another asset. Count before filtering by asset.
    others = sorted(raw_digest(str(i).encode()) for i in range(1024))
    rows = [{"book": other, "asset_id": "test:credit", "exponent": 2, "position": "1"} for other in others]
    routes.check_ways([{"book": last, "from": rows, "to": []}])
    sender = case["stated"][first]
    for count, expected in [(1023, []), (1024, [[]])]:
        stated = {first: sender, last: {"from": rows[:count], "to": []}}
        assert ways(dict(case, stated=stated)) == {"ways": expected}


def test_a_published_term_is_not_a_substitute_for_the_accepted_book():
    case = next(c for c in GROUPS["certificates"]["cases"] if c["id"] == "term-known")
    with pytest.raises(Refused) as refusal:
        certificate(dict(case, accepted=raw_digest(b"other book")))
    assert refusal.value.code == "BINDING_MISMATCH"


def test_a_proof_for_multiple_results_is_checked_once():
    case = next(c for c in GROUPS["quotes"]["cases"] if c["id"] == "one-proof-two-results")
    quote, body = case["quote"], case["body"]
    book = quote["extensions"]["book/1"]["book"]
    checked = []

    def verify(record):
        if record["type"] == "wwap.checkpoint":
            checked.append(digest(record))
        return groups.Signature(True, True)

    assert results.prove_reply(quote, body, book, verify=verify) == [1, 2]
    assert len(checked) == 1
    with pytest.raises(Refused) as refusal:
        results.prove_reply(quote, body, book, verify=lambda _: None)
    assert refusal.value.code == "NOT_AUTHORIZED"


def test_history_does_not_make_an_old_checkpoint_vote_current():
    case = next(c for c in GROUPS["certificates"]["cases"] if c["id"] == "two-entries")
    proof = case["certificate"]
    if isinstance(proof, str):
        proof = GROUPS["certificates"]["records"][proof]

    def historical(record):
        current = record["type"] == "wwap.cosign" and record["statement"] == "checkpoint"
        return groups.Signature(current, True)

    verified = certificates.coverage(proof, case["accepted"], verify=historical)
    assert verified.summary() == case["expect"]
    with pytest.raises(Refused) as refusal:
        certificates.coverage(proof, case["accepted"], verify=lambda _: groups.Signature(False, True))
    assert refusal.value.code == "NOT_AUTHORIZED"


@pytest.mark.parametrize("value", [True, -1, 1.5, 10**38])
def test_amounts_are_nonnegative_integer_minor_units(value):
    with pytest.raises(Refused) as refusal:
        routes.transfer_amount(value, 15, 100)
    assert refusal.value.code == "MALFORMED"
