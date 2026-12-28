"""Cross a book boundary, price a market and check a real signature without a wallet."""
import json
from copy import deepcopy
from fractions import Fraction
from pathlib import Path

import pytest

from wwaa.standard import identity, liquidity, records, suites
from wwaa.standard.encoding import canonical, digest, parse_time
from wwaa.standard.errors import Refused
from wwaa.standard.liquidity.sales import price

ROOT = Path(__file__).parents[1] / "vectors" / "liquidity"


def sample(group, name):
    doc = json.loads((ROOT / f"{group}.json").read_bytes())
    return doc["records"], next(row for row in doc["cases"] if row["id"] == name)


def book(c):
    return liquidity.book_evidence(c["book"], tuple(c["asset"]), c["entries"], covered_at=c["covered_at"],
                                   start=c["start"], end=c["end"], after=c["after"])


def test_one_missing_second_keeps_the_evidence_but_blocks_the_stocks():
    _, c = sample("books", "checkpoint-one-second-before-the-end")
    short, full = book(c), book(dict(c, covered_at=c["end"]))
    assert short["balances"] and short["balances"] == full["balances"]
    assert short["source"]["digest"] == full["source"]["digest"]
    policies, example = sample("observations", "with-the-input")
    policy = dict(policies["daily"], cut_seconds=3600, record_keeper=c["book"])
    for row in policy["required_sources"]:
        if row["part"] == "balances":
            row["issuer"] = c["book"]
    cut = dict(example["input"], policy_digest=digest(policy), start=c["start"], end=c["end"],
               balances=short["balances"], supply=short["supply"], sales=None, unserved=None, capacity=None)

    def observe(source):
        return liquidity.compute(policy, dict(cut, sources=[dict(source, part="balances")]))

    missing, complete = observe(short["source"]), observe(full["source"])
    assert "BALANCES_MISSING" in missing["stops"] and missing["stocks"] is None
    assert "BALANCES_MISSING" not in complete["stops"] and complete["stocks"]["supply"] == "3600"
    gap = observe(dict(full["source"], records="0"))
    assert "BALANCES_MISSING" in gap["stops"] and gap["stocks"] is None


def test_ambiguous_release_does_not_choose_a_hold_by_name_order():
    _, c = sample("books", "purchases-whose-acceptance-sorts-first")
    entries = c["entries"]
    entries[3]["names"] += entries[4]["names"]
    with pytest.raises(Refused) as error:
        book(c)
    assert error.value.code == "EVIDENCE_MISSING"


@pytest.mark.parametrize("people", [[], [""], ["a", "à"], ["b", 4], "one"])
def test_labels_are_for_collections_of_ascii_identities(people):
    with pytest.raises(Refused) as error:
        liquidity.group_label(people)
    assert error.value.code == "MALFORMED"


def test_recompute_pair_weights_and_medians_after_omitting_a_venue():
    # First two sales form one pair. At exactly half, the lower price wins.
    def sale(b, p, v, units, paid):
        return dict(buyer=b, provider=p, venue=v, units=str(units), paid=str(paid),
                    offers="2", returned="0", credited="0", **{"class": "check"})

    rows = [sale("a", "x", "east", 2, 3), sale("a", "x", "west", 2, 11),
            sale("a", "y", "east", 1, 3), sale("b", "y", "west", 1, 4)]
    roles = ("buyer", "provider", "venue")
    rule = dict(min_offers=2, min_trades=3, min_groups=dict.fromkeys(roles, 2),
                max_share_ppm=dict.fromkeys(roles, 1000000), pair_cap="2000000")
    for order in (rows, rows[::-1]):
        result = price(rule, order, {"check": 1000000}, set())
        def at(key):
            return Fraction(int(result[key]["numerator"]), int(result[key]["denominator"]))

        assert at("central") == at("low") == Fraction(3, 2)
        # Omitting east leaves two units at 11/2 against one unit at 4.
        assert at("high") == Fraction(11, 2)


def test_a_real_observer_can_report_without_a_payment_key():
    policies, example = sample("observations", "with-the-input")
    pair = suites.generate("slh-dsa-shake-128f")
    first = records.build("wwap.identity", sequence="0", identity=None, previous=None,
                          keys=[identity.key_object(pair)], threshold=1, next=None,
                          nonce="observer", issued_at=policies["daily"]["issued_at"])
    known = identity.gather(identity.Evidence([identity.attach(first, pair)]))

    def signed(template, **values):
        data = {**template, **values, "issuer": digest(first), "signatures": []}
        record = identity.attach(data, pair)
        identity.check_statement(record, data["type"], known, parse_time(record["issued_at"]))
        return record

    policy = signed(policies["daily"])
    cut = dict(example["input"], policy_digest=digest(policy))
    first_report = signed(example["observation"], policy_digest=digest(policy), input_digest=digest(cut),
                          result=liquidity.compute(policy, cut))
    liquidity.check_observation(policy, first_report)
    before = canonical(first_report), canonical(cut)
    summary = liquidity.public_summary(policy, first_report, cut)
    assert set(summary) == {"policy_digest", "start", "end", "state", "stops"}
    summary["stops"].append("test")
    assert (canonical(first_report), canonical(cut)) == before
    # One sale changes. The population still clears the threshold.
    corrected = deepcopy(cut)
    corrected["sales"][0]["paid"] = str(int(corrected["sales"][0]["paid"]) + 1)
    corrected["sales"].sort(key=canonical)
    revision = signed(first_report, revision="2", previous=digest(first_report), input_digest=digest(corrected),
                      result=liquidity.compute(policy, corrected))
    assert revision["result"]["publishable"]
    assert liquidity.public_summary(policy, revision, corrected) is None
    assert liquidity.compare(first_report, revision) == "different-evidence"
    with pytest.raises(Refused) as error:
        liquidity.public_summary(policy, revision, cut)
    assert error.value.code == "BINDING_MISMATCH"
    thin = dict(cut, sales=[])
    unavailable = signed(first_report, input_digest=digest(thin), result=liquidity.compute(policy, thin))
    assert not unavailable["result"]["publishable"]
    assert set(liquidity.public_summary(policy, unavailable, thin)) == set(summary)
    inconsistent = signed(first_report, result=unavailable["result"])
    assert liquidity.compare(first_report, inconsistent) == "conflict"
    with pytest.raises(Refused) as error:
        liquidity.check_observation(policy, inconsistent, cut)
    assert error.value.code == "BINDING_MISMATCH"
