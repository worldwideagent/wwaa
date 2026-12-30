"""What the two MSH-062 recovery measurements count."""
from fractions import Fraction
from itertools import product

from mesh_coverage import by_issuer, counts, extent, keys
from mesh_coverage import measure as lose_half
from mesh_network import Network, _quick  # noqa: F401
from mesh_reunion import measure as reunite

from wwaa.standard.encoding import canonical
from wwaa.standard.mesh.names import WHOLE_SPACE, Region
from wwaa.standard.mesh.rules import MAX_BITS


def test_size_estimates_stay_the_same_when_old_records_are_forgotten():
    with Network() as net:
        net._size_of.limit = 2
        first = {"number": "1"}
        for record in (first, {"number": "22"}, {"number": "333"}, first):
            assert net.size({"records": [record]}) == 700 + len(canonical(record))
            assert len(net._size_of._known) <= 2


def test_all_keys_including_the_last_one():
    left, right = Region(1, 0), Region(1, 1)
    assert extent([]) == {"uncovered": "1", "minimum": 0}
    assert extent([None, left, left, Region(2, 2)]) == {"uncovered": "1/4", "minimum": 0}
    assert extent([left, left, right, WHOLE_SPACE]) == {"uncovered": "0", "minimum": 2}
    # Every prefix ending in a zero, preceded only by ones. Exactly one key is absent.
    regions = [Region(i, (1 << i) - 2) for i in range(1, MAX_BITS + 1)]
    end = 1 << MAX_BITS
    assert extent(regions) == {"uncovered": f"1/{end}", "minimum": 0}
    assert extent([*regions, Region(MAX_BITS, end - 1)]) == {"uncovered": "0", "minimum": 1}


def test_every_distribution_of_up_to_two_holders_per_prefix_through_two_bits():
    # Count the four quarters directly, independently of the sweep over all 512 bits.
    prefixes = [Region(bits, lead) for bits in range(3) for lead in range(1 << bits)]
    for copies in product(range(3), repeat=len(prefixes)):
        regions = [r for r, n in zip(prefixes, copies, strict=True) for _ in range(n)]
        depth = [sum(r.lead == key >> (2 - r.bits) for r in regions) for key in range(4)]
        assert extent(regions) == {"uncovered": str(Fraction(depth.count(0), 4)), "minimum": min(depth)}


def test_probes_alternate_ends_and_require_a_reply_for_each_side():
    for bits in range(1, 7):
        width = 1 << (MAX_BITS - bits)
        seen = set()
        for i in range(1 << bits):
            left, right = keys(i, bits)
            assert left < 1 << (MAX_BITS - 1) <= right
            seen.update([left, right])
        assert seen == {i * width + end for i in range(1 << bits) for end in (0, width - 1)}

    lower, upper = Region(1, 0), Region(1, 1)
    left = True, False, [lower]
    hit = True, True, [upper]
    miss = False, False, [lower]
    assert counts([(left, hit), (left, miss)]) == {
        "lookups": 4, "found_declared": 3, "found_covers_true": 1, "readers_reaching_all_prefixes": 1,
    }


def test_the_gap_is_real_and_the_source_of_an_answer_is_another_node():
    report = lose_half(6, 72, bits=1, hours=1)
    assert report["before"]["minimum"] == 3
    assert report["stopped"]["uncovered"] == "1/2"
    assert report["hours"][-1]["uncovered"] == "0"
    assert report["readers_reaching_all_prefixes"] == 3
    assert report["found_declared"] == report["lookups"] == 6
    assert report["found_covers_true"] == 0  # MSH-037 still holds the new region back.
    assert "listings" not in report


def test_missing_copies_and_missed_keys_still_count():
    both = {"id": True, "topic": True}
    one = {"id": True, "topic": False}
    neither = {"id": False, "topic": False}
    counts = by_issuer([both, neither, both, one, one], {0, 3}, {0, 2, 3, 4})
    assert counts["running"] == dict(records=3, copied_at_stop=1, copied_before_search=3, lookups=6,
                                     successful_lookups=5, found_by_any_key=3, found_by_every_key=2)
    assert counts["stopped"] == dict(records=2, copied_at_stop=1, copied_before_search=1, lookups=4,
                                     successful_lookups=1, found_by_any_key=1, found_by_every_key=0)


def test_look_up_the_issued_records_separately_from_the_declarations():
    report = lose_half(6, 72, bits=1, hours=1, offers=True)
    assert report["found_covers_true"] == 0
    assert report["found_declared"] == report["lookups"] == 6
    for group, number in (("running", 3), ("stopped", 2)):
        found = report["listings"][group]
        assert found["records"] == number
        assert found["lookups"] == 2 * number
        assert 0 <= found["copied_at_stop"] <= number
        assert 0 <= found["copied_before_search"] <= number
        assert found["found_by_every_key"] == number


def test_after_a_short_split_both_sides_find_the_replacement_and_the_withdrawal():
    report = reunite(71, each=2, hours_apart=1, hours_after=1)
    assert report["old_copies_across_before_split"] == [2, 2]
    assert report["old_copies_across_at_reunion"] == [2, 2]
    assert report["copies_before_search"] == [[1, 1], [2, 2]]
    assert report["results"] == [{"replacement": 1, "withdrawal": 1}, {"replacement": 2, "withdrawal": 2}]
