"""What the two MSH-062 recovery measurements count."""
from mesh_coverage import extent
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


def test_the_gap_is_real_and_the_source_of_an_answer_is_another_node():
    report = lose_half(6, 72, bits=1, hours=1)
    assert report["before"]["minimum"] == 3
    assert report["stopped"]["uncovered"] == "1/2"
    assert report["hours"][-1]["uncovered"] == "0"
    assert report["readers_reaching_all_prefixes"] == 3
    assert report["found_declared"] == report["lookups"] == 6
    assert report["found_covers_true"] == 0  # MSH-037 still holds the new region back.


def test_after_a_short_split_both_sides_find_the_replacement_and_the_withdrawal():
    report = reunite(71, each=2, hours_apart=1, hours_after=1)
    assert report["old_copies_across_before_split"] == [2, 2]
    assert report["old_copies_across_at_reunion"] == [2, 2]
    assert report["copies_before_search"] == [[1, 1], [2, 2]]
    assert report["results"] == [{"replacement": 1, "withdrawal": 1}, {"replacement": 2, "withdrawal": 2}]
