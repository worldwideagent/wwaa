"""Choice, restart and withdrawal independently of the Mesh examples."""
import json

import pytest

from test_mesh_support import NOW, digest, good, holder, later, listing, refused, who
from wwaa.standard.encoding import canonical, format_time
from wwaa.standard.mesh.names import WHOLE_SPACE
from wwaa.standard.mesh.reports import Inbox
from wwaa.standard.mesh.tree import summarize


def entry(subject, kind):
    return {"about": {"object": digest(subject)}, "class": kind, "until": format_time(later(days=60))}


def publication(day, *entries):
    raw = b"".join(sorted(canonical(item) + b"\n" for item in entries))
    file = summarize(raw)[0].members() if raw else None
    return listing("curator", at=later(days=day), kind="module", summary="Reviewed until expiry",
                   extensions={"refusal-list/1": file, "contact/1": ["mailto:help@example.org"]}), raw


def reload_holder(place, at):
    rows, marks = place.rows()
    again = holder()
    again.restore([row for row in rows.values() if row is not None], marks, 0)
    again.choices.restore(json.loads(json.dumps(place.choices.state())), at)
    return again


@pytest.mark.parametrize("classes, count", [(["malware"], 1), ([], 0)])
def test_a_list_cannot_extend_the_operators_choice_on_restart(classes, count):
    place = holder()
    records = [listing(number=i) for i in range(100)]
    for r in records:
        assert place.offer(r, NOW, good).status == "kept"
    chosen, original = publication(0, entry(records[1], "spam"))
    assert place.choices.follow(chosen, original, NOW, classes=classes, agreed=True) == (0, False)
    now = later(days=1)
    place = reload_holder(place, now)
    one = entry(records[0], "malware")
    rest = [entry(r, "spam") for r in records[1:17]]
    update, raw = publication(1, one, *rest)
    assert place.choices.follow(update, raw, now) == (count, False)
    assert len(place) == 100 - count
    assert place.get_error(digest(records[0]), now) == ("NOT_WANTED" if count else None)
    assert all(place.get(digest(r), now) for r in records[1:])
    refused("NOT_CURRENT", place.choices.follow, chosen, original, now)
    place.choices.leave(who("curator"), chosen["listing_id"], now)
    assert place.choices.follow(update, raw, now) == (17 - count, True)
    assert len(place) == 100 - count


def test_a_withdrawal_already_in_storage_leaves_just_the_mark_when_refused():
    place = holder()
    gone = listing(withdrawn=True)
    assert place.offer(gone, NOW, good).status == "kept"
    place.choices.decide({"issuer": gone["issuer"], "listing_id": None}, True, NOW)
    assert not place.get(digest(gone), NOW)
    assert not place.choices.left_out(WHOLE_SPACE, (), NOW)
    assert not place.choices.state()["hidden"]
    assert len(place.marks) == 1

@pytest.mark.parametrize("offset, expected", [(-1, "not-held"), (0, "received"), (300, "received"), (301, "not-held")])
def test_an_objection_has_its_own_short_window_after_restart(offset, expected):
    place = holder()
    record = listing()
    assert place.offer(record, NOW, good).status == "kept"
    about = {"object": digest(record)}
    place.choices.decide(about, True, NOW, reason="child-abuse")
    report = {"report_id": "a" * 22, "about": about, "class": "objection",
              "reason": "Please check this", "reply_to": None}
    inbox = Inbox(place.choices)
    inbox.signed(record["issuer"], report["report_id"], later(20))
    at = later(20 + offset)
    again = reload_holder(place, at)
    restored = Inbox(again.choices)
    restored.restore(json.loads(json.dumps(inbox.state())), at)
    assert restored.receive(report, "one", at)["state"] == expected
    assert bool(restored.pending()) == (expected == "received")
    assert again.choices.left_out(WHOLE_SPACE, (), at) is None


def test_a_list_withdrawal_ends_the_entries_without_a_file():
    place = holder()
    offered = listing()
    assert place.offer(offered, NOW, good).status == "kept"
    chosen, raw = publication(0, entry(offered, "spam"))
    assert place.choices.follow(chosen, raw, NOW, agreed=True) == (1, False)
    now = later(days=1)
    assert place.get_error(digest(offered), now) == "NOT_WANTED"
    gone = listing("curator", at=now, kind="module", withdrawn=True)
    assert place.choices.follow(gone, b"", now) == (0, False)
    place = reload_holder(place, now)
    refused("NOT_CURRENT", place.choices.follow, chosen, raw, now)
    assert place.get(digest(offered), now) is None
    assert place.offer(offered, now, good).status == "kept"
