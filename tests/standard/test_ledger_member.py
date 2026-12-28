"""Individual member decisions and one exchange with signed statements."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import digest, format_time, parse_time
from wwaa.standard.errors import Refused
from wwaa.standard.ledger import book, groups, member, notes, turns
from wwaa.store import FileNote

FIXTURES = json.loads((Path(__file__).parents[1] / "vectors/ledger/members.json").read_bytes())["records"]
NOW = parse_time(FIXTURES["book"]["issued_at"])


def identities():
    pairs, evidence = {}, []
    for i in range(4):
        pair = suites.generate("slh-dsa-shake-128f")
        key = identity.key_object(pair)
        next_key = identity.key_object(suites.generate(pair.suite))
        start = records.build("wwap.identity", sequence="0", identity=None, previous=None, keys=[key],
                              threshold=1, next={"keys_digest": identity.key_set_digest([next_key], 1), "threshold": 1},
                              nonce=f"voter-{i}", issued_at=format_time(NOW))
        pairs[digest(start)] = pair
        evidence.append(identity.attach(start, pair))
    return pairs, identity.gather(identity.Evidence(evidence))


def test_two_writers_and_three_of_four_members(tmp_path):
    pairs, known = identities()
    old, new, third, fourth = sorted(pairs)
    term = identity.attach(dict(FIXTURES["book"], signatures=[], members=sorted(pairs),
                                writers=[old, new], issuer=old), pairs[old])
    at = NOW + timedelta(minutes=1)
    verify = groups.current_keys(known, at)
    consent = records.build("wwap.book-consent", book_record=digest(term), issuer=new,
                            issued_at=term["issued_at"])
    consents = [identity.attach(dict(consent, issuer=name), pairs[name]) for name in (new, third, fourth)]
    groups.consent(term, consents, None, verify)
    voters = {name: member.Member(name, term, verify=verify) for name in pairs}
    local = book.Book.from_term(term)
    head = identity.attach(dict(FIXTURES["c1"], **local.summary(), signatures=[],
                                writer=old, book=digest(term), issued_at=format_time(at)), pairs[old])

    def vote(name, kind, record):
        line = record.get("start", record)
        item = records.build("wwap.cosign", book=digest(term), term="0", epoch=record["epoch"],
                             issuer=name, statement=kind, subject=digest(record), root=line["root"],
                             size=line["size"], ready_from=None, issued_at=record["issued_at"])
        return identity.attach(item, pairs[name])

    active = [old, new, third]
    seen = [vote(name, voters[name].see(head, at), head) for name in active]
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        voters[old].confirm(head, [seen[0], seen[1], seen[1]])
    # A different copy of this member might have signed. This copy
    # must still check the entries for itself.
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        voters[fourth].confirm(head, [*seen[:2], vote(fourth, "seen", head)])
    yes = [vote(name, voters[name].confirm(head, seen), head) for name in active]
    assert voters[old].resign(yes[0]) == digest(yes[0])
    for v in voters.values():
        v.cover(head, yes)
    at += timedelta(minutes=1)
    start = {k: head[k] for k in ("root", "size")}
    planned = dict(FIXTURES["t1"], signatures=[], book=digest(term), writer=new, start=start,
                   issued_at=format_time(at), reason="planned", last_covered=head["issued_at"])
    signed = identity.attach(planned, pairs[new], pairs[old])
    verify = groups.current_keys(known, at, planned_by={digest(signed): old})
    # A member without the last checkpoint can receive its proof in
    # several copies. Only two different signatures for that head suffice.
    late = member.Member(fourth, term, verify=verify)
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        late.promise(signed, at, papers={digest(head): head}, proof=[yes[0]])
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        late.promise(signed, at, proof=[yes[0]])
    assert late.promise(signed, at, proof=[yes[1]]) == "turn"
    for v in voters.values():
        v.verify = verify
    before = voters[old].note()
    place = FileNote(tmp_path / "outside" / "old")
    assert notes.publish(place, None, before)
    for name in (old, new):
        partial = identity.attach(planned, pairs[name])
        with pytest.raises(Refused, match="NOT_AUTHORIZED"):
            voters[old].promise(partial, at)
        assert voters[old].note() == before
    agreed = [vote(name, voters[name].promise(signed, at), signed) for name in active]
    promised = voters[old].note()
    assert promised["promised"] == "1" and promised["epoch"] == "0"
    assert promised["subject"] == digest(signed)
    assert notes.publish(place, before, promised)
    assert json.loads(place.read()) == promised
    for v in voters.values():
        v.follow(signed, agreed)
    assert voters[fourth].writer == new
    assert voters[fourth].epoch == 1
    choice = turns.next_start(term, [voters[fourth].reply()], [], verify=verify)
    assert choice == turns.Attempt(start, head["issued_at"])
    next_head = dict(head, writer=new, epoch="1", issued_at=signed["issued_at"], signatures=[])
    without_turn = identity.attach(next_head, pairs[new])
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        voters[fourth].see(without_turn, at)

    entry = dict(FIXTURES["e0"], book=digest(term), kind="turn", records=[digest(signed)],
                 names=[], postings=[], recorded_at=signed["issued_at"])
    local.enter(entry)
    checkpoint = identity.attach(dict(next_head, **local.summary()), pairs[new])
    active = [new, third, fourth]
    seen = [vote(name, voters[name].see(checkpoint, at, entries=[entry]), checkpoint) for name in active]
    yes = [vote(name, voters[name].confirm(checkpoint, seen), checkpoint) for name in active]
    for v in voters.values():
        v.cover(checkpoint, yes)
    assert voters[old].see(checkpoint, at, entries=[entry]) == "seen"
    assert voters[old].note()["seen"]["root"] == local.summary()["root"]
    assert voters[old].confirm(head, []) == "checkpoint"  # repeat with the current keys
    assert voters[old].note()["epoch"] == "1"


def test_three_distinct_promises_in_one_quarter_and_one_repeat():
    term = FIXTURES["book"]
    origin, candidate = term["writers"][:2]
    voter = member.Member(origin, term, verify=lambda _: groups.Signature(True, True))
    early = NOW + timedelta(seconds=term["pulse_seconds"] + term["silent_seconds"])
    first = dict(FIXTURES["t1"], writer=candidate, start=voter.note()["confirmed"], last_covered=None,
                 issued_at=format_time(early))
    quarter = timedelta(seconds=term["silent_seconds"] / 4)
    for i in range(1, 4):
        assert voter.promise(dict(first, epoch=str(i)), early + timedelta(seconds=i - 1)) == "turn"
    assert voter.promise(first, early + timedelta(seconds=3)) == "turn"
    fourth = dict(first, epoch="4", issued_at=format_time(early + quarter))
    with pytest.raises(Refused, match="BUSY"):
        voter.promise(fourth, early + quarter - timedelta(seconds=1))
    assert voter.note()["promised"] == "3"
    assert voter.promise(fourth, early + quarter) == "turn"


def test_a_higher_promise_survives_a_lower_quorum_turn():
    term = FIXTURES["book"]
    origin, candidate = term["writers"][:2]
    voter = member.Member(origin, term, verify=lambda _: groups.Signature(True, True))
    at = NOW + timedelta(hours=2)
    turn = dict(FIXTURES["t1"], writer=candidate, issued_at=format_time(at),
                start=voter.note()["confirmed"], last_covered=None)
    assert voter.promise(dict(turn, epoch="5"), at) == "turn"
    quorum = [dict(type="wwap.cosign", version=1, issued_at=turn["issued_at"], book=digest(term), term="0",
                   epoch=turn["epoch"], issuer=name, statement="turn", subject=digest(turn),
                   ready_from=None, signatures=turn["signatures"], **turn["start"])
              for name in term["members"][:term["quorum"]]]
    voter.follow(turn, quorum)
    assert voter.note()["promised"] == "5" and voter.note()["epoch"] == "1"
    head = dict(FIXTURES["c1"], writer=candidate, epoch="1")
    with pytest.raises(Refused, match="EPOCH_ENDED"):
        voter.see(head, at)
