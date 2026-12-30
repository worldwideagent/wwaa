"""Individual member decisions and one exchange with signed statements."""
import json
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest

from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import digest, format_time, parse_time
from wwaa.standard.errors import Refused
from wwaa.standard.ledger import book, groups, member, notes, rescue, turns
from wwaa.standard.ledger.submit import history
from wwaa.store import FileNote

FIXTURES = json.loads((Path(__file__).parents[1] / "vectors/ledger/members.json").read_bytes())["records"]
NOW = parse_time(FIXTURES["book"]["issued_at"])


def identities(count=4):
    pairs, evidence = {}, []
    for i in range(count):
        pair = suites.generate("slh-dsa-shake-128f")
        key = identity.key_object(pair)
        next_key = identity.key_object(suites.generate(pair.suite))
        start = records.build("wwap.identity", sequence="0", identity=None, previous=None, keys=[key],
                              threshold=1, next={"keys_digest": identity.key_set_digest([next_key], 1), "threshold": 1},
                              nonce=f"voter-{i}", issued_at=format_time(NOW))
        pairs[digest(start)] = pair
        evidence.append(identity.attach(start, pair))
    return pairs, identity.gather(identity.Evidence(evidence))


def first_notes(folder, term):
    # A standby may still have to vote in the halted term after consenting
    # to join the next one. Its two notes must both survive.
    initial = notes.initial(term)
    places = {}
    for name in term["members"] + (term["standby"] or []):
        place = FileNote(folder / term["term"] / name[-16:])
        assert notes.publish(place, None, initial)
        places[name] = place
    return places


def test_signed_rescue_requires_one_exact_approval_and_both_groups(tmp_path):
    examples = json.loads((Path(__file__).parents[1] / "vectors/ledger/rescues.json").read_bytes())["records"]
    pairs, known = identities(8)
    old, standby = sorted(pairs)[:4], sorted(pairs)[4:]
    original = dict(examples["book"], signatures=[], issuer=old[0], writers=old[:2], members=old, standby=standby)
    places = first_notes(tmp_path, original)
    halted = identity.attach(original, pairs[old[0]])
    at = parse_time(halted["issued_at"]) + timedelta(seconds=halted["rescue_seconds"])
    verify = groups.current_keys(known, at)
    start, took_part = history([]), old[:2]
    candidate = dict(examples["rescue-3"], book=digest(halted), previous=digest(halted), rules=halted["rules"],
                     members=standby, writers=standby[:2], issuer=standby[0], issued_at=format_time(at),
                     rescue={"from": start, "last_covered": None, "old_members": took_part})
    del candidate["signatures"]
    view = rescue.review(halted, candidate, at, book=book.Book.from_term(halted), entries=[],
                         last_covered=None, taking_part=took_part, contacts={old[3]: "Reached by phone"})
    assert view["taking_part"] == took_part and view["absent"] == old[2:]
    assert view["contacts"] == {old[3]: "Reached by phone"}
    assert view["elapsed_seconds"] == view["rescue_seconds"] and view["outside"] == []
    assert view["cheating_old_members_enough"] == 1 and view["ordinary_threshold"] == 2
    assert view["warns"] and view["from"] == start
    # Each test participant confirms this exact digest after the review.
    approved = view["digest"]
    joining = first_notes(tmp_path, candidate)
    term = identity.attach(candidate, pairs[standby[0]])
    assert approved == digest(term)
    consents = [identity.attach(records.build("wwap.book-consent", book_record=approved,
                                               issuer=p, issued_at=format_time(at)), pairs[p]) for p in standby[1:]]
    number = halted["rescue_seconds"] // halted["silent_seconds"]
    proposer = standby[number % len(standby)]

    def sign(name, kind):
        ready = kind == "ready"
        vote = records.build("wwap.cosign", issuer=name, book=digest(halted), subject=approved, statement=kind,
                             term="1" if ready else "0", epoch="0" if kind in ("stop", "ready") else str(number),
                             ready_from={"held": "0", "checked": "0"} if ready else None,
                             issued_at=format_time(at), **start)
        return identity.attach(vote, pairs[name])

    votes = [member.Member(p, halted, verify=verify) for p in old]
    with pytest.raises(Refused, match="NOT_AUTHORIZED"):
        rescue.stop(votes[0], identity.attach(candidate, pairs[standby[1]]), start, at, approval=approved)
    assert votes[0].note()["stopped"] is None
    other = identity.attach(dict(candidate, nonce="second-record"), pairs[standby[0]])
    for proposal in (term, other):
        with pytest.raises(Refused, match="BUSY"):
            rescue.stop(votes[0], proposal, start, at, approval=None if proposal is term else approved)
        assert votes[0].note()["stopped"] is None
    stops = []
    for v in votes[:2]:
        kind = rescue.stop(v, term, start, at, approval=approved)
        assert v.note()["stopped"] == start
        assert notes.publish(places[v.identity], notes.initial(halted), v.note())
        stops.append(sign(v.identity, kind))
    ready = [sign(name, "ready") for name in standby]
    group = [rescue.Standby(name, halted, verify=verify) for name in standby[:3]]
    with pytest.raises(Refused, match="NOT_AUTHORIZED"):
        group[0].see(FIXTURES["c1"], at)
    papers = dict(approval=approved, ready=ready, consents=consents)
    first = deepcopy(stops[:1])
    initial = group[0].note()
    assert initial == notes.initial(halted)
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        group[0].propose(term, number, proposer, start, at, stops=first, **papers)
    first[0]["root"] = digest(term)
    with pytest.raises(Refused, match="BUSY"):
        group[0].propose(term, number, proposer, start, at, stops=stops[1:], ready=[], consents=[])
    assert group[0].note() == initial
    seen, locked = [], []
    for voter in group:
        if voter is group[0]:
            kind = voter.propose(term, number, proposer, start, at, stops=[], ready=[], consents=[],
                                 approval=approved)
        else:
            kind = voter.propose(term, number, proposer, start, at, stops=stops, **papers)
        assert notes.publish(places[voter.identity], initial, voter.note())
        seen.append(sign(voter.identity, kind))
    before = group[2].note()
    # This backup predates the first vote. A newer note requires the same
    # record in this round and another review before a new signature.
    observed = json.loads(places[group[2].identity].read())
    assert notes.may_sign(initial, initial, observed) == ("rescue", "rescue-seen")
    reread = rescue.Standby.from_note(group[2].identity, halted, observed, verify=verify)
    assert reread.lock_proof is None and reread.note() == before
    with pytest.raises(rescue.LaterRound):
        reread.propose(other, number, proposer, start, at, stops=[], ready=[], consents=[])
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        reread.lock(term, number, start, at, seen)
    assert reread.propose(term, number, proposer, start, at, stops=stops, **papers) == "rescue-seen"
    group[2] = reread
    partial = deepcopy(seen[:2])
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        group[2].lock(term, number, start, at, [*partial, partial[0]])
    assert group[2].note() == before
    partial[0].clear()  # The caller can discard the first message.
    for voter in group:
        before = voter.note()
        # For this member only its own signed statement arrives in the second copy.
        kind = voter.lock(term, number, start, at, seen[2:] if voter is group[2] else seen)
        assert notes.publish(places[voter.identity], before, voter.note())
        locked.append(sign(voter.identity, kind))
        assert json.loads(joining[voter.identity].read()) == notes.initial(term)
        assert not notes.publish(places[voter.identity], None, initial)

    # Restore the lock after the standby consented to join the proposed
    # term. That term's empty note says nothing about votes in this one.
    name = group[0].identity
    saved = json.loads(places[name].read())
    evidence = group[0].lock_proof
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        rescue.Standby.from_note(name, halted, None, verify=verify)
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        rescue.Standby.from_note(name, halted, json.loads(joining[name].read()), verify=verify)
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        rescue.Standby.from_note(name, halted, saved, verify=verify)
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        rescue.Standby.from_note(name, halted, saved, verify=verify,
                                 proof=dict(evidence, cosigns=[seen[1], seen[2], seen[1]]))
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        rescue.Standby.from_note(name, halted, saved, verify=lambda vote: None if vote == seen[0] else verify(vote),
                                 proof=evidence)
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        rescue.Standby.from_note(name, halted, saved, verify=verify, proof=dict(evidence, record=other))
    again = rescue.Standby.from_note(name, halted, saved, verify=verify, proof=evidence)
    evidence["cosigns"].clear()
    assert again.note() == saved and again.lock_proof == group[0].lock_proof
    with pytest.raises(rescue.LaterRound):
        again.propose(other, number, proposer, start, at, stops=[], **papers)
    with pytest.raises(rescue.LaterRound):
        again.propose(term, number - 1, proposer, start, at, stops=[], **papers)
    later = at + timedelta(seconds=halted["silent_seconds"])
    leader = standby[(number + 1) % len(standby)]
    with pytest.raises(member.Behind) as blocked:
        again.propose(other, number + 1, leader, start, later, stops=[], ready=[], consents=[])
    assert blocked.value.reply == group[0].lock_proof
    # The note is a constraint. It does not replace local review or give
    # a fresh vote for this round, even with a signed quorum.
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        again.lock(term, number, start, at, seen)
    with pytest.raises(Refused, match="BUSY"):
        again.propose(term, number, proposer, start, at, stops=stops, ready=ready, consents=consents)
    assert again.propose(term, number, proposer, start, at, stops=[], ready=[], consents=[],
                         approval=approved) == "rescue-seen"
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        again.lock(term, number, start, at, seen[1:])
    assert again.lock(term, number, start, at, seen[:1]) == "rescue"
    assert again.note() == saved

    proof = dict(entry=None, tiles=None, old_cosigns=stops, standby_cosigns=locked)
    with pytest.raises(Refused, match="NOT_AUTHORIZED"):
        rescue.accept(votes[3], term, consents, dict(proof, standby_cosigns=locked[:2]))
    assert votes[3].note()["stopped"] is None
    assert rescue.accept(votes[3], term, consents, proof) == 0
    assert votes[3].note()["stopped"] == start
    with pytest.raises(Refused, match="EPOCH_ENDED"):
        rescue.stop(votes[3], term, start, at, approval=approved)


def test_two_writers_and_three_of_four_members(tmp_path):
    pairs, known = identities()
    old, new, third, fourth = sorted(pairs)
    original = dict(FIXTURES["book"], signatures=[], members=sorted(pairs), writers=[old, new], issuer=old)
    places = first_notes(tmp_path, original)
    term = identity.attach(original, pairs[old])
    at = NOW + timedelta(minutes=1)
    verify = groups.current_keys(known, at)
    consent = records.build("wwap.book-consent", book_record=digest(term), issuer=new,
                            issued_at=term["issued_at"])
    consents = [identity.attach(dict(consent, issuer=name), pairs[name]) for name in (new, third, fourth)]
    groups.consent(term, consents, None, verify)
    voters = {name: member.Member(name, term, verify=verify) for name in pairs}
    accepted = {name: notes.initial(term) for name in pairs}
    assert all(voters[name].note() == accepted[name] for name in pairs)
    local = book.Book.from_term(term)
    head = identity.attach(dict(FIXTURES["c1"], **local.summary(), signatures=[],
                                writer=old, book=digest(term), issued_at=format_time(at)), pairs[old])

    def vote(name, kind, record, *, another_copy=False):
        line = record.get("start", record)
        item = records.build("wwap.cosign", book=digest(term), term="0", epoch=record["epoch"],
                             issuer=name, statement=kind, subject=digest(record), root=line["root"],
                             size=line["size"], ready_from=None, issued_at=record["issued_at"])
        if not another_copy:
            current = voters[name].note()
            assert notes.publish(places[name], accepted[name], current)
            accepted[name] = current
        return identity.attach(item, pairs[name])

    active = [old, new, third]
    seen = [vote(name, voters[name].see(head, at), head) for name in active]
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        voters[old].confirm(head, [seen[0], seen[1], seen[1]])
    # A different copy of this member might have signed. This copy
    # must still check the entries for itself.
    with pytest.raises(Refused, match="EVIDENCE_MISSING"):
        voters[fourth].confirm(head, [*seen[:2], vote(fourth, "seen", head, another_copy=True)])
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
    for name in (old, new):
        partial = identity.attach(planned, pairs[name])
        with pytest.raises(Refused, match="NOT_AUTHORIZED"):
            voters[old].promise(partial, at)
        assert voters[old].note() == before
    agreed = [vote(name, voters[name].promise(signed, at), signed) for name in active]
    promised = voters[old].note()
    assert promised["promised"] == "1" and promised["epoch"] == "0"
    assert promised["subject"] == digest(signed)
    assert json.loads(places[old].read()) == promised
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
