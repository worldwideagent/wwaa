"""Ledger decisions from the installed SDK.

Run this file directly to answer exported inputs with no copy of the vectors.
Under pytest, compare the answers with the local test cases.
"""
import json
import sys
from datetime import timedelta
from pathlib import Path

if __name__ != "__main__":
    import pytest

from wwaa.standard import identity, records
from wwaa.standard.encoding import b64, canonical, digest, format_time, parse_time, raw_digest, unb64
from wwaa.standard.errors import Refused
from wwaa.standard.ledger import (
    authority,
    book,
    causes,
    certificates,
    conflicts,
    forms,
    groups,
    histories,
    listing,
    member,
    notes,
    pauses,
    purchases,
    reads,
    rebuild,
    replacements,
    rescue,
    results,
    retention,
    routes,
    states,
    turns,
)
from wwaa.standard.mesh import tree

ROOT = Path(__file__).parents[1] / "vectors" / "ledger"


def assumed(case):
    """Symbolic signature inputs in the unsigned fixtures."""
    def check(item):
        name = digest(item)
        if name in case.get("not_checked", ()):
            return None
        return groups.Signature(name not in case.get("not_accepted", ()), name not in case.get("working", ()),
                                frozenset(case.get("signed_by", ())))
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


def member_change(case):
    old = case["old"]
    if isinstance(old, str):
        old = GROUPS["member-changes"]["records"][old]
    groups.check_change(old, case["new"], case["entry"], case["history"], case["consents"], case["ready"],
                        verify=assumed(case))
    return {"accepted": True}


def replacement(case):
    term = GROUPS["replacements"]["records"][case["term"]]
    forms.check(term, "wwap.book")
    if "due" in case:
        return {"may_be_replaced": replacements.candidates(term, case["due"])}
    flags = {"forked": case.get("forked", False), "promoted": case.get("promoted")}
    if "new" in case:
        leaving = set(term["members"]) - set(case["new"]["members"])
        replacements.check_wait(term, case["new"], case["heard"], case["at"], asked=case["asked"],
                                member=min(leaving), answered=case["answered"], **flags)
        return {"agrees": True}
    decision = replacements.assess(term, case["heard"], case["at"], ready=case["ready"], **flags)
    return {"promotes": decision.promotes, "warns": decision.warns}


def history(case):
    if "count" in case:
        return {"root": tree.Tree(raw_digest(str(i).encode()) for i in range(case["count"])).root}
    if "position" in case:
        return {"leaf": histories.leaf(case, int(case["position"]), case["tiles"])}
    return {"extends": histories.extends(case["shorter"], case, case["tiles"])}


def older_entry(case):
    certified = case["certified"]
    if "term" in case:
        certified = certificates.check_head(certified, case["term"], case["present"]["book"], assumed(case))
    return {"do": histories.older_entry(certified, case["present"], case["tiles"])}


def conflict(case):
    if "carried" in case:
        return {"keeper_at_fault": conflicts.keeper_agreed_twice(*case["carried"], verify=assumed(case))}
    first, second = case["first"], case["second"]
    if "confirmed_term" not in case:
        return {"fault": conflicts.witness_disagreed(first, second)}
    if "term" in case:
        if not all(conflicts.current_turn(p, case["term"], verify=assumed(case)) for p in (first, second)):
            return {"fault": False, "stops": False}
        first, second = first["record"], second["record"]
    result = conflicts.compare(first, second, confirmed_term=case["confirmed_term"], tiles=case["tiles"],
                               rescued_terms=case.get("rescued_terms", ()), stopped=case.get("from"),
                               covered_in=case.get("covered_in"))
    return {"fault": result.fault, "stops": result.stops}


def comparison(case):
    replies = ((row.get("holder", str(i)), row["checkpoint"], row["tiles"]) for i, row in enumerate(case["shown"]))
    return {"do": conflicts.compare_holders(case["relied"], replies, large_credit=case.get("waits", False))}


def name_rows(count):
    for i in range(count):
        yield {"row": "name", "name": raw_digest(str(i).encode()), "position": str(i), "until": None}


def state(case):
    if "count" in case:
        return {"state": states.build(name_rows(case["count"])).summary()}
    return {"row": states.row_at(case["state"], case["key"], case["nodes"])}


def read(case):
    if "body" in case:
        reads.check_body(case["body"], reply=case["reply"])
        return {"body": "success"}
    if "newest" in case:
        return {"positions": list(map(str, reads.positions(case["entries"], case["newest"])))}
    if "asked" in case:
        reads.check_writer(case["asked"], case["writer"])
        return {"answers": True}
    if "asker" in case:
        term = case.get("term", "first")
        if isinstance(term, str):
            term = GROUPS["reads"]["records"][term]
        entry = case.get("entry") if case.get("what", "entry") == "entry" else None
        if entry is not None:
            forms.check(entry, "wwap.entry")
        return {"given": reads.can_read(term, case["asker"], entry=entry, signers=case.get("signers", ()),
                                        books=case.get("books", ()), proposed=case.get("next_term"),
                                        consents=case.get("consents", ()), verify=assumed(case))}
    return {"found": sorted(reads.read_objects(case["names"], case["objects"]))}


def listed(case):
    terms = [GROUPS["lists"]["records"][name] for name in case["terms"].values()]
    return {"kept": listing.kept_positions(case["listed"], terms, faults=case["faults"],
                                           proofs=case["proofs"], extended=case["extended"])}


def pause(case):
    if "entry" in case:
        covered = [parse_time(t) if t is not None else None for t in case["last_covered"]]
        pauses.check_entry(case["entry"], covered, case["pulse_seconds"])
        return {"accepted": True}
    due, passes = pauses.deadline(parse_time(case["date"]), case["entries"], case["term"],
                                  quoted_term=case.get("quoted_term"))
    return {"date": format_time(due), "passes": format_time(passes)}


def entries(case):
    group = "older-ledgers" if "book_record" in case else "books"

    def paper(value):
        return GROUPS[group]["records"][value] if isinstance(value, str) else value

    first = paper(case["steps"][0]["entry"])
    copy = (book.Book.from_term(paper(case["book_record"])) if "book_record" in case
            else book.Book(first["book"]))
    answers = []
    for step in case["steps"]:
        try:
            copy.enter(paper(step["entry"]))
            result = copy.summary()
            if step.get("also") == "rows":
                result["rows"] = sorted(copy.rows(), key=canonical)
        except Refused as error:
            result = {"error": error.code}
        answers.append(result)
    return answers


def rebuilds(case):
    heads = case["checkpoints"]
    return rebuild.report(heads[0]["book"], heads, case["names"], case["entries"])


def covered(case, entries):
    # LDG-043 supplies the issue time and admitted history. The signer
    # and signature are form-only placeholders in this retention check.
    local = book.Book(entries[0]["book"])
    for e in entries:
        local.enter(e)
    head = dict(type="wwap.checkpoint", version=1, term="0", epoch="0", book=local.name,
                writer=local.name, issued_at=case["covered"], **local.summary(),
                signatures=[{"suite": "urn:example:form-only/1", "key_id": "k" + "0" * 32, "value": "AAAA"}])
    if local.outside():
        head["extensions"] = {"outside/1": local.outside()}
    return head


def reviewed(case, entries):
    return retention.review(covered(case, entries), entries, keep_seconds=case["keep_seconds"])


def continued(case):
    return book.Book.from_checkpoint(case["checkpoint"], case["rows"], case["last_entry"], case["tiles"],
                                     carried=case.get("carried"), recent=case.get("recent", ()),
                                     matters=case.get("matters", ()))


def starts(case):
    if "checkpoint" in case:
        local = continued(case)
        evidence = causes.Evidence(case["papers"]) if "papers" in case else None
        local.enter(case["next"], rules=case.get("rules"), evidence=evidence)
        return local.summary()
    decision = reviewed(case, case["entries"])
    return {"may_delete": list(decision.positions)}


def writer(case):
    shared = GROUPS["members"]["records"]

    def resolve(item):
        return shared[item] if isinstance(item, str) else item

    term = forms.check(resolve(case["book"]), "wwap.book")
    choice = turns.next_start(term, case["replies"], case["tried"], base=map(resolve, case.get("base", ())),
                              verify=assumed(case))
    result = {"start": choice.start}
    if any("last_covered" in attempt for attempt in case["tried"]):
        result["last_covered"] = choice.last_covered
    return result


def decisions(case, group="members"):
    if "replies" in case:
        return writer(case)
    shared = GROUPS[group]["records"]

    def paper(key):
        return shared[key] if isinstance(key, str) else key

    def when(text):
        return parse_time(text) if text else None

    held = [paper(e) for e in case.get("holds", ())]
    term = paper(case["book"])
    if "standby_member" in case:
        try:
            voter = rescue.Standby(case["standby_member"], term, verify=assumed(case), held=held,
                                   covered=case["covered"])
        except Refused as err:
            return [{"error": err.code}]
    else:
        voter = member.Member(case["member"], term, verify=assumed(case), held=held,
                              covered=case.get("covered"), forked=case.get("forked", ()),
                              made=case.get("made", ()), halted=paper(case.get("halted")))
    signed = [r for r in shared.values() if r["type"] not in ("wwap.book", "wwap.entry")]
    keys = None

    def perform(step):
        nonlocal keys
        verb = step["do"]
        if verb == "new-keys":
            keys = "present"
            return {"keys": "new"}
        if verb == "resign":
            return {"digest": voter.resign(step["statement"]), "keys": "identity"}
        voter.verify = assumed({"working": step.get("working", ()), "signed_by": step.get("signed_by", ()),
                                "not_accepted": [*case.get("not_accepted", ()), *step.get("not_accepted", ())]})
        papers = {digest(paper(v)): paper(v) for v in step.get("papers", signed)}
        if "next_book" in step:
            next_term = paper(step["next_book"])
            papers[digest(next_term)] = next_term
            papers.update(consents=step["consents"], ready=step["ready"])
        if "certificates" in step:
            papers["certificates"] = step["certificates"]
        supply = dict(entries=[paper(v) for v in step.get("entries", ())], papers=papers)
        if "book_record" in step:
            record = paper(step["book_record"])
            if verb == "rescued":
                size = rescue.accept(voter, record, step["consents"], step["proof"], entries=supply["entries"])
                return {"confirmed": str(size)}
            approval = digest(record) if step.get("person") else None
            start, at = step["from"], when(step["at"])
            if verb == "stop":
                result = rescue.stop(voter, record, start, at, approval=approval, proof=step.get("proof", ()), **supply)
            elif verb == "propose":
                result = voter.propose(record, int(step["round"]), step["proposer"], start, at, approval=approval,
                                       stops=step["stops"], consents=step["consents"], ready=step["ready"],
                                       seen=step.get("seen", ()), **supply)
            else:
                assert verb == "confirm"
                result = voter.lock(record, int(step["round"]), start, at, step["seen"])
        elif verb == "ask-turn":
            result = voter.promise(paper(step["turn"]), when(step["at"]),
                                   pending=when(step["passed"]), fault=when(step["contradiction"]),
                                   ended=when(step.get("ended")), proof=step["proof"], **supply)
        elif verb == "turned":
            voter.follow(paper(step["turn"]), step["cosigns"], **supply)
            return {"confirmed": str(voter.confirmed)}
        elif verb == "checkpoint":
            result = voter.see(paper(step["checkpoint"]), when(step["at"]), **supply)
        elif verb == "show":
            result = voter.confirm(paper(step["checkpoint"]), step["cosigns"], issued_at=step.get("at"))
        else:
            assert verb == "cover"
            voter.cover(paper(step["checkpoint"]), step["cosigns"], previous=paper(step.get("old")))
            return {"confirmed": str(voter.confirmed)}
        return {"statement": result, **({"keys": keys} if keys else {})}

    answers = []
    for step in case["steps"]:
        try:
            answers.append(perform(step))
        except Refused as err:
            result = {"error": err.code}
            if isinstance(err, member.Behind):
                result["sends"] = err.reply
            if isinstance(err, rescue.LaterRound):
                result["round"] = err.round
            answers.append(result)
        if step.get("also") == "note":
            note = voter.note()
            answers[-1]["note"] = {k: note[k] for k in ("rescue_round", "rescue_seen", "rescue_locked")}
    return answers


def restart(case):
    if "wanted" in case:
        class Place:
            value = case["place"]
            lost = case["answer"] == "lost"

            def read(self):
                if not case["reached"]:
                    raise OSError("offline")
                return canonical(self.value).decode() if self.value is not None else None

            def replace(self, expected, text):
                if self.lost:
                    self.lost = False
                    raise OSError("no reply")
                if self.read() != expected:
                    return False
                self.value = json.loads(text)
                return True

        if case["accepted"] is None:
            assert case["wanted"] == notes.initial({"term": case["wanted"]["term"]})
        place = Place()
        released = notes.publish(place, case["accepted"], case["wanted"])
        return {"leaves": released, "place": place.value}
    stored, found = case["stored"], case["note_elsewhere"]
    previous = case.get("accepted", found if found and notes.older(found, stored) else stored)
    allowed = notes.may_sign(stored, previous, found, held=case["held"], covered=case["covered"])
    return {"may_sign": list(allowed)}


def proposed(case, group="rules"):
    known = GROUPS[group].get("records", {})

    def resolve(value):
        return known[value] if isinstance(value, str) else value

    copies = {name: book.Book(name) for name in case["books"]}
    answers = []
    for step in case["steps"]:
        local = copies[step["book"]]
        rules = resolve(step.get("rules", case["rules"]))
        evidence = causes.Evidence(map(resolve, step["shown"]), writers=case.get("writers", ()),
                                   unproven=(digest(resolve(x)) for x in step.get("unproven", [])),
                                   doubt=step.get("doubt", False))
        try:
            local.enter(resolve(step["entry"]), rules=rules, evidence=evidence)
            rows = sorted((row for row in local.rows() if row["row"] != "name"), key=canonical)
            item = {"rows": rows}
            if group == "outside" or step.get("also") == "outside":
                item["outside"] = local.outside()
            answers.append(item)
        except Refused as refusal:
            answers.append({"error": refusal.code})
    return answers


RUN = {"certificates": certificate, "forms": record, "quorums": quorums, "quotes": quotes, "ways": ways,
       "rules": proposed, "outside": lambda case: proposed(case, "outside"),
       "transfers": lambda case: proposed(case, "transfers"), "clearing": lambda case: proposed(case, "clearing"),
       "key-limits": limits, "member-changes": member_change, "replacements": replacement,
       "histories": history, "older-entries": older_entry,
       "conflicts": conflict, "comparisons": comparison, "states": state, "reads": read, "lists": listed,
       "pauses": pause, "books": entries, "older-ledgers": entries, "rebuilds": rebuilds, "starts": starts,
       "restarts": restart, "members": decisions, "competitions": lambda case: decisions(case, "competitions"),
       "rescues": lambda case: decisions(case, "rescues")}


def answer(name, case):
    try:
        return RUN[name](case)
    except Refused as error:
        return {"error": error.code}


if __name__ == "__main__":
    inputs = json.load(sys.stdin)
    if not inputs or not all(name.startswith("ledger/") for name in inputs):
        raise SystemExit("Supply an export of ledger or a group such as ledger/books")
    GROUPS = {name.removeprefix("ledger/"): data for name, data in inputs.items()}
    replies = {"ledger/" + name: {case["id"]: answer(name, case) for case in group["cases"]}
               for name, group in GROUPS.items() if name in RUN}
    print(json.dumps(replies, allow_nan=False))
    raise SystemExit


GROUPS = {key: json.loads((ROOT / f"{key}.json").read_bytes()) for key in RUN}
CASES = [(key, case) for key, group in GROUPS.items() for case in group["cases"]]


def test_selection():
    index = json.loads((ROOT.parent / "index.json").read_bytes())
    published = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("ledger/")}
    assert {f"ledger/{name}.json": len(group["cases"]) for name, group in GROUPS.items()} == published
    assert len(CASES) == len({(name, c["id"]) for name, c in CASES})


@pytest.mark.parametrize(("name", "case"), [pytest.param(key, c, id=f"{key}-{c['id']}") for key, c in CASES])
def test_case(name, case):
    question = dict(case)
    if "steps" in question:
        question["steps"] = [dict(step) for step in case["steps"]]
        expected = [step.pop("expect") for step in question["steps"]]
    else:
        expected = question.pop("expect")
    actual = answer(name, question)
    assert json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False)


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


def by_name(group, name):
    return next(c for c in GROUPS[group]["cases"] if c["id"] == name)


def test_a_repeat_cannot_complete_a_quorum_of_either_term():
    ordinary = by_name("member-changes", "nobody-stays-and-too-few-agree")
    behind = by_name("member-changes", "too-few-checked-every-entry")
    for case, part in [(ordinary, "consents"), (behind, "ready")]:
        with pytest.raises(Refused) as refusal:
            member_change({**case, part: case[part] * 2})
        assert refusal.value.code == "NOT_AUTHORIZED"


@pytest.mark.parametrize("part", ["new", "consents", "ready"])
def test_an_unverified_part_of_a_membership_change(part):
    case = by_name("member-changes", "one-member-replaced")
    paper = case["new"] if part == "new" else case[part][0]
    for missing in ("not_checked", "not_accepted"):
        with pytest.raises(Refused) as refusal:
            member_change({**case, missing: [digest(paper)]})
        assert refusal.value.code == "NOT_AUTHORIZED"


def test_a_change_is_at_the_next_position_in_this_book_only():
    case = by_name("member-changes", "one-member-replaced")
    for change in [{"position": "4"}, {"book": digest(case["new"])}, {"kind": "post"}]:
        with pytest.raises(Refused) as refusal:
            member_change({**case, "entry": {**case["entry"], **change}})
        assert refusal.value.code == "BINDING_MISMATCH"


def test_a_recent_answer_and_other_members_observations_cannot_authorize_a_change():
    case = by_name("replacements", "present-member-agrees")
    old = GROUPS["replacements"]["records"][case["term"]]
    after = case["new"]
    leaving, = set(old["members"]) - set(after["members"])
    at = "2027-03-09T08:01:00Z"  # more than silent_seconds since the question
    for who, answered, code in [(leaving, True, "NOT_AUTHORIZED"), (old["issuer"], False, "BINDING_MISMATCH")]:
        with pytest.raises(Refused) as refusal:
            replacements.check_wait(old, after, case["heard"], at, member=who, asked=case["asked"],
                                    answered=answered, promoted=None)
        assert refusal.value.code == code


def test_warning_at_the_first_whole_second_and_silence_of_each_member_separately():
    old = GROUPS["replacements"]["records"]["spare"]
    term = {**old, "replace_seconds": 86401}
    forms.check(term, "wwap.book")

    def status(first, at):
        return replacements.assess(term, [first], at, ready=term["standby"], promoted=None)

    # One third of 86,401 seconds, plus a one-hour pulse.
    assert not status(term["issued_at"], "2027-03-01T17:00:00Z").warns
    assert status(term["issued_at"], "2027-03-01T17:00:01Z").warns
    now = "2027-03-02T08:00:01Z"
    assert status(term["issued_at"], now).promotes == term["standby"][0]
    assert status("2027-03-01T08:00:01Z", now).promotes is None
    with pytest.raises(Refused) as refusal:
        replacements.assess(term, [], now, ready=term["standby"], promoted=None)
    assert refusal.value.code == "EVIDENCE_MISSING"


def test_a_service_can_wait_with_the_same_certificate_and_then_act():
    case = by_name("older-entries", "payment-before-the-change")
    old, current = case["certified"], case["present"]
    before = digest(old)
    assert histories.older_entry(old, None, []) == "wait"
    assert histories.older_entry(old, current, case["tiles"]) == "act"
    assert digest(old) == before


def test_tiles_must_have_the_boundaries_implied_by_the_signed_size():
    case = by_name("histories", "path-299-of-300")
    sizes = [unb64(tile) for tile in case["tiles"]]
    sizes[0], sizes[1] = sizes[0] + sizes[1][:64], sizes[1][64:]
    with pytest.raises(Refused) as error:
        histories.leaf(case, 299, [b64(tile) for tile in sizes])
    assert error.value.code == "BINDING_MISMATCH"


def test_another_book_is_neither_a_confirmation_nor_a_contradiction():
    case = by_name("comparisons", "two-holders-show-the-same")
    a = case["shown"][0]
    tip = dict(a["checkpoint"], book=raw_digest(b"different book"))
    with pytest.raises(Refused) as error:
        conflicts.compare_holders(case["relied"], [("one", tip, a["tiles"])])
    assert error.value.code == "BINDING_MISMATCH"
    with pytest.raises(Refused) as error:
        conflicts.compare(case["relied"], tip, confirmed_term="0")
    assert error.value.code == "BINDING_MISMATCH"


def test_a_turn_needs_distinct_members_to_count_as_evidence_of_fault():
    case = by_name("conflicts", "second-turn-only-with-ended-keys")
    proof = case["first"]
    assert conflicts.current_turn(proof, case["term"], verify=assumed(case))
    repeats = dict(proof, cosigns=[proof["cosigns"][0]] * case["term"]["quorum"])
    assert not conflicts.current_turn(repeats, case["term"], verify=assumed(case))
    assert not conflicts.current_turn(case["second"], case["term"], verify=assumed(case))


def test_a_completed_change_has_to_supply_its_stop_history():
    case = by_name("conflicts", "rescue-that-completed-a-change-and-its-own-history")
    with pytest.raises(Refused) as error:
        conflicts.compare(case["first"], case["second"], confirmed_term="0")
    assert error.value.code == "EVIDENCE_MISSING"


def test_the_order_of_an_entry_and_a_rescue_does_not_matter():
    case = by_name("conflicts", "rescue-and-a-covered-change-of-members")
    left = conflicts.compare(case["first"], case["second"], confirmed_term="0")
    right = conflicts.compare(case["second"], case["first"], confirmed_term="0")
    assert left == right == conflicts.Finding(True, True)


def test_entry_faults_in_a_later_term_are_not_confined_to_an_earlier_term():
    case = by_name("conflicts", "two-entries-at-one-position")
    one, two = case["first"], case["second"]
    later = conflicts.compare(one, two, confirmed_term="1", covered_in=("1", "1"))
    assert later == conflicts.Finding(True, True)


@pytest.mark.parametrize("case", [pytest.param(c, id=c["id"]) for c in GROUPS["states"]["cases"]
                                  if "row" in c["expect"]])
def test_make_a_row_proof(case):
    rows = list(name_rows(int(case["state"]["count"])))
    book = states.build(reversed(rows))
    assert book.summary() == case["state"]
    assert book.proof(case["key"]) == case["nodes"]


def test_all_six_row_keys():
    from wwaa.standard.encoding import canonical

    account = raw_digest(b"account")
    book = raw_digest(b"book")
    asset = {"asset_id": "fiat:EUR", "exponent": 6}
    each = [
        (dict(row="balance", account=account, part="free", **asset), dict(delta="-3")),
        (dict(row="name", name=raw_digest(b"payment")), dict(position="0", until=None)),
        (dict(row="spent", identity=account, key_id="k" + "1" * 32, **asset),
         dict(delta="3", until="2027-03-20T00:00:00Z")),
        (dict(row="limit", book=book, **asset), dict(amount="0")),
        (dict(row="book", book=book), dict(sent="1", returned="0", refused="0", open=["0"])),
        (dict(row="transit", book=book, sequence="1"), dict(account=account, amount="3", **asset)),
    ]
    tree = states.build(key | value for key, value in each)
    for key, value in each:
        name = raw_digest(canonical(key))
        assert states.row_key(key) == states.row_key(key | value) == name
        assert states.row_at(tree.summary(), name, tree.proof(name)) == raw_digest(canonical(key | value))
    with pytest.raises(Refused, match="Duplicate"):
        key, value = each[0]
        states.build([key | value, key | {"delta": "1"}])


def test_row_proof_binds_the_key_and_the_state():
    rows = list(name_rows(400))
    book = states.build(rows)
    key = states.row_key(rows[0])
    nodes = book.proof(key)
    assert len(nodes) > 1
    newer = states.build([rows[0] | {"position": "400"}, *rows[1:]])
    for summary, wrong in [(newer.summary(), nodes), (book.summary(), nodes + [""]),
                           (book.summary(), nodes[1:]), (book.summary(), nodes[:-1])]:
        with pytest.raises(Refused) as refusal:
            states.row_at(summary, key, wrong)
        assert refusal.value.code == "BINDING_MISMATCH"


def test_row_leaf_has_exactly_one_pair_per_key_in_order():
    rows = list(name_rows(2))
    key = states.row_key(rows[0])
    node = unb64(states.build(rows).proof(key)[0])
    for wrong in (node + b"x", node[:129] + node[1:129], node[:1] + node[129:] + node[1:129], node[:-128]):
        with pytest.raises(Refused) as refusal:
            states.row_at({"count": "2", "root": raw_digest(wrong)}, key, [b64(wrong)])
        assert refusal.value.code == "BINDING_MISMATCH"


def test_anonymous_book_read():
    data = GROUPS["reads"]
    public = next(c["entry"] for c in data["cases"] if c["id"] == "everyone-reads-a-limit")
    private = next(c["entry"] for c in data["cases"] if c["id"] == "owner-reads-an-entry")
    term = data["records"]["first"]
    assert reads.can_read(term, None, entry=public)
    assert not reads.can_read(term, None, entry=private)
    assert not reads.can_read(term, None)


def test_a_proposal_without_verified_consent_gives_no_access():
    data = GROUPS["reads"]
    term = data["records"]["first"]
    case = next(c for c in data["cases"] if c["id"] == "next-term-member-after-quorum-node")
    proposal = dict(proposed=case["next_term"], consents=case["consents"])
    assert not reads.can_read(term, case["asker"], **proposal)
    assert not reads.can_read(term, case["asker"], **proposal, verify=lambda _: None)
    assert reads.can_read(term, case["asker"], **proposal, verify=assumed(case))


def test_one_position_can_answer_two_names():
    data = GROUPS["reads"]
    case = next(c for c in data["cases"] if c["id"] == "newest-entries-of-two-names")
    one, two = case["newest"]
    entries = [{"position": "10", "names": [{"name": one}, {"name": two}]},
               {"position": "9", "names": [{"name": one}]}]
    assert reads.positions(entries, [one, two]) == [10]


def test_book_read_binds_an_object_to_the_request():
    case = next(c for c in GROUPS["reads"]["cases"] if c["id"] == "everything")
    names, objects = case["names"], case["objects"]
    assert set(reads.read_objects(names, reversed(objects)).values()) == set(map(unb64, objects))
    assert reads.read_objects(names, []) == {}


def test_a_public_list_keeps_both_proofs_until_continuation_is_shown():
    data = GROUPS["lists"]
    case = next(c for c in data["cases"] if c["id"] == "newer-covered-one-extends-it")
    terms = [data["records"]["first"]]
    records, proofs = case["listed"], case["proofs"]
    assert listing.kept_positions(records, terms, proofs=proofs) == list(range(8))
    assert listing.kept_positions(records, terms, proofs=proofs[::-1], extended=True) == [4, 5, 6, 7]
    assert listing.kept_positions(records, terms, proofs=proofs, extended=True, faults=[1, 5]) == [1, 4, 5, 6, 7]


def test_a_public_list_excludes_other_books_even_with_the_same_signer():
    data = GROUPS["lists"]
    term = data["records"]["first"]
    case = next(c for c in data["cases"] if c["id"] == "newest-checkpoint-of-a-writer")
    head = case["listed"][1]
    foreign = dict(head, book=digest(data["records"]["guarded"]))
    assert listing.kept_positions([head, foreign], [term]) == [0]
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        listing.kept_positions([head, foreign], [term], proofs=[[1]])
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        listing.kept_positions([head], [term, data["records"]["guarded"]])


@pytest.mark.parametrize("proof", [[], [1, 0], [0, -1], [0, 99]])
def test_a_public_list_requires_positions_in_the_verified_evidence(proof):
    data = GROUPS["lists"]
    case = next(c for c in data["cases"] if c["id"] == "proof-of-the-covered-one-stays")
    with pytest.raises(Refused, match="BINDING_MISMATCH"):
        listing.kept_positions(case["listed"], [data["records"]["first"]], proofs=[proof])


def test_a_pause_and_its_name_must_agree():
    case = next(c for c in GROUPS["pauses"]["cases"] if c["id"] == "payment-states-the-pause")
    row = case["entry"]
    start = parse_time(row["since"])
    for changed in (dict(row, names=[]), dict(row, since=None), dict(row, names=row["names"] * 2),
                    dict(row, names=[dict(row["names"][0], until=row["recorded_at"])])):
        with pytest.raises(Refused) as refusal:
            pauses.check_entry(changed, [start, None], case["pulse_seconds"])
        assert refusal.value.code == "BINDING_MISMATCH"
    with pytest.raises(Refused) as refusal:
        pauses.check_entry(row, [start + timedelta(minutes=i) for i in (2, 1, 0)], case["pulse_seconds"])
    assert refusal.value.code == "BINDING_MISMATCH"


def test_a_quoted_wait_keeps_a_date_open_at_the_first_second_of_a_pause():
    slow = dict(members=["a", "b", "c", "d"], quorum=3, silent_seconds=600, pulse_seconds=3600)
    fast = dict(slow, pulse_seconds=10)
    start = parse_time("2027-03-01T10:00:00Z")
    due = start - timedelta(minutes=95)
    history = [dict(since=format_time(start), recorded_at=format_time(start + timedelta(minutes=10)))]
    assert pauses.deadline(due, history, fast)[0] == due
    for term, quoted in ((fast, slow), (slow, fast), (slow, None)):
        moved, passes = pauses.deadline(due, iter(history), term, quoted_term=quoted)
        assert moved == due + timedelta(minutes=70)
        assert passes == start + timedelta(minutes=70)


def test_refused_entry_preserves_the_previous_snapshot_and_names():
    deposit, hold = (GROUPS["books"]["records"][name] for name in ("deposit", "hold"))
    copy = book.Book(deposit["book"])
    copy.enter(deposit)
    before = copy.summary(), copy.rows()
    # A bad working-key total is detected after applying postings and names.
    bad = dict(hold, spent=[dict(hold["spent"][0], delta="-1")])
    with pytest.raises(Refused) as refusal:
        copy.enter(bad)
    assert refusal.value.code == "BINDING_MISMATCH"
    assert (copy.summary(), copy.rows()) == before
    copy.enter(hold)
    assert copy.summary()["size"] == "2"


def test_payment_copies_keep_their_own_open_numbers():
    import copy

    case = next(c for c in GROUPS["books"]["cases"] if c["id"] == "open-numbers-are-full")
    start = GROUPS["books"]["records"]["deposit"]
    local = book.Book(start["book"])
    local.enter(start)
    local.enter(case["steps"][1]["entry"])
    entry = copy.deepcopy(case["steps"][2]["entry"])
    local.enter(entry)
    before = local.summary()
    entry["from"]["open"].clear()
    next(row for row in local.rows() if row["row"] == "book")["open"].clear()
    assert local.summary() == before
    local.enter(case["steps"][-1]["entry"])


def test_payment_number_must_fit_before_enumerating_gaps():
    from wwaa.standard.ledger.movements import after_decision

    with pytest.raises(Refused) as refusal:
        after_decision(["0"], "9999999999999999999")
    assert refusal.value.code == "BINDING_MISMATCH"
    numbers = after_decision(["0"], "256")
    assert len(numbers) == 257
    assert after_decision(numbers, "0") == numbers[1:]
    assert after_decision(numbers, "257")[-1] == "258"


def test_longer_history_needs_the_path_in_that_history():
    cases = GROUPS["rebuilds"]["cases"]
    example = next(c for c in cases if c["id"] == "an-earlier-epoch-has-more-entries")
    current, older = example["checkpoints"]
    result = rebuilds(example)
    assert result["longer"] == [1] and result["conflicts"] == []
    complete = next(c for c in cases if c["id"] == "everything-found")
    proof = [b64(tree.Tree(complete["names"][:3]).path(1))]
    assert not histories.extends(current, older, proof)
    assert histories.extends(complete["checkpoints"][0], older, proof)
    with pytest.raises(Refused) as error:
        histories.extends(current, older, [])
    assert error.value.code == "BINDING_MISMATCH"


def test_end_of_term_needs_a_verified_successor():
    case = next(c for c in GROUPS["rebuilds"]["cases"] if c["id"] == "everything-found")
    line = sorted(case["entries"], key=lambda e: int(e["position"]))
    local = book.Book(line[0]["book"])
    for entry in line[:-1]:
        local.enter(entry)
    before = local.summary()
    with pytest.raises(Refused) as error:
        local.enter(line[-1], next_term=digest(line[0]))
    assert error.value.code == "BINDING_MISMATCH"
    assert local.summary() == before
    local.enter(line[-1], next_term=line[-2]["records"][0])
    assert local.summary()["root"] == case["checkpoints"][1]["root"]


def test_no_covered_head_is_not_an_empty_history():
    with pytest.raises(Refused) as error:
        rebuild.report(GROUPS["books"]["records"]["deposit"]["book"], [], [], [])
    assert error.value.code == "EVIDENCE_MISSING"


def test_one_finished_transfer_releases_only_its_signed_record():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "later-payment-in-transit")
    rows = case["entries"]
    transfer = json.loads((ROOT / "transfers.json").read_bytes())["records"]["t1"]
    shared = GROUPS["books"]["records"]["later-deposit"]
    assert set(rows[1]["records"]).intersection(rows[2]["records"]) == {digest(shared)}
    decision = reviewed(case, rows)
    assert decision.positions == ("0", "1")
    assert decision.allows(transfer)
    assert not decision.allows(shared)
    # Even after the only payment in this copy closes, the entry must stay.
    without_second = rows[:2] + [dict(rows[-1], position="2")]
    decided = reviewed(case, without_second)
    assert not decided.allows(shared)


def test_a_signed_record_can_still_be_needed_by_another_entry():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "matter-open-since-an-earlier-entry")
    first, second = case["entries"]
    paper = json.loads((ROOT / "rules.json").read_bytes())["records"]["from-bank"]
    assert digest(paper) in first["records"]
    assert reviewed(case, [first, second]).allows(paper)
    both = dict(second, records=sorted([*second["records"], digest(paper)]))
    decision = reviewed(case, [first, both])
    assert decision.positions == ("0",)
    assert not decision.allows(paper)


def test_review_requires_the_whole_history_and_a_sufficient_period():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "exactly-400-days")
    entries, keep = case["entries"], case["keep_seconds"]
    head = covered(case, entries)
    for incomplete in (entries[1:], entries[:-1], [*entries[:-1], dict(entries[-1], nonce="another")]):
        with pytest.raises(Refused) as refusal:
            retention.review(head, incomplete, keep_seconds=keep)
        assert refusal.value.code == "BINDING_MISMATCH"
    with pytest.raises(Refused) as refusal:
        retention.review(head, entries, keep_seconds=keep - 1)
    assert refusal.value.code == "MALFORMED"


@pytest.mark.parametrize("size", [1, 15, 16, 17, 31, 32, 255, 256, 257, 272, 4095, 4096, 4097])
def test_resume_from_the_final_path_across_tile_boundaries(size):
    names = [raw_digest(str(i).encode()) for i in range(size + 19)]
    prefix = tree.Tree(names[:size])
    path = prefix.path(size - 1)
    local = tree.RunningRoot.resume(names[size - 1], size, path, prefix.root)
    assert (local.count, local.root) == (size, prefix.root)
    for name in names[size:]:
        local.add(name)
    assert (local.count, local.root) == (len(names), tree.Tree(names).root)
    for changed in [path[:-1], path + b"0", bytes([path[0] ^ 1]) + path[1:]]:
        with pytest.raises(Refused) as refusal:
            tree.RunningRoot.resume(names[size - 1], size, changed, prefix.root)
        assert refusal.value.code == "BINDING_MISMATCH"


def test_show_where_the_copy_started_after_a_refusal_and_an_append():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "continue-from-a-state")
    rows = list(reversed(json.loads(json.dumps(case["rows"]))))
    local = continued(dict(case, rows=rows))
    for row in rows:
        row.clear()
    assert local.checked_from == int(case["checkpoint"]["size"])
    before = local.summary()
    with pytest.raises(Refused):
        local.enter(case["last_entry"])
    assert local.summary() == before
    local.enter(case["next"])
    assert local.summary() == case["expect"]
    assert local.checked_from == int(case["checkpoint"]["size"])
    assert book.Book(local.name).checked_from == 0


def test_short_reader_verifies_which_history_it_has():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "refusal-with-all-older-entries")
    first, *rest = case["recent"]
    for recent in [[first, *rest[1:]], [dict(first, nonce="another"), *rest], [*rest, first]]:
        with pytest.raises(Refused) as refusal:
            continued(dict(case, recent=recent))
        assert refusal.value.code == "BINDING_MISMATCH"
    complete = continued(case)
    complete.enter(case["next"])
    assert complete.summary() == case["expect"]
    for suffix in ([], rest):
        short = continued(dict(case, recent=suffix))
        before = short.summary()
        with pytest.raises(Refused) as refusal:
            short.enter(case["next"])
        assert refusal.value.code == "EVIDENCE_MISSING"
        assert short.summary() == before


def test_start_requires_a_matching_outside_summary():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "return-with-the-earlier-entry")
    local = continued(case)
    checkpoint = case["checkpoint"]
    assert local.outside() == checkpoint["extensions"]["outside/1"]
    hidden = {k: v for k, v in checkpoint.items() if k != "extensions"}
    with pytest.raises(Refused) as refusal:
        continued(dict(case, checkpoint=hidden))
    assert refusal.value.code == "BINDING_MISMATCH"


def test_short_reader_at_the_last_position_of_a_term():
    case = next(c for c in GROUPS["rebuilds"]["cases"] if c["id"] == "everything-found")
    line = sorted(case["entries"], key=lambda e: int(e["position"]))
    current, after = line[-2:]
    head = case["checkpoints"][1]
    start = book.Book(current["book"])
    for entry in line[:-1]:
        start.enter(entry)
    prefix = dict(head, term="0", **start.summary())
    tiles = [b64(tree.Tree(map(digest, line[:-1])).path(len(line) - 2))]
    local = book.Book.from_checkpoint(prefix, start.rows(), current, tiles, carried=None)
    with pytest.raises(Refused) as refusal:
        local.enter(after)
    assert refusal.value.code == "EPOCH_ENDED"
    local.enter(after, next_term=current["records"][0])
    assert local.summary()["root"] == head["root"]


def test_restore_the_opening_before_the_checkpoint_and_retry_at_the_exact_boundary():
    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "first-account-of-the-day-was-opened-before")
    first, second = case["recent"]
    full = book.Book(first["book"])
    for entry in (first, second):
        full.enter(entry)
    restarted = continued(case)
    short = continued(dict(case, recent=[second]))
    assert short.summary() == restarted.summary() == full.summary()
    end = parse_time(second["recorded_at"]) + timedelta(days=1)
    for copy in (full, restarted, short):
        before = copy.summary()
        for gap in (86280, 1, 1, 0):
            at = format_time(end - timedelta(seconds=gap))
            next_entry = dict(case["next"], recorded_at=at,
                              names=[dict(n, until=at) for n in case["next"]["names"]])
            if gap:
                with pytest.raises(Refused) as refusal:
                    copy.enter(next_entry, rules=case["rules"])
                if copy is short:
                    assert refusal.value.code == "EVIDENCE_MISSING"
                else:
                    assert refusal.value.code == "BUSY"
                    assert refusal.value.problem()["retry_after_seconds"] == gap
                assert copy.summary() == before
            else:
                copy.enter(next_entry, rules=case["rules"])
    assert short.summary() == restarted.summary() == full.summary()


def test_group_without_a_balance_counts_the_entry_that_opens_an_account():
    from wwaa.standard.ledger import usage

    case = next(c for c in GROUPS["starts"]["cases"] if c["id"] == "strangers-of-the-day-count-from-a-state-too")
    entry = case["next"]
    sender = entry["by"]
    credit = dict(case["recent"][0]["postings"][-1], account=sender)
    opening = dict(entry, postings=[credit])
    before = usage.activity({}, opening)
    assert before.who == "" and before.opens == {sender}
    after = usage.activity({("balance", sender, "free", *records.asset_of(credit)): credit}, opening)
    assert after.who == sender and not after.opens
    refund = dict(opening, results=[{"type": "wwap.receipt", "caller": sender}])
    assert not usage.activity({}, refund).opens
    assert usage.activity({}, dict(refund, results=[{"type": "wwap.receipt"}])).opens == {sender}


def test_debt_that_fell_then_rose_and_the_period_another_term_can_check():
    from wwaa.standard.ledger import usage

    # At 10:00 the book owed 40. An hour later it returned 30, then borrowed 25.
    # Only 10 of today's 35 is two hours old. Returning 10 clears the old debt.
    unit = dict(account="book:other", part="free", asset_id="unit", exponent=2)
    rows, events = {}, []
    start = parse_time("2027-03-01T10:00:00Z")
    history = usage.Usage()
    for i, (minutes, change, balance) in enumerate([(0, -40, -40), (60, 30, -10), (90, -25, -35), (110, 10, -25)]):
        posting = dict(unit, delta=str(change))
        entry = dict(recorded_at=format_time(start + timedelta(minutes=minutes)), by=None, results=[],
                     position=str(i), postings=[posting])
        history.remember(usage.activity(rows, entry), entry)
        events.append(entry)
        rows[("balance", "book:other", "free", "unit", 2)] = dict(unit, delta=str(balance), row="balance")
        if i < 2:
            continue
        resumed = usage.Usage()
        resumed.resume(rows, events)
        partial = usage.Usage()
        partial.resume(rows, events[1:])
        now = int(start.timestamp()) + 7200
        for copy in (history, resumed):
            assert not copy.overdue(rows, "other", now - 1, 7200)
            assert copy.overdue(rows, "other", now, 7200) == (i == 2)
            assert not copy.overdue(rows, "elsewhere", now, 7200)
        if i == 2:
            with pytest.raises(Refused) as refusal:
                partial.overdue(rows, "other", now, 7200)
            assert refusal.value.code == "EVIDENCE_MISSING"
        else:
            assert not partial.overdue(rows, "other", now, 7200)


def _posted(local, case, step):
    evidence = causes.Evidence(step["shown"], writers=case["writers"])
    local.enter(step["entry"], rules=step.get("rules", case["rules"]), evidence=evidence)


@pytest.mark.parametrize("example", ["a-part-is-more-than-what-is-left", "money-left-although-the-order-was-refused",
                                     "owner-pays-after-the-record-keeper-did"])
def test_recheck_every_post_after_starting_from_covered_rows(example):
    case = next(c for c in GROUPS["outside"]["cases"] if c["id"] == example)
    local = book.Book(case["books"][0])
    entries = []
    for step in case["steps"]:
        if "error" in step["expect"]:
            continue
        if entries:
            head = dict(GROUPS["starts"]["cases"][0]["checkpoint"], book=local.name,
                        issued_at=entries[-1]["recorded_at"], **local.summary())
            if local.outside():
                head["extensions"] = {"outside/1": local.outside()}
            tiles = [b64(level[-1]) for level in tree.Tree(map(digest, entries)).levels]
            saved = book.Book.from_checkpoint(head, reversed(local.rows()), entries[-1], tiles, carried=None,
                                               recent=entries, matters=reversed(entries))
            _posted(saved, case, step)
        _posted(local, case, step)
        if entries:
            assert local.summary() == saved.summary()
            assert local.outside() == saved.outside()
        entries.append(step["entry"])


def test_outside_post_uses_the_copies_that_were_verified():
    import copy

    case = next(c for c in GROUPS["outside"]["cases"] if c["id"] == "money-leaves")
    first = case["steps"][0]
    local = book.Book(first["book"])
    shown = copy.deepcopy(first["shown"])
    evidence = causes.Evidence(shown)
    shown[0]["amount"]["amount"] = "1"
    before = local.summary()
    with pytest.raises(Refused) as refusal:
        local.enter(first["entry"], rules=case["rules"], evidence=causes.Evidence(shown))
    assert refusal.value.code == "EVIDENCE_MISSING"
    assert local.summary() == before
    local.enter(first["entry"], rules=case["rules"], evidence=evidence)
    assert local.outside() == first["expect"]["outside"]


def test_partial_return_requires_the_link_back_to_the_first_deposit():
    case = next(c for c in GROUPS["outside"]["cases"] if c["id"] == "taken-back-in-two-parts")
    first, second, last = [s for s in case["steps"] if "error" not in s["expect"]]
    line = [first["entry"], second["entry"]]
    local = book.Book(first["book"])
    for step in (first, second):
        _posted(local, case, step)
    head = dict(GROUPS["starts"]["cases"][0]["checkpoint"], book=local.name, **local.summary(),
                issued_at=line[-1]["recorded_at"], extensions={"outside/1": local.outside()})
    tiles = [b64(tree.Tree(map(digest, line)).path(1))]
    short = book.Book.from_checkpoint(head, local.rows(), line[-1], tiles, carried=None)
    with pytest.raises(Refused) as refusal:
        _posted(short, case, last)
    assert refusal.value.code == "EVIDENCE_MISSING"
    assert short.summary() == local.summary()
    complete = book.Book.from_checkpoint(head, local.rows(), line[-1], tiles, carried=None, matters=[line[0]])
    _posted(complete, case, last)
    _posted(local, case, last)
    assert complete.summary() == local.summary()


@pytest.mark.parametrize("change", ["asset", "exponent", "held", "sender", "owner", "order"])
def test_check_a_sending_entry_even_after_a_restart(change):
    import copy

    group = GROUPS["transfers"]["records"]
    order, sent, accepted = (group[name] for name in ("t1", "o1", "i1"))
    rules = group["rules"]
    receiver = book.Book(accepted["book"])
    prefix = [group["n0"], group["n1"]]
    for item in prefix:
        receiver.enter(item, rules=rules, evidence=causes.Evidence([group["wn"]]))
    head = dict(GROUPS["starts"]["cases"][0]["checkpoint"], book=receiver.name,
                issued_at=prefix[-1]["recorded_at"], **receiver.summary())
    path = [b64(level[-1]) for level in tree.Tree(map(digest, prefix)).levels]
    resumed = book.Book.from_checkpoint(head, receiver.rows(), prefix[-1], path, carried=None, recent=prefix)
    other = copy.deepcopy(sent)
    if change == "asset":
        for p in other["postings"]:
            p["asset_id"] = "fiat:USD"
    if change == "exponent":
        for p in other["postings"]:
            p["exponent"] = 2
    if change == "held":
        for p in other["postings"]:
            p["part"] = "free"
    if change == "sender":
        other["book"] = order["issuer"]
    if change == "owner":
        other["to"]["account"] = order["to_account"]
    if change == "order":
        other["records"] = [digest(group["t2"])]
    wrong = copy.deepcopy(accepted)
    wrong["from"]["entry"] = digest(other)
    for local in (receiver, resumed):
        before = local.summary()
        for papers, reason in (([order, sent], "EVIDENCE_MISSING"), ([other, order], "BINDING_MISMATCH")):
            with pytest.raises(Refused) as refusal:
                local.enter(wrong, rules=rules, evidence=causes.Evidence(papers, unproven=[digest(order)]))
            assert refusal.value.code == reason
            assert local.summary() == before
        local.enter(accepted, rules=rules, evidence=causes.Evidence([sent, order], unproven=[digest(order)]))
    assert resumed.summary() == receiver.summary()


def test_only_the_order_can_rely_on_the_sending_books_certificate():
    group = GROUPS["transfers"]["records"]
    order, sent, accepted = (group[name] for name in ("t1", "o1", "i1"))
    receiver = book.Book(accepted["book"])
    for item in ("n0", "n1"):
        receiver.enter(group[item], rules=group["rules"], evidence=causes.Evidence([group["wn"]]))
    evidence = causes.Evidence([order, sent], unproven=[digest(sent)])
    with pytest.raises(Refused) as refusal:
        receiver.enter(accepted, rules=group["rules"], evidence=evidence)
    assert refusal.value.code == "EVIDENCE_MISSING"
    receiver.enter(accepted, rules=group["rules"], evidence=causes.Evidence([order, sent]))


def test_member_remembers_the_stored_stop_until_its_note_is_written(tmp_path):
    from wwaa.store import FileNote

    case = next(c for c in GROUPS["restarts"]["cases"] if c["id"] == "stop-stored-before-note")
    path = tmp_path / "independent" / "note"
    earlier, stopped = case["accepted"], case["stored"]
    assert notes.publish(FileNote(path), None, earlier)
    assert notes.may_sign(stopped, earlier, earlier) == ("stop",)
    assert notes.publish(FileNote(path), earlier, stopped)
    recovered = json.loads(FileNote(path).read())
    assert notes.may_sign(stopped, earlier, recovered) == ("stop",)
    assert notes.may_sign(stopped, recovered, earlier) == ()


def test_member_loses_an_answer_and_two_copies_want_different_notes(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from wwaa.store import FileNote

    path = tmp_path / "outside" / "note"
    common = next(c for c in GROUPS["restarts"]["cases"] if c["id"] == "lost-answer-sees-foreign-note")
    prior, a, b = common["accepted"], common["wanted"], common["place"]
    assert notes.publish(FileNote(path), None, prior)
    ready = Barrier(2)

    class Lost(FileNote):
        def replace(self, expected, text):
            if super().replace(expected, text):
                raise OSError("reply lost after write")
            return False

    def issue(target):
        ready.wait(timeout=30)
        return notes.publish(Lost(path), prior, target)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(issue, (a, b)))
    assert results.count(True) == 1
    winner = (a, b)[results.index(True)]
    assert json.loads(FileNote(path).read()) == winner
    assert notes.publish(FileNote(path), prior, winner)
    assert not notes.publish(FileNote(path), prior, (a, b)[results.index(False)])


def test_try_replies_in_every_order_including_repeats():
    from itertools import permutations

    for case in GROUPS["members"]["cases"]:
        if "replies" in case:
            for order in permutations(case["replies"]):
                assert writer(dict(case, replies=order)) == case["expect"]
                assert writer(dict(case, replies=order * 2)) == case["expect"]


def test_a_signature_can_be_old_but_it_must_have_checked():
    case = next(c for c in GROUPS["members"]["cases"] if c["id"] == "writer-tries-history-with-revoked-seen")
    assert writer(case)["start"] is not None
    assert writer(dict(case, not_checked=case["not_accepted"]))["start"] is None


def test_a_supplied_record_has_to_match_its_name():
    import copy

    case = next(c for c in GROUPS["members"]["cases"] if c["id"] == "writer-accepts-completed-second-copy")
    only = copy.deepcopy(case)
    supplied = only["replies"][1]["papers"]
    name, = supplied
    supplied[name]["operation_key"] = "another"
    assert writer(only)["start"] is None
    assert writer(dict(only, replies=only["replies"] + case["replies"])) == case["expect"]


def test_an_incomplete_copy_cannot_hide_a_complete_reply():
    def member(which):
        return next(c for c in GROUPS["members"]["cases"] if c["id"] == "writer-" + which)

    good = member("tries-history-with-revoked-seen")
    bad = member("rejects-wrong-entry-for-start")
    for replies in (good["replies"] + bad["replies"], bad["replies"] + good["replies"]):
        assert writer(dict(good, replies=replies)) == good["expect"]
