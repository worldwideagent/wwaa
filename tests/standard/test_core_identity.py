"""WWAP Core, section 5 and WIR-016: the rules about keys that the vectors do not cover alone."""
import pytest

from core_support import (NOW, UNIT, acceptance, after, at, attach, changed, delegation, key, key_objects, limit,
                          money, person, promise, quote, refused, request, revocation, successor, use_marks, who)
from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import digest
from wwaa.standard.errors import Contradiction
from wwaa.standard.identity import Evidence, Known, check_statement, follow, gather

UNKNOWN = "urn:example:future-suite/1"


@pytest.fixture(autouse=True)
def marks(monkeypatch):
    use_marks(monkeypatch)


def foreign(name="k" + "a" * 32):
    return {"suite": UNKNOWN, "key_id": name, "value": "AAAA"}


def ask(first, *names, **members):
    return attach(changed(request(caller=digest(first), **members)), *(key(name) for name in names))


# Names, keys and signatures

def test_key_set_digest_does_not_depend_on_the_order():
    keys = key_objects("a", "b", "c")
    assert identity.key_set_digest(keys, 2) == identity.key_set_digest(keys[::-1], 2)
    assert identity.key_set_digest(keys, 2) != identity.key_set_digest(keys, 1)


def test_attach_adds_signatures_and_changes_no_digest():
    record = request()
    signed = identity.attach(identity.attach(record, key("a")), key("b"))
    assert "signatures" not in record and digest(signed) == digest(record)
    identity.check_signatures(signed, key_objects("a", "b"), 2)
    with pytest.raises(ValueError):
        identity.attach(record)
    with pytest.raises(ValueError):
        identity.attach(record, *[key(str(number)) for number in range(17)])


def test_threshold_counts_different_keys():
    record = attach(request(), key("a"), key("a"))
    refused("SIGNATURE_INVALID", identity.check_signatures, record, key_objects("a", "b"), 2)
    identity.check_signatures(record, key_objects("a", "b"), 1)


def test_one_wrong_signature_spoils_the_record():
    good = attach(request(), key("a"), key("b"))
    wrong = {**good["signatures"][1], "value": good["signatures"][0]["value"]}
    refused("SIGNATURE_INVALID", identity.check_signatures, {**good, "signatures": [good["signatures"][0], wrong]},
            key_objects("a", "b"), 1)
    refused("SIGNATURE_INVALID", identity.check_signatures, good, key_objects("a"), 1)


def test_a_key_counts_only_with_its_own_suite():
    good = attach(request(), key("a"))
    other = {**good["signatures"][0], "suite": "slh-dsa-shake-128s"}
    refused("SIGNATURE_INVALID", identity.check_signatures, {**good, "signatures": [other]}, key_objects("a"), 1)


def test_a_retired_suite_no_longer_counts():
    record = attach(request(), key("a"))
    refused("UNSUPPORTED_SUITE", identity.check_signatures, record, key_objects("a"), 1, ["ml-dsa-65"])
    identity.check_signatures(record, key_objects("a"), 1, ["ml-dsa-65", "slh-dsa-shake-128f"])
    assert identity.skipped_suites(record, ["ml-dsa-65"]) == ["slh-dsa-shake-128f"]
    assert identity.skipped_suites({**record, "signatures": [*record["signatures"], foreign()]}) == [UNKNOWN]


def test_only_good_signatures_are_remembered(monkeypatch):
    asked = []
    monkeypatch.setattr(suites, "verify", lambda *arguments: asked.append(arguments) or len(asked) > 1)
    record, keys = attach(request(), key("a")), key_objects("a")
    refused("SIGNATURE_INVALID", identity.check_signatures, record, keys)
    identity.check_signatures(record, keys)
    identity.check_signatures(record, keys)
    assert len(asked) == 2
    refused("SIGNATURE_INVALID", identity.check_signatures, {**record, "service_id": "other"}, key_objects("b"))
    assert len(asked) == 2, "a key that is not one of the signer needs no check"


def test_the_memory_of_good_signatures_is_bounded(monkeypatch):
    memory = identity._GoodSignatures(2)
    monkeypatch.setattr(suites, "verify", lambda *arguments: True)
    for number in range(5):
        assert memory.check("suite", b"key", b"message", bytes([number]))
    assert len(memory._seen) == 2


# Key changes

def test_records_come_in_order():
    first = person("ann", "ann-1")
    second = successor(first, "ann-1", ["ann-0", "ann-1"])
    assert follow([first, second]).sequence == 1
    refused("MALFORMED", follow, [second, first], follow([first, second]))
    refused("MALFORMED", follow, [first, first])
    refused("BINDING_MISMATCH", follow, [])


def test_no_sequence_is_left_out():
    first = person("ann", "ann-1")
    refused("BINDING_MISMATCH", follow, [first, successor(first, "ann-1", ["ann-0", "ann-1"], sequence="2")])


def test_two_records_with_one_sequence_in_one_message_are_a_fork():
    first = person("ann", "ann-1")
    second, other = (successor(first, "ann-1", ["ann-0", "ann-1"], nonce=nonce) for nonce in ("one", "two"))
    error = refused("IDENTITY_FORKED", follow, [first, second, other])
    assert isinstance(error, Contradiction) and error.records == (second, other)


@pytest.mark.parametrize("code, members", [
    ("BINDING_MISMATCH", {"identity": who("bob")}), ("BINDING_MISMATCH", {"previous": who("another")}),
    ("BINDING_MISMATCH", {"issued_at": at(-1, days=-10)}), ("NOT_AUTHORIZED", {"keys": key_objects("eve")}),
    ("MALFORMED", {"extra": True})])
def test_every_link_of_a_history(code, members):
    first = person("ann", "ann-1")
    second = successor(first, "ann-1", ["ann-0", "ann-1"], issued_at=first["issued_at"])
    assert follow([first, second]).sequence == 1
    broken = attach({name: value for name, value in {**second, **members}.items() if name != "signatures"},
                    key("ann-0"), key("ann-1"), key("eve"))
    refused(code, follow, [first, broken])


def test_the_promise_names_the_keys_and_the_threshold():
    first = person("ann", "ann-1")
    ended = changed(first, key("ann-0"), next=None)
    refused("NOT_AUTHORIZED", follow, [ended, successor(ended, "ann-1", ["ann-0", "ann-1"])])
    twice = changed(first, key("ann-0"), next={**first["next"], "threshold": 2})
    refused("NOT_AUTHORIZED", follow, [twice, successor(twice, "ann-1", ["ann-0", "ann-1"])])


def test_the_first_record_of_somebody_else_is_no_fork():
    refused("BINDING_MISMATCH", follow, [person("bob")], follow([person("ann")]))


def test_a_repeated_first_record_needs_good_signatures():
    first = person("ann")
    held = follow([first])
    spoiled = {**first, "signatures": [{**first["signatures"][0], "value": "A" * 22784}]}
    refused("SIGNATURE_INVALID", follow, [spoiled], held)
    assert follow([first], held) == held


def test_rehash_has_to_match_the_earlier_records():
    first = person("ann", "ann-1")

    def second(digests):
        return successor(first, "ann-1", ["ann-0", "ann-1"],
                         extensions={"rehash/1": {"algorithm": "shake256-512", "digests": digests}})
    assert follow([first, second([digest(first)])]).sequence == 1
    refused("BINDING_MISMATCH", follow, [first, second([who("something else")])])
    future = {"rehash/1": {"algorithm": "urn:example:future-digest/1", "digests": ["urn:example:future-digest/1:00"]}}
    assert follow([first, successor(first, "ann-1", ["ann-0", "ann-1"], extensions=future)]).sequence == 1


def test_of_records_that_were_checked_before_only_the_last_is_checked_again():
    first = person("ann", "ann-1")
    second = successor(first, "ann-1", ["ann-0", "ann-1"])
    spoiled = {**first, "signatures": [{**first["signatures"][0], "value": "A" * 22784}]}
    assert identity.remembered([first, second]) == follow([first, second])
    assert identity.remembered([spoiled, second]).sequence == 1
    wrong = {**second, "signatures": [second["signatures"][0], {**second["signatures"][1], "value": "A" * 22784}]}
    refused("SIGNATURE_INVALID", identity.remembered, [first, wrong])
    refused("SIGNATURE_INVALID", follow, [spoiled, second])
    refused("BINDING_MISMATCH", identity.remembered, [second])
    refused("SIGNATURE_INVALID", identity.remembered, [first, {**second, "signatures": second["signatures"][:1]}])
    refused("NOT_AUTHORIZED", identity.remembered, [first, successor(first, "thief", ["ann-0", "thief"])])


def out_of_reach(name="ann"):
    """A genuine key change to a suite that this package lacks."""
    future = {"suite": UNKNOWN, "public_key": "AAAA", "key_id": identity.key_id(UNKNOWN, bytes(3))}
    first = person(name, "ann-1")
    first = changed(first, key(f"{name}-0"),
                    next={"keys_digest": identity.key_set_digest([future], 1), "threshold": 1})
    second = successor(first, "unused", [f"{name}-0"], keys=[future])
    return first, {**second, "signatures": [*second["signatures"], foreign(future["key_id"])]}


def test_a_change_to_a_missing_suite_ends_the_old_keys():
    first, second = out_of_reach()
    state = follow([first, second])
    assert state.sequence == 0 and state.ended_by == second
    refused("UNSUPPORTED_SUITE", state.require_usable)
    assert follow([first], state).ended_by == second, "an older history does not bring the keys back"
    assert identity.remembered([first, second]) == state
    third = successor(second, "ann-2", ["ann-0"])
    assert follow([third], state).ended_by == second
    refused("BINDING_MISMATCH", follow, [{**third, "identity": who("bob")}], state)
    refused("UNSUPPORTED_SUITE", check_statement, ask(first, "ann-0"), "wwap.request",
            gather(Evidence([first, second])), NOW)


def test_a_signature_that_can_be_checked_brings_an_identity_back():
    future = {"suite": UNKNOWN, "public_key": "AAAA", "key_id": identity.key_id(UNKNOWN, bytes(3))}
    both = sorted([future, *key_objects("ann-1")], key=lambda item: item["key_id"])
    first = changed(person("ann"), key("ann-0"),
                    next={"keys_digest": identity.key_set_digest(both, 1), "threshold": 1})
    second = successor(first, "unused", ["ann-0"], keys=both)
    ended = follow([first, {**second, "signatures": [*second["signatures"], foreign(future["key_id"])]}])
    assert ended.ended_by and ended.sequence == 0
    state = follow([attach(second, key("ann-1"))], ended)
    assert (state.sequence, state.ended_by) == (1, None)


def test_evidence_of_an_identity_out_of_reach_stops_nobody_else():
    first, second = out_of_reach()
    bob = person("bob")
    stray = delegation(first, "bot", "ask", signers=["eve"])
    known = gather(Evidence([first, second, bob], [stray]))
    assert known.delegations == () and check_statement(ask(bob, "bob-0"), "wwap.request", known, NOW) is None
    refused("SIGNATURE_INVALID", gather, Evidence([first, bob], [stray]))


def test_a_stranger_cannot_make_a_history_look_out_of_reach():
    first, second = out_of_reach()
    forged = {**second, "signatures": [second["signatures"][0], foreign("k" + "b" * 32)]}
    refused("SIGNATURE_INVALID", follow, [first, forged])
    genuine = person("ann", "ann-1")
    stolen = successor(genuine, "ann-1", ["ann-1"])
    refused("SIGNATURE_INVALID", follow, [genuine, {**stolen, "signatures": [*stolen["signatures"], foreign()]}])


def test_a_suite_in_the_name_of_a_known_key_does_not_help():
    first = person("ann", threshold=1)
    name = first["keys"][0]["key_id"]
    refused("SIGNATURE_INVALID", follow, [{**first, "signatures": [foreign(name)]}])


# Working keys

def with_agent(*purposes, first=None, limits=(), **members):
    first = first or person("ann")
    given = delegation(first, "bot", *(purposes or ("ask",)), limits=limits, **members)
    return first, given


def check(record, first, *delegations, revocations=(), when=NOW, held=Known()):
    known = gather(Evidence([first], delegations, revocations), held)
    return check_statement(record, record["type"], known, when)


def test_enough_identity_keys_need_no_delegation():
    first = person("ann", threshold=2, keys=["a", "b", "c"])
    assert check(ask(first, "a", "c"), first) is None
    refused("SIGNATURE_INVALID", check, ask(first, "a"), first)


def test_a_working_key_returns_its_authority():
    first, given = with_agent()
    found = check(ask(first, "bot"), first, given)
    assert (found.identity, found.key_id, found.records) == (digest(first), given["key"]["key_id"], (given,))


def test_a_working_key_needs_the_purpose():
    first, given = with_agent("serve")
    refused("NOT_AUTHORIZED", check, ask(first, "bot"), first, given)


def test_the_period_of_a_delegation():
    first, given = with_agent(not_before=at(400), expires_at=at(1000))
    record = ask(first, "bot")
    refused("NOT_CURRENT", check, record, first, given, when=after(99))
    assert check(record, first, given, when=after(100)) and check(record, first, given, when=after(999))
    refused("NOT_CURRENT", check, record, first, given, when=after(1000))


def test_a_second_delegation_of_one_key_can_carry_the_purpose():
    first, serve = with_agent("serve")
    asks = delegation(first, "bot", "ask", delegation_id="second")
    assert check(ask(first, "bot"), first, serve, asks).records == (asks,)


def test_a_revocation_counts_from_its_instant_and_for_its_delegation():
    first, given = with_agent()
    record = ask(first, "bot")
    ends = revocation(first, given, effective_at=at(10))
    assert check(record, first, given, revocations=[ends], when=after(9))
    refused("NOT_AUTHORIZED", check, record, first, given, revocations=[ends], when=after(10))
    other = revocation(first, {"delegation_id": "another"})
    assert check(record, first, given, revocations=[other])


def test_one_revoked_delegation_leaves_the_others():
    first, given = with_agent()
    other = delegation(first, "bot", "ask", delegation_id="second")
    record = ask(first, "bot")
    assert check(record, first, given, other, revocations=[revocation(first, given)]).records == (other,)


def test_two_identities_can_use_one_key_and_one_name():
    """Everybody chooses these names alone, so one identity must have no effect on another."""
    ann, bob = person("ann"), person("bob")
    mine, theirs = (delegation(first, "bot", "ask") for first in (ann, bob))
    known = gather(Evidence([ann, bob], [mine, theirs], [revocation(bob, theirs)]))
    assert check_statement(ask(ann, "bot"), "wwap.request", known, NOW).records == (mine,)
    refused("NOT_AUTHORIZED", check_statement, ask(bob, "bot"), "wwap.request", known, NOW)


@pytest.mark.parametrize("serves, asks", [("bot", "bee"), ("bee", "bot")])
def test_every_working_key_has_its_own_purposes(serves, asks):
    first = person("ann")
    given = delegation(first, asks, "ask")
    found = check(ask(first, "bot", "bee"), first, delegation(first, serves, "serve"), given)
    assert (found.key_id, found.records) == (given["key"]["key_id"], (given,))


def test_a_statement_in_a_suite_that_does_not_count():
    first = person("ann", threshold=2, keys=["a", "b"])
    known = gather(Evidence([first]))

    def told(record, **options):
        check_statement(record, "wwap.request", known, NOW, **options)
    both = ask(first, "a", "b")
    told(both)
    refused("UNSUPPORTED_SUITE", told, both, accepted=["ml-dsa-65"])
    # One skipped signature by an identity key would not have been enough.
    refused("SIGNATURE_INVALID", told, ask(first, "a"), accepted=["ml-dsa-65"])
    # A signature by a key that nobody knows could be that of a working key.
    refused("UNSUPPORTED_SUITE", told, {**both, "signatures": [foreign()]})


def test_every_record_of_a_message_has_the_right_form():
    first, given = with_agent()
    refused("MALFORMED", gather, Evidence([{"type": "wwap.identity", "version": 1}]))
    refused("MALFORMED", gather, Evidence([first], [changed(given, key("ann-0"), extra=True)]))
    known = gather(Evidence([first], [given]))
    refused("MALFORMED", check_statement, changed(ask(first), key("bot"), extra=True), "wwap.request", known, NOW)
    later = changed(ask(first), key("bot"), version=2)
    refused("UNSUPPORTED_RECORD", identity.check_signer, later, known.state(digest(first)), NOW, [given])


def test_a_revocation_that_is_held_is_always_used():
    first, given = with_agent()
    held = gather(Evidence([first], [given], [revocation(first, given)]))
    refused("NOT_AUTHORIZED", check, ask(first, "bot"), first, given, held=held)


def test_a_key_change_ends_every_delegation_that_it_does_not_keep():
    first = person("ann", "ann-1")
    given = delegation(first, "bot", "ask")
    kept = delegation(first, "bee", "ask")
    second = successor(first, "ann-1", ["ann-0", "ann-1"], extensions={"keep-delegations/1": [digest(kept)]},
                       critical_extensions=["keep-delegations/1"])
    known = gather(Evidence([first, second], [given, kept]))
    refused("NOT_AUTHORIZED", check_statement, ask(first, "bot"), "wwap.request", known, NOW)
    assert check_statement(ask(first, "bee"), "wwap.request", known, NOW).records == (kept,)


def test_a_revocation_does_not_reach_a_later_delegation():
    first = person("ann", "ann-1")
    second = successor(first, "ann-1", ["ann-0", "ann-1"])
    later = delegation(second, "bot", "ask", sequence="1", signers=["ann-1"], identity=digest(first))
    early = revocation(first, {"delegation_id": later["delegation_id"]})
    known = gather(Evidence([first, second], [later], [early]))
    assert check_statement(ask(first, "bot"), "wwap.request", known, NOW).records == (later,)


def test_evidence_names_an_identity_record_that_exists():
    first = person("ann")
    refused("BINDING_MISMATCH", gather, Evidence([first], [delegation(first, "bot", "ask", sequence="1")]))
    refused("BINDING_MISMATCH", gather, Evidence([], [delegation(first, "bot", "ask")]))


def test_delegations_that_are_passed_directly_are_verified():
    first, given = with_agent()
    state, record = follow([first]), ask(first, "bot")
    assert identity.check_signer(record, state, NOW, [given]).records == (given,)
    forged = delegation(first, "bot", "ask", signers=["bot"])
    refused("SIGNATURE_INVALID", identity.check_signer, record, state, NOW, [forged])
    refused("SIGNATURE_INVALID", identity.check_signer, record, state, NOW, [given],
            [revocation(first, given, signers=["bot"])])
    refused("BINDING_MISMATCH", identity.check_signer, record, follow([person("bob")]), NOW)


def test_a_skipped_signature_could_be_that_of_a_working_key():
    first = person("ann")
    record = {**request(caller=digest(first)), "signatures": [foreign()]}
    refused("UNSUPPORTED_SUITE", check, record, first)


def test_some_records_have_no_single_signer():
    first, given = with_agent()
    with pytest.raises(ValueError):
        identity.check_signer(given, follow([first]), NOW)
    trial = {"type": "wwap.trial", "version": 1, "signatures": []}
    with pytest.raises(ValueError):
        identity.check_signer(trial, follow([first]), NOW)
    refused("UNSUPPORTED_RECORD", identity.check_signer, {"type": "wwap.poem", "version": 1}, follow([first]), NOW)


def test_records_with_several_signers():
    ann, bob = person("ann"), person("bob")
    agent = delegation(ann, "bot", "spend")
    known = gather(Evidence([ann, bob], [agent]))
    names = [digest(ann), digest(bob)]
    record = attach(request(), key("bot"), key("bob-0"))
    found = identity.check_signers(record, names, "spend", known, NOW)
    assert found[names[0]].records == (agent,) and found[names[1]] is None
    refused("SIGNATURE_INVALID", identity.check_signers, attach(request(), key("bot")), names, "spend", known, NOW)
    refused("SIGNATURE_INVALID", identity.check_signers, attach(record, key("eve")), names, "spend", known, NOW)
    # A signature in an unknown suite spoils nothing, and it could be the one that is missing.
    more = {**record, "signatures": [*record["signatures"], foreign()]}
    assert identity.check_signers(more, names, "spend", known, NOW) == found
    alone = {**record, "signatures": more["signatures"][1:]}
    refused("UNSUPPORTED_SUITE", identity.check_signers, alone, names, "spend", known, NOW)
    refused("NOT_AUTHORIZED", identity.check_signers, record, names, "decide", known, NOW)
    refused("BINDING_MISMATCH", identity.check_signers, record, [*names, who("carol")], "spend", known, NOW)


# Limits

def test_limits_of_a_key():
    bank = who("bank")
    limits = [limit(100, 500), limit(30, 60, bank)]
    first, given = with_agent("spend", limits=limits)
    authority = identity.Delegation(digest(first), given["key"]["key_id"], (given,))
    assert authority.limit(*UNIT, None) == identity.Limit(100, 500, None)
    assert authority.limit(*UNIT, who("somebody")) == identity.Limit(100, 500, None)
    assert authority.limit(*UNIT, bank) == identity.Limit(30, 60, bank)
    assert authority.limit("fiat:EUR", 2, bank) is None and authority.limit(UNIT[0], 1, bank) is None
    authority.check_amount(money(30), bank)
    refused("NOT_AUTHORIZED", authority.check_amount, money(31), bank)
    refused("NOT_AUTHORIZED", authority.check_amount, money(1, ("fiat:EUR", 2)), bank)
    authority.check_amount(money(0, ("fiat:EUR", 2)), bank)
    authority.check_total(money(30), bank, 30)
    refused("NOT_AUTHORIZED", authority.check_total, money(30), bank, 31)
    refused("NOT_AUTHORIZED", authority.check_total, money(1, ("fiat:EUR", 2)), bank, 0)
    authority.check_total(money(0, ("fiat:EUR", 2)), bank, 10**9)


def test_a_named_record_keeper_does_not_cover_a_debt_without_one():
    first, given = with_agent("spend", limits=[limit(100, 500, who("bank"))])
    authority = identity.Delegation(digest(first), given["key"]["key_id"], (given,))
    refused("NOT_AUTHORIZED", authority.check_amount, money(1), None)


def test_the_lowest_limits_of_two_delegations_apply():
    first = person("ann")
    pair = (delegation(first, "bot", "spend", limits=[limit(100, 200)]),
            delegation(first, "bot", "spend", limits=[limit(50, 900)], delegation_id="second"))
    offer = quote()
    record = attach(acceptance(offer, caller=digest(first)), key("bot"))
    authority = check(record, first, *pair)
    assert set(map(digest, authority.records)) == set(map(digest, pair))
    assert authority.limit(*UNIT, None) == identity.Limit(50, 200, None)


# Evidence

def test_evidence_has_three_lists():
    first = person("ann")
    body = {"identity_records": [first], "delegations": [], "revocations": []}
    assert Evidence.from_body(body).body() == body
    refused("MALFORMED", Evidence.from_body, {"identity_records": []})
    refused("MALFORMED", Evidence.from_body, {**body, "delegations": ["text"]})


def test_the_number_of_records_is_bounded(monkeypatch):
    monkeypatch.setattr(identity, "MAX_EVIDENCE", 2)
    refused("TOO_LARGE", gather, Evidence([person("ann"), person("bob"), person("carol")]))
    assert len(gather(Evidence([person("ann"), person("bob")])).states) == 2


def test_records_of_one_identity_stand_together():
    ann = person("ann", "ann-1")
    second = successor(ann, "ann-1", ["ann-0", "ann-1"])
    assert gather(Evidence([ann, second, person("bob")])).state(digest(ann)).sequence == 1
    refused("MALFORMED", gather, Evidence([ann, person("bob"), second]))


def test_evidence_that_was_held_is_kept():
    first, given = with_agent()
    held = gather(Evidence([first], [given]))
    known = gather(Evidence([], [given]), held)
    assert known.delegations == (given,) and known.state(digest(first)).sequence == 0
    refused("BINDING_MISMATCH", known.state, who("nobody"))


def test_a_fork_stops_one_identity_and_no_other():
    ann, bob = person("ann", "ann-1"), person("bob")
    second, other = (successor(ann, "ann-1", ["ann-0", "ann-1"], nonce=nonce) for nonce in ("one", "two"))
    held = gather(Evidence([ann, second]))
    for known in (gather(Evidence([ann, other, bob], [delegation(ann, "bot", "ask", signers=["eve"])]), held),
                  gather(Evidence([ann, second, other, bob]))):
        error = refused("IDENTITY_FORKED", check_statement, ask(ann, "ann-1"), "wwap.request", known, NOW)
        assert error.records == (second, other)
        assert check_statement(ask(bob, "bob-0"), "wwap.request", known, NOW) is None
        assert known.delegations == () and known.state(digest(ann)).sequence == 1
        assert gather(Evidence([ann, second]), known).state(digest(ann)).fork == (second, other)
    refused("IDENTITY_FORKED", follow, [ann], gather(Evidence([ann, other]), held).state(digest(ann)))
    assert identity.remembered([ann, second], (second, other)).fork


def test_an_earlier_state_for_a_recorded_decision():
    first = person("ann", "ann-1")
    state = follow([first, successor(first, "ann-1", ["ann-0", "ann-1"])])
    assert state.at_sequence(0) == follow([first])
    with pytest.raises(ValueError):
        state.at_sequence(2)


def test_an_identity_record_from_the_future_is_not_current():
    first = attach(changed(person("ann", "ann-1"), issued_at=at(301)), key("ann-0"))
    record = ask(first, "ann-0")
    refused("NOT_CURRENT", check, record, first)
    assert check(record, first, when=after(1)) is None
    second = successor(first, "ann-1", ["ann-0", "ann-1"], issued_at=at(9000))
    known = gather(Evidence([first, second]))
    refused("NOT_CURRENT", check_statement, ask(first, "ann-1"), "wwap.request", known, after(1))
    assert check_statement(ask(first, "ann-1"), "wwap.request", known, after(8700)) is None


def test_what_was_held_stays_valid_after_its_suite_was_retired():
    first = person("ann", "ann-1", keys=["ann-0", "spare"])
    second = successor(first, "ann-1", ["ann-0", "ann-1"])
    given = delegation(first, "bot", "ask")
    held = gather(Evidence([first, second], [given]))
    # The same records, and the same ones with a signature by the other key.
    again = [changed(first, key("spare")), attach(second, key("spare"))]
    for sent in ([first, second], again):
        assert gather(Evidence(sent, [given]), held, ["ml-dsa-65"]) == held
    spoiled = {**again[0], "signatures": [{**again[0]["signatures"][0], "value": first["signatures"][0]["value"]}]}
    refused("SIGNATURE_INVALID", gather, Evidence([spoiled]), held, ["ml-dsa-65"])
    fresh = delegation(first, "bee", "ask")
    refused("UNSUPPORTED_SUITE", gather, Evidence([], [fresh]), held, ["ml-dsa-65"])
    refused("UNSUPPORTED_SUITE", gather, Evidence([first]), Known(), ["ml-dsa-65"])
    # Nobody can make a fork out of a suite that may be broken.
    other = successor(first, "ann-1", ["ann-0", "ann-1"], nonce="other")
    state = gather(Evidence([other]), held, ["ml-dsa-65"]).state(second["identity"])
    assert state.ended_by is None and state.current == second


# What a check of a stored record may say (WIR-023)

def test_after_a_loss_count_from_the_new_question_even_when_answers_cross():
    memory = identity.Memory(room=1)
    grant = {"delegation_id": "desk", "identity_sequence": "0", "expires_at": at(300)}
    memory.receive(NOW, sequence="0", delegations=[grant])
    memory.lose(after(10))
    memory.receive(after(11), asked_at=after(10))
    refused("BUSY", memory.use, "desk", after(11), recent_seconds=30, spend=True)
    memory.receive(after(13), asked_at=after(12))
    memory.receive(after(14), asked_at=after(9))
    assert memory.use("desk", after(42), recent_seconds=30, spend=True) == {"report": "current"}
    assert memory.use("desk", after(43), recent_seconds=30) == {"report": "as-of", "time": at(12)}


def test_an_old_check_is_never_shown_as_current():
    def fail():
        records.require(False, "NOT_AUTHORIZED", "")
    hour = after(3600) - NOW
    assert identity.verdict(lambda: None, NOW, after(3600), hour).result == "current"
    late = identity.verdict(lambda: None, NOW, after(3601), hour)
    assert (late.result, late.as_of) == ("as-of", NOW)
    assert identity.verdict(fail, NOW, NOW, hour).refusal.code == "NOT_AUTHORIZED"


def test_promise_of_the_support_module_matches_the_successor():
    first = person("ann", "ann-1")
    assert first["next"] == promise("ann-1")
