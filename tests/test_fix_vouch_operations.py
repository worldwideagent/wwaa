"""Operation IDs, rounding, horizons, clock steps and settlement terms of VOUCH."""

import json
import random

import pytest

from wwaa_core.book import LocalBook
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.liquidity_book import read_book
from wwaa_core.vouch import (
    AUDIT_POOL,
    MICRO,
    Q64,
    RIGHTS_POOL,
    SHARE_ASSET,
    SPEC_POOL,
    ShareClaim,
    Vouch,
    advance_index,
    live_value,
    shares_to_deliver,
    split_shares,
)

DAY = 86_400


class Time:
    def __init__(self, at=100):
        self.at = at

    def __call__(self):
        return self.at


@pytest.fixture
def clock():
    return Time()


@pytest.fixture
def book(tmp_path, clock):
    with LocalBook(tmp_path / "book.db", clock=clock) as host:
        host.path = tmp_path / "book.db"
        host.faucet("buyer", 1000 * MICRO, "start")
        yield host


def do(book, method, *args, **kwargs):
    with book.tx() as conn:
        return getattr(book.vouch, method)(conn, *args, **kwargs)


def read(book, **scope):
    return read_book(book.path, genesis_stamp=100, **scope)


def squat(book, op_id):
    """Write a transfer under an ID that an earlier SDK accepted."""
    receipt = do(book, "transfer", "buyer", "buyer", 1, "plain")
    old = json.dumps(dict(receipt, op_id=op_id))
    with book.tx() as conn:
        conn.execute("PRAGMA defer_foreign_keys=ON")
        conn.execute("UPDATE vouch_postings SET op_id=? WHERE op_id='plain'", (op_id,))
        conn.execute(
            "UPDATE vouch_ops SET op_id=?,result=? WHERE op_id='plain'", (op_id, old)
        )


# Operation IDs


@pytest.mark.parametrize(
    "op_id",
    [
        "close:order",
        "close#2:order",
        "lock:next",
        "clear:PREPARE:batch",
        "solver-bounty:root",
        "xfer:00",
        "clock:pause",
    ],
)
def test_transfer_cannot_take_an_id_that_the_book_needs(book, op_id):
    do(book, "open_hold", "order", "buyer", "seller", MICRO)
    before = book.conn.execute("SELECT count(*) FROM vouch_ops").fetchone()[0]
    with pytest.raises(ValueError, match="reserved operation ID"):
        do(book, "transfer", "buyer", "buyer", 1, op_id)
    assert before == book.conn.execute("SELECT count(*) FROM vouch_ops").fetchone()[0]
    assert do(book, "settle", "order")["status"] == "SETTLED"


@pytest.mark.parametrize("action", ["settle", "cancel"])
def test_hold_whose_close_id_was_taken_earlier_still_closes_once(book, action):
    do(book, "open_hold", "order", "buyer", "seller", 40 * MICRO)
    squat(book, "close:order")
    closed = do(book, action, "order")
    assert closed["op_id"] == "close#2:order"
    assert do(book, action, "order") == closed
    with pytest.raises(ValueError, match="different terms"):
        do(book, "cancel" if action == "settle" else "settle", "order")
    paid = book.vouch.balance("seller")["micro_knc"]
    assert paid == (40 * MICRO if action == "settle" else 0)
    assert book.vouch.balance("hold:order")["shares"] == 0
    assert read(book, operating=["buyer", "seller"])["stop_reasons"] == []


def test_saved_transfer_under_a_reserved_id_still_replays(book):
    squat(book, "close:order")
    receipt = do(book, "transfer", "buyer", "buyer", 1, "close:order")
    assert receipt["op_id"] == "close:order"


def test_two_principals_can_use_the_same_key(book):
    book.faucet("other", MICRO, "other")
    first = do(book, "transfer", "buyer", "shop", 5, "payment-1", principal="buyer")
    second = do(book, "transfer", "other", "shop", 5, "payment-1", principal="other")
    assert first["op_id"] != second["op_id"]
    assert (
        do(book, "transfer", "buyer", "shop", 5, "payment-1", principal="buyer")
        == first
    )
    with pytest.raises(ValueError, match="different terms"):
        do(book, "transfer", "buyer", "shop", 6, "payment-1", principal="buyer")
    # A peer's key can look like one of the book's own IDs without any effect.
    do(book, "open_hold", "order", "buyer", "seller", MICRO)
    do(book, "transfer", "other", "other", 1, "close:order", principal="other")
    assert do(book, "settle", "order")["op_id"] == "close:order"
    for key, principal in (("", "buyer"), ("key", "")):
        with pytest.raises(ValueError):
            do(book, "transfer", "buyer", "shop", 5, key, principal=principal)


def test_retry_after_a_host_starts_to_pass_principal_does_not_pay_twice(book):
    paid = do(book, "transfer", "buyer", "shop", 5, "payment-1")
    again = do(book, "transfer", "buyer", "shop", 5, "payment-1", principal="buyer")
    assert again == paid
    assert book.vouch.balance("shop")["shares"] == 5


def test_hold_cannot_take_the_name_of_a_clearing_batch(book):
    with pytest.raises(ValueError, match="invalid hold"):
        do(book, "open_hold", "clear:batch", "buyer", "seller", MICRO)
    claim = ShareClaim("slice", "buyer", "author", SHARE_ASSET, 5, 1, "terms")
    done = do(book, "clear", "batch", claim, "PREPARE", lambda *_: True)
    assert done["phase"] == "PREPARED"


# Settlement terms and receipts


def test_receipt_names_the_seller_and_a_redirected_payout(book):
    for name in ("own", "split", "tariff", "void"):
        do(book, "open_hold", name, "buyer", "host", MICRO, 100)
    own = do(book, "settle", "own")
    assert (own["seller"], own["redirected"]) == ("host", False)
    split = do(book, "settle", "split", allocations={"someone-else": 1})
    assert (split["seller"], split["redirected"]) == ("host", True)
    tariff = do(book, "settle", "tariff", tariff="compute", recipients=["worker"])
    assert (tariff["tariff"], tariff["redirected"]) == ("compute", False)
    void = do(book, "cancel", "void")
    assert (void["redirected"], void["coverage"]) == (False, None)


def test_pinned_split_refuses_any_other_payout(book):
    terms = {"kind": "split", "weights": {"author": 70, "host": 30}}
    opened = do(book, "open_hold", "stay", "buyer", "host", 100, settlement=terms)
    assert opened["settlement"] == terms
    assert (
        do(book, "open_hold", "stay", "buyer", "host", 100, settlement=terms) == opened
    )
    with pytest.raises(ValueError, match="different terms"):
        do(book, "open_hold", "stay", "buyer", "host", 100)
    for wrong in (
        {},
        {"allocations": {"host": 1}},
        {"allocations": {"author": 7, "host": 3}},
        {"tariff": "rights", "recipients": ["author"]},
    ):
        with pytest.raises(ValueError, match="pinned at opening"):
            do(book, "settle", "stay", **wrong)
    assert read(book, operating=["buyer"])["stop_reasons"] == []
    paid = do(book, "settle", "stay", allocations={"host": 30, "author": 70})
    assert paid["deltas"]["author"] == 70 and paid["deltas"]["host"] == 30
    assert read(book, operating=["buyer", "author", "host"])["stop_reasons"] == []
    with book.tx() as conn:
        conn.execute("UPDATE vouch_hold_terms SET settlement='{}'")
    with pytest.raises(ValueError, match="hold terms changed"):
        read(book)


def test_pinned_hold_can_be_returned_to_the_payer(book):
    terms = {"kind": "split", "weights": {"author": 1}}
    do(book, "open_hold", "stay", "buyer", "host", 100, settlement=terms)
    assert do(book, "cancel", "stay")["status"] == "VOID"


def test_deferred_recipients_need_an_explicit_decision(book):
    terms = {
        "kind": "tariff",
        "tariff": "compute",
        "recipients": "DEFERRED",
        "authority": "quorum-policy-1",
    }
    do(book, "open_hold", "job", "buyer", AUDIT_POOL, MICRO, settlement=terms)
    asked = []

    def decide(answer):
        return lambda hold, payees: asked.append((hold, payees)) or answer

    work = {"tariff": "compute", "recipients": ["worker"]}
    with pytest.raises(ValueError, match="Pass authorize"):
        do(book, "settle", "job", **work)
    with pytest.raises(ValueError, match="settlement authority"):
        do(book, "settle", "job", authorize=decide(1), **work)
    with pytest.raises(ValueError, match="pinned at opening"):
        do(book, "settle", "job", authorize=decide(True))
    paid = do(book, "settle", "job", authorize=decide(True), **work)
    assert asked == [("job", ["worker"])] * 2
    assert do(book, "settle", "job", **work) == paid


@pytest.mark.parametrize(
    "terms",
    [
        {},
        [],
        {"kind": "split", "weights": {}},
        {"kind": "split", "weights": {"a": 0}},
        {"kind": "split", "weights": {"hold:x": 1}},
        {"kind": "split", "weights": {"a": 1}, "note": "x"},
        {"kind": "tariff", "tariff": "compute", "recipients": ["a", "a"]},
        {"kind": "tariff", "tariff": "other", "recipients": ["a"]},
        {"kind": "tariff", "tariff": "rights", "recipients": "DEFERRED"},
        {
            "kind": "tariff",
            "tariff": "rights",
            "recipients": "DEFERRED",
            "authority": " ",
        },
    ],
)
def test_invalid_settlement_terms_are_refused_at_opening(book, terms):
    with pytest.raises(ValueError):
        do(book, "open_hold", "stay", "buyer", "host", 100, settlement=terms)
    assert book.vouch.balance("hold:stay")["shares"] == 0


def test_opening_without_terms_keeps_the_earlier_request_digest(book):
    do(book, "open_hold", "stay", "buyer", "host", 100, 200)
    (saved,) = book.conn.execute(
        "SELECT request_hash FROM vouch_ops WHERE op_id='lock:stay'"
    ).fetchone()
    assert saved == digest("vouch.request", ["hold", "stay", "buyer", "host", 100, 200])


# Coverage


def test_short_settlement_is_labelled_and_can_be_refused(book, clock):
    do(book, "open_hold", "compute:late", "buyer", "seller", 400 * MICRO, clock.at + 60)
    do(book, "open_hold", "compute:good", "buyer", "seller", 400 * MICRO, clock.at + 60)
    clock.at += 60
    good = do(book, "settle", "compute:good", require_full=True)
    assert good["coverage"] == "FULL" and good["seller_shortfall_micro_knc"] == 0
    clock.at += 365 * DAY
    before = book.vouch.balance("hold:compute:late")["shares"]
    with pytest.raises(ValueError, match="short of its principal"):
        do(book, "settle", "compute:late", require_full=True)
    assert book.vouch.balance("hold:compute:late")["shares"] == before
    late = do(book, "settle", "compute:late")
    assert late["status"] == "SETTLED" and late["coverage"] == "SHORT"
    assert late["seller_shortfall_micro_knc"] > 0
    snap = book.vouch.snapshot()
    assert snap["settled_compute_holds"] == 2 and snap["settled_compute_short"] == 1
    assert snap["verified_compute_receipts_count"] == 2


# Rounding


def test_shares_to_deliver_is_the_least_sufficient_amount():
    rng = random.Random(7)
    for _ in range(500):
        index = advance_index(Q64, rng.randrange(1, 50 * 365 * DAY))
        amount = rng.randrange(1, 10**12)
        shares = shares_to_deliver(amount, index)
        assert live_value(shares, index) == amount
        assert live_value(shares - 1, index) < amount


def test_payee_receives_the_stated_amount_after_decay(book, clock):
    clock.at += DAY
    for amount in (1, 7, MICRO):
        paid = do(book, "transfer", "buyer", f"payee-{amount}", amount, f"pay-{amount}")
        assert paid["delivered_micro_knc"] == paid["amount_micro_knc"] == amount
        assert book.vouch.balance(f"payee-{amount}")["micro_knc"] == amount
    do(book, "open_hold", "now", "buyer", "seller", MICRO)
    assert read(book, excluded=["buyer", *(f"payee-{n}" for n in (1, 7, MICRO))])[
        "stop_reasons"
    ] == []
    assert do(book, "settle", "now")["seller_shortfall_micro_knc"] == 0


def test_whole_displayed_balance_can_be_transferred(book, clock):
    clock.at += 12_345
    balance = book.vouch.balance("buyer")["micro_knc"]
    do(book, "transfer", "buyer", "other", balance, "all")
    assert book.vouch.balance("other")["micro_knc"] == balance
    with pytest.raises(ValueError, match="greater than zero"):
        do(book, "transfer", "other", "buyer", 0, "nothing")


# Horizons


def test_horizon_holds_across_any_schedule_of_writes(book, clock):
    rng = random.Random(11)
    for _ in range(300):
        index = advance_index(Q64, rng.randrange(0, 10**8))
        span = rng.randrange(1, 40 * DAY)
        floor = advance_index(index, span) - 2 * span
        cuts = sorted(rng.sample(range(1, span), min(span - 1, rng.randrange(0, 60))))
        for start, end in zip([0, *cuts], [*cuts, span], strict=True):
            index = advance_index(index, end - start)
        assert index >= floor


def test_hold_pays_in_full_at_its_horizon_after_other_writes(book, clock):
    book.faucet("whale", 6_000_000 * MICRO, "whale")
    span, steps = 30 * DAY, 6
    ticks = [clock.at + n * span // steps + 7 * n for n in range(1, steps)]
    end = clock.at + span
    # Find a principal that the plain projection funds one micro too low.
    projected, stepped, last = advance_index(Q64, span), Q64, clock.at
    for at in (*ticks, end):
        stepped, last = advance_index(stepped, at - last), at
    assert stepped < projected
    principal = next(
        p
        for p in range(4_989_998_930_000, 0, -1)
        if live_value(shares_to_deliver(p, projected), stepped) < p
    )
    lock = do(book, "open_hold", "big", "whale", "seller", principal, end)
    for n, clock.at in enumerate(ticks):
        do(book, "transfer", "buyer", "other", 1, f"tick-{n}")
        cut = read(book, operating=["buyer"], excluded=["whale", "other"])
        assert cut["stop_reasons"] == []
    clock.at = end
    paid = do(book, "settle", "big", require_full=True)
    assert paid["index_q64"] == str(stepped)
    assert stepped >= int(lock["floor_index_q64"])
    assert paid["seller_shortfall_micro_knc"] == 0


def test_hold_without_a_horizon_states_no_floor(book):
    lock = do(book, "open_hold", "open", "buyer", "seller", MICRO)
    assert lock["floor_index_q64"] is None and lock["buyer_buffer"] == 0


def test_horizon_that_cannot_be_funded_is_refused(book):
    with pytest.raises(ValueError):
        do(book, "open_hold", "never", "buyer", "seller", 1, 2**40)


# Clock steps


def test_a_bad_clock_reading_changes_nothing_when_bounded(tmp_path, clock):
    with LocalBook(tmp_path / "bounded.db", clock=clock, max_step_seconds=DAY) as book:
        book.faucet("buyer", 1000 * MICRO, "start")
        do(book, "open_hold", "order", "buyer", "seller", 500 * MICRO, clock.at + DAY)
        rows = "\n".join(book.conn.iterdump())
        clock.at += 10 * 365 * DAY
        with pytest.raises(ValueError, match="clock step refused"):
            do(book, "transfer", "buyer", "seller", 1, "tick")
        assert "\n".join(book.conn.iterdump()) == rows
        clock.at = 160
        assert do(book, "settle", "order")["coverage"] == "FULL"


def test_a_dormant_book_catches_up_on_purpose(tmp_path, clock):
    path = tmp_path / "dormant.db"
    with LocalBook(path, clock=clock, max_step_seconds=DAY) as book:
        book.faucet("buyer", MICRO, "start")
        clock.at += 30 * DAY
        target = clock.at - 5
        for to_stamp, allow in (
            (100, True),
            (clock.at + 1, True),
            (target, False),
            (target, 1),
        ):
            with pytest.raises(ValueError):
                do(
                    book,
                    "advance_clock",
                    to_stamp,
                    "pause",
                    lambda *_, a=allow: a,
                )
        seen = []
        moved = do(
            book,
            "advance_clock",
            target,
            "pause",
            lambda *stamps: seen.append(stamps) or True,
        )
        assert seen == [(100, target)]
        assert moved["op_id"] == "clock:pause" and moved["previous_stamp"] == 100
        assert set(moved["deltas"].values()) == {0}
        assert do(book, "advance_clock", target, "pause", None) == moved
        do(book, "transfer", "buyer", "shop", 5, "later")
        cut = read_book(path, genesis_stamp=100, operating=["buyer", "shop"])
        assert cut["stop_reasons"] == [] and cut["sequence"] == 3


def test_clock_limit_is_optional_and_checked(book, clock):
    clock.at += 10 * 365 * DAY
    do(book, "transfer", "buyer", "seller", 1, "tick")
    for limit in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            Vouch(book, max_step_seconds=limit)


# Pools and rights


def test_pool_money_moves_only_with_a_recorded_reference(book):
    do(book, "open_hold", "use", "buyer", "host", MICRO)
    paid = do(
        book,
        "settle",
        "use",
        tariff="rights",
        recipients=["author"],
        use_event="visit-1",
        source_digest="ab" * 32,
    )
    assert paid["use_event"] == "visit-1" and paid["source_digest"] == "ab" * 32
    claim = ShareClaim("slice", RIGHTS_POOL, "author", SHARE_ASSET, 5, 1, "terms")
    calls = [
        ("transfer", (RIGHTS_POOL, "author", 7, "out")),
        ("open_hold", ("pool", AUDIT_POOL, "author", 7)),
        ("clear", ("batch", claim, "PREPARE", lambda *_: True)),
    ]
    for method, args in calls:
        with pytest.raises(ValueError, match="pool_authority"):
            do(book, method, *args)
        done = do(book, method, *args, pool_authority="decision-9")
        assert done["pool_authority"] == "decision-9"
        assert do(book, method, *args) == done
    # The reservation is already authorized, so its close needs no reference.
    assert do(book, "clear", "batch", claim, "ABORT", lambda *_: True)


def test_use_evidence_is_part_of_the_operation_and_needs_the_rights_tariff(book):
    do(book, "open_hold", "use", "buyer", "host", MICRO)
    with pytest.raises(ValueError, match="rights tariff"):
        do(book, "settle", "use", use_event="visit-1")
    terms = {"tariff": "rights", "recipients": ["author"]}
    do(book, "settle", "use", use_event="visit-1", **terms)
    with pytest.raises(ValueError, match="different terms"):
        do(book, "settle", "use", use_event="visit-2", **terms)


def test_receipt_names_the_rounding_rule_that_was_used(book):
    for name in ("a", "b", "c"):
        do(book, "open_hold", name, "buyer", "host", 101)
    policy = "allocation_policy"
    plain = do(book, "settle", "a", allocations={"x": 1, "y": 1})
    assert plain[policy] == "largest-remainder/1"
    assert plain["deltas"]["x"] == 51 and plain["deltas"]["y"] == 50
    audit = do(book, "settle", "b", allocations={"x": 1, AUDIT_POOL: 1})
    assert audit[policy] == "floor-audit-residue/1"
    assert audit["deltas"]["x"] == 50 and audit["deltas"][AUDIT_POOL] == 51
    tariff = do(book, "settle", "c", tariff="compute", recipients=["w"])
    assert tariff[policy] == "floor-audit-residue/1"
    assert split_shares(10, {"x": 2, "y": 1}) == {"x": 7, "y": 3}


def test_unfunded_payer_gets_an_explanation_and_the_same_error_text(book):
    with pytest.raises(ValueError) as caught:
        do(book, "open_hold", "order", "newcomer", "seller", MICRO)
    assert str(caught.value) == "insufficient shares"
    assert "faucet" in caught.value.__notes__[0]
    assert SPEC_POOL not in caught.value.__notes__[0]
    assert canonical_bytes(book.genesis) == b'{"t0":100}'
