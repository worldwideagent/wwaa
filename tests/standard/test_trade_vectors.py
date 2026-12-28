"""WWAP Trade: every published vector. The rules without one are in test_trade_rules.py."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from core_support import delegation, key, key_objects, person, revocation, use_marks
from core_support import attach as mark
from trade_support import GROUPS, cases, example, new_hold, outcome, stored, view, who
from wwaa.standard import encoding, identity, order_terms, records, trade
from wwaa.standard.encoding import digest, format_time, parse_time
from wwaa.standard.hold_history import HoldHistory
from wwaa.standard.accounts import Accounts, Purchase

# Members that name a person. The vectors use words where records have digests.
PEOPLE = {"arbiter", "audience", "caller", "creditor", "debtor", "decider", "evaluator", "event_by", "from", "holder",
          "identity", "issuer", "owner", "payee", "record_keeper", "second_observer", "subject", "to", "underwriter",
          "worker"}


def named(value, member=None):
    """The same value with a digest in place of every word that names a person."""
    if isinstance(value, dict):
        return {name: named(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [named(item, {"record_keepers": "record_keeper"}.get(member)) for item in value]
    return who(value) if member in PEOPLE and isinstance(value, str) and ":" not in value else value


def accepted(run):
    def checked():
        run()
        return {"accepted": True}
    return outcome(checked)


def key_of(members):
    """The authority of a working key, or None for identity keys."""
    if members is None:
        return None
    record = {**members, "limits": named(members["limits"])}
    return identity.Delegation(who("signer"), members.get("delegation_id", "key"), (record,))


def test_every_group_has_a_test():
    source = Path(__file__).read_text(encoding="utf-8")
    assert len(GROUPS) == 33 and all(f'cases("{group}")' in source for group in GROUPS)
    assert sum(len(group["cases"]) for group in GROUPS.values()) == 893
    for group in GROUPS.values():
        assert len({case["id"] for case in group["cases"]}) == len(group["cases"])
    assert all(document["document"] == "WWAP-TRADE" and document["cases"] for document in GROUPS.values())


# Numbers and published work

@pytest.mark.parametrize("case", cases("shares"))
def test_shares(case):
    shares = trade.split(int(case["amount"]), [int(weight) for weight in case["weights"]])
    assert [str(share) for share in shares] == case["expect"]


@pytest.mark.parametrize("case", cases("source-shares"))
def test_source_shares(case):
    total, shares = 0, []
    for sale in case["sales"]:
        # All the quotes in a group saw the same running total.
        amounts = [int(n) for n in sale] if isinstance(sale, list) else [int(sale)]
        paid = sum(shares)
        shares.extend(trade.share_due(total + n, paid, case["share_ppm"]) for n in amounts)
        total += sum(amounts)
    assert [str(share) for share in shares] == case["expect"]


@pytest.mark.parametrize("case", cases("source-charges"))
def test_source_charges(case):
    own = [payee for payee in case["payees"] if payee["source"] is None]
    names = dict.fromkeys(payee["source"] for payee in case["payees"] if payee["source"] is not None)
    shares = [trade.SourceShare(who("source"), name, frozenset({name}), tuple(
        {member: payee[member] for member in ("identity", "role", "amount")}
        for payee in case["payees"] if payee["source"] == name)) for name in names]
    answer = {"sources": [{"digest": name} for name in case["sources"]]}
    assert {"charge/1": trade.charge_amounts(own, shares, answer)} == case["expect"]


@pytest.mark.parametrize("case", cases("reviews"))
def test_reviews(case):
    works = {name: trade.Work(work["issuer"], tuple(work["sources"])) for name, work in case["modules"].items()}
    notices = {notice["digest"]: notice for notice in case["notices"]}
    if "use" in case:
        needs = trade.review_on_use(case["use"], works, notices, case["marked"])
        assert {"needs_review": needs} == case["expect"]
    else:
        assert sorted(trade.needs_review(works, notices)) == sorted(case["expect"])


@pytest.mark.parametrize("case", cases("notice-replies"))
def test_notice_replies(case):
    work = trade.Work(case["work"]["issuer"], tuple(case["work"]["sources"]))
    notices = {notice["digest"]: notice for notice in case["notices"]}
    assert sorted(trade.notices_about(case["work"]["digest"], work, notices)) == sorted(case["expect"])


# Orders and holds

def consents_of(case):
    return {who(name): trade.Consent(tuple(consent["slice_ids"]), tuple(consent["events"]),
                                     named(consent.get("statement")))
            for name, consent in case["consents"].items()}


@pytest.mark.parametrize("case", cases("orders"))
def test_orders(case):
    def run():
        order = named(case["order"])
        trade.check_order(order)
        terms = [example("wwap.work-terms", **named(entry)) for entry in case.get("terms", ())]
        models = {key: named(model) for key, model in case.get("models", {}).items()}
        notices = {n["digest"]: {**n, "issuer": who(n["issuer"])} for n in case.get("notices", [])}
        trade.check_consents(order, consents_of(case), parse_time(case["at"]), terms=terms,
                             models=models, notices=notices)
        trade.check_quote_payees(order, named(case["payees"]))
        return {"accepted": True, "latest": format_time(trade.latest_hold(order))}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("arbiters"))
def test_arbiters(case):
    assert outcome(lambda: order_terms.arbiter_facts(case["order"], case["accepted"])) == case["expect"]


@pytest.mark.parametrize("case", cases("later-deadlines"))
def test_later_deadlines(case):
    end = trade.latest_after(case["order"], case["slice_id"], case["deadline"])
    assert {"latest": format_time(end)} == case["expect"]


@pytest.mark.parametrize("case", cases("assisted-orders"))
def test_assisted_orders(case):
    assert accepted(lambda: trade.check_assisted_order(case["order"])) == case["expect"]


@pytest.mark.parametrize("case", cases("hold-histories"))
def test_hold_histories(case):
    def read():
        history = HoldHistory(issuer=case["issuer"], subject=case["subject"], payees=case["payees"])
        for item in case["holds"]:
            history.add_verified(item["digest"], item)
        claim = history.claim(case["who"])
        return {"consistent": claim.consistent, "owed": str(claim.owed), "held": str(claim.held),
                "released": str(claim.released), "returned": str(claim.returned)}
    assert outcome(read) == case["expect"]


def run_step(hold, step):
    members = {name: value for name, value in step.items() if name not in ("do", "at", "expect")}
    if "delegation" in members:
        members["delegation"] = key_of(members["delegation"])
    if "delegations" in members:
        members["delegations"] = {name: key_of(value) for name, value in members["delegations"].items()}
    if step["do"] == "ask":
        members = {"person": members["issuer"]}
    if step["do"] in ("dispute", "answer") and "digest" in members:
        members["record"] = members.pop("digest")
    if "noted" in members:
        members["noted"] = parse_time(members["noted"])
    if step["do"] == "settle":
        delegation = members.pop("delegation", None)
        offer = dict(type="wwap.settlement", version=1, order_digest=hold.subject,
                     settlement_id="offer", **members)
        return hold.settlement(parse_time(step["at"]), offer, delegation)
    if step["do"] == "pause":
        return hold.pause(parse_time(step["begins"]), parse_time(step["at"]))
    return getattr(hold, step["do"])(parse_time(step["at"]), **members)


@pytest.mark.parametrize("kept", [False, True], ids=["in-memory", "stored-after-each-step"])
@pytest.mark.parametrize("case", cases("holds"))
def test_holds(case, kept):
    hold = new_hold(case["order"])
    for step in case["steps"]:
        before = json.dumps(hold.to_dict())
        try:
            new = run_step(hold, step)
        except trade.Refused as refusal:
            assert {"error": refusal.code} == step["expect"], step
            assert json.dumps(hold.to_dict()) == before
            continue
        assert view(new) == step["expect"], step
        assert json.dumps(hold.to_dict()) == before, "a step changed the hold that it started from"
        assert new.revision == hold.revision + (view(new) != view(hold)), "a revision is what the parties can see"
        hold = stored(new) if kept else new


@pytest.fixture
def marks(monkeypatch):
    use_marks(monkeypatch)


@pytest.mark.parametrize("case", cases("buyer-keys"))
def test_buyer_keys(case, marks):
    buyer = person("buyer")
    given = delegation(buyer, "buyer-agent", "accept", "spend", **case["delegation"])
    ended = [revocation(buyer, given, effective_at=case["revoked_at"])] if case["revoked_at"] else []
    known = identity.gather(identity.Evidence([buyer], [given], ended))
    acceptance = records.build(
        "wwap.acceptance", operation_key="operation-1", caller=digest(buyer), audience=who("maker"),
        quote_digest=who("quote"), max_total={"asset_id": "fiat:EUR", "exponent": 2, "amount": "138000"},
        issued_at="2027-01-04T23:58:00Z", expires_at="2027-01-05T00:03:00Z")
    first = example("wwap.hold", acceptance_digest=digest(acceptance), revision="1", recorded_at=case["first_hold"])
    signed = mark(acceptance, key("buyer-agent"))
    assert accepted(lambda: trade.check_accepted(signed, first, known)) == case["expect"]


@pytest.mark.parametrize("case", cases("order-receipts"))
def test_order_receipts(case):
    held, released = (sum(int(entry[name]) for entry in case["slices"]) for name in ("held", "released"))
    payees = [("carrier", "carriage", "2000"), ("maker", "making", "20000")]
    order = named({"issuer": "maker", "caller": "buyer", "record_keeper": "keeper", "arbiter": None,
                   "decide_within_seconds": 604800, "if_undecided": "caller", "object_within_seconds": 0, "slices": [
                       {"slice_id": name, "payee": payee, "role": payee, "amount": amount, "event": "delivered",
                        "event_by": "buyer", "deadline": "2027-02-10T00:00:00Z", "if_silent": "return",
                        "depends_on": []} for payee, name, amount in payees],
                   "price": {"asset_id": "fiat:EUR", "exponent": 2, "amount": "22000"},
                   "confirm_by": "2027-01-04T00:00:00Z", "issued_at": "2027-01-01T00:00:00Z",
                   "expires_at": "2027-01-04T00:00:00Z"})
    order = example("wwap.order", **order)
    quote = {"terms": {"payees": [{"identity": who(payee), "role": payee, "amount": amount}
                                  for payee, _, amount in payees]},
             "extensions": {"order/1": {"order_digest": digest(order)}}}
    acceptance = {"type": "wwap.acceptance", "version": 1, "operation_key": "operation-1"}
    at = parse_time("2027-01-02T00:00:00Z")
    hold = trade.Hold(order, hold_id="hold-1", subject=digest(order), acceptance_digest=digest(acceptance), at=at)
    hold = hold.confirm(at)
    receipt = hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=None)
    refunds = [int(amount) for amount in case["refunds"]]
    # The refunds are for the chair, so its part is paid first and the carriage after them.
    for entry in sorted(case["slices"], key=lambda entry: entry["slice_id"], reverse=True):
        if entry["state"] == "final":
            payee = who("maker" if entry["slice_id"] == "making" else "carrier")
            hold = hold.settle(at, signers=[who("buyer"), payee], slice_id=entry["slice_id"],
                               to_payee=entry["released"], to_caller=entry["returned"], deadline=None)
            receipt = hold.receipt(quote, acceptance, receipt_id="receipt-1", previous=receipt)
        while refunds:
            receipt = trade.refunded(receipt, refunds.pop(0), at)
    assert (hold.held, hold.released) == (held, released)
    assert {name: receipt[name]["amount"] for name in case["expect"]} == case["expect"]
    changes = sum(entry["state"] == "final" for entry in case["slices"]) + len(case["refunds"])
    assert receipt["revision"] == str(1 + changes), "receipts are numbered without a gap"


# The accounts of a record keeper

@pytest.mark.parametrize("case", cases("key-totals"))
def test_key_totals(case):
    def run():
        def commitment(item):
            return trade.Spending(**named(item))
        amount = trade.key_total(key_of(case["delegation"]), commitment(case["new"]), map(commitment, case["done"]))
        return {"total": str(amount)}
    assert outcome(run) == case["expect"]


class Books:
    """Translate short vector names to the verified records that the keeper uses."""

    def __init__(self, case):
        self.book = Accounts(case["record_keeper"], **case["asset"], free={k: int(v) for k, v in case["free"].items()})
        self.asset = case["asset"]
        self.receipts = json.loads(json.dumps(case["receipts"]))
        self.debts, self.decisions = case["obligations"], case["decisions"]
        self.booked, self.revoked, self.labels = [], set(), {}

    def key(self, members):
        if members is None:
            return None
        if members["delegation_id"] in self.revoked:
            return identity.Delegation(who("signer"), members["delegation_id"], ())
        return key_of(members)

    def revoke(self, at, delegation_id):
        self.revoked.add(delegation_id)
        return "revoked"

    def payable(self, name, at=None):
        prior = sum(amount for target, amount, when in self.booked if target == name and (at is None or when <= at))
        if name in self.receipts:
            item = self.receipts[name]
            return trade.Payable(item["provider"], item["caller"], **self.asset,
                                 open=int(item["charged"]) - int(item["returned"]))
        if name in self.debts:
            item = self.debts[name]
            left = int(item["open"]) - prior - self.book.paid_on_debt(name, at)
            return trade.Payable(item["debtor"], item["creditor"], **self.asset, open=max(0, left))
        if name in self.decisions:
            item = self.decisions[name]["owed"][0]
            return trade.Payable(item["from"], item["to"], **self.asset, open=int(item["amount"]) - prior)
        if name and name.startswith("receipt of "):
            row = self.book.purchases[name.removeprefix("receipt of ")]
            if row["status"] == "charged":
                return trade.Payable(row["provider"], row["caller"], **self.asset,
                                     open=row["amount"] - row["returned"])

    def remember(self, record, kind):
        body = {**record, "type": "wwap." + kind, "version": 1}
        label = body.pop("digest")
        self.labels[label] = digest(body)
        return body

    def pay(self, at, payment, delegation=None):
        record = self.remember({"issued_at": "2027-01-01T00:00:00Z", **payment}, "payment")
        target = payment["for"]
        refund = target.removeprefix("receipt of ") if target and target.startswith("receipt of ") else None
        first = digest(record) not in self.book.payments
        result = self.book.pay(at, record, pays=self.payable(target), delegation=self.key(delegation), refund_of=refund)
        if first and result == "booked" and target is not None:
            amount = int(payment["amount"]["amount"])
            if target in self.receipts:
                item = self.receipts[target]
                item.update(returned=str(int(item["returned"]) + amount), revision=str(int(item["revision"]) + 1))
            else:
                self.booked.append((target, amount, at))
        return result

    def sent(self, at, paper):
        return self.book.sent(at, {**paper, "for": self.labels.get(paper["for"], paper["for"])})

    def not_sent(self, at, payment):
        return self.book.not_sent(at, self.labels.get(payment, payment))

    def tick(self, at):
        return "refused" if self.book.expire(at) else None

    def taken_back(self, at, account, amount):
        self.book.taken_back(account, amount)

    def allow(self, at, allowance, signed_by):
        record = self.remember({"issued_at": "2027-01-01T00:00:00Z", "overflow": "share", **allowance}, "allowance")
        return self.book.allow(at, record, {name: self.key(key) for name, key in signed_by.items()})

    def pause(self, at, begins):
        self.book.pause(parse_time(begins), at)
        return "signed"

    def list_open(self, at, owner):
        self.book.settle(at)
        self.book.expire(at)
        other = self.book.open_amounts(owner)
        return {"other": {key: str(other[name]) for key, name in self.labels.items() if name in other},
                "balances": str(self.book.free[owner])}

    @staticmethod
    def purchase(terms):
        return Purchase(terms["digest"], **{k: v for k, v in terms.items() if k not in ("type", "digest")})

    def reserve(self, at, acceptance, delegation=None):
        return self.book.reserve(at, self.purchase(acceptance), self.key(delegation))

    def charge(self, at, acceptance, answer=None):
        return self.book.charge(acceptance["digest"], (answer or {}).get("charge/1"))

    def close(self, at, acceptance):
        return self.book.close(acceptance["digest"])

    def present(self, at, payment, named=None, delegation=None, answer=None):
        allowance = self.labels.get(payment["allowance_digest"], payment["allowance_digest"])
        record = self.remember({"sequence": "1", **payment, "allowance_digest": allowance}, "offline-payment")
        purchase, debt = None, None
        if named and named["type"] == "wwap.acceptance":
            purchase = self.purchase(named)
        if named and named["type"] == "wwap.obligation" and named["digest"] == payment["pays"]:
            debt = self.payable(payment["pays"], parse_time(payment["issued_at"]))
        return self.book.present(at, record, purchase=purchase, debt=debt, delegation=self.key(delegation),
                                 amounts=(answer or {}).get("charge/1"))

    def show(self, result):
        def entries(rows, status):
            return {name: str(row["amount"]) for name, row in rows.items() if row["status"] == status}

        names = {name: word for word, name in self.labels.items()}
        receipts = {n: {"returned": r["returned"], "revision": r["revision"]} for n, r in self.receipts.items()}
        receipts.update({"receipt of " + n: {"returned": str(row["returned"]), "revision": str(row["revision"])}
                         for n, row in self.book.purchases.items() if row["revision"]})
        opened = {name: [[p.debtor, p.creditor, str(p.open)]]
                  for name in {*receipts, *self.debts, *self.decisions} if (p := self.payable(name)) is not None}
        outgoing = {names[k]: str(v["amount"]) for k, v in self.book.payments.items() if v["result"] is None}
        shown = {"result": result, "free": {k: str(v) for k, v in self.book.free.items()},
                 "receipts": receipts, "open": opened,
                 "allowances": {names[k]: str(v["left"]) for k, v in self.book.allowances.items() if not v["settled"]},
                 "purchases": entries(self.book.purchases, "set-aside"),
                 "charged": entries(self.book.purchases, "charged"),
                 "presented": sorted(names[k] for k, v in self.book.presentations.items() if v["paid"] is None)}
        if outgoing:
            shown["outgoing"] = outgoing
        if self.book.owes:
            shown["owes"] = {k: str(v) for k, v in self.book.owes.items()}
        return shown


@pytest.mark.parametrize("kept", [False, True], ids=["in-memory", "stored-after-each-step"])
@pytest.mark.parametrize("case", cases("accounts"))
def test_accounts(case, kept):
    books = Books(case)
    for step in case["steps"]:
        members = {name: value for name, value in step.items() if name not in ("do", "at", "expect")}
        before = books.book.to_dict()

        def run():
            return books.show(getattr(books, step["do"])(parse_time(step["at"]), **members))
        actual = outcome(run)
        assert actual == step["expect"], step
        if "error" in actual:
            assert books.book.to_dict() == before
        if kept:
            books.book = Accounts.from_dict(json.loads(json.dumps(books.book.to_dict())))


# Debts and set-off

@pytest.mark.parametrize("case", cases("debts"))
def test_debts(case):
    def run():
        obligation = {**case["obligation"], "amount": {"amount": case["obligation"]["amount"]}}
        changes = {change["digest"]: change for change in case["changes"]}
        reductions = []
        for entry in (*case["reductions"], *case["payments"]):
            at = parse_time(entry["recorded_at"])
            if "offline_payment" in entry:
                item = trade.offline_reduction(obligation, entry["offline_payment"], entry["owner"], entry["payee"],
                                               int(entry["amount"]), int(entry["paid"]) if entry.get("paid") else None, at)
                if item:
                    reductions.append(item)
            else:
                reductions.append(trade.Reduction(entry.get("decision") or entry["payment"], int(entry["amount"]), at))
        return str(trade.open_part(obligation, changes, reductions, case["obligation"]["can_expire"]))
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("passed-debts"))
def test_passed_debts(case):
    def debt(members, source):
        return example("wwap.obligation", **{**named({name: members[name] for name in ("debtor", "creditor")}),
                                             "source": source, "amount": {"asset_id": "fiat:EUR", "exponent": 2,
                                                                          "amount": members.get("amount", "100")}})

    def run():
        old = debt(case["old"], who("the work"))
        source = digest(old) if case["new"]["source"] == case["old"]["digest"] else case["new"]["source"]
        owed = trade.passed_on(old, debt(case["new"], source), int(case["old"]["open"]), int(case["released"]))
        return {name: str(owed[who(name)]) for name in ("ana", "ben", "cem") if who(name) in owed}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("clearing"))
def test_clearing(case, monkeypatch):
    if "algorithms" in case:
        monkeypatch.setattr(encoding, "_DIGEST_ALGORITHMS", frozenset(case["algorithms"]))
    assert accepted(lambda: trade.check_clearing(case, case.get("obligations", ()))) == case["expect"]


@pytest.mark.parametrize("case", cases("reservations"))
def test_reservations(case):
    state = trade.Reservation("me", ("me", "ana", "ben"))
    for step in case["steps"]:
        if step["do"] == "decided":
            state = state.decided(step["result"])
        elif step["do"] == "release":
            state = state.release(step["number"], step.get("willing", True))
        elif step["do"] == "restored":
            state = trade.Reservation("me", state.parties, state.state, answers=step["answers"]).restored()
        elif step["do"] == "reminded":
            state = state.reminded("ana", {}).reminded("ben", step["answers"])
        else:
            for party in ("ana", "ben") if step["answer"] == "agree" else ("ben",):
                state = state.answered(step["number"], party, step["answer"])
        state = stored(state)
        assert {"state": state.state, "answers": state.answers} == step["expect"], step


# Payments while offline

@pytest.mark.parametrize("case", cases("allowances"))
def test_allowances(case):
    pauses = [tuple(map(parse_time, pause)) for pause in case["pauses"]]
    present_by = trade.after_pauses(parse_time(case["present_by"]), pauses)
    payments = [trade.Presented(entry["digest"], int(entry["sequence"]), int(entry["amount"]),
                                parse_time(entry["presented_at"]), int(entry["charged"]) if "charged" in entry else None)
                for entry in case["payments"]]
    done = trade.settle_allowance(int(case["ceiling"]), case["overflow"], present_by, payments)
    assert {"present_by": format_time(present_by), "total": str(done.total), "returned": str(done.returned),
            "paid": {name: str(amount) for name, amount in done.paid.items()}} == case["expect"]


@pytest.mark.parametrize("case", cases("offline-payments"))
def test_offline_payments(case, marks):
    allowance = {**named(case["allowance"]), "holder": key_objects(case["allowance"]["holder"])[0], "overflow": "share",
                 "allowance_id": "allowance-1", "issued_at": "2027-01-01T00:00:00Z"}
    del allowance["digest"]
    def run():
        signed = records.build("wwap.allowance", **allowance)
        members = {name: value for name, value in named(case["payment"]).items() if name != "signed_by"}
        if members["allowance_digest"] == case["allowance"]["digest"]:
            members["allowance_digest"] = digest(signed)
        given = {who(name): key_of(given) for name, given in case["allowance_signed_by"].items()}
        trade.check_allowance(signed, given)
        payment = mark({**members, "type": "wwap.offline-payment", "version": 1}, key(case["payment"]["signed_by"]))
        before = case["before"] and (case["before"]["digest"], int(case["before"]["sequence"]))
        trade.check_offline_payment(signed, payment, before=before, spent=int(case["spent"]))
    assert accepted(run) == case["expect"]


@pytest.mark.parametrize("case", cases("double-use"))
def test_double_use(case):
    # The vector names records by digests that no small record can have, so the test names its own ones.
    names = {}

    def record(entry):
        previous = entry["previous"] and names.get(entry["previous"], entry["previous"])
        payment = example("wwap.offline-payment", sequence=entry["sequence"], previous=previous,
                          payee=who(entry["digest"]),
                          amount={"asset_id": "fiat:EUR", "exponent": 2, "amount": entry["amount"]})
        names[entry["digest"]] = digest(payment)
        return payment
    found = trade.double_uses(int(case["ceiling"]), [record(entry) for entry in case["payments"]])
    assert found == sorted(names[name] for name in case["expect"])


# First jobs and reputation

@pytest.mark.parametrize("case", cases("observers"))
def test_observers(case):
    pairs = [(observation["owner"], observation["job"]) for observation in case["observations"]]
    chosen = [pairs[index] for index in trade.independent(pairs)]
    assert len(chosen) == case["expect"]
    assert len({owner for owner, _ in chosen}) == len({job for _, job in chosen}) == len(chosen)


@pytest.mark.parametrize("case", cases("corrections"))
def test_corrections(case):
    name = case["record"]["digest"]
    notices = {f"notice-{number}": {**notice, "subject": name, "issued_at": "2027-01-12T00:00:00Z"}
               for number, notice in enumerate(case["notices"])}

    def run():
        found = trade.reported(name, case["record"], notices, case["others"])
        return {"use": found.use, "show": list(found.show), "disputed": found.disputed}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("licences"))
def test_licences(case):
    at, known_at = parse_time(case["at"]), parse_time(case["known_at"])
    shown = identity.verdict(lambda: trade.check_permission(
        case["attestation"], issuers=case["issuers"], criterion=case["criterion"], at=at,
        withdrawn=case["withdrawn"]), known_at, at, timedelta(seconds=case["recent_seconds"]))
    if shown.result == "refused":
        assert {"error": shown.refusal.code} == case["expect"]
    else:
        as_of = {"time": format_time(shown.as_of)} if shown.result == "as-of" else {}
        assert {"report": shown.result, **as_of} == case["expect"]


@pytest.mark.parametrize("case", cases("presentations"))
def test_presentations(case):
    subjects = {name: item["subject"] for name, item in case["records"].items()}
    shown = {name: example("wwap.observation", subject=who(subject), order_digest=name, acceptance_digest=None)
             for name, subject in subjects.items()}
    names = sorted(digest(shown[name]) for name in case["presentation"]["records"])
    members = {**named(case["presentation"]), "records": names}
    presentation = example("wwap.presentation", **members)
    assert accepted(lambda: trade.check_presentation(
        presentation, list(shown.values()), audience=who(case["reader"]), nonce=case["nonce"],
        at=parse_time(case["at"]))) == case["expect"]


def trial_and_order(case):
    order = example("wwap.order", **named(case["order"]), issued_at="2027-01-01T00:00:00Z",
                    expires_at="2027-01-04T12:00:00Z")
    trial = example("wwap.trial", **named(case["trial"]), order_digest=digest(order),
                    issued_at="2027-01-01T00:00:00Z", expires_at="2027-01-04T12:00:00Z")
    return trial, order


@pytest.mark.parametrize("case", [entry for entry in cases("trials") if "steps" not in entry.values[0]])
def test_trials(case, marks):
    people = {name: person(name) for name in ("fund", "newcomer", "evaluator")}
    names = {who(name): digest(record) for name, record in people.items()}

    def real(value):
        if isinstance(value, dict):
            return {name: real(item) for name, item in value.items()}
        if isinstance(value, list):
            return [real(item) for item in value]
        return names.get(value, value) if isinstance(value, str) else value
    trial, order = trial_and_order(case)
    order = real(order)
    trial = {**real(trial), "order_digest": digest(order), "signatures": []}
    trial = mark(trial, *(key(f"{name}-0") for name in case["signed_by"]))
    known, at = identity.gather(identity.Evidence(people.values())), parse_time("2027-01-02T00:00:00Z")

    def run():
        trade.check_trial(trial, order, at)
        trade.trial_signers(trial, order, known, at)
    assert accepted(run) == case["expect"]


@pytest.mark.parametrize("kept", [False, True], ids=["in-memory", "stored-after-each-step"])
@pytest.mark.parametrize("case", [entry for entry in cases("trials") if "steps" in entry.values[0]])
def test_trial_steps(case, kept):
    trial, order = trial_and_order(case)
    start = parse_time("2027-01-02T12:00:00Z")
    cover = trade.CoverHold.reserve(trial, order, hold_id="cover-1", record_keeper=who("keeper"), at=start)
    hold = None
    for step in case["steps"]:
        at = parse_time(step["at"])

        def run():
            if step["do"] == "reserve":
                new = trade.Hold(order, hold_id="hold-1", subject=digest(order), acceptance_digest=who("yes"),
                                 at=at, cover=cover)
            elif step["do"] == "ask":
                new = trade.lookup_hold(hold, who(step["issuer"]), at)
            elif hold is None:
                assert step["do"] == "tick"
                new = None
            else:
                new = run_step(hold, {**named(step), "signers": [who(name) for name in step["signers"]]}
                               if "signers" in step else named(step))
            return new, cover.follow(new, at)
        before = cover
        try:
            hold, cover = run()
        except trade.Refused as refusal:
            assert {"error": refusal.code} == step["expect"], step
            continue
        if kept:
            hold, cover = hold and stored(hold), stored(cover)
        assert {"order": hold and view(hold), "cover": view(cover)} == step["expect"], step
        assert cover.revision == before.revision + (view(cover) != view(before))
        records.check({**cover.record(), "signatures": example("wwap.hold")["signatures"]}, "wwap.hold")


@pytest.mark.parametrize("case", cases("covers"))
def test_covers(case):
    trial, order = trial_and_order(case)
    hold = example("wwap.hold", **named(case["hold"]))
    hold["subject"] = digest(trial) if case["hold"]["subject"] == case["trial_digest"] else case["hold"]["subject"]
    assert accepted(lambda: trade.check_cover(trial, order, hold)) == case["expect"]


# Funding something together

@pytest.mark.parametrize("case", cases("rates"))
def test_rates(case):
    counted = trade.counted_value(case, case["amount"])
    assert {"counted": None if counted is None else str(counted)} == case["expect"]


@pytest.mark.parametrize("case", cases("funding"))
def test_funding(case):
    pledges = [trade.HeldPledge(pledge["digest"], pledge["hold_digest"], pledge["amount"], int(pledge["counted"]),
                                pledge["record_keeper"], pledge["held_at"] and parse_time(pledge["held_at"]))
               for pledge in case["pledges"]]
    count = trade.count_pledges(case, pledges)
    assert {"result": count.result, "counted_total": str(count.counted_total),
            "pledges": list(count.pledges)} == case["expect"]


@pytest.mark.parametrize("case", cases("pledge-holds"))
def test_pledge_holds(case):
    unit = {"asset_id": "fiat:EUR", "exponent": 2}
    funding_round = example("wwap.funding-round", **named(case["round"]), count_asset=unit, rates=[], minimum="1",
                            record_keepers=[who("keeper")], issuer=who("steward"), issued_at="2027-02-01T00:00:00Z",
                            closes_at="2027-04-01T00:00:00Z")
    name = digest(funding_round)

    def money(amount):
        return {**unit, "amount": str(amount)}
    hold = trade.PledgeHold.reserve(funding_round, giver=who("giver"), amount=money(case["amount"]), hold_id="hold-1",
                                    record_keeper=who("keeper"), at=parse_time("2027-02-20T00:00:00Z"))
    pledges = {case["pledge"]: example("wwap.pledge", round_digest=name, issuer=who("giver"), counted=case["amount"],
                                       amount=money(case["amount"]), hold_digest=digest(hold.record()))}
    other = example("wwap.pledge", round_digest=name, issuer=who("other"), amount=money(1), counted="1",
                    hold_digest=who("another hold"))
    for step in case["steps"]:
        at = parse_time(step["at"])

        def run():
            if step["do"] == "tick":
                return hold.tick(at)
            if step["do"] == "pause":
                return hold.pause(parse_time(step["begins"]), at)
            listed = [pledges.get(entry, other) for entry in step["pledges"]]
            # The decider adds up what counts. This group is only about the money of one pledge.
            total = sum(int(pledge["counted"]) for pledge in listed) if step["result"] == "met" else 0
            result = example("wwap.funding-result", round_digest=name, issuer=who(step["issuer"]),
                             result=step["result"], counted_total=str(total), recorded_at=step["recorded_at"],
                             pledges=sorted(map(digest, listed)))
            return hold.result(at, result, listed)
        try:
            hold = stored(run())
        except trade.Refused as refusal:
            assert {"error": refusal.code} == step["expect"], step
            continue
        assert view(hold) == step["expect"], step


# Help for a person who cannot sign, and the form of every record

@pytest.mark.parametrize("case", cases("follow-ups"))
def test_follow_ups(case):
    # Only the second observer matters here, so the action keeps the digest of the vector.
    last = trade.follow_up_by(case["action"]["digest"], case["action"], case["notices"])
    assert {"follow_up_by": last and format_time(last)} == case["expect"]


@pytest.mark.parametrize("case", cases("forms"))
def test_forms(case):
    assert accepted(lambda: records.check(case["record"], case["expected_type"], trade.EXTENSIONS)) == case["expect"]
