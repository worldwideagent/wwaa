"""WWAP Core: every published vector, with each implementation of the signatures.

The vectors come from the standard. `scripts/sync_standard.py` copies them. A failure here
means that this package and the standard disagree.
"""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from core_support import GROUPS, VECTORS, cases, named, outcome
from wwaa.standard import bodies, encoding, exchange, frames, identity, records, restart, suites
from wwaa.standard.data import schema as record_schema
from wwaa.standard.errors import Refused
from wwaa.standard.data import registry
from wwaa.standard.encoding import (canonical, digest, format_time, parse, parse_time, raw_digest, signed_bytes,
                                    unb64)

ACCEPTED = {"accepted": True}


@pytest.fixture(scope="module", params=["python", "liboqs"], autouse=True)
def signatures(request):
    """Run everything twice: with plain Python, and with liboqs where it is installed."""
    patch = pytest.MonkeyPatch()
    patch.setattr(identity, "_good_signatures", identity._GoodSignatures(4096))
    if request.param == "python":
        patch.setattr(suites, "_bound", lambda suite: None)
    elif suites.backend() != "liboqs":
        pytest.skip("liboqs is not installed")
    assert suites.backend() == request.param
    yield request.param
    patch.undo()


def test_every_group_has_a_test():
    source = Path(__file__).read_text(encoding="utf-8")
    index = json.loads((VECTORS.parent / "index.json").read_bytes())
    expected = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("core/")}
    assert expected and {f"core/{key}.json": len(doc["cases"]) for key, doc in GROUPS.items()} == expected
    assert all(f'cases("{group}")' in source for group in GROUPS)
    for group in GROUPS.values():
        assert len({case["id"] for case in group["cases"]}) == len(group["cases"])
    assert all(document["document"] == "WWAP-CORE" and document["cases"] for document in GROUPS.values())


def evidence_of(stored, names):
    return identity.Evidence(*([stored[name] for name in names.get(kind, ())]
                               for kind in ("identity_records", "delegations", "revocations")))


def use_algorithms(case, patch):
    names = frozenset(case.get("algorithms", ("shake256-512",)))
    patch.setattr(encoding, "_DIGEST_ALGORITHMS", names)
    patch.setattr(record_schema, "_DIGEST_SIZES",
                  {name: entry["bytes"] for name, entry in registry("digests").items() if name in names})


@pytest.mark.parametrize("case", cases("encoding"))
def test_encoding(case):
    raw = bytes.fromhex(case["bytes"])
    assert outcome(lambda: {"canonical": canonical(parse(raw)).hex()}) == case["expect"]


@pytest.mark.parametrize("case", cases("digests"))
def test_digests(case, monkeypatch):
    if "algorithm" in case:
        monkeypatch.setattr(encoding, "_DIGEST_ALGORITHMS", frozenset({"shake256-512", case["algorithm"]}))
        found = {"digest": digest(case["record"], case["algorithm"])}
    elif "record" in case:
        record = named("digests").get(case["record"]) if isinstance(case["record"], str) else case["record"]
        found = {"signed_bytes": signed_bytes(record).hex(), "digest": digest(record)}
    elif "bytes" in case:
        found = {"digest": raw_digest(bytes.fromhex(case["bytes"]))}
    else:
        found = {"key_id": identity.key_id(case["suite"], unb64(case["public_key"]))}
    assert found == case["expect"]


@pytest.mark.parametrize("case", cases("signatures"))
def test_signatures(case):
    message = bytes.fromhex(case["message"])
    found = suites.verify(case["suite"], unb64(case["public_key"]), message, unb64(case["signature"]))
    assert {"valid": found} == case["expect"]


def filled(record, fill):
    """The record with one text repeated until the whole record has the wanted size."""
    def put(value, text):
        if isinstance(value, dict):
            return {name: put(item, text) for name, item in value.items()}
        if isinstance(value, list):
            return [put(item, text) for item in value]
        return text if value == fill["replace"] else value
    size = len(canonical(put(record, "")))
    return put(record, fill["replace"] * (fill["size"] - size))


@pytest.mark.parametrize("case", cases("forms"))
def test_forms(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    record = filled(case["record"], case["fill"]) if "fill" in case else case["record"]

    def run():
        records.check(record, case["expected_type"], case.get("known_extensions", ()),
                      definitions=case.get("implements"))
        return ACCEPTED
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("identities"))
def test_identities(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    stored = named("identities")

    def run():
        held = identity.follow([stored[name] for name in case["confirmed"]]) if "confirmed" in case else None
        state = identity.follow([stored[name] for name in case["identity_records"]], held,
                                retired=case.get("retired", ()),
                                recorded=[stored[name] for name in case.get("recorded", ())])
        state.require_usable()
        return {"identity": state.identity, "sequence": str(state.sequence), "key_ids": state.key_ids,
                "threshold": state.threshold}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("signers"))
def test_signers(case):
    stored = named("signers")

    def run():
        held = identity.gather(evidence_of(stored, case.get("held", {})))
        for name in case.get("seen", ()):
            try:
                held = identity.gather(identity.Evidence(identity_records=[stored[name]]), held)
            except Refused:
                pass  # An invalid earlier message changed nothing that was held.
        known = identity.gather(evidence_of(stored, case["evidence"]), held)
        record = stored[case["record"]]
        note = case.get("noted")
        if note and digest(stored[note["record"]]) == digest(record):
            # Only a match in the verifier's own history selects an earlier key set.
            signer = record[registry("record-types")[case["expected_type"]]["signer"]]
            previous = known.state(signer).at_sequence(int(note["identity_sequence"]))
            known = replace(known, states={**known.states, signer: previous})
        identity.check_statement(record, case["expected_type"], known, parse_time(case["at"]))
        return ACCEPTED
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("memories"))
def test_memories(case):
    memory = identity.Memory(case["room"])
    for step in case["steps"]:
        given = {name: parse_time(value) if name in ("at", "asked_at") else value
                 for name, value in step.items() if name not in ("do", "expect")}
        found = outcome(lambda: getattr(memory, step["do"])(**given) or memory.view())
        assert found == step["expect"]


@pytest.mark.parametrize("case", cases("reaches"))
def test_reaches(case):
    found = exchange.extension_reach(case["extension"], case["quote"], case["acceptance"], case["record"])
    assert found == case["expect"]


@pytest.mark.parametrize("case", cases("agreements"))
def test_agreements(case):
    found = exchange.extension_agreement(case["extension"], case["quote"], case["acceptance"],
                                         case["signed"], case["loses"])
    assert ({"allowed": True} if found else {"allowed": False, "error": "NOT_AUTHORIZED"}) == case["expect"]


@pytest.mark.parametrize("case", cases("manifests"))
def test_manifests(case):
    stored = named("manifests")

    def run():
        manifest = stored[case["manifest"]]
        known = exchange.check_manifest(manifest, parse_time(case["at"]), stored.get(case.get("held")))
        state = known.state(manifest["issuer"])
        return {"identity": state.identity, "sequence": str(state.sequence)}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("requests"))
def test_requests(case):
    stored = named("requests")

    def run():
        records.check(stored[case["request"]], "wwap.request")
        exchange.check_request(stored[case["request"]], stored[case["manifest"]], bytes.fromhex(case["input"]),
                               parse_time(case["at"]), free=case.get("free", False))
        return ACCEPTED
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("quotes"))
def test_quotes(case):
    stored = named("quotes")

    def run():
        records.check(stored[case["quote"]], "wwap.quote")
        exchange.check_quote(stored[case["request"]], stored[case["quote"]], parse_time(case["at"]), case["assets"])
        return ACCEPTED
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("replies"))
def test_replies(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    stored = named("replies")
    content = bytes.fromhex(case["content"]) if "content" in case else None

    def run():
        record = records.check(stored[case["record"]], case["expected_type"])
        at = parse_time(record.get("issued_at") or record["recorded_at"])
        answer = stored.get(case.get("answer"))
        exchange.check_reply(stored[case["quote"]], stored[case["acceptance"]], record, at=at, content=content,
                             answer=answer)
        if "beside" in case:
            others = [stored[name] for name in case["beside"]]
            for item in others:
                exchange.check_reply(stored[case["quote"]], stored[case["acceptance"]], item, at=at)
            return {**ACCEPTED, "counts": exchange.answer_counts(record, others, acceptance=stored[case["acceptance"]])}
        if "first" in case:
            return {**ACCEPTED, "late_charge": exchange.late_charge(stored[case["quote"]], stored[case["first"]], record)}
        return ACCEPTED
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("set-aside"))
def test_set_aside(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    stored = named("set-aside")
    found = exchange.set_aside(stored[case["quote"]], stored[case["acceptance"]],
                               [stored[name] for name in case["evidence"]])
    expected = dict(case["expect"])
    assert list(found.errors) == expected.pop("errors", [])
    assert {name: str(getattr(found, name)) for name in ("spent", "held", "free")} == expected


@pytest.mark.parametrize("case", cases("lists"))
def test_lists(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    stored = named("lists")

    def run():
        question = records.check(stored[case["question"]], "wwap.open-operations")
        found = exchange.check_open_operations(
            question, records.check(stored[case["list"]], "wwap.open-operations-list"),
            sequence=int(case["identity_sequence"]), revocations=[stored[name] for name in case["revocations"]])
        return {"change_applied": found.change_applied, "ask_after": found.ask_after}
    assert outcome(run) == case["expect"]


class Steps:
    """What the steps of a provider and of a record keeper have in common."""

    def __init__(self, group, case, issuer):
        self.stored, self.issuer = named(group), issuer
        self.quotes = [self.stored[name] for name in case["quotes"]]
        price = self.quotes[0]["price"]
        self.paid_in = {(quote["caller"], price["asset_id"], price["exponent"]): int(case.get("balance", 10**12))
                        for quote in self.quotes}
        self.others = {self.quotes[0]["caller"]: case.get("other", [])}
        self.payments = case.get("payments", ())
        self.book = self.new_book()
        self.known, self.keys = identity.Known(), {}

    def new_book(self):
        return exchange.MemoryBook(self.quotes, self.paid_in, self.others, self.payments)

    def quote_of(self, acceptance):
        return next((quote for quote in self.quotes if digest(quote) == acceptance["quote_digest"]), None)

    def delegation(self, name):
        if name is None:
            return None
        given = records.check(self.stored[name], "wwap.delegation")
        # Every delegation that was seen is kept, and all of one key apply together.
        seen = self.keys.setdefault(given["key"]["key_id"], {})
        seen[name] = given
        return identity.Delegation(given["identity"], given["key"]["key_id"], tuple(seen.values()))

    def learn(self, *names):
        """The first identity record of everybody who asks, and what a question brought as evidence."""
        found = [self.stored[name] for name in names]
        everybody = [record for record in self.stored.values()
                     if record["type"] == "wwap.identity" and record["sequence"] == "0"]
        kinds = [[item for item in found if item["type"] == kind] for kind in ("wwap.identity", "wwap.revocation")]
        self.known = identity.gather(identity.Evidence(everybody), self.known)
        self.known = identity.gather(identity.Evidence(kinds[0], [], kinds[1]), self.known)
        # The vectors leave out the identity of a person who only asks.
        askers = {record["caller"] for record in self.stored.values() if record["type"] == "wwap.open-operations"}
        first = next(iter(self.known.states.values()))
        self.known = replace(self.known, states={**{name: first for name in askers}, **self.known.states})

    def open_operations(self, step, at):
        question = records.check(self.stored[step["record"]], "wwap.open-operations")
        self.learn(*step.get("evidence", ()))
        found = self.rules.open_operations(question, at, self.known, step.get("room", exchange.MAX_OPEN_OPERATIONS))
        records.check({**found, "signatures": question["signatures"]}, "wwap.open-operations-list")
        assert (found["issuer"], found["nonce"]) == (self.issuer, question["nonce"])
        return {name: found[name] for name in step["expect"] if name != "error"} | {"more": found["more"]}

    def play(self, case):
        for number, step in enumerate(case["steps"]):
            run = getattr(self, step["do"])
            found = outcome(lambda: run(step, parse_time(step["at"])))
            assert found == step["expect"], (number, step["do"])


class Provider(Steps):
    """Drives `OperationRules` through the steps of one case."""

    def __init__(self, case):
        super().__init__("operations", case, named("operations")[case["quotes"][0]]["issuer"])
        self.rules = exchange.OperationRules(self.issuer, self.book)
        self.missing, self.backup = {}, None
        self.other = exchange.MemoryBook(self.quotes, self.paid_in)
        self.latest = {}

    def accept(self, step, at):
        acceptance = records.check(self.stored[step["acceptance"]], "wwap.acceptance")
        entry = self.rules.accept(acceptance, at, self.delegation(step["delegation"]), identity_sequence=0)
        return {"state": entry.state}

    def store(self, step, at):
        record = self.stored[step.get("of", "acceptance")]
        answer = records.check(self.stored[step["answer"]], "wwap.answer") if "answer" in step else None
        entry = self.rules.store_answer(record["caller"], record["operation_key"], at, answer)
        return {"state": entry.state}

    def finish(self, step, at):
        record = self.stored[step.get("of", "acceptance")]
        answer = records.check(self.stored[step["answer"]], "wwap.answer") if "answer" in step else None
        entry = self.book.find(self.issuer, record["caller"], record["operation_key"])
        receipt = None
        if (entry is not None and not entry.kept_here and entry.price and step["state"] == "ready"
                and self.rules.can_change(entry.state, "ready")):
            newest = self.stored.get(step.get("newest"))
            self.rules.before_money(entry, at, newest)
            receipt = newest or self.latest.get(entry.acceptance_digest)
            if receipt is None or int(receipt["still_chargeable"]["amount"]):
                receipt = self.charge(entry, answer, at)
        entry = self.rules.finish(record["caller"], record["operation_key"], step["state"], at,
                                  answer=answer, receipt=receipt)
        self.remember(entry, step)
        return {"state": entry.state}

    def remember(self, entry, step):
        names = list(step.get("stored", ()))
        if "receipt" in step:
            names.append(step["receipt"])
        issued = [self.stored[name] for name in names]
        if step["do"] == "finish":
            # These histories name the first signed receipt at finish. The SDK
            # service normally also issues one on reservation. Use the history of
            # the actual paper, after independently checking the amounts.
            for item in issued:
                if item["type"] == "wwap.receipt":
                    assert tuple(int(item[k]["amount"]) for k in ("charged", "returned", "still_chargeable")) == (
                        entry.charged, entry.returned, entry.still_chargeable)
                    entry = replace(entry, receipt_revision=int(item["revision"]), booked_at=parse_time(item["recorded_at"]))
                    self.book.save(entry)
        self.book.remember(entry, *issued)

    def charge(self, entry, answer, at):
        # A successful finish includes the charge. Drive a second book when
        # the case omits the actual exchange with a separate keeper.
        acceptance = next(a for a in self.stored.values() if a["type"] == "wwap.acceptance"
                          and digest(a) == entry.acceptance_digest)
        keeper = exchange.RecordKeeperRules(entry.record_keeper, self.other)
        keeper.reserve(self.quote_of(acceptance), acceptance, entry.decided_at, identity_sequence=0)
        charged = keeper.charge(answer or {"issuer": entry.provider, "audience": entry.caller,
                                          "operation_key": entry.operation_key,
                                          "acceptance_digest": entry.acceptance_digest}, at)
        return {"type": "wwap.receipt", "issuer": entry.record_keeper, "acceptance_digest": entry.acceptance_digest,
                "provider": entry.provider, "caller": entry.caller, "operation_key": entry.operation_key,
                "charged": records.money(*entry.asset, charged.charged),
                "returned": records.money(*entry.asset, charged.returned),
                "still_chargeable": records.money(*entry.asset, charged.still_chargeable),
                "payees": [{"amount": str(n)} for n in charged.charged_to]}

    def charge_refused(self, step, at):
        record = self.stored[step.get("of", "acceptance")]
        entry = self.book.find(self.issuer, record["caller"], record["operation_key"])
        receipt, refusal = (self.stored.get(step.get(name)) for name in ("newest", "refusal"))
        if self.rules.charge_refused(entry, receipt, refusal):
            entry = self.rules.finish(entry.caller, entry.operation_key, "failed", at, refusal=refusal,
                                      code="CHARGE_REFUSED")
        if receipt is not None:
            self.latest[entry.acceptance_digest] = receipt
        return {"state": entry.state}

    def refund(self, step, at):
        record = self.stored[step.get("of", "acceptance")]
        entry = self.book.find(self.issuer, record["caller"], record["operation_key"])
        newest = self.stored.get(step.get("newest"))
        self.rules.before_money(entry, at, newest)
        if newest is not None:
            entry = replace(entry, charged=int(newest["charged"]["amount"]), returned=int(newest["returned"]["amount"]))
            self.book.save(entry)
        amount = entry.refund_due(int(step["amount"]))
        entry = self.rules.give_back(entry.caller, entry.operation_key, amount, at)
        self.remember(entry, step)
        return {"returns": str(amount)}

    def show_receipt(self, step, at):
        entry = self.rules.lookup(records.check(self.stored[step["record"]], "wwap.lookup"), at)
        return {"receipt": self.book.stored_digest(entry, "wwap.receipt")}

    def lookup(self, step, at):
        return {"state": self.rules.lookup(records.check(self.stored[step["record"]], "wwap.lookup"), at).state}

    def close(self, step, at):
        question = records.check(self.stored[step["record"]], "wwap.close")
        return {"state": self.rules.close(question, at).state}

    def sign_again(self, step, at):
        return {"digest": digest(self.rules.sign_again(self.stored[step["record"]], at))}

    def count(self):
        return {"operations": len(self.book.entries)}

    def pause(self, step, at):
        # The provider keeps the payment record itself here, so no date moves.
        assert "pause" not in dir(self.rules)
        return self.count()

    def back_up(self, step, at):
        self.backup = deepcopy(self.book)
        return self.count()

    def restore(self, step, at):
        self.missing = self.book.entries
        self.latest.clear()
        if "keep" in step:
            keep = {(self.stored[name]["caller"], self.stored[name]["operation_key"]) for name in step["keep"]}
            self.book = self.new_book()
            for entry in self.missing.values():
                if (entry.caller, entry.operation_key) in keep:
                    self.book.save(entry)
        else:
            self.book = deepcopy(self.backup)
        self.rules = exchange.OperationRules(self.issuer, self.book, restored_at=at, complete=False)
        return self.count()

    def rebuild(self, step, at):
        self.book.entries = {**self.missing, **self.book.entries}
        self.rules.rebuilt()
        return self.count()

    def announce(self, step, at):
        self.rules.announce(records.check(self.stored[step["record"]], "wwap.manifest"))
        return self.count()

    def give_back(self, step, at):
        shown, question = self.stored[step["record"]], self.stored[step["lookup"]]
        acceptance = next(record for record in self.stored.values() if record["type"] == "wwap.acceptance"
                          and digest(record) == question["acceptance_digest"])
        records_to_show = [shown] + ([self.stored[step["receipt"]]] if step.get("receipt") else [])
        entry = self.rules.take_back(question, records_to_show, self.quote_of(acceptance), acceptance, at)
        self.remember(entry, step)
        return {"state": entry.state}


@pytest.mark.parametrize("case", cases("operations"))
def test_operations(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    Provider(case).play(case)


class NotePlace:
    """One place shared by all copies. The test scheduler runs one step at a time."""

    note = None

    def read(self):
        return self.note

    def replace(self, expected, new):
        if self.note != expected:
            return False
        self.note = new
        return True


class RecordKeeper(Steps):
    """Drives `RecordKeeperRules` through the steps of one case."""

    def __init__(self, case):
        super().__init__("record-keepers", case, case["record_keeper"])
        self.place = NotePlace()
        self.copies = {"first": restart.History(self.book, self.issuer, self.place)}

    def play(self, case):
        steps = case["steps"]
        for number, step in enumerate(steps):
            # A crash marks the exact point of interruption in the preceding
            # decision. That step's reply is computed, but never sent.
            interrupt = number + 1 < len(steps) and steps[number + 1]["do"] == "crash"
            found = outcome(lambda: self.decide(step, interrupt))
            assert found == step["expect"], (number, step["do"])

    def decide(self, step, interrupt):
        history = self.copies[step.get("copy", "first")]
        action = step["do"]
        if action == "copy":
            self.copies[step["as"]] = deepcopy(history)
            return {"copies": len(self.copies)}
        if action == "lose_note":
            self.place.note = None
        if action == "start":
            history.start(self.place)
        if action in ("lose_note", "start", "crash"):
            return {"operations": len(history.local.entries)}
        self.book = deepcopy(history.confirmed)
        self.rules = exchange.RecordKeeperRules(self.issuer, self.book, complete=not history.stopped)
        found = getattr(self, action)(step, parse_time(step["at"]))
        if self.book.entries != history.confirmed.entries:
            # Keep the actual decisions in the note's history, without
            # including the test instruction or its expected reply.
            entries = [vars(entry) for _, entry in sorted(self.book.entries.items())]
            change = json.dumps(entries, sort_keys=True, default=format_time).encode()
            history.propose(self.book, change)
            if not interrupt:
                history.publish(self.place)
        else:
            # Reading an existing record still remembers a lookup nonce.
            history.confirmed = self.book
        return found

    @staticmethod
    def shown(entry):
        """The state, and what the newest receipt says when there is one."""
        if not entry.receipt_revision:
            return {"state": entry.state, "charged": None, "still_chargeable": None, "payees": []}
        until = {"charge_until": format_time(entry.charge_until)} if entry.charge_until else {}
        return {"state": entry.state, "charged": records.money(*entry.asset, entry.charged),
                "still_chargeable": records.money(*entry.asset, entry.still_chargeable),
                "payees": [str(amount) for amount in entry.charged_to], **until}

    def about(self, step):
        """The members that every record about this acceptance has."""
        acceptance = self.stored[step["acceptance"]]
        return acceptance, {"operation_key": acceptance["operation_key"], "acceptance_digest": digest(acceptance)}

    def reserve(self, step, at):
        acceptance, _ = self.about(step)
        order = self.stored[step["order"]] if "order" in step else None
        delegation = self.delegation(step.get("delegation"))
        entry = self.rules.reserve(self.quote_of(acceptance), acceptance, at, delegation,
                                   identity_sequence=0, order=order)
        self.book.remember(entry, *(self.stored[name] for name in step.get("stored", ())))
        return self.shown(entry)

    def charge(self, step, at):
        acceptance, about = self.about(step)
        answer = records.check(self.stored[step["answer"]], "wwap.answer") if "answer" in step else {
            **about, "issuer": acceptance["audience"], "audience": acceptance["caller"]}
        return self.shown(self.rules.charge(answer, at))

    def close(self, step, at):
        acceptance, about = self.about(step)
        parties = {"caller": acceptance["caller"], "audience": acceptance["audience"]}
        question = {**about, **parties, "issued_at": step["at"]}
        ended = {**about, "issuer": acceptance["audience"], "caller": acceptance["caller"], "state": "failed"}
        return self.shown(self.rules.close(question, at, ended if step.get("provider_agrees") else None))

    def lookup(self, step, at):
        return self.shown(self.rules.lookup(records.check(self.stored[step["record"]], "wwap.lookup"), at))

    def pause(self, step, at):
        acceptance = self.stored[step["acceptance"]] if "acceptance" in step else None
        self.rules.pause(parse_time(step["begins"]), at, acceptance)
        if acceptance is not None:
            entry = self.book.find(acceptance["audience"], acceptance["caller"], acceptance["operation_key"])
            return self.shown(entry)
        return {"operations": len(self.book.entries)}

    def sign_again(self, step, at):
        return {"digest": digest(self.rules.sign_again(self.stored[step["record"]], at))}


@pytest.mark.parametrize("case", cases("record-keepers"))
def test_record_keepers(case, monkeypatch):
    use_algorithms(case, monkeypatch)
    RecordKeeper(case).play(case)


@pytest.mark.parametrize("case", cases("conversions"))
def test_conversions(case):
    assert outcome(lambda: exchange.convert_amount(case["amount"], case["exponent"], case["target_exponent"])) \
        == case["expect"]


@pytest.mark.parametrize("case", cases("bodies"))
def test_bodies(case):
    def run():
        if not case["reply"]:
            bodies.check_request(case["operation"], case["body"])
            return {"body": "success"}
        try:
            bodies.read_reply(case["operation"], case["body"])
        except bodies.Unreadable as unreadable:
            if unreadable.refusal is not None:
                raise unreadable.refusal from None
            return {"body": "error", "code": None}
        except identity.Refused as stated:
            return {"body": "error", "code": stated.code}
        return {"body": "success"}
    assert outcome(run) == case["expect"]


@pytest.mark.parametrize("case", cases("frames"))
def test_frames(case):
    codes = {name: entry["code"] for name, entry in registry("frame-operations").items()}

    def run():
        frame = frames.decode(bytes.fromhex(case["bytes"]))
        return {"operation": codes[frame.operation], "response": frame.response, "body": frame.body}
    assert outcome(run) == case["expect"]
    if "error" not in case["expect"]:
        frame = frames.decode(bytes.fromhex(case["bytes"]))
        assert frames.encode(frame.operation, frame.body, response=frame.response).hex() == case["bytes"]


@pytest.mark.parametrize("case", cases("balances"))
def test_balances(case):
    from wwaa.standard.balances import OutsideBalance
    balance = OutsideBalance(int(case["free"]))

    def apply(step):
        at = parse_time(step["at"])
        action = step["do"]
        if action == "paid_in":
            item = step["payment"]
            until = item["reversible_until"]
            balance.pay_in(item["digest"], int(item["amount"]), until and parse_time(until), wait=step["waits"])
        balance.advance(at)
        if action == "taken_back":
            item = step["paper"]
            issued = parse_time(item["issued_at"]) if "issued_at" in item else at
            balance.take_back(item["name"], item["digest"], item["for"], int(item["amount"]), issued)
        elif action == "spend":
            balance.spend(int(step["amount"]))
        elif action == "let_use":
            balance.let_use(step["payment"])
        elif action == "collect":
            balance.collect()
        else:
            assert action in ("paid_in", "tick")
        return {"free": str(balance.free), "waits": str(balance.waits), "owes": str(balance.owes),
                "lost": str(balance.lost), "listed": [{"digest": name, "open": str(value)}
                                                      for name, value in balance.open_amounts(at).items()]}

    for step in case["steps"]:
        assert outcome(lambda: apply(step)) == step["expect"], step
