"""Replay every published WWAP Market case, without the reference implementation."""

import json
import sys
from pathlib import Path

from wwaa.standard import identity, records, trade
from wwaa.standard import market as m
from wwaa.standard.encoding import canonical, digest, parse_time, unb64
from wwaa.standard.errors import Refused
from wwaa.standard.market import (
    board,
    budgets,
    calls,
    evidence,
    listing,
    offers,
    purchases,
    ranking,
)

if __name__ != "__main__":
    import pytest


def hold_summary(x):
    row = [x[k] for k in ("slice_id", "state", "result", "until", "held", "released", "returned")]
    return dict(state="finished" if x["state"] == "final" else "confirmed", slices=[row])


def steps(c, fn):
    seq = []
    for s in c["steps"]:
        try:
            value = fn(s)
        except Refused as e:
            value = {"error": e.code}
        seq.append(value)
    return seq


def answer(name, c, shared):
    def get(key):
        x = c[key]
        return shared[x] if isinstance(x, str) and x in shared else x

    if name in ("calls", "optional-profiles"):
        call = c["call"]
        m.check_call(call, c.get("profiles", m.PROFILES), definitions=c.get("implements"))
        return dict(size=calls._size(call), hold=calls._needed(call))
    if name == "held-calls":
        return {"held": m.has_hold(get("call"), get("hold"))}
    if name == "duties":
        return {"obliges": m.obliges(get("record"))}
    if name == "forms":
        records.check(c["record"], c["expected_type"])
        return {"accepted": True}
    if name == "parties":
        return {"parties": m.parties(get("call"))}
    if name == "files":
        m.check_files(get("call"), (unb64(x) for x in c["objects"]))
        return {"accepted": True}
    if name in ("offers", "orders", "deliveries", "entries", "permissions", "consents"):
        call = get("call")
        if name == "offers":
            m.check_call(call, definitions=c.get("implements"))
            offers.check_offer(call, get("offer"), c["at"], c["shown"], withdrawn=c["withdrawn"])
        if name == "orders":
            offers.check_order(call, get("order"), c["worker"], c["deliver_within_seconds"])
        if name == "deliveries":
            return {"result": offers.delivery(call, c["until"], c["arrives"], c["passes"])}
        if name == "entries":
            offers.check_entry(call, get("offer"), c["entry"])
        if name == "permissions":
            return {
                "shown": offers.shown(
                    call, c["worker"], get("presentation"), c["permissions"], c["ended"], parse_time(c["at"])
                )
            }
        if name == "consents":
            consents = {
                k: trade.Consent(tuple(x["slice_ids"]), tuple(x["events"]), x.get("statement"))
                for k, x in c["consents"].items()
            }
            offers.check_consents(
                call, get("offer"), get("order"), consents, c["notices"], parse_time(call["decide_by"])
            )
        return {"accepted": True}
    if name == "purchase-ends":
        return {"ended": purchases.ended_without_charge(get("offer"), get("acceptance"), get("record"))}
    if name in ("acceptances", "final-quotes"):
        call = get("call")
        definitions = c.get("implements", {})
        m.check_call(call, definitions=definitions)
        ended = set(c["ended"])
        if any(
            "MKT-014" in v.get("replaces", ()) for n, v in definitions.items() if n in call.get("extensions", {})
        ):
            ended.update(c.get("charged_less", ()))
        purchases.check_acceptance(
            call, get("quote"), get("results"), c["at"], ended=ended, accepted=c["accepted"], offer=get("offer")
        )
        return {"accepted": True}
    if name == "lists":
        obj = listing.OfferList(get("call"))

        def step(s):
            op = s["do"]
            if op == "offer":
                obj.offer(s["name"], s["worker"], int(s["price"]), s["at"], firm=s["firm"])
            elif op == "withdraw_call":
                obj.withdraw_call()
            elif op == "withdraw_offer":
                obj.withdraw(s["name"], s["by"], s["at"])
            elif op == "result":
                obj.note_result()
            else:
                raise ValueError(op)
            return {
                "entries": [
                    dict(number=e["number"], offer=e["offer_digest"], code=e["code"]) for e in obj.entries()
                ],
                "full": obj.full,
            }

        return steps(c, step)
    if name == "call-holds":
        hold = purchases.CallHold(get("call"))

        def move(s):
            op = s["do"]
            if op == "tick":
                hold.advance(s["at"])
            elif op == "take":
                hold.take(s["at"], s["purchase"], int(s["price"]))
            elif op == "purchase_ended":
                hold.purchase_ended(s["at"], s["purchase"])
            elif op in ("withdraw_call", "empty_ranking"):
                hold.close(s["at"], withdrawn=op == "withdraw_call")
            else:
                raise ValueError(op)
            return hold_summary(hold.slice())

        return steps(c, move)
    if name == "scores":
        return evidence.score(
            get("policy"),
            c["worker"],
            c["as_of"],
            c["setup_since"],
            list(zip(c["given_by"], c["observations"])),
            c["jobs"],
        )
    if name == "observation-answers":
        reports, jobs = evidence.read_observations(c["content"].encode())
        return dict(observations=[digest(row) for row in reports], jobs=jobs)
    if name == "policies":
        records.check(get("policy"), "wwap.evidence-policy")
        return {"accepted": True}
    if name == "shown-scores":
        return {"counts": evidence.counts(c["shown"])}
    if name == "places":
        return {"kept": ranking.places(c["slots"], c["newcomer_ppm"], c["ticket"])}
    if name == "draws":
        ranking.check_draw(get("call"), get("offer_list"), get("draw"), get("result"))
        return {"accepted": True}
    if name == "drawers":
        last = None

        def release(s):
            nonlocal last
            last = ranking.release(
                c["drawer"],
                c["asked_by"],
                c["call_id"],
                bytes.fromhex(c["secret"]),
                shared[s["call"]],
                shared[s["offer_list"]],
                s["at"],
                last,
            )
            return {"list_digest": last["list_digest"]}

        return steps(c, release)
    if name == "tickets":
        key = bytes.fromhex(c["secret"])
        return dict(
            secret_digest=ranking.secret_digest(key, c["call_id"]),
            tickets=[ranking.ticket(key, x) for x in c["offers"] + ["newcomer"]],
            order=sorted(c["offers"], key=lambda x: ranking.ticket(key, x)),
        )
    if name in ("rankings", "results"):
        secret = bytes.fromhex(c["secret"]) if c["secret"] else None
        if name == "rankings":
            return {"ranking": ranking.rank(c["call"], c["offers"], secret, c.get("policy"))}
        ranking.repeat_choice(
            get("call"),
            get("result"),
            c["offers"],
            secret,
            c["policy"],
            withdrawn=c["withdrawn"],
            entry=c["entry"],
        )
        return {"accepted": True}
    if name == "budget-accounts":
        records.check(get("account"), "wwap.budget-account")
        return {"accepted": True}
    if name == "budget-records":
        records.check(get("budget"), "wwap.budget")
        return {"accepted": True}
    if name == "budgets":
        book = budgets.Budget(get("budget"))

        def action(s):
            at = s["at"]
            op = s["do"]
            if op == "use":
                fields = {k: v for k, v in s.items() if k not in ("do", "amount")}
                book.use(**fields, amount=int(s["amount"]))
            elif op == "tick":
                book.advance(at)
            elif op == "withdraw_budget":
                book.withdraw(at)
            elif op == "paid_for_a_decision":
                book.credit(at, s["purchase"], decision=int(s["amount"]))
            elif op == "come_back":
                book.credit(at, s["purchase"], returned_in_total=int(s["returned_in_total"]))
            elif op == "settlement":
                book.advance(at)
                book.check_settlement(s["purchase"], None if s["to_payee"] is None else int(s["to_payee"]))
            else:
                raise ValueError(op)
            return {
                **book.account(),
                "left": {m: book.account(m)["left"] for m in book.allotted},
                "hold": hold_summary(book.slice()),
            }

        return steps(c, action)
    if name in ("list-bodies", "get-bodies"):
        board.check_body(c["form"], c["body"])
        return {"accepted": True}
    if name == "pages":
        return board.page(get("received"), c["at"], c["topic"], c["after"], c["max"])
    if name == "claims":
        return {"valid": board.matches_edition(c["claim"], c["index"].encode())}
    if name == "working-keys":
        delegation = identity.Delegation(get("record")["issuer"], "checked", (c["delegation"],))
        return {"on_hold": str(m.check_amount(get("record"), delegation))}
    raise NotImplementedError(name)


def reply(group, case, shared):
    try:
        return answer(group, case, shared)
    except Refused as error:
        return {"error": error.code}


if __name__ == "__main__":
    inputs = json.load(sys.stdin)
    if not inputs or not all(name.startswith("market/") for name in inputs):
        raise SystemExit("Supply an export of market or a group such as market/calls")
    replies = {name: {case["id"]: reply(name.removeprefix("market/"), case, data.get("records", {}))
                      for case in data["cases"]} for name, data in inputs.items()}
    print(json.dumps(replies, allow_nan=False))
    raise SystemExit


ROOT = Path(__file__).parents[1] / "vectors" / "market"
GROUPS = {path.stem: json.loads(path.read_bytes()) for path in sorted(ROOT.glob("*.json"))}
CASES = [(k, c) for k, group in GROUPS.items() for c in group["cases"]]


def test_selection():
    index = json.loads((ROOT.parent / "index.json").read_bytes())
    expected = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("market/")}
    assert {f"market/{k}.json": len(doc["cases"]) for k, doc in GROUPS.items()} == expected
    assert len(CASES) == len({(k, c["id"]) for k, c in CASES})


@pytest.mark.parametrize(("group", "case"), [pytest.param(k, c, id=f"{k}-{c['id']}") for k, c in CASES])
def test_case(group, case):
    question = dict(case)
    if "steps" in question:
        question["steps"] = [dict(step) for step in case["steps"]]
        expected = [step.pop("expect") for step in question["steps"]]
    else:
        expected = question.pop("expect")
    before = canonical(question)
    actual = reply(group, question, GROUPS[group].get("records", {}))
    assert canonical(question) == before
    assert json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False)
