"""Drawing lots and repeating the choice of offers (MKT-011 to 019, 024)."""

from collections.abc import Mapping, Sequence

from .. import records
from ..data.schema import strictly_sorted
from ..encoding import b64, digest, raw_digest, unb64
from ..records import Record, require
from .calls import bind, form
from .evidence import PPM
from .purchases import check_result_time


def secret_digest(secret: bytes, call_id: str) -> str:
    form(len(secret) == 32, "secret")
    return raw_digest(secret + call_id.encode("ascii"))


def ticket(secret: bytes, offer_digest: str) -> str:
    form(len(secret) == 32, "secret")
    return raw_digest(b"wwap.ticket/1\x00" + secret + offer_digest.encode("ascii"))


def places(slots: int, newcomer_ppm: int, lottery: str) -> int:
    x = int(lottery.partition(":")[2][:16], 16)
    whole, rest = divmod(slots * newcomer_ppm, PPM)
    return whole + (x * PPM // (1 << 64) < rest)


def rank(
    call: Record, offers: Sequence[Record], secret: bytes | None = None, policy: Record | None = None
) -> list[str]:
    """Order only offers that count. Use the verified draw and policy of this call."""
    rule = call["rule"]
    if len(offers) < rule["min_offers"]:
        return []
    choose = rule["choose"]
    if choose == "first":
        return [x["digest"] for x in sorted(offers, key=lambda x: int(x["number"]))]
    if (choose in ("draw", "evidence") or "draw" in rule) and secret is None:
        return []
    if choose == "lowest-price":

        def key(x):
            tie = ticket(secret, x["digest"]) if secret is not None else int(x["number"])
            return int(x["price"]), tie

        return [x["digest"] for x in sorted(offers, key=key)]
    tickets = {x["digest"]: ticket(secret, x["digest"]) for x in offers}
    if choose == "draw":
        return sorted(tickets, key=tickets.get)
    bind(choose == "evidence" and policy is not None, "evidence policy")
    count = places(call["slots"], policy["newcomer_ppm"], ticket(secret, "newcomer"))
    unknown = [x["digest"] for x in offers if not x["known"]]
    order = sorted(unknown, key=tickets.get)[:count]
    waiting = {row["digest"]: row["score_ppm"] for row in offers if row["digest"] not in order}
    while waiting:
        threshold = max(waiting.values()) - policy["near_ppm"]
        band = [key for key, score in waiting.items() if score >= threshold]
        for key in sorted(band, key=tickets.get):
            order.append(key)
            del waiting[key]
    return order


def _list(record: Record) -> None:
    form(strictly_sorted([x["offer_digest"] for x in record["offers"]]), "offers")


def _result(record: Record) -> None:
    entries = record["entries"]
    form(strictly_sorted([int(x["number"]) for x in entries]), "entry number")
    form(len({x["offer_digest"] for x in entries}) == len(entries), "offer appears twice")


def _check_list(call: Record, offers: Record) -> None:
    records.check(offers, "wwap.offer-list")
    bind(offers["call_digest"] == digest(call) and offers["issuer"] == call["decider"], "offer list")


def release(
    drawer: str,
    asked_by: str,
    call_id: str,
    secret: bytes,
    call: Record,
    offers: Record,
    at: str,
    previous: Record | None,
) -> Record:
    """Prepare one draw. Serialize calls per secret and keep the signed draw before sending it.

    Pass the previously saved draw on retries. The drawer checks who asked and
    which list was signed. It cannot judge whether the decider included every offer.
    """
    rule = call["rule"].get("draw")
    bind(call["call_id"] == call_id and call["issuer"] == asked_by, "caller or call_id")
    bind(
        rule is not None
        and rule["issuer"] == drawer
        and rule["secret_digest"] == secret_digest(secret, call_id),
        "drawer or secret",
    )
    _check_list(call, offers)
    name = digest(offers)
    if previous is not None:
        require(previous["list_digest"] == name, "OPERATION_KEY_CONFLICT", "draw already made")
        return previous
    require(at >= call["offers_close"], "NOT_CURRENT", "offers_close")
    return records.build(
        "wwap.draw",
        call_digest=digest(call),
        issuer=drawer,
        list_digest=name,
        secret=b64(secret),
        recorded_at=at,
    )


def check_draw(call: Record, offers: Record, draw: Record, result: Record) -> bytes:
    """Check the signed list, draw and result against each other. Repeat the ranking separately."""
    _check_list(call, offers)
    records.check(draw, "wwap.draw")
    records.check(result, "wwap.call-result")
    rule = call["rule"]
    secret = unb64(draw["secret"], 32)
    bind("draw" in rule and draw["issuer"] == rule["draw"]["issuer"], "drawer")
    bind(rule["draw"]["secret_digest"] == secret_digest(secret, call["call_id"]), "secret")
    bind(draw["list_digest"] == digest(offers) and draw["call_digest"] == digest(call), "draw")
    bind(
        result["call_digest"] == digest(call)
        and result["issuer"] == call["decider"]
        and result["draw_digest"] == digest(draw),
        "result",
    )
    good = {x["offer_digest"]: x["evidence_digest"] for x in result["entries"] if x["code"] is None}
    listed = {x["offer_digest"]: x["evidence_digest"] for x in offers["offers"]}
    bind(listed == good and sorted(good) == sorted(result["ranking"]), "drawn offers")
    bind(all((v is not None) == (rule["choose"] == "evidence") for v in good.values()), "evidence")
    return secret


def _included(call: Record, entries: list[Record], offers: Mapping[str, Record], proof: Record) -> None:
    """A cheaper list can displace an earlier offer, but cannot renumber it."""
    key = proof["offer_digest"]
    for row in entries:
        if row["offer_digest"] == key:
            bind(row["number"] == proof["number"], "renumbered entry")
            return
    rule = call["rule"]
    bind(rule["choose"] == "lowest-price" and len(entries) == rule["max_offers"], "missing entry")
    bind(key in offers, "missing offer")
    limit = int(offers[key]["price"]), int(proof["number"])
    for row in entries:
        bind((int(offers[row["offer_digest"]]["price"]), int(row["number"])) < limit, "unjustified replacement")


def check_result(
    call: Record,
    result: Record,
    offers: Mapping[str, Record],
    *,
    offer_list: Record | None = None,
    draw: Record | None = None,
    policy: Record | None = None,
    withdrawn: bool = False,
    entry: Record | None = None,
) -> None:
    """Repeat the choice using authenticated records and locally checked offers.

    Verify signers first. With a draw supply both the signed list and the
    signed draw. For evidence supply the policy named in the call and
    independently computed scores. A missing draw can only give an empty result.
    """
    rule = call["rule"]
    if rule["choose"] == "evidence":
        bind(policy is not None and digest(policy) == rule["policy_digest"], "policy_digest")
        records.check(policy, "wwap.evidence-policy")
    if entry is not None:
        records.check(entry, "wwap.offer-entry")
        bind(entry["issuer"] == call["decider"] and entry["call_digest"] == digest(call), "offer entry")
    secret = None
    if draw is not None:
        bind(offer_list is not None, "missing offer list")
        secret = check_draw(call, offer_list, draw, result)
    elif offer_list is not None:
        _check_list(call, offer_list)
    repeat_choice(call, result, offers, secret, policy, withdrawn=withdrawn, entry=entry)


def repeat_choice(
    call: Record,
    result: Record,
    offers: Mapping[str, Record],
    secret: bytes | None = None,
    policy: Record | None = None,
    *,
    withdrawn: bool = False,
    entry: Record | None = None,
) -> None:
    """Repeat the calculation with checked prices, codes, scores and parameters (MKT-013, 016).

    Use the secret from a verified draw. A decider's own assertions about the
    offers are insufficient to check a ranking.
    """
    records.check(result, "wwap.call-result")
    bind(result["issuer"] == call["decider"] and result["call_digest"] == digest(call), "decider or call")
    entries, rule = result["entries"], call["rule"]
    if secret is not None:
        bind(
            "draw" in rule and secret_digest(secret, call["call_id"]) == rule["draw"]["secret_digest"], "secret"
        )
    check_result_time(call, result, withdrawn)
    bind(len(entries) <= rule["max_offers"], "too many offers")
    good = []
    for row in entries:
        key = row["offer_digest"]
        bind(key in offers, "missing offer")
        observed = offers[key]
        bind(row["code"] == observed["code"], "code")
        scored = row["code"] is None and rule["choose"] == "evidence"
        for field in ("score_ppm", "evidence_digest"):
            expected = observed[field] if scored else None
            bind(row[field] == expected and (expected is not None) == scored, field)
        if row["code"] is None:
            good.append(dict(observed, digest=key, number=row["number"]))
    ranking = [] if withdrawn else rank(call, good, secret, policy)
    bind(result["ranking"] == ranking, "ranking")
    bind((result["draw_digest"] is not None) == ("draw" in rule and bool(ranking)), "draw_digest")
    if entry is not None:
        _included(call, entries, offers, entry)
