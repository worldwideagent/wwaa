"""Appraise observations against an accepted policy.

The caller supplies every observation. A yes here is not permission to act.
"""

from dataclasses import dataclass

from .commerce import validate

_BIND = ("operation", "unit", "terms", "audience", "purpose", "time")
_NOTES = ("copy", "incomplete", "expired", "unknown independence")


@dataclass(frozen=True, kw_only=True)
class Scope:
    operation: str
    unit: str
    terms: str
    audience: str
    purpose: str
    time: int


@dataclass(frozen=True, kw_only=True)
class Question:
    proposition: str
    operation: str
    unit: str
    terms: str
    audience: str
    purpose: str
    time: int

    def scope(self):
        return Scope(**{name: getattr(self, name) for name in _BIND})


@dataclass(frozen=True, kw_only=True)
class Observation:
    source: str
    control: frozenset | None
    scope: Scope
    predicate: str
    value: bool
    complete: bool
    usable_until: int
    copy_of: str | None = None


@dataclass(frozen=True, kw_only=True)
class Assumption:
    premise: str
    bearer: str
    limit: int


@dataclass(frozen=True, kw_only=True)
class Policy:
    needed: tuple
    answers: tuple
    party: str
    use: str
    limit: int
    alternatives: tuple = ()
    sources_each: int = 1
    assumption: Assumption | None = None


@dataclass(frozen=True)
class Appraisal:
    conclusion: str
    reasons: tuple
    used: tuple
    assumptions: tuple
    settles: tuple
    fresh_until: int | None
    purpose: str
    policy: Policy


@dataclass(frozen=True)
class Reliance:
    rely: bool
    reason: str
    assumption: Assumption | None


def _text(value):
    if type(value) is not str or not value.strip():
        raise ValueError("invalid text")


def _whole(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid number")


def _binding(obj):
    if type(obj) not in (Question, Scope):
        raise ValueError("invalid question")
    for name in _BIND:
        (_whole if name == "time" else _text)(getattr(obj, name))
    if type(obj) is Question:
        _text(obj.proposition)


def _named(values):
    return type(values) is tuple and all(type(item) is str and item.strip() for item in values)


def _check_observation(item):
    if type(item) is not Observation:
        raise ValueError("invalid observation")
    _text(item.source)
    _text(item.predicate)
    _binding(item.scope)
    if type(item.value) is not bool or type(item.complete) is not bool:
        raise ValueError("invalid observation")
    _whole(item.usable_until)
    if item.copy_of is not None:
        _text(item.copy_of)
    control = item.control
    if control is not None and (type(control) is not frozenset or not control or any(
            type(part) is not str or not part.strip() for part in control)):
        raise ValueError("invalid control")


def _check_policy(policy):
    if type(policy) is not Policy:
        raise ValueError("invalid policy")
    _text(policy.party)
    _text(policy.use)
    _whole(policy.limit)
    if type(policy.sources_each) is not int or policy.sources_each < 1:
        raise ValueError("invalid independence requirement")
    paths = (policy.needed,) + tuple(policy.alternatives)
    if not paths or any(not path or not _named(path) for path in paths):
        raise ValueError("invalid policy paths")
    pairs = policy.answers
    if type(pairs) is not tuple or any(
            type(pair) is not tuple or len(pair) != 2 or not _named(pair) for pair in pairs):
        raise ValueError("invalid source map")
    held = policy.assumption
    if held is None:
        return
    if type(held) is not Assumption:
        raise ValueError("invalid assumption")
    _text(held.premise)
    _text(held.bearer)
    _whole(held.limit)


def _same(question, scope):
    return all(getattr(scope, name) == getattr(question, name) for name in _BIND)


def _seats(groups):
    unique = tuple(dict.fromkeys(groups))
    if len(unique) > 12:
        raise ValueError("too many control groups")
    best = 0
    for mask in range(1 << len(unique)):
        picked = [unique[i] for i in range(len(unique)) if mask >> i & 1]
        if all(a.isdisjoint(b) for i, a in enumerate(picked) for b in picked[i + 1:]):
            best = max(best, len(picked))
    return best


def _keep(observations, question, allowed, tick):
    """Keep the longest-lived usable report for each source, predicate and value."""
    notes, best = [], {}
    for item in observations:
        _check_observation(item)
        if item.copy_of:
            notes.append("copy")
            continue
        usable = (
            _same(question, item.scope)
            and (item.source, item.predicate) in allowed
            and item.complete
            and tick < item.usable_until
        )
        known = item.control is not None
        control = tuple(sorted(item.control)) if known else ()
        rank = (usable, item.usable_until, known, control)
        key = (item.source, item.predicate, item.value)
        if key not in best or rank > best[key][0]:
            best[key] = (rank, item)
    chosen = []
    for (usable, _until, _known, _control), item in best.values():
        if usable:
            if item.control is None:
                # A missing control group can still answer. It cannot fill a seat.
                notes.append("unknown independence")
            chosen.append(item)
            continue
        if not _same(question, item.scope) or (item.source, item.predicate) not in allowed:
            continue
        notes.append("incomplete" if not item.complete else "expired")
    return chosen, notes


def _fact(name, values, groups, need):
    if not values:
        return "GAP", (f"a complete in-time observation of {name}",)
    if len(values) > 1:
        return "CONFLICT", ()
    if False in values:
        return "NO", ()
    winning = [group for value, group in groups if value is True]
    counted = _seats(winning)
    if counted >= need:
        return "YES", ()
    if counted:
        return "GAP", ("an observation whose control group is disjoint from those already used",)
    return "GAP", ("a stated independent control group for a missing premise",)


def _way(predicates, votes, groups, need):
    """Every fact in one way must hold. One no closes that way only."""
    stats = [_fact(name, votes.get(name, ()), groups.get(name, ()), need) for name in predicates]
    words = [word for word, _needs in stats]
    if "CONFLICT" in words:
        return "CONFLICT", ()
    if "NO" in words:
        return "NO", ()
    if "GAP" in words:
        found = []
        for word, items in stats:
            if word == "GAP":
                found.extend(items)
        return "GAP", tuple(dict.fromkeys(found))
    return "YES", ()


def _join(results):
    """A complete yes answers the question. No requires every way to be no."""
    words = [word for word, _needs in results]
    if "YES" in words:
        return "YES", "independent observations", ()
    if "CONFLICT" in words:
        return "CONFLICT", "contradiction", ()
    if words and all(word == "NO" for word in words):
        return "NO", "refuted", ()
    found = []
    for word, items in results:
        if word == "GAP":
            found.extend(items)
    needs = tuple(dict.fromkeys(found))
    if any(item.startswith("a complete") for item in needs):
        names = [item.removeprefix("a complete in-time observation of ")
                 for item in needs if item.startswith("a complete")]
        return "GAP", "missing:" + ",".join(names), needs
    if any("disjoint" in item for item in needs):
        return "GAP", "shared control", needs
    return "GAP", "unknown independence", needs


def _used(chosen, paths, results, conclusion, extra):
    if conclusion == "NO":
        names = {name for path in paths for name in path}
    elif conclusion == "YES":
        names = {name for path, item in zip(paths, results) if item[0] == "YES" for name in path}
    elif conclusion == "CONFLICT":
        names = {name for path, item in zip(paths, results) if item[0] != "GAP" for name in path}
    else:
        names = {name for path, item in zip(paths, results) if item[0] == "GAP" for name in path}
    names = names | extra
    return tuple(item for item in chosen if item.predicate in names)


def _reasons(reason, notes):
    ordered = [reason]
    for name in _NOTES:
        if name in notes and name not in ordered:
            ordered.append(name)
    return tuple(ordered)


def _settled(conclusion, needs):
    if needs:
        return needs
    text = {
        "YES": "recheck the same evidence before use",
        "NO": "a correction from the source of the refuting observation",
        "CONFLICT": "the conflict procedure the parties already accepted",
    }
    return (text[conclusion],)


def appraise(question, observations, policy, tick):
    _binding(question)
    _check_policy(policy)
    _whole(tick)
    chosen, notes = _keep(observations, question, set(policy.answers), tick)
    votes, groups = {}, {}
    for item in chosen:
        votes.setdefault(item.predicate, set()).add(item.value)
        if item.control is not None:
            groups.setdefault(item.predicate, []).append((item.value, item.control))
    paths = (policy.needed,) + tuple(policy.alternatives)
    results = [_way(path, votes, groups, policy.sources_each) for path in paths]
    conclusion, reason, needs = _join(results)
    assumptions, extra = (), set()
    premise = policy.assumption
    if premise is not None and conclusion == "GAP" and votes.get(premise.premise) == {True}:
        assumptions, extra = (premise,), {premise.premise}
    used = _used(chosen, paths, results, conclusion, extra)
    fresh = [item.usable_until for item in used]
    return Appraisal(
        conclusion, _reasons(reason, notes), used, assumptions, _settled(conclusion, needs),
        min(fresh) if fresh else None, question.purpose, policy,
    )


def may_rely(appraisal, policy, party, use, amount, tick):
    """A positive answer is no permission.

    The caller still needs current standing (CORE-102) and every other gate
    before an effect.
    """
    if type(appraisal) is not Appraisal:
        raise ValueError("invalid appraisal")
    _check_policy(policy)
    _text(party)
    _text(use)
    _whole(amount)
    _whole(tick)
    held = appraisal.assumptions[0] if appraisal.assumptions else None
    if appraisal.policy != policy:
        return Reliance(False, "appraised under another policy", None)
    if party != policy.party or use != policy.use or use != appraisal.purpose:
        return Reliance(False, "different party or use", None)
    if appraisal.fresh_until is not None and tick >= appraisal.fresh_until:
        return Reliance(False, "expired before use", None)
    if appraisal.conclusion == "YES":
        if amount > policy.limit:
            return Reliance(False, "above the policy limit", None)
        return Reliance(True, "evidence covers this use", None)
    if appraisal.conclusion == "GAP" and held is not None and party == held.bearer:
        if amount > held.limit:
            return Reliance(False, "assumption above its limit", held)
        return Reliance(True, "named assumption", held)
    return Reliance(False, "not established", held)


def observation_from_receipt(package, purchase, owner, verify, scope, usable_until):
    """A checked commerce receipt shows that this issuer said so. Nothing more.

    The value is True for a final effect and False for a closed or reversed one.
    A pending receipt answers nothing, so it stays incomplete.
    """
    body = validate(package, purchase, owner, verify)
    _binding(scope)
    _whole(usable_until)
    return Observation(
        source=owner.issuer, control=frozenset({owner.issuer}), scope=scope,
        predicate="issuer_said", value=body["disposition"] == "EFFECT_FINAL",
        complete=body["disposition"] != "PENDING", usable_until=usable_until,
    )
