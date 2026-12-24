"""Optional evidence appraisal; a positive result grants no permission."""
from dataclasses import dataclass
from itertools import combinations
from .commerce import validate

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
    scope: Scope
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
    question: Question
    appraised_at: int
    conflicts: tuple
    refuted: tuple
@dataclass(frozen=True)
class Reliance:
    rely: bool
    reason: str
    assumption: Assumption | None
    def __bool__(self):
        return self.rely
def _text(value):
    if type(value) is not str or not value.strip():
        raise ValueError("invalid text")
def _whole(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid number")
def _check_scope(scope):
    if type(scope) is not Scope:
        raise ValueError("invalid scope")
    for name in ("operation", "unit", "terms", "audience", "purpose"):
        _text(getattr(scope, name))
    _whole(scope.time)
def _check_question(question):
    if type(question) is not Question:
        raise ValueError("invalid question")
    _text(question.proposition)
    _check_scope(question.scope)
def _named(values):
    return type(values) is tuple and all(type(item) is str and item.strip() for item in values)
def _check_observation(item):
    if type(item) is not Observation:
        raise ValueError("invalid observation")
    _text(item.source)
    _text(item.predicate)
    _check_scope(item.scope)
    if type(item.value) is not bool or type(item.complete) is not bool:
        raise ValueError("invalid observation")
    _whole(item.usable_until)
    if item.copy_of is not None:
        _text(item.copy_of)
    control = item.control
    if control is not None and (type(control) is not frozenset or not control or any(type(part) is not str or not part.strip() for part in control)):
        raise ValueError("invalid control")
def _check_policy(policy):
    if type(policy) is not Policy:
        raise ValueError("invalid policy")
    _text(policy.party)
    _text(policy.use)
    _whole(policy.limit)
    if type(policy.sources_each) is not int or policy.sources_each < 1:
        raise ValueError("invalid independence requirement")
    if type(policy.alternatives) is not tuple:
        raise ValueError("invalid policy paths")
    if any(not path or not _named(path) for path in (policy.needed,) + tuple(policy.alternatives)):
        raise ValueError("invalid policy paths")
    if type(policy.answers) is not tuple or any(type(pair) is not tuple or len(pair) != 2 or not _named(pair) for pair in policy.answers):
        raise ValueError("invalid source map")
    held = policy.assumption
    if held is None:
        return
    if type(held) is not Assumption:
        raise ValueError("invalid assumption")
    _text(held.premise)
    _text(held.bearer)
    _whole(held.limit)
    if held.limit > policy.limit:
        raise ValueError("assumption limit exceeds policy limit")
def _independent(groups, need):
    unique = tuple(dict.fromkeys(groups))
    if len(unique) > 12:
        raise ValueError("too many control groups")
    if len(unique) < need:
        return False
    return any(all(a.isdisjoint(b) for i, a in enumerate(picked) for b in picked[i + 1:])
               for picked in combinations(unique, need))
def _keep(observations, question, allowed, tick):
    buckets, notes = {}, []
    for item in observations:
        _check_observation(item)
        if item.scope != question.scope or (item.source, item.predicate) not in allowed:
            continue
        if item.copy_of:
            notes.append("copy")
            if item.value is True:
                continue
        buckets.setdefault((item.source, item.predicate, item.value), []).append(item)
    chosen = []
    for rows in buckets.values():
        usable = [item for item in rows if item.complete and tick < item.usable_until]
        if not usable:
            item = max(rows, key=lambda row: row.usable_until)
            notes.append("incomplete" if not item.complete else "expired")
            continue
        control = None if any(row.control is None for row in usable) else frozenset().union(*(row.control for row in usable))
        chosen.append((tuple(dict.fromkeys(usable)), control))  # the same report twice is one report
    return chosen, notes
def _fact(name, votes, groups, need):
    values = votes.get(name, set())
    if not values:
        return "GAP", name, "missing"
    if len(values) > 1:
        return "CONFLICT", name, ""
    if False in values:
        return "NO", name, ""
    controls = groups.get(name, ())
    if _independent([group for group in controls if group is not None], need):
        return "YES", name, ""
    if None in controls:
        return "GAP", name, "unknown"
    if len(controls) < need:
        return "GAP", name, "sources"
    return "GAP", name, "shared"
def _join(paths, ways, facts):
    if "YES" in ways:
        return "YES", ()
    if "CONFLICT" in ways:
        return "CONFLICT", ()
    if all(kind == "NO" for kind in ways):
        return "NO", ()
    gaps = [facts[name] for path, kind in zip(paths, ways) if kind == "GAP" for name in path if facts[name][0] == "GAP"]
    return "GAP", tuple(dict.fromkeys(gaps))
def _wording(conclusion, gaps, notes):
    phrases = {
        "missing": ("missing:{}", "a complete in-time observation of {}"),
        "sources": ("too few independent sources: {}", "another independent observation of {}"),
        "shared": ("shared control: {}", "an observation of {} with disjoint control"),
        "unknown": ("unknown independence: {}", "a stated independent control group for {}"),
    }
    if conclusion == "GAP":
        reasons = [phrases[detail][0].format(name) for _kind, name, detail in gaps]
        settles = [phrases[detail][1].format(name) for _kind, name, detail in gaps]
    else:
        reasons = [{"YES": "independent observations", "NO": "refuted", "CONFLICT": "contradiction"}[conclusion]]
        settles = [{"YES": "recheck the same evidence before use", "NO": "a correction from the source of the refuting observation", "CONFLICT": "the conflict procedure the parties already accepted"}[conclusion]]
    reasons.extend(note for note in ("copy", "incomplete", "expired", "unknown independence") if note in notes and note not in reasons)
    return tuple(reasons), tuple(settles)
def appraise(question, observations, policy, tick):
    _check_question(question)
    _check_policy(policy)
    _whole(tick)
    paths = (policy.needed,) + tuple(policy.alternatives)
    premise = policy.assumption
    names = {name for path in paths for name in path}
    if premise is not None:
        names.add(premise.premise)
    allowed = {(source, name) for source, name in policy.answers if name in names}
    chosen, notes = _keep(observations, question, allowed, tick)
    votes, groups = {}, {}
    for rows, control in chosen:
        item = rows[0]
        votes.setdefault(item.predicate, set()).add(item.value)
        if item.value is True:
            groups.setdefault(item.predicate, []).append(control)
            if control is None:
                notes.append("unknown independence")
    facts = {name: _fact(name, votes, groups, policy.sources_each) for name in names}
    ways = [next((kind for kind in ("CONFLICT", "NO", "GAP") if kind in [facts[name][0] for name in path]), "YES") for path in paths]
    conclusion, gaps = _join(paths, ways, facts)
    conflicts = tuple(sorted(name for name in names if facts[name][0] == "CONFLICT"))
    refuted = tuple(sorted(name for name in names if facts[name][0] == "NO"))
    assumptions = ()
    if premise is not None and conclusion == "GAP" and votes.get(premise.premise) == {True}:
        assumptions = (premise,)
    visible = set(conflicts) | set(refuted) | ({premise.premise} if assumptions else set())
    if conclusion == "YES":
        basis = {name for path, kind in zip(paths, ways) if kind == "YES" for name in path}
    elif conclusion in ("NO", "CONFLICT"):
        basis = set(names)
    else:
        basis = {name for path, kind in zip(paths, ways) if kind == "GAP" for name in path}
    used = tuple(item for rows, _control in chosen for item in rows if item.predicate in visible | basis)
    # An assumption ends with the report that supports its premise. A source lasts as long as its last usable report.
    lasting = basis | {held.premise for held in assumptions}
    fresh = [max(item.usable_until for item in rows) for rows, _control in chosen if rows[0].predicate in lasting]
    reasons, settles = _wording(conclusion, gaps, notes)
    return Appraisal(conclusion, reasons, used, assumptions, settles, min(fresh) if fresh else None, question.scope.purpose, policy, question, tick, conflicts, refuted)
def may_rely(appraisal, question, policy, party, use, amount, tick):
    """Return whether this appraisal covers the proposed use, not permission."""
    if type(appraisal) is not Appraisal:
        raise ValueError("invalid appraisal")
    _check_question(question)
    _check_policy(policy)
    _text(party)
    _text(use)
    _whole(amount)
    _whole(tick)
    held = appraisal.assumptions[0] if appraisal.assumptions else None
    if appraisal.question != question:
        return Reliance(False, "different question", None)
    if appraisal.policy != policy:
        return Reliance(False, "appraised under another policy", None)
    if party != policy.party or use != policy.use or use != appraisal.purpose:
        return Reliance(False, "different party or use", None)
    if tick < appraisal.appraised_at:
        return Reliance(False, "before appraisal", None)
    if appraisal.fresh_until is not None and tick >= appraisal.fresh_until:
        return Reliance(False, "expired before use", None)
    if appraisal.conclusion == "YES":
        return Reliance(amount <= policy.limit, "evidence covers this use" if amount <= policy.limit else "above the policy limit", None)
    if appraisal.conclusion == "GAP" and held is not None and party == held.bearer:
        allowed = amount <= held.limit
        return Reliance(allowed, "named assumption" if allowed else "assumption above its limit", held)
    return Reliance(False, "not established", held)
def observation_from_receipt(package, purchase, owner, verify, scope, usable_until):
    """Turn a checked receipt into a statement by its issuer, nothing more."""
    body = validate(package, purchase, owner, verify)
    _check_scope(scope)
    _whole(usable_until)
    if scope.operation != purchase.intent.operation_id or scope.terms != purchase.intent.terms_cid:
        raise ValueError("receipt scope differs from purchase")
    if body["disposition"] == "EFFECT_REVERSED":
        # It happened and was taken back, perhaps in part. Neither True nor False says that.
        raise ValueError("a reversed effect needs a statement of its own")
    return Observation(source=owner.issuer, control=frozenset({owner.issuer}), scope=scope, predicate="issuer_said", value=body["disposition"] == "EFFECT_FINAL", complete=body["disposition"] != "PENDING", usable_until=usable_until)
