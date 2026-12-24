# Evidence and reliance

This optional, experimental helper applies proposed CORE-103, which nobody has ratified. It separates observations, conclusions and accepted trust when you must decide whether evidence covers a proposed use. A **YES grants no permission**: the caller must still check standing, authority and every other gate.

```python
from wwaa_core.reliance import (
    Assumption, Observation, Policy, Question, Scope, appraise, may_rely,
)

scope = Scope(
    operation="stay-17", unit="room-4", terms="terms-1",
    audience="guest-a", purpose="status", time=100,
)
question = Question(proposition="allocated while open", scope=scope)
trust = Assumption(premise="issuer_said", bearer="guest-a", limit=8)
policy = Policy(
    needed=("allocated", "open"),
    answers=(
        ("monitor", "allocated"), ("calendar", "open"),
        ("audit", "open"), ("inn", "issuer_said"),
    ),
    party="guest-a", use="status", limit=8, assumption=trust,
)

def report(source, predicate, value, control):
    return Observation(
        source=source, predicate=predicate, value=value, scope=scope,
        control=frozenset({control}), complete=True, usable_until=110,
    )

monitor = report("monitor", "allocated", True, "inspector")
opened = report("calendar", "open", True, "registrar")
closed = report("calendar", "open", False, "registrar")
contradiction = report("audit", "open", False, "auditor")
inn = report("inn", "issuer_said", True, "inn")

yes = appraise(question, (monitor, opened), policy, 100)
gap = appraise(question, (monitor, inn), policy, 100)
no = appraise(question, (closed,), policy, 100)
conflict = appraise(question, (monitor, opened, contradiction), policy, 100)
decision = may_rely(gap, question, policy, "guest-a", "status", 8, 100)

print(yes.conclusion, gap.conclusion, no.conclusion, conflict.conclusion)
print(decision.rely, decision.reason, decision.assumption.premise)
# YES GAP NO CONFLICT
# True named assumption issuer_said
```

`alternatives` holds other complete ways to answer the same question. `sources_each` is the number of sources with disjoint control required for each affirmative predicate. `control=None` means unknown independence and fills no seat. A usable affirming copy fills no seat; a usable authorized refuting copy still counts.

| What it checks | What it cannot know |
| --- | --- |
| Scope, named authority, completeness and expiry | Whether a report is true |
| Contradictions, refutations, alternatives and missing evidence | Who has authority to act |
| Disjoint control groups and unknown independence | Undisclosed common control |
| Question, policy, party, use, amount and appraisal time at reliance | Current standing or later corrections |
| A named, bounded assumption on a GAP | Whether the assumption is justified |

`observation_from_receipt` converts a validated receipt into an `issuer_said` observation only after checking its operation and terms against the purchase. It says True for a final effect and False for a slice that the issuer closed unused. A pending receipt remains incomplete. A reversed effect is refused, because it happened and was taken back, perhaps in part, and one yes or no cannot say that.

Callers must inspect `Appraisal.conclusion`, `conflicts`, `refuted`, `reasons`, `used`, `assumptions`, `settles` and `fresh_until`. `conflicts` and `refuted` remain populated even when another way is YES. `Reliance.rely` is the decision; also read `reason` and `assumption`. `bool(Reliance)` returns `rely`.

A question's `scope.audience` says who may see it, not who may rely. Reusing an appraisal requires the same `Question`; `may_rely` refuses a different question or policy, an earlier time, expired evidence, an assumption whose supporting report has expired, or an amount above the applicable limit.
