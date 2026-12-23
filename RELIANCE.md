# Evidence and reliance

A signed report can be true and still not answer the question you have to act on. This helper takes reports you already hold, applies a policy you already accepted, and says yes, no, gap, or conflict.

It is an experimental, optional helper for proposed CORE-103. A yes is not permission to act. Before an effect, the caller still needs current standing (CORE-102) and every other gate.

```python
from wwaa_core.reliance import Observation, Policy, Question, appraise

question = Question(
    proposition="allocated while open",
    operation="stay-17",
    unit="room-4",
    terms="terms-1",
    audience="guest-a",
    purpose="status",
    time=100,
)
policy = Policy(
    needed=("allocated", "open"),
    answers=(("monitor", "allocated"), ("calendar", "open")),
    party="guest-a",
    use="status",
    limit=8,
)
scope = question.scope()
monitor = Observation(
    source="monitor", control=frozenset({"inspector"}), scope=scope,
    predicate="allocated", value=True, complete=True, usable_until=110,
)
open_room = Observation(
    source="calendar", control=frozenset({"registrar"}), scope=scope,
    predicate="open", value=True, complete=True, usable_until=110,
)
closed_room = Observation(
    source="calendar", control=frozenset({"registrar"}), scope=scope,
    predicate="open", value=False, complete=True, usable_until=110,
)
yes = appraise(question, (monitor, open_room), policy, 100)
gap = appraise(question, (monitor,), policy, 100)
no = appraise(question, (closed_room,), policy, 100)
```

`yes.conclusion` is YES. `gap.conclusion` is GAP. `no.conclusion` is NO. A no on one way to answer the question does not close a different way.

| What it checks | What it cannot know |
| --- | --- |
| Each required fact is present, on time, and from a named source. A pending receipt answers nothing | Whether that report is actually true |
| A no closes the question only when every way is no | Who may act, or whether standing is current |
| How many named sources of one fact have disjoint control groups | Any gate besides this policy |

`may_rely(appraisal, policy, party, use, amount, tick)` answers for one party, one use and one amount. It refuses an appraisal that was made under another policy or whose evidence has expired. A report marked `copy_of` is left out, and the reasons say so.

Run this from the SDK repository root:

```sh
python -m pytest tests/test_reliance.py tests/test_reliance_limits.py
```
