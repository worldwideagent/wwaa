# SPINE composition boundary

## Baseline at eb05b1b

CORE-02, CORE-03 and the promotion and projection contracts on pages 102–104
require an authority check when committing current state. The original
`wwaa_core/spine.py` keeps heads in memory and separates ingress, adjudication
and release. `tests/test_protocol_invariants.py` checks those roles. It accepts
no dependency list, retract or replica operation. This is a missing capability,
not evidence of a tested branch merge. A reader caching A1 and then promoting
B1 after A1 is withdrawn has no enforceable dependency in that API.

The new opt-in boundary will test two connections to the same local authority.
An independently restored authority, disconnected branch or remote owner needs
separate fencing. Do not use a projection or an old file as that authority.
## Local composition regression

Run `python -m pytest -q tests/test_spine_composition.py`. The opt-in
`StateJournal` in `wwaa_core.spine_journal` supports one trusted writer file
per tenant, with multiple local connections and no remote branches. Only the
adjudicator calls decide. Stage and evaluate cannot approve. Operations bind
the request, including the expected head and exact parent revisions. All
dependent heads are withdrawn transactionally on correction or retraction.
The decision sequence doubles as a local outbox. The replica pulls a contiguous
prefix, never a caller-supplied value. Reads that disagree with the authority
are uncertain. The caller must still use decide for a dependent promotion.

Two forced orders cover retraction before and after commitment of the answer.
A second dependent stands for a queued job, without an external dispatch.
An independent connection compares actual heads and edges against an expected
set. The fixture deliberately trusts a stale cache once and observes failure.
It restores the projection only. Recovery requires the original journal and
a reachable authority. No network witness, branch merge, licensed use,
royalty processor, issuer rollover or cross-owner consistency is asserted.
