# SPINE composition boundary

## Baseline at eb05b1b

CORE-02, CORE-03 and the promotion and projection contracts on pages 102–104
require an authority check when committing current state. The original
`wwaa_core/spine.py` keeps heads in memory and separates ingress, adjudication
and release. `tests/test_protocol_invariants.py` checks those roles. It accepts
no dependency list, retract or replica operation. A reader caching A1 and then promoting
B1 after A1 is withdrawn has no enforceable dependency in that API.

The opt-in journal tests two connections to the same local authority.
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

### Expected heads and withdrawal

`read_head(name)` reads a revision and its payload together. An absent head
returns `None`. A current JSON null returns `(revision, None)`. The original
`read(name)` returns only the payload and cannot distinguish these cases.
Pass the observed revision to `stage(..., expected=revision)` for a correction.
Omitting `expected` or passing `None` requires absence at staging. The journal
checks this condition again during evaluation and inside the decision transaction.

A candidate for an absent name binds the last promotion of that name, if any.
An intervening creation and withdrawal invalidates the pending candidate even
when a parent withdrawal removed that head indirectly. Other names can still
progress. After withdrawal, reconsider the evidence and stage again. Identical
payloads can receive a fresh revision so an old dependent cannot silently
attach to the new head. Retrying a committed operation returns its historical
sequence. It cannot promote the old revision again.

This change affects local candidate identity only. Prior decisions, operation
replays and current heads retain their original identifiers. A pending legacy
candidate for an absent name has no record of intervening promotions. If that
name was ever promoted, the adjudicator requires fresh staging. Corrections
tied to a specific revision and candidates for unused names keep their
original identifiers. Upgrade every writer together. Older writers do not
check this condition. An observation
made before staging cannot reserve absence across a gap in client activity.

### Initializing and recovering the projection

`projected(cache, name)` returns `("UNCERTAIN", None)` for a missing file,
an uninitialized cache or a missing cursor. It does not create the cache.
`advance(cache, 0)` records an empty prefix and binds a new cache to its
tenant. It cannot rewind a populated cursor. Only a matching authoritative
tip and head permit a `CURRENT` or `ABSENT` result. A nonempty projection
without a cursor must be rebuilt in a fresh file by replaying from sequence 1.
Keep the original journal and its complete decision history available.

### Tested scope

Two forced orders cover retraction before and after commitment of the answer.
A second dependent stands for a queued job, without an external dispatch.
An independent connection compares actual heads and edges against an expected
set. The fixture deliberately trusts a stale cache once and observes failure.
It restores the projection only. Recovery requires the original journal and
a reachable authority. No network witness, branch merge, licensed use,
royalty processor, issuer rollover or cross-owner consistency is asserted.
