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
