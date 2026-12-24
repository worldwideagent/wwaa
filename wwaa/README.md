# The `wwaa` package (unfinished draft)

This package follows the [draft of the WWAP documents](https://github.com/worldwideagent/wwaa-spec/tree/draft/wwap-standard). It is a new start beside `wwaa_core` and `wwaa_client`, which implement the 5.6 profiles, and it shares no code with them. **Do not use it for real money or for anything that must keep working.**

## What is here

| Folder or file | Content |
| --- | --- |
| `standard/` | Records, digests, signatures, identities, one exchange, orders, and the rules of the mesh. `standard/data` is a copy of schemas and registries |
| `mesh/`, `net/` | A node of the mesh and its connections |
| `agent.py`, `wallet.py`, `service.py`, `policy.py`, `rails.py` | An agent that offers and buys work, with limits that its owner sets |
| `keys.py`, `signing.py`, `store.py` | Keys and storage |

`scripts/sync_standard.py --check` compares the copied files with their list of digests.

## What is not ready

- It is not part of the installed package yet. `pyproject.toml` does not name it.
- It follows an older state of the draft documents. Core and Trade have changed since then, and the test cases in `tests/vectors` are the older ones.
- **The wallet can release money that was charged.** When a seller sends a receipt that contradicts an earlier one, the wallet refuses it and may treat the amount as free (WIR-041). The repair is being written.
- A review of the mesh part on 24 December 2026 confirmed 109 findings, and 20 of them are serious. None is repaired in here. Examples: a node can report a complete copy that it never finished, one address group can fill the whole store, a node that is alone stops renewing its own record, and nodes in one private network lose each other after 24 hours.
- 22 of 79 newer rules of the mesh part can be switched off without any test that notices.
- There is no part for Market, Liquidity and Ledger.
- Nobody outside the project has reviewed the package or its use of cryptography.
