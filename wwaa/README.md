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
- It follows older states of the draft documents. Core is from 24 December 2026 with 752 cases, and the draft has 848 now. Trade and Mesh are older, and so are their cases in `tests/vectors`.
- A review of the mesh part on 24 December 2026 confirmed 109 findings, and 20 of them are serious. None is repaired in here. Examples: a node can report a complete copy that it never finished, one address group can fill the whole store, a node that is alone stops renewing its own record, and nodes in one private network lose each other after 24 hours.
- 22 of 79 newer rules of the mesh part can be switched off without any test that notices.
- Two tests fail, and both are left as they are. `test_allowances[pause-that-began-after-the-end]` is a Trade case of an older draft that contradicts the newer rule for a pause in Core. `test_an_old_receipt_is_shown_until_the_buyer_sends_a_later_one` shows a gap in the draft itself: after a refund, the buyer holds a newer receipt than the one that the operation names, and a seller that lost its records does not take them back.
- The store has no setting for a retired digest algorithm.
- Some lookups of the wallet and the service read a whole table. With many thousand purchases they get slow.
- There is no part for Market, Liquidity and Ledger.
- Nobody outside the project has reviewed the package or its use of cryptography.
