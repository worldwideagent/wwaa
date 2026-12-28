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

## Check a live purchase with a Go peer

[The peer](https://github.com/worldwideagent/wwaa-node/blob/455fd4ce7b301bb0d1a77b8d8501519effcb3976/internal/wwap/core_peer_test.go)
is a test program from the separate Go implementation. Use a local checkout
of that revision of [wwaa-node](https://github.com/worldwideagent/wwaa-node/tree/455fd4ce7b301bb0d1a77b8d8501519effcb3976)
at `../wwaa-node`, Go 1.27, and the Python test dependencies. Run from the
root of this SDK checkout. The test uses the draft package here.

```sh
peer_dir=$(mktemp -d)
(cd ../wwaa-node && go test -c -o "$peer_dir/core.test" ./internal/wwap)
WWAA_CORE_PEER="$peer_dir/core.test" python -m pytest -q tests/test_live_core.py
```

All three tests use real signatures, fresh identities, temporary stores
and HTTPS on IPv4 loopback. Each peer computes the digests of the quote,
acceptance, answer, receipt and raw content. The driver compares them.
Each purchase must cost 40 units of `test:credit` at exponent 2. These
units have no value.

- Go buys an echo from Python. Reusing a lookup nonce fails. Repeating
  the acceptance returns the same decision. Another key cannot spend the
  quote again. Closing the completed operation returns no content.
- The Python provider process exits after committing the sale, before
  sending the reply. Go checks the identity at the replacement endpoint
  and recovers the sale. The service must have run exactly once.
- The Go provider drops the reply and reopens its journal. The Python
  agent recovers by lookup. Reopening the agent and asking the same
  question works with the server gone.

The tests skip when `WWAA_CORE_PEER` is unset. They exercise one Core
service on one machine, without mesh discovery or an external record keeper.
