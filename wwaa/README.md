# The `wwaa` package (unfinished draft)

This package follows the [draft of the WWAP documents](https://github.com/worldwideagent/wwaa-spec/tree/draft/wwap-standard). It is a new start beside `wwaa_core` and `wwaa_client`, which implement the 5.6 profiles, and it shares no code with them. **Do not use it for real money or for anything that must keep working.**

## Try it in a separate environment

Use Python 3.11 or later and a checkout of the SDK draft. From the repository root run

```sh
python3 -m venv .venv-draft
.venv-draft/bin/python -m pip install ./wwaa
.venv-draft/bin/python -I scripts/check_installed_draft.py
```

This builds a local distribution named `wwaa-wwap-draft`. Import it as `wwaa`.
The version labels a development build. Record the Git revision when sharing
results. The root project still installs the 5.6 SDK separately.

The last command runs offline. It checks every installed registry and schema,
drops a reply on a local network and reopens the caller. The recovered
answer costs 0.40 in test credits once. The Python signature implementation
can take a little time. No native liboqs or payment account is required.

## What is here

| Folder or file | Content |
| --- | --- |
| `standard/` | Records, digests, signatures, identities, one exchange, orders, and the rules of the mesh. `standard/data` is a copy of schemas and registries |
| `mesh/`, `net/` | A node of the mesh and its connections |
| `agent.py`, `wallet.py`, `service.py`, `policy.py`, `rails.py` | An agent that offers and buys work, with limits that its owner sets |
| `keys.py`, `signing.py`, `store.py` | Keys and storage |

## Reproduce the draft cases

This checkout uses [WWAP draft 35eafeb](https://github.com/worldwideagent/wwaa-spec/tree/35eafeb65f9a738b91cd5d45cb1e519433da31ea/standard).
Its shared registry covers several documents. A name in the registry does
not imply that this SDK implements the corresponding service.

| Document | Published cases | What the tests exercise |
| --- | ---: | --- |
| Core | 848 | Records, authority, money, signed decisions, recovery after reply loss |
| Trade | 898 | Orders, pauses, deadlines, balances, debt, claims and settlement decisions |
| Mesh | 1,281 | Publication, copying, discovery, withdrawals, reports and local choices |

Run from the root of this checkout with the Python test dependencies installed.
If you have a separate checkout of the draft at that revision, the second
command compares to its source. The first works offline with this copy alone.

```sh
python scripts/sync_standard.py --check
python scripts/sync_standard.py ../wwaa-spec/standard --documents core trade mesh --check
python -m pytest -q tests/standard/test_*_vectors.py
```

Core runs once in Python and again with liboqs when available. Some histories
also run after serialization. The table counts published inputs once each.
For the state machines, local network and persistence checks, run
`python -m pytest -q tests/standard tests/test_mesh*.py`. The slow simulations
can be selected separately with `-m slow` or excluded with `-m "not slow"`.

## What is not ready

- Independent qualification remains open. Trade includes decision rules for a keeper. An operator still needs to verify authority, persist the records and coordinate external effects.
- The mesh review of 24 December 2026 identified 109 findings, including 20 serious ones. Changes since then include checking an offered copy by reading it back, saving refusal decisions across restarts and scheduling renewals. The full review and coverage checks still need to be repeated. Do not infer a count of findings closed from the vector results.
- The store has no setting for a retired digest algorithm. Some wallet and service lookups still read a whole table.
- Market, Liquidity and Ledger services are outside this package. Some Ledger records can be carried over the mesh.
- The package and its use of cryptography still need outside review.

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
