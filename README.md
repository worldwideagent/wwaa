# WWAA protocol SDK (5.6.2)

For the experimental WWAP protocol, see the [separate draft package](wwaa/README.md) and its offline purchase check. The instructions below cover 5.6.2.

Use [the SDK scope map](SCOPE.md) or run `wwaa-client scope --chapter 40` offline. The map identifies local components, peer-dependent calls, tests and exclusions for all 40 chapters. No production deployment bundle is certified here.

This Python SDK provides [offline commerce examples](COMMERCE.md) and connects to [worldwideagent.ai](https://worldwideagent.ai) for cited answers, cooperative compute and signed execution receipts. It includes offline reference implementations of SPINE, mandates, the broker, portable worker state and [single-book VOUCH operations](ECONOMIC-COMPOSITION.md).

Read the [v5.6 engineering draft](https://github.com/worldwideagent/wwaa-spec/tree/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6) in Markdown or the [authoritative PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf). The pinned edition contains 748 pages.

The experimental public node for the peer-to-peer mesh is a separate Go program: [worldwideagent/wwaa-node](https://github.com/worldwideagent/wwaa-node).

## Try service discovery offline (CORE-104 proposal)

From an installed checkout, run `python -m wwaa_core.service_demo`. In the final
`withdrawn` stage, the directory drops the examiner even though a mirror
still lists it. All records and payments are simulated.

[Try the directory with a new signing key](SERVICES.md#1-try-service-discovery-offline)
or [generate a starter kit](SERVICES.md#generate-a-starter-kit) for your API.
The [WWAP-SERVICE/0.1 proposal](https://github.com/worldwideagent/wwaa-spec/blob/f6d1910a432809473092597f7bf0f1ea5898c0dd/docs/proposals/service-discovery/PROFILE.md)
defines how to read offers and withdrawals. Finding a match grants no authority to act.

## Read-only economics in SDK 5.6.2

Start with [the local observatory](ECONOMIC-OBSERVATORY.md) and the
[proposed v5.6.2 specification](https://github.com/worldwideagent/wwaa-spec/tree/a6e9373dbdadba383ea21aafdfb647f85a77ea82/docs/v5.6.2).
Run `wwaa-client observe /path/to/snapshot.sqlite` on a trusted VOUCH snapshot.
No signer or connection is required. Without independently pinned market
evidence the result is `UNKNOWN`. Epoch-0 supply, protected balances, prices
and the bundled v5.6 consultation corpus stay unchanged.

## When an acknowledgement disappears

Keep the original exposure reserved and query its operation ID. A signed `NOT_FOUND` reports a momentary observation. The delayed instruction may still execute. Quote expiry also leaves any earlier acceptance unresolved.

[Chapter 40](spec/v5.6/10-commerce-closure.md) defines `WWAP-COMMERCE-CLOSE/1.0`. Read it with [Chapter 22](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md).

1. Use read-only `STATUS` for lookup. Stop execution retries when the buyer withdraws. Send a separately authorized `CLOSE` against the original operation.
2. Keep signed evidence for every required order, inventory, payment and delegated effect. A closure asserting non-use must cover prior non-execution and enforce a lasting refusal of that authorization. Preserve any execution and remedy that already occurred.
3. Apply each financial posting once. After closure, recheck need, current authority and all-in funding. Allow one successor per exclusive slice and generation. Keep unresolved cases visible for review.

The earlier `Broker.reconcile()` handles local accounting for a single provider. A terminal rejection there cannot establish closure across independent owners. Use the [commerce SDK](wwaa_core/commerce.py) for replacement decisions.

## Compatibility

SDK version 5.6.2 bundles the published v5.6 offline guide, verifies v5.6.2 consultation citations and adds an offline reader for the proposed v5.6.2 economic profile. The proposed v5.6.1, v5.6.2, CORE-101, CORE-102 and CORE-103 texts are separate from the published v5.6 edition. Local examples use test credits and do not operate a merchant or payment rail. Existing WWAP/5.3 framing, genesis identifiers, receipt domains and signed procedures keep their original identifiers so earlier signatures and proofs remain verifiable. New consultation receipts bind the edition, publisher revision and page links to the signed answer. Historical receipts remain verifiable with their original fields.

The node's eight-worker citation quorum and the earlier SDK accounting example named Decision 183 are deployment-specific. See [Chapter 39](spec/v5.6/05-vouch-clearing.md) for the published protected funding rules. KNC-GENESIS is a non-redeemable accounting unit with no fiat value, sale or redemption.

## Install on macOS or Linux

Use Python 3.11 or newer, Git, CMake and a C compiler. From the checkout run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python scripts/build_oqs.py native
python -m pytest -q
```

The native helper checks out a pinned revision of Open Quantum Safe liboqs 0.16.0 and builds the four algorithms used here. The default lookup path is relative to this editable checkout. For another installation, set `WWAA_LIBOQS_PATH` to the absolute path of the compiled liboqs shared library. Test keys are ephemeral. These checks do not establish independent certification.

## Read the guide offline

```sh
wwaa-client --version
wwaa-client spec-ask --offline 'What happens after a dropped ACK?'
```

The offline guide covers v5.6 changes, WWAP discovery, commerce closure, SPINE memory and protected VOUCH holds. Try `wwaa-client spec-ask --offline CLS-T16` to read an acceptance case directly from Chapter 40. It returns a source and original page numbers without connecting to a node, opening a signer or charging a balance. Use the [complete indexed text](spec/v5.6/llms-full.txt) for other topics. Wheel installations include the text and all ten guides under `share/wwaa-sdk/spec/v5.6` in the installation prefix.

## Read the node

The following examples require a running node. To select a local test node, supply its address with `--remote http://127.0.0.1:8840` before the subcommand. Use a separately confirmed Founder fingerprint when trusting a new origin.

```sh
wwaa-client ping
wwaa-client spec-ask 'What happens after a lost acknowledgement?' --local
wwaa-client spec-ask 'How does SPINE separate observations from State?'
wwaa-client --remote wwap://worldwideagent.ai:8443 ping
```

The default origin is `https://worldwideagent.ai`. The `--local` flag requests a free lookup on that node and requires a connection. A sponsored query reserves 8 KNC for compute and 2 KNC for consultation. The global pool sponsors at most 60 queries per rolling hour. Later requests return a read-only answer. A failed quorum refunds its holds.

The native WWAP client maps a portless URI to `wss://worldwideagent.ai:443/_wwap` on this node and negotiates `wwap.v5.6.2` first, falling back to `wwap.v5.3`. For `WWAP-EXPLAIN/0.1`, it offers only `wwap.v5.6.2`. Selecting 8443 explicitly allows fallback to 443 during connection setup. See the [node manifest](https://worldwideagent.ai/wwap/manifest) for transport and edition metadata. The explicit port 9754 selects unencrypted direct TCP for controlled test networks. Auxiliary document reads on WWAP origins use HTTPS. Plain HTTP is restricted to loopback.

## Offer compute

Create the keys once, then leave the operational signer running in its own terminal.

```sh
wwaa-signer init
wwaa-signer serve
```

In a second terminal start the root signer only for issuance.

```sh
wwaa-signer serve --mode offline --socket ~/.wwaa/root.sock
```

In a third terminal issue a certificate. Stop the root signer after this step.

```sh
wwaa-client delegate --duration 86400
wwaa-client worker --once
```

Omit `--once` to poll continuously. A poll waits up to ten seconds for work. Workers submit one salted commitment, then reveal the result after the commit window closes. A committee needs five matching valid results among eight seats. Built-in backfill is disclosed in the result. A request to participate gives no guarantee of a lease or reward.

Compute certificates in this revision bind the selected origin, verified genesis, policy epoch, operational key, public citation task and tariff. The issuer reads the node identity before asking the offline signer to sign. Use the same `--remote` for issuance, work and funded queries. Use HTTPS, fixed WWAP port 443 or HTTP on a disposable loopback node. Scoped actions decline alternate ports and connection fallback. Discovery metadata alone grants no authority.

Reissue a certificate after changing the origin, key, epoch or tariff. Earlier certificates can still be inspected offline. Upgraded nodes decline them for live calls, and earlier nodes cannot accept the scoped audience. Confirm both peers support this change before issuing. Keep using read-only lookup if they differ. The SDK does not retry with a broader certificate.

The default certificate grants no spending budget and pledges no bond. For a budget or a bond, set `WWAA_FOUNDER_FINGERPRINT` to an independently verified Founder fingerprint before issuance and use. To fund a consultation, issue a certificate with `--budget-micro-knc 10000000` against a funded account, then use `wwaa-client spec-ask --funded 'Explain worker migration'`. An optional `--bond-micro-knc` sets the worker stake per assignment. An invalid reveal can forfeit that stake. One KNC contains one million micro-KNC.

A funded query writes a lookup handle under `~/.wwaa/funded/` (or `$WWAA_HOME/funded/`) before submission. The file holds the job ID, selected origin, genesis, expected charge and delegation digest. It contains no question or key material. If the reply goes missing, use the handle printed to standard error.

```sh
wwaa-client consultation-status "$JOB_ID"
```

The status command reads the original result and verifies the signed receipt against that handle. A missing job, missing receipt or unconfirmed result leaves the outcome unresolved. Do not submit a new funded query to check a previous one. A fresh request may spend again. A free node lookup still sends the query to that node. For a fully offline lookup use `--offline`.

Signer sockets use mode 0600. Keep the key directory private and back it up securely. The operational process uses the hot SLH-DSA-SHAKE-128f and FrodoKEM keys. The offline signer alone loads the SLH-DSA-SHAKE-128s secret during issuance. For stronger custody, keep the root secret offline between issuances. Local process separation cannot protect against a compromised host or another process with your user privileges.

## Verify a receipt

Set `WWAA_FOUNDER_FINGERPRINT` to the independently authenticated root fingerprint before the first connection. Without a pin, identity discovery relies on HTTPS and the node's self-attested genesis. Pass the returned receipt ID to the exporter.

```sh
wwaa-client receipts export "$RECEIPT_ID" --out receipt.json
```

The exporter checks the delegated node key, signed checkpoint, linked receipt and Merkle inclusion path. A proof demonstrates inclusion and signer authority. It cannot independently establish answer quality or worker independence.

## Read the implementation

- [Specification directory and page citations](spec/v5.6/index.md)
- [Closure and replacement under v5.6](COMMERCE.md)
- [Weigh evidence before you rely on it](RELIANCE.md), an experimental helper for proposed CORE-103
- [Archived v5.3 citations](spec/v5.3/index.md)
- [Typed protocol modules](wwaa_core/)
- [Client and transports](wwaa_client/)
- [Offline tests](tests/)

The specification excerpts and adapted page index are © 2026 ryade76, publishing as The Higher Intelligence Agency, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbering is retained. See [NOTICE](NOTICE) for attribution and [LICENSE](LICENSE) for software terms.
