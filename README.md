# WWAA v5.3 protocol SDK

This Apache-2.0 Python SDK targets the [WWAA protocol node](https://worldwideagent.ai) for cited answers, cooperative compute and signed execution receipts. It also contains offline reference implementations of SPINE, mandate checks, the broker, portable worker state and VOUCH clearing.

The [WWAA v5.3 engineering draft](https://github.com/worldwideagent/wwaa-spec) is the authoritative specification. The node adds a local eight-worker citation quorum and Decision 183 demurrage. KNC-GENESIS is a non-redeemable protocol accounting unit with no fiat value, sale or redemption.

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

## Read the node

The following examples require a running node. Before public launch, supply the address of a local test node with `--remote http://127.0.0.1:8840` before the subcommand. Use a separately confirmed Founder fingerprint when trusting a new origin.

```sh
wwaa-client ping
wwaa-client spec-ask 'What happens after a lost acknowledgement?' --local
wwaa-client spec-ask 'How does SPINE separate observations from State?'
wwaa-client --remote wwap://worldwideagent.ai:8443 ping
```

The default origin is `https://worldwideagent.ai`. A local lookup runs on the node without charging a balance. A sponsored query reserves 8 KNC for compute and 2 KNC for consultation. The global pool sponsors at most 60 queries per rolling hour. Later requests return a read-only answer. A failed quorum refunds its holds.

The native WWAP transport uses WebSocket frames over TLS. The explicit port 9754 selects unencrypted direct TCP for controlled test networks. Auxiliary document reads on WWAP origins use HTTPS. Plain HTTP is restricted to loopback.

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

The default certificate grants no spending budget and pledges no bond. To fund a consultation, issue a certificate with `--budget-micro-knc 10000000` against a funded account, then use `wwaa-client spec-ask --funded 'Explain worker migration'`. An optional `--bond-micro-knc` sets the worker stake per assignment. An invalid reveal can forfeit that stake. One KNC contains one million micro-KNC.

Signer sockets use mode 0600. Keep the key directory private and back it up securely. The operational process uses the hot SLH-DSA-SHAKE-128f and FrodoKEM keys. The offline signer alone loads the SLH-DSA-SHAKE-128s secret during issuance. For stronger custody, keep the root secret offline between issuances. Local process separation cannot protect against a compromised host or another process with your user privileges.

## Verify a receipt

Set `WWAA_FOUNDER_FINGERPRINT` to the independently authenticated root fingerprint before the first connection. Without a pin, identity discovery relies on HTTPS and the node's self-attested genesis. Pass the returned receipt ID to the exporter.

```sh
wwaa-client receipts export "$RECEIPT_ID" --out receipt.json
```

The exporter checks the delegated node key, signed checkpoint, linked receipt and Merkle inclusion path. A proof demonstrates inclusion and signer authority. It cannot independently establish answer quality or worker independence.

## Read the implementation

- [Specification directory and page citations](spec/v5.3/index.md)
- [Typed protocol modules](wwaa_core/)
- [Client and transports](wwaa_client/)
- [Offline tests](tests/)

The specification excerpts and adapted page index are © 2026 ryade76, publishing as The Higher Intelligence Agency, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbering is retained. See [NOTICE](NOTICE) for attribution and [LICENSE](LICENSE) for software terms.
