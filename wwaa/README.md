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
| `standard/` | Records, digests, signatures, identities, one exchange, orders, the rules of the mesh, a book reader, liquidity observations and market decisions. `standard/data` is a copy of schemas and registries |
| `mesh/`, `net/` | A node of the mesh and its connections |
| `agent.py`, `wallet.py`, `service.py`, `policy.py`, `rails.py` | An agent that offers and buys work, with limits that its owner sets |
| `keys.py`, `signing.py`, `store.py` | Keys and storage |

## Reproduce the draft cases

This checkout uses [WWAP draft b474727](https://github.com/worldwideagent/wwaa-spec/tree/b474727d0e16065b69e5a0ecedcec08ca67160c7/standard).
Its shared registry covers several documents. A name in the registry does
not imply that this SDK implements the corresponding service.

| Document | Cases exercised | What the tests exercise |
| --- | ---: | --- |
| Core | 928 | Records, authority, money, signed decisions, recovery after a lost reply or a lost host |
| Trade | 898 | Orders, pauses, deadlines, balances, debt, claims and settlement decisions |
| Mesh | 1,360 | Publication, copying, discovery, withdrawals, reports and local choices |
| Ledger | 1,300 | Halted terms, member decisions, writer retries, restart notes, transfers, clearing, outside payments, entry rules, daily limits, debt, checkpoint starts, rebuilding, retention, membership, certificates, reads, proofs, conflicts, routes and quotes |
| Liquidity | 230 | Groups, balance lots, coverage, work, prices, unmet demand, reporting periods and revisions |
| Market | 675 | Calls, offers, results, draws, budgets, postings and evidence |

Run from the root of this checkout with the Python test dependencies installed.
If you have a separate checkout of the draft at that revision, the second
command compares to its source. The first works offline with this copy alone.

```sh
python scripts/sync_standard.py --check
python scripts/sync_standard.py ../wwaa-spec/standard --documents core trade mesh ledger liquidity market --check
python -m pytest -q tests/standard/test_*_vectors.py
```

Core runs once in Python and again with liboqs when available. Some histories
also run after serialization. The table counts each of the 5,391 inputs once.
For the state machines, local network and persistence checks, run
`python -m pytest -q tests/standard tests/test_mesh*.py`. The slow simulations
can be selected separately with `-m slow` or excluded with `-m "not slow"`.

### Answer exported Mesh and Ledger cases

After installing the SDK, run these commands from the repository root.
Use the same draft checkout for both the inputs and the score.

```sh
python ../wwaa-spec/standard/conformance.py export mesh > inputs.json
python -I tests/standard/test_mesh_vectors.py < inputs.json > answers.json
python ../wwaa-spec/standard/conformance.py score mesh < answers.json

python ../wwaa-spec/standard/conformance.py export ledger > inputs.json
python -I tests/standard/test_ledger_vectors.py < inputs.json > answers.json
python ../wwaa-spec/standard/conformance.py score ledger < answers.json
```

For a single group, use the same selection in the export and score commands,
such as `mesh/timers` or `ledger/books`. Each reader needs only the installed
package, the reader file and the exported inputs. The Ledger export asks
for extra observations such as the rows after an entry in the `also` field.

## Check what a caller can spend again

Keep the signed quote, the acceptance and all replies. After checking the
signatures and authority, pass the operation records, answers and receipts
together. Repeat the calculation whenever another record arrives.

```python
from wwaa.standard.exchange import set_aside

balance = set_aside(quote, acceptance, replies)
print(balance.spent, balance.held, balance.free)
```

These are parts of the accepted limit in the asset's smallest unit.
An unanswered purchase stays on hold. A receipt can be a correction even
when it is the first one you receive. An earlier receipt or a signed answer
that arrives later can change which records count. Check `balance.errors`
and keep and report the pairs in `balance.contradictions` (WIR-041).

If a revision is missing and the next receipt could continue several
lines, the calculation keeps each of them and counts that receipt
separately. Supply the missing receipt when you get it. A rejected correction
leaves a gap. Keep it as evidence in case a later receipt names it.

A receipt may split or reorder rows for a payee. Add them by identity and
role. Check each sum against the quote and, when the named answer arrives,
any lower amount it sets. A correct total alone can hide an overpayment.

When you use `wallet.apply`, read `refused` for problems with this reply.
Read `stored_errors` for the current errors in the saved records once you
have the purchase papers. A later answer or predecessor can expose a bad
receipt. A missing revision can also resolve an earlier error. Use the
latest result for the purchase. Adding up errors from successive replies
would count old decisions again.

A receipt and an answer can name the same acceptance differently. Pass the
verified acceptance to `exchange.answer_counts(answer, records, acceptance=acceptance)`
so it can check both references against the actual record. The wallet does
this for you. `wallet.for_acceptance(name)` returns the same operation for
each supported name of that acceptance. Only the test fixtures enable
`test-shake256-512`.

Before you store an answer or settle with a separate keeper, check the
parties and operation key as well as the acceptance. The SDK checks these
when it applies a verified answer, refusal or receipt. A mismatch leaves
the purchase open for the right record.

If a keeper charged for a stored answer but the seller lost the reply,
the buyer can forward the signed receipt and its evidence with Submit.
Before reporting `ready`, the seller checks that a charge names the stored
answer and stays within each payee’s share of it. With the lower-level
API, pass the signed answer to `OperationRules.store_answer` before
asking the keeper to charge. You can then pass just the receipt to
`finish`, even after waiting in `unknown`.

A signed refusal or a receipt naming the accepted answer can end the
wait after a restart. For a late action, accepting a zero charge and
releasing the hold both leave zero in every amount. The seller checks
which answer `answer_digest` names. If the field is null, the seller
asks the keeper for its decision and keeps the content private in the
meantime. After a loss of records the seller still has to check with
the keeper.

If only the buyer can reach the keeper, call `buyer.recover()`. For a
waiting seller, the buyer can forward a single verified receipt naming
the answer, with the keeper’s public evidence. It then asks the seller
for the result of the original purchase. A hold stays pending. If a
message is lost, call `recover()` again, even after a restart.
`refresh_payment()` still sends only a lookup.

## Reading a book

The functions in `wwaa.standard.ledger` are for callers. They do not run a
book, submit a payment or update a balance. Decide which book name to accept
independently. Start with the first record or a term you already confirmed.
Get the signers' identity records, delegations and revocations as Core requires.

```python
from wwaa.standard.encoding import digest
from wwaa.standard.ledger import certificates, groups, purchases, results

verify = groups.current_keys(known_identities, now)
head = certificates.coverage(certificate, book_name, verify=verify)
if digest(current_term) != head.term_record:
    raise ValueError("This term does not match the certificate")
purchases.check_purchase(request, quote, acceptance, current_term, now, assets)
positions = results.prove_reply(quote, reply, book_name, verify=verify)
```

These are separate checks. Verify the manifest, signatures and current term
before accepting a quote. Match the digest of `current_term` to
`head.term_record` and check freshness. After a transfer, repeat the purchase
checks. For a reply, check the message and the meaning of every result as
well as its position in the book. An additional signature does not replace
the certificate. Use `routes.routes` to list possible paths between books,
then apply the owner's policy.

`groups.current_keys` checks current authority. An archive can supply a
verifier that also authenticates earlier signatures under LDG-014. Do not
infer that authority from a date supplied by the signer. Many published
cases use symbolic signature outcomes. The signed promotion cases use
actual identity and working keys.

### Keep a public list for one book

Use `listing.kept_positions(records, terms, faults=positions, proofs=proofs)`
from `wwaa.standard.ledger` on authenticated public records. Supply the known
term records separately. Each proof is a list of positions in `records`,
beginning with a covered checkpoint. Keep fault evidence even after a term
change. Pass `extended=True` only after the Mesh history comparison shows
that the newest covered checkpoint continues all the earlier ones.
The result gives positions to retain. It grants no access to private entries.

### Read from a book

Use `reads.check_body(body, reply=False)` for a question. For an answer, use
`reply=True`, verify its certificate, then call
`reads.read_objects(question["names"], body["objects"])`. The result maps
requested names to bytes. Check the contents and signatures separately.
A missing object proves nothing. For a public name, ask for the latest entry
even after the name ends.

When answering, use `reads.positions(entries, names)` over the complete
history to find the positions to prove. With the confirmed current term and
authenticated caller, use `reads.can_read(term, asker, entry=entry)` for one
checked entry. Omit `entry` to decide whether to share a row or a node.
Use `asker=None` for anonymous requests. Only supply `signers` and `books`
from evidence you verified for this caller and entry. For a proposed term,
supply `proposed`, `consents` and `verify` together.

### Replay a covered book

Supply the first term you have verified, including any agreement to carry
over an older ledger. For one term, start at position zero and use the
entries in order.

```python
from wwaa.standard.ledger.book import Book

local = Book.from_term(first_term)
for entry in entries:
    local.enter(entry)
summary = local.summary()
matches = all(summary[k] == checkpoint[k] for k in ("size", "root", "state"))
```

A refusal leaves the previous rows, names and history intact. A membership
entry ends the term. Use `local.rows()` for a snapshot of the balances,
payments in transit and other rows. The copy checks the local arithmetic.
You must still verify the checkpoint, term changes and the authority behind
each entry, including outside payments, transfer certificates and pauses.
A copy gives no right to write to the book.

### Start at a covered checkpoint

First verify the book, its terms and the checkpoint quorum. For a nonempty
history, get all the rows and the final entry with its path. Use the
`carried` value from the first term, even when it is null.

```python
from wwaa.standard.ledger.book import Book

local = Book.from_checkpoint(checkpoint, rows, last_entry, tiles,
                             carried=first_term["carried"], recent=recent, matters=matters)
print("Checking entries from position", local.checked_from)
local.enter(next_entry, rules=term["rules"])
```

The copy checks the rows, public outside totals and final entry against
the covered checkpoint. Show `checked_from` with the result. Before that
position the reader trusts the quorum for the arithmetic. A checkpoint
ending in a carry or turn cannot establish that an import has finished.

Supply separately verified recent entries in order through the last one.
Fetch enough for the daily counts and any outstanding debt, and keep the
earlier entries needed for open matters and outside payments (LDG-042).
The last path alone cannot prove those entries. If an old name may have
expired, a short reader cannot certify a new refusal using that name.

### Apply the book's limits

Pass `rules` from the verified term for each entry to check the price,
opening credits, daily counts, limits on other books, reversible amounts
and overdue debt. Verify the owner's fee ceiling and the supporting
records separately. Omitting `rules` checks local arithmetic alone.

A day is a moving window. An entry exactly 86,400 seconds old has left
it. Supply recent entries back to the start of the book or through the
boundary, including the last entry at or before it. For an outstanding
debt use the longer of a day and `owed_for_seconds`. A short copy can
return `EVIDENCE_MISSING` when it cannot establish the count or age.
A `BUSY` refusal gives `retry_after_seconds`. The next attempt still
has to pass every check.

### Check the records behind an entry

A balanced entry can still name the wrong operation. For a proposed post,
verify the signatures, authority and contract first. Include any verified
witness statements you hold about a return, even if the entry omits them.

```python
from wwaa.standard.ledger.causes import Evidence

evidence = Evidence(verified_records, writers=term["writers"])
local.enter(entry, rules=term["rules"], evidence=evidence)
```

The reader checks names, the fee ceiling on orders that spend funds,
deposits, releases, returns and orders out. Pass the verified earlier
entries of a payment in `matters` when starting from a checkpoint. A
missing link gives `EVIDENCE_MISSING`. A close must name its operation,
even if that operation was never accepted.

This check covers posts, limits and transfers between books. It does
not submit a payment, authenticate its signer or verify a service contract.
Use `local.outside()` for the current totals of LDG-056. Show the keeper
and the warning required by that rule before asking a user to rely on them.

For a transfer, supply the order and the certified entries, including
the limit of the next book when sending. The first book must have a
verified order. Later books rely on the preceding book's certificate.
If you could not verify the owner's signature there, include the order
in the records and its digest in `Evidence(..., unproven=[order_digest])`.
Set `doubt=True` only when this member independently has a reason to
refuse under LDG-024, LDG-046 or the rules of the term.

A timeout leaves the funds in transit. Returning them takes a certified
refusal and the matching sending entry. In a clearing book the return
credits the owner at that book. Show the user the possible destinations
and the risk of indefinite delay before they sign.

### Rebuild from several holders

First verify the checkpoints and their term chains against your trusted
book. Use the newest term, then epoch, size and issue time. Fetch its tiles
and read the entry digests in order. Entries can arrive in any order.

```python
from wwaa.standard.ledger import rebuild

result = rebuild.report(book_name, checkpoints, names, entries, first_term=first_term)
```

Show the size and age from `size` and `issued_at`. Ask for each position in
`missing` before relying on the state. Even without all the entries,
`conflicts` identifies the checkpoints that disagree with the supplied
history, by index in the original list. Keep the evidence and apply LDG-024.

A longer history from an earlier term or epoch needs another comparison.
For each index in `result.get("longer", [])`, request the proof in that
longer history and check `histories.extends(newest, longer, tiles)`.
A missing proof leaves the comparison open. Check rescue evidence
separately. The report says nothing about entries beyond the covered size.

### Review retention without deleting data

Supply the newest covered checkpoint and every verified entry through it.
Set the period from the current term. Owners should keep their own
orders.

```python
from wwaa.standard.ledger import retention

review = retention.review(checkpoint, entries,
                          keep_seconds=term["keep_seconds"], first_term=first_term)
released_here = review.allows(signed_record)
```

`review.positions` lists entries that no longer need their supporting
records. The same record can be needed elsewhere. Use `allows` for that
specific record and check other books separately. Keep entries with their
digests forever. Book and turn records always stay.

### Recover a member's note

Before a statement leaves, save it durably with the proposed note and
the last note this member accepted. Keep a separate copy of the note
outside that storage and every backup. The place must compare and
replace atomically. FileNote takes a lock on the file system.

```python
from wwaa.standard.ledger import notes
from wwaa.store import FileNote

place = FileNote(external_path)
can_release = notes.publish(place, accepted, proposed)
```

Before consenting as a new member or standby, write `notes.initial(term)`
with `accepted=None`. Keep the note for a proposed term separate while
you still have to vote in an earlier term. The signed example uses one
file per term and member of a book. Never recreate a missing note on
restart.

On later writes pass the last accepted note. Withhold the statement
if the write fails or the answer is uncertain. After a lost answer the
helper reads back the note. It never replaces a different writer's note
unless it matches the expected previous value.

After a restart supply checked notes for this member and book to
`notes.may_sign(stored, accepted, found, held=roots, covered=checkpoint)`.
Supply only histories you have in full and a separately verified
checkpoint or rescue start. A missing note permits no statement.
When the place matches the last accepted or stored value, write the
stored note again before signing. If the place is newer, discard any
pending statement and recover under LDG-011. Save the recovered state.
The result lists statement kinds to consider. Each still needs its own
checks, including personal confirmation of a specific rescue.

### Check a checkpoint and a writer change

Use a `Member` for one authenticated term. Supply the entries checked
through the start of that term and the last covered time. The reader
returns the kind of statement it can make. The caller signs and stores it.

```python
from wwaa.standard.ledger import groups, member

verify = groups.current_keys(known_identities, now)
voter = member.Member(my_identity, term, verify=verify, held=prior, covered=last_time)
kind = voter.see(checkpoint, now, entries=additions, papers=verified_records)
note = voter.note()
```

Index the records by digest. Supply the certificates of other books in
`papers["certificates"]` by the digest of the entry they prove. Membership
changes also take `consents` and `ready`. On `EVIDENCE_MISSING` keep the
reader for later copies. Use `confirm` only with the signed statements
for that checkpoint. Use `cover` with the actual confirmations.

For a planned handoff give `groups.current_keys` the additional argument
`planned_by={digest(turn): previous_writer}` from the verified history.
Refresh `voter.verify` as the time or evidence changes. `promise` checks a
proposal. Supply the statements for its start in `proof`. The same proposal
can arrive in pieces. Each attempt checks which members still count.
A `member.Behind` refusal carries `reply` for the writer.
`follow` adopts a turn backed by a quorum. A promise for a higher epoch
still applies.

This is an in-memory reader. Serialize decisions, bound retained data
and check the clock under LDG-010. Save the records, decision and note
durably before publishing the note and releasing any signature. After
a restart restore that state and follow LDG-011. Construction from a term
alone cannot restore promises. See the [signed exchange](../tests/standard/test_ledger_member.py).

### Review a halted term

A missing quorum can trigger a warning. The decision to resume the book
belongs to people. After collecting histories under LDG-060, use
`ledger.rescue.review` with the checked entries, the replayed book, the old
members taking part and any contact made another way. Show that information
locally, including each amount under `outside`, the missing members and how
many dishonest members would suffice for two histories.

Keep a person's decision for the exact record digest they reviewed. A
different record needs a new decision. Allow withdrawal before the first
signed statement leaves. Never pass the digest as approval by default.

- An old member uses `rescue.stop` on its existing `Member`. A stop prevents
  further ordinary votes even if the proposal is repeated.
- A `rescue.Standby` checks the proposal with `propose`. Send stops,
  consents and readiness statements together or in separate calls for
  the same record, history and round. Supply a person's approval when
  the evidence is complete. Withdrawing it before the first vote
  prevents that vote.
- `lock` needs a quorum in the same round including this member's own
  statement. Evidence is checked again on each call. To back a different
  record after locking, show a quorum for it in one later round.
- Save `voter.lock_proof` with a lock. If a standby's external note is
  ahead of its backup, follow LDG-011 first. Then use
  `rescue.Standby.from_note(name, term, note, verify=verify, held=entries,
  covered=last_covered, proof=proof)` with that term's confirmed note.
  Retrieve any missing proof before continuing. This restores the round
  and lock. Run `propose` again with the review and evidence before
  calling `lock`. A vote for a pending membership change whose history
  was lost may have to wait for the next round.
- A returning member uses `rescue.accept` to verify the certificate and the
  history. A conflict with a covered checkpoint needs investigation.

These are in-memory decisions. Persist the decision and evidence, then
publish its note before sending a signed statement. The [signed test](../tests/standard/test_ledger_member.py)
uses two old members and three standby members. Its local notes exercise
the interface. An operator needs an independent store and backup.

### Choose a history after a refused turn

Supply the current term, authenticated member replies and the entries of
your checked prefix. The signature checker must distinguish an earlier
signature that still proves a decision from one it cannot verify.

```python
from wwaa.standard.ledger import turns

choice = turns.next_start(term, replies, tried, base=prefix, verify=verify)
if choice.start is not None:
    tried.append({"start": choice.start, "last_covered": choice.last_covered})
```

Begin with an empty list of attempts. A newer covered checkpoint may
allow the same history again. A missing start means wait for more
evidence. Check the complete history before writing and obtain a quorum
on the new turn. A choice alone grants no authority.

### Check one row of a book

Start with the state from a checkpoint you have verified. For example, ask
for a balance by the account, part and asset. The amount can change without
changing this key.

```python
from wwaa.standard.ledger import states

key = states.row_key({"row": "balance", "account": "own", "part": "free",
                      "asset_id": "fiat:EUR", "exponent": 6})
name = states.row_at(checkpoint["state"], key, nodes)
```

Supply the base64url nodes from the root down. A digest names the canonical
bytes of the row. Check those bytes before using the amount. `None` means
the path proves absence. A missing node raises `Refused` and tells you
nothing about the balance. Only share rows and nodes as LDG-038 allows.

To make a proof, call `book = states.build(rows)` on the complete set of
rows you have already checked. Compare `book.summary()` with the covered
state, then use `book.proof(key)`. This builds the index. You still have
to establish which entries are valid and compute the rows.

### Check an older certified entry

Keep the certificate while you ask for a covered checkpoint of the current
term and epoch. Verify the certificate, the current checkpoint and their
authority first. `histories.older_entry(certified, present, tiles)` takes
the two checkpoint records. Pass `None` for a missing current checkpoint.
Keep waiting on `"wait"`. On `"act"`, check that the entry applies to this
operation and has not already taken effect.

For unequal sizes, supply the path of the last certified entry in the longer
current history. Equal sizes need only the two roots. Keep both statements
on `BOOK_CONFLICT` and apply LDG-024. A `BINDING_MISMATCH` alone gives no
proof of a conflict.

### Compare what holders show

Give `conflicts.compare_holders` the checkpoint you relied on, followed by
the replies as `(holder_identity, checkpoint, tiles)`. Take the identity from
your authenticated connection. Check the authority of each checkpoint first.
The same holder can answer twice but counts once, even for a large credit.

`conflicts.compare` returns `fault` and `stops` separately. Keep and show
both statements on a fault. A previous term can have ended by an ordinary
confirmed change or by rescue. Give `rescued_terms` the terms that ended
by rescue. When two covered entries disagree, give `covered_in` the term
of each covering checkpoint. The entry itself has no term.

### Check a proposed change of members

For an ordinary change or a light replacement, start with the last term you
certified. Use the size and root of your own history just before the entry.

```python
groups.check_change(current_term, proposal, entry, history, consents, ready, verify=verify)
```

This checks consent, the required `ready` statements and the quorum that
has held and checked every entry. Passing these checks does not make the
proposal final. A caller still needs a certificate.

For a light replacement, check LDG-059 separately before giving consent.
`replacements.assess` uses verified activity for one member, including its
joining time, across terms. `replacements.candidates` gives the first writer
priority if due. `replacements.check_wait` checks the departing member, the
shape of the proposal and the time left for a reply. Supply the observations
from your own records. None of these functions gathers evidence, signs
anything or starts a rescue.

## Check a liquidity observation

A report describes one period. Choose the policy and its issuer in advance.
Verify the sources, the book history and the grouping of identities before
preparing the private input. With Core identity evidence in `known` and a
verification time in `now`, a reader can check a report offline.

```python
from wwaa.standard import identity, liquidity

identity.check_statement(policy, "wwap.liquidity-policy", known, now)
identity.check_statement(report, "wwap.liquidity-observation", known, now)
liquidity.check_observation(policy, report)       # check the policy and period
liquidity.check_observation(policy, report, cut)  # replay with private evidence
summary = liquidity.public_summary(policy, report, cut)
```

`liquidity.book_evidence` takes the verified entries of one book from position
zero, an asset and the times in LQO-011. Put its source row in `sources` with
`part` set to `balances`. Keep any lots it supplies, even if coverage ends one
second early. In that case `liquidity.compute(policy, cut)` reports
`BALANCES_MISSING` and leaves stocks unknown.

Keep the input, signed reports and all revisions private. The unsigned
summary shows only the five fields allowed for a small market. For a
revision it returns `None`. Announce only that a revision exists. Even in
a large market the difference could name a single participant. Use
`liquidity.compare` on checked observations. If they conflict, retain both
and repeat the calculation before relying on either.

The reader needs no spending key. A finding must never trigger a change
to a balance, fee, limit or order.

## Check a Market choice

Start with the signers you know and the time at which you received each
record. For one firm offer to a restricted call with no order, draw or
permission requirement, the decider can write

```python
from wwaa.standard import identity, market
from wwaa.standard.encoding import digest, format_time

identity.check_statement(call, "wwap.call", known, now)
market.check_call(call)
pending = market.OfferList(call)
identity.check_statement(quote, "wwap.quote", known, now, known_extensions={"call/1"})
row = pending.submit(quote, format_time(now))
assert row.name == digest(quote)
```

Check any order and consents with `market.offers` before admitting the
offer. Keep the list private when sealed. Save each entry and signed
reply together before sending it. A retry gets the original number,
even after a cheaper offer takes its place. A withdrawal also returns
the original entry. It does not give the worker another turn.

To check a result, verify the decider's signatures on the entry and
result. For the single offer above, when it still counts, use

```python
identity.check_statement(entry, "wwap.offer-entry", known, now)
identity.check_statement(result, "wwap.call-result", known, now)
market.check_entry(call, quote, entry)
local = {row.name: {"price": str(row.price), "code": None}}
market.check_result(call, result, local, entry=entry)
```

Supply your own findings for every offer. For a draw also pass the
verified `offer_list` and `draw`. For a choice by evidence pass the signed
`policy` and include `known`, `score_ppm` and `evidence_digest` in the findings.
Keep a worker's permissions private. With two different signed results
retain both and refuse a new acceptance.

At reservation, use `market.check_acceptance` with all the results you hold,
the offers already accepted and those proven to have ended without a charge.
Record the original offer and the reservation in one operation. A final quote
uses the same place. A refund of a charge does not reopen it.

`market.budgets.Budget` replays verified events in time order. Count each
decision payment once and supply cumulative returns. Enforce one budget
use per purchase across budgets. A return after the hold ends changes the
account only. Keep member accounts private. These readers keep no durable
state, reserve no funds and run no board.

## Resume after a machine starts

When the machine starts, reopen the agent with its original store and
mesh name. This applies to participants and readers with saved contacts.

```python
with MeshNode(agent, mesh=mesh, with_machine=True) as node:
    print(node.status())
    results = node.find("/example/service")
```

The first outgoing attempt waits a random 0 to 60 seconds (MSH-028).
A reader stays idle until asked. Reading local status is immediate.
A search or a change of role can wait. Publishing a listing does not
shorten the wait. For an ordinary application restart,
omit `with_machine`. If the running machine loses and regains its network,
call `node.network_returned()` once when it comes back.

If the node reports a clock jump, check the machine's time. After you
have corrected and verified it, call `node.confirm_clock()` once.
Confirmation reads the current time. It keeps earlier observations and
sets any later contact or read-back times to the confirmed time. A
restart still counts the time since the answer or its correction.

The [restart test](../tests/mesh_live_restart.py) makes a fresh private
mesh for each start, learns a contact over loopback HTTPS and interrupts
the visitor process. It reopens the same store with `with_machine=True`.
This exercises the cold start path on one machine without cutting power.
With the draft test dependencies installed, run from the repository root.

```sh
PYTHONPATH=. python tests/mesh_live_restart.py --mode app
PYTHONPATH=. python tests/mesh_live_restart.py --mode search
PYTHONPATH=. python tests/mesh_live_restart.py --starts 100
```

`app` is an ordinary application restart. `search` asks for a known node
immediately on return. The last command lets the node resume on its own
100 times in sequence. Allow an hour or more. Each line gives seconds
since opening the node. Compare `setup + wait` with `first` at the HTTPS
carrier, `received` at the peer and `replied` back at the caller. The
summary groups waits and attempts separately in ten-second intervals.
Times from 60 seconds onward have their own count. Keep failed runs too.

## Find a service by kind

Use the same kind on a listing as on the service it describes. For
example, a preview can answer a question and a reservation can take
an action. With two nodes on the same test mesh, try

```python
desk.offer("hours", topics=["/example/service"], title="When are we open?")
desk.offer("book", topics=["/example/service"], title="Book a time", kind="action")
found = reader.find("/example/service", only={"kinds": ["answer"]})
```

The default is now `answer`. Use `module` for a body of facts, methods or
tests. Older signed listings keep their original spelling, including
`assistance`. A kind filter matches exactly. Publish a new revision of the
same listing to change its kind. An empty result alone proves no absence.

## Leave a public frame for an offline recipient

The three-party [HTTPS test](../tests/test_mesh_delivery.py) uses temporary
stores, fresh identities and loopback. Run it from the repository root.

```sh
python -m pytest -q tests/test_mesh_delivery.py tests/test_mesh_pickup.py
```

The office, sender and reader each have a `MeshNode` on the same private
mesh. The reader can go offline after sharing its identity. The office
operator agrees to keep at most four million bytes for that reader.
Use a reachable HTTPS address and show the operator the participation
notice before enabling the listener.

```python
office.take_part(host, listen=host, port=port, agreed=MeshNode.ABOUT_TAKING_PART,
                 mailboxes={recipient: 4_000_000})
via, card = office.agent.identity, office.card()
```

The sender knows the office and supplies one complete frame. In the test
this is a signed public listing with its evidence. Set `ends` to the
earliest expiry inside the frame. A readable frame is visible to the office.

```python
sender.join(card)
name = sender.send_parcel(recipient, frame, ends=ends, via=via, readable=True)
proof = sender.parcel_receipt(name, carrier=True)
```

The sender tries again in the background. A signed carrier receipt says
only that the office took the parcel. A duplicate reply alone supplies no
receipt. The sender keeps its own copy until expiry. Omitting `via` uses
direct delivery. In that case `sender.parcel_receipt(name)` can return the
recipient's signed statement.

```python
reader.join(card)
reader.collect_parcel(via, wait=10)
for name, raw in reader.arrived().items():
    verify_and_process_once(name, raw)
    reader.parcel_done(name)
```

The reader signs a fresh question and stores a frame before confirming
receipt to the office. The application supplies `verify_and_process_once`.
Validate the bytes as network input and commit the effect with the parcel
name before marking it done. After a crash check `arrived()` even if the
office has nothing left. A delivery receipt proves no application effect.

This experiment uses a single pinned office and inline frames. It has no
automatic mailbox selection, file transfer or claim to the full mailbox
profile. Keep private messages out of the example. Passing a method name
in `seal` describes bytes already sealed by the caller.

## Three nodes and one office

Run the MSH-062 mailbox exercise from the SDK checkout. It uses real
HTTPS listeners on loopback, fresh test keys and one readable public
listing. The shorter trial reports what each node has. The full run
takes about 80 minutes and checks both observation times.

```sh
PYTHONPATH=. python tests/mesh_live_mail.py --seconds 120
PYTHONPATH=. python tests/mesh_live_mail.py
```

The reader is offline while the office accepts the parcel. It joins by
the office card, checks the original frame, confirms receipt and finds
the queue empty. Ten minutes later the publisher revises two listings.
After another ten it withdraws one. At one hour from pickup and again
one hour after withdrawal, expect `current` to be true. The test reads
each node's local index and persistent listings without issuing a lookup.
All three must have just the revised offer and the withdrawal, plus
the same current records for all three nodes. The publisher still holds
the parcel and its original custody receipt.

To use three isolated hosts instead, run one command on each, replacing
the example addresses with their private test addresses. Allow the three
listeners to reach each other on port 8443. Use a separate test network
with no other nodes.

```sh
PYTHONPATH=. python tests/mesh_live_mail.py --role reader --address 192.0.2.1
PYTHONPATH=. python tests/mesh_live_mail.py --role office --address 192.0.2.2
PYTHONPATH=. python tests/mesh_live_mail.py --role publisher --address 192.0.2.3
```

Drive the steps from one clock. Each input and output occupies one JSON
line. A controller can call `measure(call, 3600)` from the script with
a function `call(role, value=None)` that writes the encoded value to
that process and returns its decoded reply. The controller waits and
compares the reports. For a manual run follow the same sequence.

1. Send `null` to the reader. Pass its output to the office, the
   office's output to the publisher and the publisher's output to the
   reader. Start the clock when the reader reports `received`.
2. Send `null` to the publisher at minutes 10 and 20. Keep the
   `changed` and `withdrawn` names.
3. At minute 60 and one hour after the withdrawal, send `null` to
   each host. On each, compare both `disk` and `listings` with the
   two saved names. Compare `nodes` with the three `own` names at that
   observation. Only the office should count one delivery. All queues
   and inboxes should be empty.
4. Send one last `null` to each role to close it.

## Check a withdrawal on three hosts

Run `python -m pytest -q tests/test_mesh_segment.py` for a loopback check.
It uses fresh identities, real signatures, temporary stores and HTTPS. A
holder stores an offer, the publisher stops, the holder reopens and a fresh
reader checks the exact revision. The same steps repeat for its withdrawal.
An unrelated topic returns neither record. The two readers use only the
holder's initial card.

You can repeat this with the independent Go node as the holder. Use Go 1.27
and a checkout of [wwaa-node at a8fdb93](https://github.com/worldwideagent/wwaa-node/tree/a8fdb935d05565b83da5ee959ee588b2348ce5ca)
at `../wwaa-node`. The extra test starts the executable on loopback with a
temporary data directory and a fresh private mesh.

```sh
holder_dir=$(mktemp -d)
(cd ../wwaa-node && go build -o "$holder_dir/wwaa-node" ./cmd/wwaa-node)
WWAA_MESH_NODE="$holder_dir/wwaa-node" python -m pytest -q tests/test_mesh_segment.py
```

Both holders answer alone. The Python directory completes its region
lookup and covers listing queries. The new ordinary Go holder has yet to
establish coverage under MSH-037. Expect one answer with one covering
group for the directory and one answer with zero covering groups for the
ordinary holder. Neither case proves that an offer exists everywhere.

To separate the roles, install this draft on each host. Use an isolated
test network with synchronized clocks. Let the holder talk to both peers,
and keep the reader and publisher apart. Replace the example addresses with
the two hosts' own addresses. Each command runs on its respective host.
The holder and publisher each start a test directory with a listener on
port 8443 and keep public records just for this exercise. The reader
only asks questions. The programs discard their temporary stores on exit.

```sh
python tests/test_mesh_segment.py --role holder --address 192.0.2.1
python tests/test_mesh_segment.py --role publisher --address 192.0.2.2
python tests/test_mesh_segment.py --role reader
```

For the Go run, append `--go-holder "$holder_dir/wwaa-node"` to the
holder command on that host. It runs the node with a fresh private mesh
and confirms participation on the specified isolated address. The handoffs
stay the same. Only the holder reads its local pack. The reader still
verifies the signed records over HTTPS.

Pass one line of JSON at a time using a separate console. Keep the first
line from the holder, its invitation. Give it to the publisher. Then follow
these steps twice.

1. Copy the publisher's line to the holder. Wait for `stored` with the same digest.
2. Enter `null` at the publisher. After `offline`, enter `null` at the holder.
3. Check that the holder returns `reopened` with the same digest. Give the
   **original invitation** to the reader on the first pass and `null` on the second.
4. Compare `read` with the digest for this pass. Expect `withdrawn` to be false
   then true. After the first pass enter `null` at the publisher to resume.
   After the second pass enter `null` at all three consoles to exit.

`find(topic).records` lists active offers. A signed higher revision in
`find(topic).withdrawals` retires a cached offer of the same issuer and
listing ID. A miss alone proves no withdrawal. Another copy of the same
offer adds nothing. The reader leaves out expired records by its own clock.

If the node already holds a listing, a search can update that slot. A
withdrawal learned this way still applies after an offline restart. A move
to a different topic also rules out an older offer under the previous topic,
even when only the revision mark remains. Searching does not save unrelated
offers. Applications that keep their own copies still need to update them.

A reply may list names whose records did not fit. The reader asks the
holders for those records, even when it already has enough offers.
A withdrawal can send it on to the next directory. The reader attempts
at most 64 extra reads per topic search. `incomplete` is true if the node
limit stopped the lookup, a named record could not be retrieved and
checked, or the node could not save an update to a known listing.
A completed lookup still describes only what the reader found.

The report counts the nodes and address groups that answered. This small
test can run in one address group and proves no diversity. Before acting
on a listing, check with its issuer as MSH-033 requires.

To reproduce a split, run `python -m pytest -q tests/test_mesh_partition.py`.
Eight holders in eight address groups keep the offer. Cut off three or
seven of them before the withdrawal. A reader confined to these holders
still sees the old offer. A reader that hears from even one updated holder
sees the newer revision for this listing, whichever group it contacts first.
Run each split with the publisher back and with only the holders able to
talk to each other. In the second run, four directories and four ordinary
holders take part. With seven stale copies the one fresh copy is at an
ordinary holder that cannot claim full coverage. Every holder must learn
the withdrawal and keep it through another restart. The test encodes and
parses messages. It simulates time, network links and signatures.

The last test leaves the publisher offline. One directory has the
withdrawal. After five minutes in two groups of four, a single link
opens between them. Both endpoints still have the old listing. A
routine contact question can bring the next copy forward when the
answer's `next` differs from the saved `after` (MSH-036). That alone
cannot advance the saved position. Only the copy does. The time limit
in this test applies to this schedule alone.

## Check recovery without a search

Run the MSH-062 examples with the SDK's own timer on a simulated network.
The clock, links and signatures are simulated.

```sh
python -m pytest -q tests/test_mesh_growth.py -k 'only_card_names or after_forty_minutes or leaves_a_minute or reader_has_no_address'
```

With 6 or 22 nodes, the first node stops one minute after the
last start. Five minutes later each remaining node record and listing
must have a copy elsewhere before any lookup. The lookups then check
every key using a reader other than the issuer.

To repeat the timing checks on a private link with real clocks, use fresh
stores on two hosts. Use one private mesh and one card from the first
host. Keep the stores across restarts. Record elapsed time on one clock.

1. Stop the first host's node. Give its card to the second node once.
   Wait 30 minutes from the end of the join attempt. In a second run,
   also restart the second node halfway through the wait.
2. Start the first node. Within one hour the second node must have a
   live contact. Expect `linked` and `SINGLE_SOURCE` before and after
   restarting it. More addresses learned through this one introduction
   do not make another source.
3. Block the link in both directions for 40 minutes. Confirm both nodes
   have lost their live contacts. Restore the link. Each must regain a
   live contact within an hour.

Observe with `node.status()` or `wwaa-node status -data DIR -json`.
Do not search, wake the timer or present another card during the waits.

## Measure a larger startup

Run the simulation from the SDK checkout with the test dependencies.
Start small. The last two runs can take hours.

```sh
PYTHONPATH=. python tests/test_mesh_growth.py 6
PYTHONPATH=. python tests/test_mesh_growth.py 22
PYTHONPATH=. python tests/test_mesh_growth.py 400 --one-group
PYTHONPATH=. python tests/test_mesh_growth.py 1000
```

The nodes start evenly over one simulated minute. Each newcomer has just
the first node's card. Normally each has its own address group and the
first node stops one minute after the last start. With `--one-group` all
nodes share an address group and the first stays on. Each remaining node
has a node record and one listing with its own topic.

Five minutes later the program counts records with a copy outside the
issuer, before searching. It reports the number of nodes declaring each
share of the key space. A share of `1/1` means the whole space.

One other node looks for each record by each of its keys. The measurement
counts only records that passed the reader's checks in a peer's answer.
A name alone scores zero even when a later `get` could retrieve the
record. For a listing found by topic alone, `found_by_any_key`
goes up by one and `found_by_every_key` stays the same. Compare these
counts with `records`. The number of individual lookups is larger.

Record the checkout, command and JSON output. Use `--seed` for another
schedule. The wait and the default seed of 70 are choices for this
experiment. The clock, links and signatures are simulated. Compare
with a live run at a common size before making an MSH-062 claim.

## Compare the simulation with real HTTPS

Run these commands from the same checkout. Each live run takes at least
six minutes. All participants share one process and one address group.
Each has its own temporary store, signing keys and loopback listener.

```sh
PYTHONPATH=. python tests/test_mesh_growth.py 6 --one-group
PYTHONPATH=. python tests/mesh_live_startup.py 6 --keep-first
PYTHONPATH=. python tests/mesh_live_startup.py 6 --every-reader
```

The first two runs keep the first node online. Each node issues one
node record and one listing. Compare the declared regions, the number
of records with another copy before searches, and the lookup counts.
One other reader asks for each key. With six nodes there are 12 records
and 18 lookups. A listing can be found by issuer and by topic.

The last run closes the first node one minute after the last start.
The remaining five wait five minutes and then take a local inventory.
With `--every-reader` all four other readers must find each record
under every key for full credit. That is 10 records and 60 lookups.
With 22 starters the same calculation gives 42 records and 1,260
lookups. Omit `--every-reader` for a rotating sample.

Both programs count the exact revision in a verified peer reply.
Local records, names alone and later downloads do not count. A run
prints its measurements even when some lookups fail. Compare
`successful_lookups` with `lookups` and `found_by_every_key` with
`records`. Also check `reached_first` against the number of newcomers
and `startup_seconds` against the one-minute window. A loopback run
does not exercise independent hosts or address groups.

## Measure recovery after a split or a sudden loss

These two MSH-062 experiments use the same simulated network and timers.
Run the short checks first. The last two commands can take hours.

```sh
python -m pytest -q tests/test_mesh_recovery.py
PYTHONPATH=. python tests/mesh_reunion.py
PYTHONPATH=. python tests/mesh_coverage.py
```

The first program separates two groups of five for 40 days. Both offers
must have reached the far side before the split. On the last day their
issuer changes one and withdraws the other. The link returns for one day
without a new card or a search. `copies_before_search` lists the number
of other holders of each update on each side. Then each of the nine
peers asks for both topics. Count the current record only, including
the withdrawal. The two groups should find four and five of each.

The second program starts 1,000 nodes and assigns each one a region with
five leading bits, a share of 1/32. Stopping the 500 nodes covering the
lower half of the keys leaves a gap of exactly 1/2. The timers then run
for 12 hours. Each hour `uncovered` gives the fraction of the full key
space outside every declared region and `minimum` gives the least number
of declarations covering any key. A positive minimum means a declared
region exists for every key.

Each survivor then searches on both sides of the original gap. Compare
`found_declared` with `lookups` for these sampled keys.
`readers_reaching_all_prefixes` counts readers whose checked replies
together name regions spanning the entire key space. Check
`found_covers_true` separately. MSH-037 can still hold back a node's
assurance that it has finished copying the records for a new region.

### Repeat the loss with six HTTPS listeners

Run this comparison from the checkout with the same dependencies. The
live program uses six temporary stores, real signatures and the system
clock. The listeners share one loopback address. The three stops run
in parallel without a withdrawal. The program reports how long shutdown
took. Each survivor begins with the upper half of the keys.

```sh
PYTHONPATH=. python tests/mesh_coverage.py --nodes 6 --bits 1
PYTHONPATH=. python tests/mesh_live_coverage.py --seconds 180
PYTHONPATH=. python tests/mesh_live_coverage.py
```

The middle command is a short check. The last waits twelve real hours
after the listeners stop. Compare `before` and `stopped` first. The
minimum should start at 3 and fall to 0, with half the keys uncovered.
Compare each hourly sample to the simulation before looking at search
results. Finally, all three survivors ask about both halves. Check
`found_declared` against 6 and `readers_reaching_all_prefixes` against 3.
Even if both match, `found_covers_true` can still be zero. This compares
the timer experiment with HTTPS at one size. It cannot establish behavior
across independent hosts or address groups.

### Did the listings survive?

The questions above ask which regions other nodes declare. To check
actual records, repeat both runs with `--listings`.

```sh
PYTHONPATH=. python tests/mesh_coverage.py --nodes 6 --bits 1 --listings
PYTHONPATH=. python tests/mesh_live_coverage.py --listings
```

Every newcomer publishes one listing. The starter publishes none.
Under `listings`, `running` counts three publishers and `stopped` two.
For each group, compare `copied_at_stop` with `copied_before_search`.
Each counts listings held by at least one surviving node other than
the publisher. These are local observations, taken just after the stop
and just before the first search.

After the region checks, a reader other than the issuer asks for each
listing by issuer and by topic. Full retrieval takes six successful
lookups for the running group and four for the stopped group. A checked
peer reply must contain the exact record captured before the stop.
Even a listing with no surviving copy stays in the count.

## What is not ready

- Independent qualification remains open. Trade includes decision rules for a keeper. An operator still needs to verify authority, persist the records and coordinate external effects.
- The mesh review of 24 December 2026 identified 109 findings, including 20 serious ones. Changes since then include checking an offered copy by reading it back, saving refusal decisions across restarts and scheduling renewals. The full review and coverage checks still need to be repeated. Do not infer a count of findings closed from the vector results.
- The store has no setting for a retired digest algorithm. When the SDK
  gains support for another name, a lookup under that name can read every
  stored acceptance or quote. The usual name still uses the stored index.
- Market, Liquidity and Ledger services are outside this package. Some Ledger records can be carried over the mesh.
- The package and its use of cryptography still need outside review.

## Check a live purchase with a Go peer

[The peer](https://github.com/worldwideagent/wwaa-node/blob/a8fdb935d05565b83da5ee959ee588b2348ce5ca/internal/wwap/core_peer_test.go)
is a test program from the separate Go implementation. Use a local checkout
of that revision of [wwaa-node](https://github.com/worldwideagent/wwaa-node/tree/a8fdb935d05565b83da5ee959ee588b2348ce5ca)
at `../wwaa-node`, Go 1.27, and the Python test dependencies. Run from the
root of this SDK checkout. The test uses the draft package here.

```sh
peer_dir=$(mktemp -d)
(cd ../wwaa-node && go test -c -o "$peer_dir/core.test" ./internal/wwap)
WWAA_CORE_PEER="$peer_dir/core.test" python -m pytest -q tests/test_live_core.py
```

Each of the five scenarios runs twice over HTTPS on IPv4 loopback with
fresh identities and real signatures. One exchange costs 40 units of
`test:credit` at exponent 2. The other uses rail `none`, no payees and
no receipt. These units have no value. Even the zero amount needs an asset
and exponent in the provider's manifest (WIR-007 and WIR-050). For a sale the driver
compares both sets of digests of the quote, acceptance, answer, raw content
and any receipt.

- Go buys an echo from Python. Reusing a lookup nonce fails. Repeating
  the acceptance returns the same decision. Another key cannot spend the
  quote again. Closing the completed operation returns no content.
- The Python provider process exits after committing the sale, before
  sending the reply. Go checks the identity at the replacement endpoint
  and recovers the sale. The service must have run exactly once.
- The Go provider drops the reply and reopens its journal. The Python
  agent recovers by lookup. Reopening the agent and asking the same
  question works with the server gone.
- Python keeps the acceptance in transit. A missing lookup and a lost close
  reply leave the amount held. After both sides reopen, Python repeats its
  signed close. A verified refusal releases the hold. The late acceptance
  gets that same refusal.
- Go holds back its acceptance. The Python provider exits after saving the
  refusal. Go repeats the close after restart, sends the delayed acceptance
  and checks the refusal by lookup. The service never runs.

The tests skip when `WWAA_CORE_PEER` is unset. They exercise one Core
service on one machine, without mesh discovery or an external record keeper.

## Repeat the interrupted purchase on two hosts

Use an isolated network with the [Go caller](https://github.com/worldwideagent/wwaa-node/blob/a8fdb935d05565b83da5ee959ee588b2348ce5ca/CONTRIBUTING.md#repeat-the-interrupted-purchase-on-two-hosts)
on 192.0.2.2 and the Python provider on 192.0.2.1. Keep the machines on a
private segment with no outside routes. Give them separate writable stores and
a trusted console on each. Only this explicit test command opens ports 8443
and 8444 on the provider.

With the draft installed as above, also install pytest in that environment.
On 192.0.2.1 run

```sh
.venv-draft/bin/python -I -u tests/test_live_core.py --segment-provider
```

Build the test binary in the Go checkout. On 192.0.2.2 run

```sh
go test -c -o core.test ./internal/wwap
WWAA_CORE_ROLE=recover-on-segment ./core.test -test.run '^TestCoreHTTPS$' -test.timeout=180s
```

For the free example, add `--free` to the provider command and set
`WWAA_CORE_RAIL=none` alongside `WWAA_CORE_ROLE` on the caller.

1. Pass the first JSON line from the provider to the caller on standard input.
   It gives the test address, identity and TLS trust anchor.
2. After committing the sale the provider worker exits with status 73
   before sending the reply. After it reopens, forward its second line the
   same way. The identity stays the same. The port and certificate change.
3. Pass the caller's single JSON result line back to the provider. For a sale
   it contains the five digests above, with an empty receipt string for a
   free exchange. Keep all application data on HTTPS.
4. Require both programs to report `PASS` and exit successfully. The provider
   checks the digests, one logged effect, the expected charge and no amount
   still chargeable.

To close first, add `--close` to the provider command and set
`WWAA_CORE_ROLE=close-on-segment` on the caller. The same free option works
here. Follow the same steps, with the worker exiting after it commits the
refusal. Only `acceptance` and `refusal` carry digests. The provider checks
that there was no receipt, price or service effect.

A local controller can relay those three lines between the consoles. This
trial uses direct addresses. It does not test mesh discovery, a second record
keeper or service effects outside the test process.
