# Assumptions

The corrected profile decides protocol behavior. This file records local choices and the changes made after the first comparison. Open questions remain in `AMBIGUITIES.md`.

## Changes after the first comparison

1. **Manifest siblings and missing catalogs.** Earlier validation rejected other manifest members and a missing `service_catalog`. The deciding sentence is: “A consumer ignores the other members of the manifest for this profile. A manifest without `service_catalog` is valid and offers no evidence under this profile.” The reader now accepts both cases.

2. **Canonical JSON.** The deciding sentence is: “The canonical form is RFC 8785 in UTF-8. Text that is not valid UTF-8, a duplicate member name at any depth and trailing data MUST be refused.” The common parser enforces these conditions.

3. **Numbers and identifiers.** The deciding sentences are: “An integer written with digits only, without sign, fraction, exponent or leading zero, from 0 to 9007199254740991” and “An identifier: 1 to 256 characters, each from U+0021 to U+007E.” The parser checks number tokens before decoding and checks exact bytes for identifiers.

4. **Required members and endpoints.** The deciding sentences are: “There are no defaults. `null` is never allowed. A body, a withdrawal and a rail with a member that this profile does not name MUST be refused” and “It contains none of the characters `@`, `?`, `#` and `\`, and no `%` before the path.” Closed schemas and the endpoint parser now apply those rules.

5. **Record size.** The deciding sentence is: “The canonical form of a record has at most 131072 bytes. A larger one MUST be refused.” Unsigned inspection uses the body boundary examined by the suite; signing also checks the complete signed record.

6. **Profile classification.** The deciding sentences are: “`MALFORMED` | Not JSON under the rules above, or a member is missing, extra, of the wrong type or outside its limits” and “`UNSUPPORTED` | Another version of this profile, or a requirement that the reader cannot check.” Missing and malformed profile values are malformed. Well-formed unknown profiles and recognizable later versions are unsupported.

7. **Higher unusable records fence predecessors.** The deciding sentence is: “A higher sequence replaces what is held, also when the new record is a withdrawal, has expired, is refused by a rule above, belongs to a later version of this profile or is not wanted by the local policy.” The journal authenticates the recognizable header before full 0.1 validation and retains an unusable successor.

8. **Conflicts and multiple signatures.** The deciding sentences are: “Several valid signatures over it count once. The record stays usable while one of them is accepted” and “The same sequence and another body is a conflict.” Canonical bodies determine equality; accepted signatures are retained independently, while different bodies quarantine the sequence.

9. **Portable state.** The deciding sentences are: “A successor reads them like records that arrive, in any order, with the same authentication profile, and reaches the same state”, “If a key has been retired since, the successor also needs the sequence of each key as a floor, from an authenticated checkpoint of the predecessor. Without it the successor MUST report its answers as incomplete”, and “Records that come without such a statement are everything that the predecessor held, and a handover alone makes no answer incomplete.” Export retains held records and accepted signatures. `ImportState` replays them and keeps answers complete when every record is authentic and no incomplete statement is given. A readable unauthentic record in `ImportState` marks its key refused until an authentic record for that key arrives from a source. An unrecognizable record marks the handed-over state incomplete. A predecessor statement can also report a refused key, a dropped signature, a missing floor of a retired key, or an unrecognized record.

10. **Query roles and hard requirements.** The deciding sentences are: “A need names a role, an exact capability and an audience” and “A requirement that the reader cannot check, for example a scope, which is no field of an offer, makes the result unresolved. It MUST NOT be dropped silently.” The resolver supports service, adapter, and settlement, plus every examination filter. An unknown requirement is not ignored.

11. **Paid joins.** The deciding sentence is: “Its operations contain every operation that the service rail and the need name.” The resolver checks the five rail members, audience, service allowed issuers, optional caller settler restriction, and both operation sets.

12. **Free offers.** The deciding sentence is: “It satisfies a need that asks for a free service or says nothing about payment. It never satisfies a need that names an asset, a rail, an operation or a settlement operator, or that asks for a paid service.” The resolver implements that distinction for services and adapters.

13. **Sponsorship.** The deciding sentence is: “A candidate that joins two offers is sponsored when one of them is.” Both paid and free candidates retain the flag. The default filter and `include_sponsored` are applied after matching.

14. **Query-scoped completeness.** The deciding sentence is: “A known conflict, a failed source, a refused key or an authentic newer record that the reader cannot use makes an answer incomplete when it could hide a candidate. A record that has expired, was withdrawn or is not wanted by the local policy does not.” Completeness is calculated in the library from relevant keys rather than from every journal issue.

15. **Correction chains.** The deciding sentence is: “A correction of an unknown revision, a loop, two corrections of one revision and two different rows with one revision hold that unit. It is unresolved, and other units are not affected.” `evidence.Assess` counts a broken history as unknown and continues with other units.

16. **Utility and payment are separate.** The deciding sentences are: “Only the payment is disputed, or its reversal is ambiguous | Preserve the supported result | Held” and “Maturity concerns the payment. It never hides a supported result of the work.” Useful work survives payment disputes and immaturity; paid support waits for finality and maturity. Adverse work adds no paid support.

17. **Multiple fees.** The deciding sentence is: “If a unit has more than one fee and no explicit partition that sums to the total, a reader MUST withhold independent paid support for it and MUST NOT invent a split.” The examination representation has no partition, so two nonzero fees withhold support while leaving utility intact.

18. **Exact totals.** The deciding sentence is: “Totals that another party reads are decimal text, since a sum can exceed the range of a safe JSON integer.” Each row is bounded, and sums use exact integer arithmetic before decimal formatting.

19. **Portable basis references.** The deciding sentence is: “Its portable reference is `sha256:` and the lowercase hexadecimal SHA-256 of the ASCII text `WWAP-SERVICE/0.1/basis`, one zero byte, and the canonical form of the array `[offer without sequence and expires, rail]`.” `wire.BasisReference` and `evidence.Bind` use that exact construction, including `null` for a free offer. Both published vectors pass.

20. **Expired selection.** The deciding sentence is: “`EXPIRED` holds candidates whose evidence has run out.” The illustrative policy returns them separately instead of treating them as newcomers or current trials.

21. **Strict nine-case comparison.** The deciding sentence is: “Only the fields listed under `required` are observations. Any other field, or a value of another JSON type than the expected one, MUST be refused as malformed.” Comparison now rejects extra fields, cross-type values, unsafe numbers, and empty text. A contradiction still takes precedence over missing fields.

22. **Self-contained cases and adapter boundaries.** The deciding sentence is: “The examples in `vectors.json` are portable across languages.” The nine cases are embedded in the library and shared by both programs. The examination authentication rule comes from its interface: “For the suite this is `EXAM-ED25519/0.1`: Ed25519 over the signing input of the profile, the signature in lowercase hexadecimal.” That encoding remains in the adapter; the wire API treats signature text as opaque.

## Changes after the generated inputs

These choices follow the newer sentences. Older entries above stay as the record of the first comparison.

23. **Profile values.** The deciding sentence is: “Another version of this profile, any other `profile` value that is a valid identifier, or a requirement that the reader cannot check.” `WWAP-SERVICE/0.1` is the supported value. Every other valid identifier is unsupported. A missing value, null, or a value that is not an identifier is malformed. A numeric later version is still admitted so it can fence an older record, and it is unsupported as a 0.1 body. A valid identifier that is not a version of this profile is refused before it is stored.

24. **Settlement records and completeness.** The deciding sentence is: “A settlement record can hide a candidate for a service or an adapter only when a usable offer meets the need and one of its rails fits the need and allows the settlement issuer.” A conflict, or a body this version cannot use, hides a service or adapter answer only in that case. The offer meets the need when its fields match, and when a sponsored offer is included only if the need asks for sponsored offers. A rail fits when the named asset, rail, and operations match. A free need, an expired offer, a withdrawn offer, or a rail that does not allow the settlement issuer does not hide the answer. A query for the settlement role is unchanged: a settlement conflict still makes that answer incomplete.

25. **The time of a search.** The deciding sentences are: “A clock that has gone back is uncertain” and “`now` is the time that the reader uses, after it has applied the rule for an uncertain clock.” The search uses the time it is given. It does not hold a record back because that record was first seen at a later time. Expiry uses the same given time. When the given time is earlier than receipt, age is 0 so the count does not wrap.

26. **Histories.** The deciding sentences are: “A history is all rows of one unit with one role. It is intact when exactly one row corrects nothing, every other row corrects the row before it, no row is corrected twice, and all rows name one subject. An exact copy counts once.” Revision names belong to that unit and role. An ordinary name this history does not hold is an unknown revision, including when another unit or role uses the same spelling. Only an exact digest reference can identify a row in another history. Such a cross-history reference breaks both histories. Nothing in this profile releases that damage. A loop, a self-correction, two corrections of one revision, and two different rows with one revision are unresolved. Another unit that is not cited stays intact.

27. **What a correction may change.** The deciding sentence is: “A correction may change the outcome, the marks for independence, dispute and finality, lower the amount, set an earlier expiry, and set a later observation or maturity. It MUST NOT change the funder or the class of funding, raise the amount, set an earlier observation or maturity, or set a later expiry.” A forbidden change breaks the whole history. An equal amount and equal times stay intact. The last row of an intact chain is the row that counts.

28. **Broken and expired histories.** The deciding sentence is: “An intact history counts once, by its last row. A broken history counts as unknown once for each subject that it names. When every row of a broken history has expired, it counts as expired, since it makes no present claim.” A unit with a missing series, authority, operation, or delivered unit is not a new unit. It follows the same unknown or expired count and does not block another unit.

29. **Money while a history is broken.** The deciding sentence is: “As long as a unit has a broken history with a row that has not expired, its money is not reconciled. No role of that unit has independent paid support. The supported work of another role stays.” The other role keeps its useful count. A broken history whose every row has expired does not withhold that support.

30. **More than one fee.** The deciding sentence is: “A unit has more than one fee when more than one of its roles has an amount above 0. The last row of an intact history decides, any row of a broken one. An expired fee is still a fee.” A zero amount is not a fee. A full refund, whose last intact row is 0, is not a fee. Paid support is withheld and the useful counts stay.

31. **Funders, parties, and circles.** The deciding sentences are: “A funder is not independent when it is the issuer of a subject in the unit, or when the rows show a circle” and “When the payments in the series `KNC-GENESIS` lead from the issuer back to the funder, the support of that history counts for nobody.” Each history with an amount above 0 is a payment from its funder to its issuer. The last row of an intact history counts when that history has not expired. Every row of a broken history counts unless every row has expired. This includes a disputed, sponsored, not final, not yet mature, or individually expired row in a partly unexpired broken history. A wholly expired history, a zero amount, a missing funder, and a payment in another series do not form an edge. A circle of two or three parties withholds support for each history on that circle. A payment into a circle from outside it still counts. Useful counts stay. Whoever took part in a unit stays a party, including after that part expires. The circle walk is iterative.

32. **Rows after the assessment time.** The deciding sentences are: “It uses the rows of that observer and scope that were observed up to that time” and “A row observed after `now` is not used.” A row observed at `now` is used. A later row does not replace a current row and does not close a circle.

33. **Censored findings.** The deciding sentence is: “An outcome is censored when it could not be observed in full, for example since the window closed first. It counts as unknown, never as useful or adverse.” Examination rows have no censored outcome. The local history format already counts a censored finding as unknown.

## Changes after the review

These entries follow the latest settled sentences. Entries 26 and 31 above have been corrected to match them.

34. **Authentic oversized records.** The deciding sentence is: “This is a rule like the others of this section: an authentic record above the limit still takes part in the order of arrival below.” Envelope parsing returns the recognizable header together with the size refusal. The journal authenticates it before applying sequence order. It retains an oversized head, offers nothing from it, and lets an authentic higher sequence replace it. An unauthentic oversized record changes nothing. Ordinary parsing and signing still enforce 131072 canonical bytes.

35. **Signatures over one body.** The deciding sentences are: “A reader MAY limit how many it keeps, to no fewer than eight. An accepted signature then takes the place of one that is no longer accepted. When it dropped a signature and accepts none of those it kept, its answer is incomplete.” The local limit is eight per body. A new authentic signature replaces the first retained signature that the current authentication callback refuses. If all eight are still accepted, the new signature is not retained. One body still produces at most one candidate. Loss of every accepted retained signature is incomplete.

36. **Restart and handover after loss.** The deciding sentences are: “If a key has been retired since, the successor also needs the sequence of each key as a floor, from an authenticated checkpoint of the predecessor. Without it the successor MUST report its answers as incomplete. The same holds when the predecessor had to refuse a key or drop a signature: it says so with the records, and the successor reports its answers as incomplete until it has read the sources again. Records that come without such a statement are everything that the predecessor held, and a handover alone makes no answer incomplete. A restart follows the same rule.” Restart (`Restore`) replays saved signatures under the current authentication callback. A refused key or reconstructed signature drop marks the affected answer incomplete and survives a later restart. A saved refused-key mark stays across replayed saved events until a current authentic record for that key arrives from a source, or `SourcesRead` is called. `Add` for an ordinary arriving record is unchanged: an unauthentic record changes nothing, and source names never decide completeness. In `ImportState`, a complete handover where every record is authentic stays complete. A readable record that this reader cannot authenticate marks its key refused until an authentic record for that key arrives from a source, while unrelated keys stay complete. An unrecognizable record marks the handed-over state incomplete (`UnrecognizedRecord`). An explicit predecessor statement (`Statement`: refused key, dropped signature, missing retired-key floor, or unrecognized record) also marks a handover incomplete and is saved and restored in the journal state. Callers can pass it to `ImportState` or `NotePredecessor`. `SourcesRead` clears refused-key and dropped-signature holds after sources are read again. A missing floor of a retired key or an unrecognized handed-over record stays incomplete. The examination interface has no field for this statement, so the adapter does not pass one.

37. **Correction names and damage.** The deciding sentences are: “A name that the history does not hold is an unknown revision, also when another unit uses the same name,” “A reference that identifies one row anywhere, for example by a digest, can lead to a row of another history. Then both histories are broken,” and “Nothing in this profile reverses a correction that leads to another unit or subject.” Ordinary names are local to unit and role. The exact profile digest form is the global-reference form implemented here. A later root or zero amount does not repair either history. Other global-reference forms are AMB-042.

38. **Parties.** The deciding sentence is: “Whoever took part in a unit stays a party of it, also when that part has expired.” Party collection uses every retained row. Expiry removes payment edges only under the separate graph rule.

39. **Broken histories in circles.** The deciding sentences are: “The last row of an intact history counts, every row of a broken one” and “A history that has expired no longer counts here.” Rule 3 defines a broken history as expired only when every row has expired. A partly unexpired broken history therefore contributes every row, including its expired rows. A wholly expired broken history contributes none.

40. **Empty issuer and settler lists.** The deciding sentences are: “`issuers` and `settlers` list the only acceptable ones. An empty list accepts nobody. With the role `settlement`, `settlers` applies to the issuer of the offer itself.” An omitted list imposes no restriction. A present empty list excludes every issuer. An empty settler requirement also excludes a free offer. Completeness ignores conflicts and unusable records that an empty list has already excluded.

41. **Settlement candidates with the same appearance.** The deciding sentence is: “Two settlement offers of one settler can give two entries that look the same here. Both are listed.” The resolver does not deduplicate its public candidate objects. Distinct stored records remain distinct inside the journal. The directory operation still does not report whole-search source names, states, age, truncation, reasons, or policy references.

42. **Exact fee text.** The deciding sentence is: “`net` | retained eligible fee in the smallest unit as decimal text, 0 to 9007199254740991, without sign, space or leading zero. Another JSON type is malformed.” The existing parser already applied this form. Tests now cover zero, the upper boundary, leading zeroes, signs, spaces, fractions, exponents, overflow, and numeric JSON values.

43. **Space-only comparison text.** The deciding sentence is: “An empty text is malformed.” Only the empty string is refused on this ground. A string containing one space is an established observation and can match or contradict the expected text.

## Local choices and limits

These are implementation limits, not additional wire rules.

- JSON nesting is limited to 64. Input files and network reads share a 4 MiB command budget. Saved journals are limited to 32 MiB by the command. A local discovery response copies at most 128 candidates before reporting truncation.
- The local pin callback uses raw-base64url Ed25519 keys and signatures. It binds issuer, role, capability, audience, sequence range, time range, endpoint, and control. Other callers can supply a different `wire.Auth` implementation without changing record parsing.
- The local illustrative policy is named `illustrative/1`. It uses descending useful counts capped at eight, then funding groups capped at three, service before settlement, followed by a stable record-reference order.
- The higher-level history format requires a caller-supplied fee floor. The examination rows instead supply an already eligible net fee, so no additional floor is invented there.
- The higher-level selection accepts at most one history and one free adapter. Paid adapter chains remain outside that selector. Direct adapter resolution supports the examination paid-join rules.
- A preserving flag, independent source, complete history, explicit window, and source other than the subject are required by the higher-level history format before it calls work useful.
- Reason strings such as `ENDPOINT_POLICY` and `UNRESOLVED_MAPPING` are local report labels. They are not wire messages.
- The nine cases compare reported observations. They do not authenticate the people, systems, or authorities that supplied them.
- Quote execution, settlement, remote recovery, delegation, live key status, Interest-Consult, and tamper-proof checkpoints need external contracts and remain unsupported.
