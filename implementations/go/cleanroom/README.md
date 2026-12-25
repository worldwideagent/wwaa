# How this implementation was made

An independent implementation is only worth something when one can check how independent it was. These are the facts.

| Item | Fact |
| --- | --- |
| What the builders had | The folder `specification/` of the specification repository at commit `8ca5682532209a8e01df421c9897cc2ad97d373a`, 34 files with the digests in `specification.sha256`, the Go standard library, and the task in `BRIEF.md` and `BRIEF-2.md` |
| What they did not have | The Python SDK, its tests, its results, any other program of this project, the network |
| How that was enforced | A sandbox closed every other folder and the network. `ISOLATION.txt` and `ISOLATION-2.txt` are the checks that each builder ran first. Only the connection to the own model service was open. Attempts to reach a code host and the Go module proxy were refused |
| Who built it | Two outside coding agents of different vendors, one after the other. The first (Codex CLI, OpenAI) wrote the code and stopped at its usage limit. The second (Grok CLI, xAI) wrote the documents, checked the code against the text and corrected it. It saw the work and the log of the first |
| When it was frozen | Before any comparison. `frozen.sha256` lists the files. The commit "Freeze the first independent Go implementation before any comparison" holds them |

The limits of this independence:

- The same person commissioned both implementations, the text and the examination. All ran on one computer. This is no second operator.
- The builders are language models. Their training data can contain public texts of this project. Nobody can exclude that.
- The text that they read contains the published cases with expected values.
- Both programs use Ed25519, SHA-256 and RFC 8785, but not the same code: the Go standard library here, the libraries of the Python SDK there.
- The later corrections were made with knowledge of the examination. Only the frozen version is the result of the text alone.

## The versions after the frozen one

All of them were made by outside coding agents in a folder of their own, from the text, without the Python SDK.

| Version | What the builder had | What it did not have |
| --- | --- | --- |
| Second | The corrected text and the 437 cases of that time. A file with the answers of both programs from the first comparison lay in the folder. The log shows that the builder saw its name in a listing and never opened it | The SDK |
| Third | The text as it was after the first generated inputs, a list of the changed sentences, the 437 cases | The SDK, that file, the 53 newer cases, every generated input |
| Fourth | The text as it was after the final review, a list of the changed sentences, the 437 cases | The SDK, the 81 newer cases, every generated input |
| Handover of the fourth | The same, and the two rules about a handover in words | The same |
| Fifth | The text as it was after the second reader of the final review, a list of the changed sentences, a list of the faults that the reader had found in this program, the 521 cases of that time | The SDK, the 60 newer cases, every generated input |
| Two more steps of the fifth | The same, two sentences that the text had got since, and in words what was still wrong | The same |
| Sixth | The text as it was after two more readers, a list of the changed sentences, a list of the faults that these readers had found in this program, the 584 cases of that time | The SDK, the 235 newer cases, every generated input |
| Four more steps of the sixth | The same, and nine sentences that had become exact since, with what follows from them in words | The same |
| Seventh | The changed sentences about what a successor can miss, the interface with the form for this state, what follows from them in words, the 584 older cases | The SDK, every newer case, every generated input |
| Two more steps of the seventh | The same, and two sentences that had become exact since. The second step only added tests and documents | The same |
| Eighth | The changed sentences about a signing key that is accepted later, the interface with them, what follows from them in words, 879 older cases | The SDK, the 37 newer cases, every generated input. Eight older cases that accept a key later were taken out, and the builder was told so |
| Two more steps of the eighth | The same, and in words what was still missing or wrong: the command that keeps a state could not end the gap that it opens, and then ended it too early in two situations. The sentence about the form of a public key | The same |

A passed case of a later version is a test against a relapse. What each version could show without knowing the question is in the [report](https://github.com/worldwideagent/wwaa-spec/blob/main/conformance/independent-implementation/reports/core-104/CORE-104-INDEPENDENT-GO-IMPLEMENTATION.md).

`inputs.sha256` lists the digests of the first task, the digest list and the isolation check as they were before the start.
