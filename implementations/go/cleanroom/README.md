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

`inputs.sha256` lists the digests of the first task, the digest list and the isolation check as they were before the start.
