# AI Code Auditor

A checkout refactor passes the tests. It also blocks the event loop, runs a query per product and silently drops unexpected errors. **Which of those problems did this pull request introduce?**

This Python CLI compares a local source tree against a reviewed baseline. It uses the standard library's abstract syntax tree (AST) and import graph, so the same inputs give the same review on a fixed Python version. It works with human or AI-assisted changes and makes no claim about authorship. An optional text packet helps you ask an assistant for a second opinion.

## Try the checkout example

Run from this repository with Python 3.11 or newer. No installation, provider credentials or network connection required.

```sh
python3 -m ai_code_auditor examples/checkout
```

The example deliberately exits with code **1**. Each result includes a suggested fix.

| Location | Check | What to investigate |
| --- | --- | --- |
| [orders.py, line 3](examples/checkout/orders.py#L3) | ARCH001 | Orders imports pricing, which imports orders for a country constant. Where should the configuration live? |
| [orders.py, line 9](examples/checkout/orders.py#L9) | PERF001 | `pause` is an alias for `time.sleep`. Can other tasks progress during the delay? |
| [orders.py, line 12](examples/checkout/orders.py#L12) | PERF002 | Buying 40 products makes 40 calls to `cursor.execute`. Can one query preserve quantities and ordering? |
| [pricing.py, line 8](examples/checkout/pricing.py#L8) | REL001 | Any exception can cause checkout to return the untaxed total. Which failure should actually trigger a fallback? |

To install the command in an active virtual environment, run `python3 -m pip install .` from this checkout. The build uses setuptools. The installed command has no third-party runtime dependencies.

## Gate regressions in a pull request

Run the installed command against the **base revision** first. Use an import root such as `src` or a single package directory. Review existing findings before accepting the baseline.

```sh
ai-code-auditor src --write-baseline review-baseline.json
```

Keep that snapshot from the base revision. On the proposed revision, use the same relative source root, Python version and auditor version.

```sh
ai-code-auditor src --baseline review-baseline.json
ai-code-auditor src --baseline review-baseline.json --format json > review.json
```

| Exit | Meaning |
| --- | --- |
| 0 | No new findings, or baseline created successfully |
| 1 | New findings. JSON still contains a complete report |
| 2 | Invalid arguments, unreadable input or incomplete analysis. See stderr |

JSON includes `files`, `total`, `existing`, `new` and a `findings` array containing only new occurrences. Without a baseline, every finding is new. Snapshot creation uses exclusive mode so an existing baseline cannot be overwritten by mistake. Refresh it in a separate reviewed change after fixes.

**How matching works.** Each fingerprint hashes the rule, relative file path, enclosing definition and a normalized AST fragment or canonical import cycle. Comments and line shifts do not affect the hash. A repeated fingerprint consumes one baseline occurrence, so adding a second identical call still raises a finding. Identical calls in the same scope are interchangeable. The reported line is the unmatched occurrence. Renames and changes to call arguments can surface as new findings.

## Ask your existing assistant for a review

```sh
ai-code-auditor src --baseline review-baseline.json --format packet > review-prompt.txt
```

Inspect the text locally and decide whether to paste it into your assistant. The packet contains fixed questions, rule IDs, counts and candidate remedies. It excludes source, paths, line numbers, identifiers and repository-supplied prose. Keep the regular report local to match advice back to the code. Decide separately whether to share a minimal example if the reviewer needs more context.

The CLI never contacts a model, uploads files, imports the target application or starts subprocesses. The static checks are useful on their own. The review packet cannot establish behavior without more context.

### Review individual findings in the checkout

For a coding assistant with approved access to your working tree, generate a **local review**. This opt-in format includes relative paths, line numbers and scope names. It omits source excerpts. Check your assistant's data handling settings before giving it repository access.

```sh
ai-code-auditor src --baseline review-baseline.json --format local-review > task.json
```

Give the assistant `task.json` and point it at the same `src` directory. Each finding has a unique reference and a verification plan. For example, the database check asks the reviewer to trace the adapter and the caller, then propose a query-count test with 1 and 40 items. The task labels repository metadata as untrusted and asks for a read-only review.

Save the returned JSON as `answers.json`. The expected object has a `reviews` array with one entry per new occurrence. Each entry needs `ref`, `verdict`, `severity`, `evidence`, `test` and `action`. Use `confirmed` with low, medium or high severity, `benign` with none, or `needs-context` with unknown.

```sh
ai-code-auditor src --baseline review-baseline.json --validate-review answers.json
```

Missing, duplicate and unknown references, invalid field combinations and malformed responses exit **2**. A valid response still exits **1** while findings remain, even if the reviewer classifies every one as benign. Validation checks the response structure and current references. A human still needs to verify the evidence and rerun the review after context changes.

## Boundaries

- **Async calls** cover direct aliases for `time.sleep`, selected `urllib.request` calls and common `requests` functions. Local rebinding suppresses ambiguous aliases. Wrappers, dynamic dispatch, conditional imports and custom decorators need manual review.
- **Database loops** flag `.execute()` on conventional receiver names such as `cursor`, `conn` and `session` inside explicit loops. A loop may already be batched, or execute against an in-memory object. Verify with query counts. Comprehensions are outside this rule.
- **Import cycles** use unconditional top-level imports between discovered modules. The graph walk reports representative cycles, without expanding every possible path. Deferred imports and implicit package initialization can change runtime behavior.
- **Ignored exceptions** cover bare, `Exception` and `BaseException` handlers containing only `pass`. Narrow handlers and intentional fallback logic need human judgment.
- **Input** is UTF-8 Python source up to 2 MiB per file. Use an interpreter that supports the target syntax. The scanner skips symlinks, hidden files and directories, caches, `venv`, `build`, `dist`, `node_modules` and `vendor`. Parse failures stop the review. A clean exit covers only the checks above.

## Inspect a completed review

[The checkout review](examples/checkout-review.json) shows how a reviewer can distinguish a real delay from an import cycle that currently initializes correctly. It also marks the database timing question as unresolved until the caller supplies the driver. To validate the sample with the same Python 3.12 version used to generate the references, run the following command.

```sh
python3 -m ai_code_auditor examples/checkout --validate-review examples/checkout-review.json
```

The review covers four findings. The command still returns 1 because a review does not silently change the baseline.

## Verify locally

```sh
python3 -m unittest discover -v
python3 -m ai_code_auditor ai_code_auditor
```

The tests exercise alias shadowing, import order, scope boundaries, malformed input, baseline multiplicity and a packet that stays identical when repository names and literals change.
