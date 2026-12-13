# AI Code Auditor

**Find new code-review signals before merging a change.** An offline, deterministic analyzer for human and AI-assisted development. Python AST plus optional pinned Tree-sitter grammars for PHP, JavaScript, TypeScript (including TSX), Go, Rust and Java.

The auditor never executes or imports target application code, sends source to an AI service, or applies fixes. Results are investigation signals, not confirmed vulnerabilities or guarantees of correctness.

## Quick start

Python 3.11+ for the Python-only core; the full parser set is tested with Python 3.12 on Linux and Windows.

```sh
python -m pip install .
ai-code-auditor examples/checkout
```

For the seven-language mode:

```sh
python -m pip install --only-binary=:all: -r requirements-multilang.txt
python -m pip install --no-deps .
ai-code-auditor examples/polyglot --languages all --format json
```

The deliberately problematic polyglot example exits 1. Python is still the default, so old commands do not start requiring native parsers. Choose a comma-separated selection (e.g. `python,php`) or `all`. No selected files or an invalid/unavailable required parser returns exit 2; reports include per-language counts, including zero coverage. A selected language with no files does not establish that the project uses that language.

## Review workflow

```sh
# Scan exact committed revisions (no working-tree source is analyzed):
ai-code-auditor src --languages all --git-base FULL_BASE_SHA --git-head FULL_HEAD_SHA --format json

# Alternatively, create a reviewed local baseline:
ai-code-auditor src --languages python --write-baseline review-baseline.json
ai-code-auditor src --languages python --baseline review-baseline.json --format sarif
```

Compare exact base and candidate commits, not necessarily their merge base. For pull requests, fetch both revisions and choose the base deliberately; a divergent target branch may change the result. The analyzer reads regular Git blobs via Git, not target build scripts. A local scan uses the working tree; version 2 baselines bind language selection and tool version. Legacy version 1 Python baselines remain supported. Baseline fingerprints are occurrence-counted; an additional identical call is a new finding. Treat baselines as reviewed policy, not as evidence that findings are benign.

| Exit | Meaning |
| --- | --- |
| 0 | Within configured gate, or baseline created |
| 1 | At least one new blocking signal |
| 2 | Incomplete analysis, invalid input or usage |

By default all new signals block. `--fail-on high` blocks only new security-related high-investigation-priority signals; other new signals remain visible. Priority is not proven severity.

## Supported rules

| ID | Languages | Signal |
| --- | --- | --- |
| PERF001 | Python | Direct known synchronous calls inside async functions |
| PERF002 | Python | Conventional database receiver execute in repeated code |
| PERF003 | JavaScript, TypeScript | Await inside a loop |
| PERF004 | PHP | Database-like calls inside a loop |
| PERF005 | Go | Defer inside a loop |
| PERF006 | Java | Database-like execution inside a loop |
| ARCH001 | Python | Representative cycles of unconditional local imports |
| ARCH002 | Python | Exact nontrivial function-body duplicates across files |
| MAINT001 | Python | At least 12 explicit branch constructs in a function |
| REL001 | Python | Broad exception handler containing only pass |
| REL002 | PHP, JavaScript, TypeScript, Java | Empty catch body |
| REL003 | Rust | Method named unwrap or expect |
| SEC001 | Python | Explicit shell=True on recognized subprocess calls |
| SEC002 | Python | Recognized pickle deserialization calls |
| SEC003 | PHP | Direct named shell execution calls |
| PERF007 | PHP | Laravel framework API query candidates in foreach bodies |
| PERF008 | PHP | Typed Doctrine query candidates in foreach bodies |
| ARCH003 | Python, PHP | Explicit configured dependency boundary |
| PERF009 | PHP | Possible lazy local Eloquent relationship in a foreach |
| PERF010 | PHP | Query reached through a same-class private helper in foreach |
| SEC007 | PHP | Typed Laravel Request value reaches raw SQL through a private helper |

All checks are syntactic. A detected call may be safe, intentionally sequential or protected by an invariant. Do not equate receiver names with actual database adapters or interpret a branch count as cyclomatic complexity. Duplicate bodies ignore docstrings and layout, not renamed variables; only functions with at least eight statements and 60 AST nodes, without nested definitions, are considered. Python architecture analysis does not yet resolve non-Python module graphs.

## CI, reports and coding agents

[GitHub integration](docs/ci.md) · [Reviewer protocol](docs/reviewers.md) · [Architecture and limits](docs/architecture.md)

JSON and SARIF 2.1.0 are suitable for local review and CI artifacts. Ordinary reports include relative paths, lines, identifiers and hashes; keep them private if necessary. The `packet` format uses only fixed advice and rule counts, while `local-review` supplies finding references and locations for a coding agent with approved checkout access. Provide up to eight separate `--validate-review answers.json` options to compare verdicts and severities. Agreement never changes the gate.

## Verify

```sh
python -m unittest discover -v
python -m ai_code_auditor ai_code_auditor --format json
```

The test workflow includes Python compatibility, real grammar fixtures on Windows/Linux, a reusable Action contract test, and read-only pilots against pinned Migration Guard, SQL Time Machine and SlotProof revisions. Signals from real projects need individual review. No repository is changed by a pilot.

## Context and external evidence (v0.3)

- Laravel: recognized DB facade calls, builder chains and explicitly typed
  Eloquent/query builder parameters in foreach bodies (PERF007).
- Symfony/Doctrine: explicitly typed manager, repository, query and DBAL
  connection calls in foreach bodies (PERF008). These are query candidates,
  not proof of N+1 or lazy-loaded relationship access.
- Architecture: optional operator-defined import boundaries for Python absolute
  imports and PHP simple class imports (ARCH003).
- Dependency inventory and OSV/Semgrep report imports, local read-only MCP,
  and revision-bound correction review using JUnit evidence.

See [external evidence and fix review](docs/evidence.md),
[local MCP setup](docs/mcp.md), and [trusted CI policies](docs/ci.md).
No full type/dataflow analysis, dependency advisory database bundled with the
tool, automatic patching, multi-language cross-module graph, dashboard, or
automatic calls to Codex/Claude/Gemini. No license change.

## v0.4 · Private audit workspace

The [local workspace](docs/workspace.md) records complete rule totals per project and commit, distinguishes new/old signals and exceptions, and exports a standalone HTML client report. [Expiring exceptions](docs/exceptions.md) are exact-fingerprint approvals read from the trusted base in CI; expired or ambiguous matches block even for existing debt. Named reviewer responses (`--reviewer LABEL=FILE`) expose structural disagreements without changing the gate. Five additional analyzer-report adapters accept PHPStan, Psalm, Ruff, ESLint and Clippy evidence. They never run target code or establish scanner provenance. PERF009 links supported local Eloquent model relationship declarations to direct or immediately assigned collection queries, checking explicit literal/default eager loads. It is a narrow static signal, not full framework or dataflow analysis. See the architecture and evidence guides. No server deployment or license change.

## v0.5 · Incremental review and correction workflows

- Opt-in content-addressed Python cache; global graph, exceptions and gates are recomputed. Descriptive Python maintainability/dependency metrics in reports and the workspace.
- `aca-run`: fixed Ruff/Semgrep profiles on committed Python snapshots in a reviewed local Docker image; explicit opt-in unittest profile for reviewed code only.
- `aca-plan`: prioritized revision-bound correction proposals (not automatic patches); `aca-verify --plan` checks selected targets against the candidate and test evidence.
- Agent Brain Cloud synthetic task payload, private PDF export and portable Windows evaluation package built/tested in CI.

See [orchestration and trust boundaries](docs/orchestration.md), [workspace reports](docs/workspace.md) and [portable evaluation](beta/LEEME.txt). Native parser caching, broader scanner profiles, production agent automation, verified attestations, remote access and a security certification are not included. No production service or license change.

### v0.5.1 pilot refinement

REL004 flags a narrow Go `encoding/json` decoder pattern: local `NewDecoder`, direct `DisallowUnknownFields`, then `Decode(&value)`. It is a review signal, not proof of vulnerability or missing validation. Existing validated input can be benign. PERF003 and REL003 retain their fingerprints and gate semantics but identify reader/async-iteration and formatting-macro contexts. Do not waive on a method name or macro alone. The real-product pilot motivated these changes and cleanup of five unused bindings. See the pilot validation reports for context.

## v0.6 · Consolidated audit evidence

`aca-security` reviews committed credential/configuration candidates without outputting values. The Python engine adds narrow straight-line input propagation checks (SEC004/SEC005). `aca-deps --online` explicitly queries OSV for supported exact package inventories. `aca-consolidate` validates and summarizes revision-attested code, security, dependency, Migration Guard, SQL Time Machine and local API replay harness evidence. Missing required evidence cannot become a clean review. See [trust boundaries and usage](docs/consolidated.md). No full dataflow, verified attestations, history scan, automatic patching or remote deployment.

## v0.7 · Deeper local review and portfolio

SEC006 follows simple straight-line assignments from an explicitly typed Laravel Request to raw SQL text, without executing the framework. `aca-security` adds literal socket/host-network/host-PID configuration signals. `aca-secrets` runs an operator-approved, SHA-256-pinned local Gitleaks binary on bounded committed text; only projected rule counts and file-reference hashes are retained. The consolidator accepts the optional secrets channel. `aca-portfolio` builds a local HTML overview of multiple revalidated project/revision manifests. See [v0.7 operation and limitations](docs/deeper-audit.md) and [service scope](docs/audit-service.md). No remote dashboard or production deployment.
