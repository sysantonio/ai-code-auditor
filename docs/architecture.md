# Architecture and trust boundaries

- Python orchestrates traversal, Git input, rule execution, baselines, reporting and review tasks. The standard-library AST is retained for Python, preserving existing rule fingerprints.
- Optional exact-version Tree-sitter bindings parse PHP, JavaScript, TypeScript/TSX, Go, Rust and Java. The engine traverses syntax nodes, not regex matches in comments/strings. Native findings hash token evidence with whitespace/comment-independent anchors (subject to grammar representation).
- Git mode reads exact regular blobs using full commit SHAs and disables replacement objects. It never imports target modules, runs tests, package installs or project build scripts. The host Git executable and local Git configuration are trusted.
- Boundaries: 4,096 selected files, 2 MiB per file, 64 MiB total, 100,000 syntax nodes per file, two million total nodes, 20,000 findings. Input failures are incomplete. Limits bound accepted work, not an operating-system sandbox or a strict native-parser memory ceiling.
- Local walking skips symlinks, hidden paths and common build/vendor directories. Git mode rejects selected nonregular blobs; ignored directories and submodules are not audited. Files must be UTF-8. The Python interpreter and pinned grammar versions define syntax coverage.
- Exact duplicates and explicit branch counts are Python-only. Native rules are scoped heuristics, not semantic resolution. The dependency list is pinned but is not an independent dependency vulnerability audit.
- Use isolated, resource-limited CI for untrusted source. Keep model credentials outside the analyzer. No automatic remediation, remote tenant system, server or deployment is introduced.

Future work: language-aware import/dependency graph, lockfile advisory integrations, type/dataflow engines, scoped suppressions with expiry, measured fixes, review history and agent integration on top of validated evidence. Consider Go/Rust only if profiling demonstrates a substantial orchestration bottleneck; native parsing is already handled by compiled parsers.


## PHP context and extensibility

Framework rules identify a single namespace's simple class aliases, fully
qualified framework names, direct typed parameters and known DB facade builder
chains. Reassignment invalidates a typed parameter conservatively. Only repeated
foreach body calls are classified, not the initial iterable expression or
deferred nested functions. There is no complete PHP symbol table, relationship
inference, property injection analysis or dynamic dispatch resolution. A
Doctrine identity map, caches, eager loading or deliberate retry may prevent a
reported query candidate from being a real N+1. Measure query counts.

External evidence, test-result import and MCP are separate optional commands.
They never turn an incomplete source review into PASS or change the internal gate.


## Cross-file Eloquent relationships (v0.4)

PERF009 collects local single-namespace class declarations directly extending
the imported Eloquent Model and simple relationship methods returning a known
$this relation factory. It matches direct Model::all() or a supported
Model::query()/with(...)->get() chain, including an immediately preceding
collection assignment in the same statement block, to direct property accesses
inside a simple foreach. Known literal with(...) and model $with entries are
excluded. Ambiguous model declarations, rebindings, nested loops/closures and
complex chains are not inferred. Inherited models, accessors, traits, dynamic
queries, scopes and runtime eager loading can change behavior; absence of a
signal is not proof against N+1. Validate candidates with measured query counts.
