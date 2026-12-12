# v0.5 - incremental review and isolated execution

This release remains local-first. The standard scanner does not execute target
code. The optional Docker runner is separate, and its test profile requires
an explicit operator decision. Do not run untrusted contributions on a
privileged or shared runner. Docker is defense in depth, not a hostile-code
security boundary.

## Incremental Python cache

~~~sh
ai-code-auditor src --languages all --cache "$HOME/.ai-code-auditor/cache.sqlite" --format json
~~~

Use a private directory (0700) and database (0600) on POSIX. The cache is opt-in
and belongs to the operator; never restore an untrusted cache or use it as
proof of evidence integrity. A cache entry is keyed by exact content SHA-256,
relative source path, package/import context, architecture boundaries, tool
source/version and Python runtime. It contains per-file diagnostic summaries
and fingerprints, imports and counts, not raw code or AST literal anchors.
Identifiers and paths may be sensitive. Checksums detect accidental corruption,
not malicious modification. Gate decisions, current exceptions and
cross-file graphs/duplicate findings are always re-evaluated. PHP and other
native parser files still run full analysis. Delete the private cache when
necessary and verify sensitive decisions with an uncached scan.

The cache bounds its logical payload (64 MiB/20,000 rows, 2 MiB per row);
SQLite may retain disk pages. On reaching the bound it clears entries.
Warm timing is not a guarantee of application performance. Run
python -m scripts.benchmark_cache from a reviewed source checkout to measure
250 generated files, compare exact fingerprints and metrics, and modify one
file. This is a correctness-first synthetic benchmark, not an SLA.

## Fixed Docker profiles

Requirements: a trusted local Linux/WSL Docker daemon, Git history and an
operator-reviewed image. Obtain and inspect the image beforehand. The runner
requires its exact local sha256 image ID and refuses tags and automatic pulls.
The example Dockerfile is for synthetic CI fixtures; its base tag and transitive
dependencies are not a production supply-chain lock. Review and pin production
images separately.

~~~sh
docker build -t aca-reviewed -f examples/isolation/Dockerfile examples/isolation
image=$(docker image inspect --format '{{.Id}}' aca-reviewed)
aca-run src --commit FULL_COMMIT_SHA --profile ruff --image-id "$image"
aca-run src --commit FULL_COMMIT_SHA --profile semgrep --image-id "$image"
~~~

The Ruff profile selects F rules, isolated configuration and no cache.
The Semgrep profile uses only the bundled small Python fixture/review rule
set, with metrics/version checks disabled. Both stage only supported Python
files from exact committed regular Git blobs. They do not mount the checkout,
its .git directory, credentials, Docker socket or target configuration.
The staged tree and fixed policy are read-only; the process runs as UID/GID
65534, with network disabled, all capabilities dropped, no-new-privileges,
1 CPU, 1 GiB memory, 64 PID limit, bounded tmpfs, output and 120-second deadline.
A cleanup attempt removes the named disposable container. The approved image,
Docker executable and daemon remain within the operator trust boundary.
Review image-declared volumes and environment as well. A broken or inaccessible
daemon can prevent cleanup; inspect it after failures. These profiles do not
establish exhaustive scanning or scanner provenance. Reports include image ID,
commit, staging digest, selected count and policy digest. Exit 0 is REVIEW
(not certification), 1 BLOCK, 2 INCOMPLETE. External evidence adapters for
PHPStan, Psalm, Clippy, ESLint, OSV and others remain available for separately
reviewed tool execution; they are not automatically orchestrated here.

## Correction workflow

~~~sh
aca-plan src --commit FULL_BASE_SHA --languages python --limit 20 > plan.json
~~~

Plans contain exact unique finding fingerprints, locations, fixed recommended
investigation and a targeted test plan. Ambiguous repeated fingerprints are
excluded; human review is required. This is not a generated patch and never
edits the checkout. The plan is limited to the built-in rules and default
architecture configuration. Review/apply a proposed minimal fix separately,
then commit it and run an independently approved test suite.

The optional unittest profile executes reviewed Python code. It does not install
dependencies, mount external datasets or run arbitrary shell commands. It stages
Python files only and discovers test*.py using the standard library from the
selected root. Projects needing fixtures/configuration/dependencies must use
their own separately reviewed test environment. Test code is not an
independent attestation and may affect the harness; never use hostile code.

~~~sh
aca-run src --commit FULL_HEAD_SHA --profile unittest --image-id "$image" \
  --reviewed-code --junit-output tests.xml
aca-verify src --base FULL_BASE_SHA --head FULL_HEAD_SHA --test-head FULL_HEAD_SHA \
  --plan plan.json --junit tests.xml --languages python
~~~

The test harness writes outcome counts without test names or error prose.
Failures block, skips or unattributed outcomes make evidence incomplete.
Verify checks that each selected unique fingerprint existed at the exact base
and is absent at the head, not merely that any signal disappeared. New signals
or failed tests block, even if a different finding was removed. A REVIEW result
does not prove correctness, that behavior was preserved, or test authenticity.
A human must inspect the diff, scope and evidence before approval.

## Agent Brain Cloud demo

~~~sh
aca-plan --brain-demo
~~~

This command returns a fixed synthetic-only payload compatible with the
demo-personal task-registration contract: id, origen, titulo, detalle,
prioridad. It reads no user repository, contains no code, locations, tokens or
client data, and does not contact the service. The explicit local integration
test registered one synthetic follow-up (T-002); it did not approve anything or
run an agent. The connected service accepts synthetic data only. Production
handoff, real Codex/Claude/Gemini calls, identities, authorization and
task-result ingestion remain unimplemented.
