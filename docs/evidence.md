# External evidence and correction review (v0.3)

The auditor remains offline by default. It does not install or run scanners,
contact advisory services, or execute a candidate application. Use separately
reviewed, installed scanners on an approved copy; keep their original reports.

## Dependency inventory and OSV

Supported exact registry lockfiles: Composer (including dev dependencies),
npm package-lock v2/v3 (no links/workspaces/aliases), and crates.io Cargo.lock
(local workspace packages excluded; non-crates.io sources fail incomplete).

For example, from a trusted checkout:

~~~sh
osv-scanner scan source -L Cargo.lock --all-packages --format json > osv.json
aca-evidence --lock Cargo.lock --osv osv.json
~~~

The importer requires a single matching lockfile source and all inventory package
name/version/ecosystem tuples. An unexpected package is invalid; missing coverage
is incomplete. The lockfile and report hashes identify the imported bytes, but
do not prove which command produced the report, its freshness, or completeness of
the advisory service. Advisory IDs are counted as records (aliases are not
merged). Do not send private dependency names to an advisory service without
authorization. Running only --lock produces an inventory count, not a clean audit.

## Semgrep

~~~sh
semgrep scan --config /trusted/rules.yml --metrics off --disable-version-check --json --strict src > semgrep.json
aca-evidence --semgrep semgrep.json
~~~

The adapter imports local JSON with results, errors and paths.scanned. Errors,
reported skips or empty coverage are incomplete. It projects rule, severity, line
and a hash of the reported file path; it excludes source, paths, metavariables,
messages and suggested fixes. Keep the original local report for triage. The
importer cannot establish that the rule set or scanned files were exhaustive.

Combine --lock/--osv with --semgrep if desired. Exit 1 means reported signals;
exit 2 incomplete; exit 0 REVIEW means import completed with no reported signals,
not PASS or verified security. If a scanner fails or cannot reach its database,
do not treat a partial output as clean. Imports do not waive internal AST rules.

References: https://google.github.io/osv-scanner/output/ and
https://semgrep.dev/docs/cli-reference.

## Correction review

After an operator reviews a proposed change, run the approved test suite on the
exact candidate in an isolated environment, producing JUnit XML. Then:

~~~sh
aca-verify src --base FULL_BASE_SHA --head FULL_HEAD_SHA \
  --test-head FULL_HEAD_SHA --junit tests.xml --languages php
~~~

The tool compares exact committed source using the same analyzer version,
reports removed/new signal counts, checks the JUnit structure and counts, and
records the report SHA-256. New signals or failed tests block; no removed signals
or skipped tests make the review incomplete. A structurally consistent result
with removed signals and passing tests is REVIEW, not automatic approval. The
operator attests the test revision; the XML does not cryptographically establish
test execution or correctness. A removed signal could represent deleted code.
This does not run tests, create patches, change branches, or grant waivers.

## Additional report adapters (v0.4)

`aca-evidence --phpstan phpstan.json --psalm psalm.json --ruff ruff.json --eslint eslint.json --clippy cargo.jsonl` accepts the supported JSON / Cargo message-format JSON-lines output from separately run tools. Use reviewed configurations, trusted dependencies and isolated execution for each external scanner. PHPStan totals and ESLint counts are checked; fatal ESLint, invalid Ruff syntax, incomplete Clippy build and malformed data fail incomplete. Other provider formats do not reliably identify full source coverage, and zero reported findings is REVIEW, never a proof of safety. No scanner-supplied message, raw path or fix is stored in the normalized report. Keep actual reports for investigation. The workspace imports counts separately from internal findings.
