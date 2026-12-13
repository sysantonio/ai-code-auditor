# Consolidated evidence (v0.6)

Three local commands extend the evidence pipeline. No analyzer, migration,
application or API replay is executed by the consolidator itself.

## Committed security review

~~~sh
aca-security . --commit FULL_COMMIT_SHA > security.json
~~~

Scans selected regular committed text, including .env examples, YAML, source,
SQL and known key-file extensions. Candidate credential shapes include private
key headers, GitHub token prefixes, AWS access-key identifiers and Stripe live
key prefixes. Configuration review identifies literal debug enablement,
wildcard CORS env settings, explicit YAML privileged flags and occurrences of
pull_request_target in workflow lines. This is a conservative line-based
inventory, not an exhaustive secret/configuration scanner or YAML semantic
analysis. Placeholders, documentation, examples and comments may be flagged.
It does not verify, use or print credentials, scan history or untracked files,
infer deployed settings or compute hashes of secret values. Default output
contains file-name hashes and line numbers; --locations is local-only opt-in.
Unreadable selected text or no selected files produces INCOMPLETE. Treat
reports as sensitive even without secret values.

The main Python analyzer also has SEC004 and SEC005: straight-line local
assignments and simple string expressions from explicit builtin input() to
a conventional database receiver's execute first argument or builtin eval/exec.
Control-flow boundaries clear tracked state; there is no framework request,
interprocedural, alias, sanitizer or full taint analysis. A signal is not proof
of exploitability. The cache includes the new flow module in its engine key.

## Known dependency advisories

~~~sh
aca-deps Cargo.lock --online > dependencies.json
~~~

Explicit --online authorizes sending package name, ecosystem and exact version
to https://api.osv.dev/v1/querybatch. No source, filesystem path, credential or
repository URL is sent by this command. Do not query private package names
without separate authorization. Reads existing supported Composer/npm/Cargo
lockfiles and literal Python requirements*.txt pins. Python declared pins are
not a transitive inventory. Unsupported or incomplete lockfile formats fail
closed. Query batches have response and time bounds; network errors, mismatched
counts or pagination requiring additional pages return INCOMPLETE. The result
includes inventory digest, checked package count, missing count, observation
time and advisory identifiers. It does not resolve dependencies, prove runtime
reachability, merge advisory aliases, install packages or give a fix version.
A successful zero-result lookup means no reported matches for checked versions
at that capture, not a vulnerability-free project. The public CI pilot checks
only public inventories; private pilot uses no online lookup.

## Multi-channel release review

Create an operator-owned local manifest (not from an untrusted PR):

~~~json
{"schemaVersion":1,"project":"demo","commit":"FULL_HEAD_SHA","required":["code","security","dependencies"],"evidence":[{"channel":"code","commit":"FULL_HEAD_SHA","path":"code.json"},{"channel":"security","commit":"FULL_HEAD_SHA","path":"security.json"}]}
~~~

~~~sh
aca-consolidate manifest.json --html report.html > consolidated.json
~~~

Code evidence must be a Git-mode report from the installed version, with the
exact target SHA. Security and Migration Guard project reports also carry the
target SHA. SQL Time Machine redacted native v1 reports and dependency reports
lack a commit in their native format, so their manifest binding is explicitly
operator-attested. SQL budget reasons are checked against reported medians,
sample counts, access-change records and requested IO counters. API evidence is
a new local harness schema, not a native library feature: kind aca-api-regression,
commit and cases with label, baselineChanges, candidateChanges and error.
A baseline mismatch makes a case incomplete. The controlled CI test uses the
actual Go recorder/replay library. It is not a general HTTP integration test.

Missing required channels are INCOMPLETE. A recorded blocking channel makes
the top-level verdict BLOCK, and incomplete channels remain visible. Successful
coverage is REVIEW rather than an automatic merge authorization. Counts from
different tools are never added as unique defects. The report hashes identify
bytes; they do not prove authenticity, independence, test execution or source
provenance. No model or remote upload occurs. No credentials or snippets are
copied to the combined report. Required channels and scopes must be chosen by
a reviewer independently of the candidate. The CI demo intentionally combines
blocked SQL changes, supplied example plans, actual API replay and missing
dependency evidence on a synthetic repository. It is not production evidence.

## v0.7 optional channel

Require `secrets` in addition to `security` if the project needs the separate Gitleaks evidence. The two channels can overlap. Use `aca-portfolio` for multiple original local manifests. See [deeper audit](deeper-audit.md).
