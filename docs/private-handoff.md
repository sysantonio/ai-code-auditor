# Private audit capture contract (v1)

The first integration step is a producer-only, manual export. The
`aca-handoff` command revalidates the original consolidated manifest and
its evidence using the current auditor; it does not accept a precomputed
portfolio summary as proof. It makes no network requests and cannot
authorize an agent, create a task, deploy, or modify the original reports.

~~~sh
umask 077
aca-handoff manifest.json --expected-project local-project-id \
  --alias p-0123456789abcdef > capture.json
~~~

Use a randomly assigned opaque alias per project, kept in a private
operator-owned catalog with the actual name and authorized repositories.
The sample alias is for tests only. Never reuse it for actual projects.
Keep the manifest and original evidence private. Review even the projected
metadata before transferring it: aliases, commit hashes, evidence hashes
and counts can be sensitive and do not anonymize the project.

## Consumer schema

Exact top-level keys:

| Field | Contract |
|---|---|
| schemaVersion | Integer 1 |
| kind | Literal aca-audit-capture |
| projectAlias | p- followed by 16 lowercase hex characters |
| commit | Exact lowercase 40- or 64-character commit SHA |
| verdict | BLOCK, INCOMPLETE or REVIEW |
| channels | Exactly seven known channels |
| provenanceVerified | Literal false |
| crossToolDeduplication | Literal false |
| captureId | SHA-256 of the canonical remaining payload |

Channel names: api-regression, code, dependencies, secrets, security,
sql-migrations, sql-performance. Each has exactly required (boolean),
verdict, records (integer 0–1,000,000 or null), evidenceSha256
(64 lowercase hex characters or null) and revisionBinding.

For an unprovided optional channel, verdict NOT_REQUIRED, required false,
both nullable fields null and binding not-required. For missing required
evidence, verdict INCOMPLETE, required true, both nullable fields null and
binding missing. For provided evidence, binding report or
operator-attested, verdict BLOCK, INCOMPLETE or REVIEW, numeric records
and digest required. The code channel must be required. The overall
verdict is BLOCK if any channel blocks, otherwise INCOMPLETE if any
channel is incomplete, otherwise REVIEW.

For captureId recomputation remove captureId, recursively sort object keys
lexicographically, serialize compact JSON (no spaces, no trailing newline)
and hash the ASCII/UTF-8 bytes with SHA-256. All allowed strings are ASCII.
Integers, booleans and null must be preserved exactly. This is a content
identity, not a signature, provenance proof or authorization. Identical
content re-import is idempotent; retain separate captures for different
evidence and do not infer chronological ordering from hashes.

The receiver must independently validate exact fields, all enumerations,
limits, channel consistency, digest, an approved project alias and caller
authorization. Reject unknown fields and do not store raw imported JSON
until validation. Display missing evidence differently from zero findings.
Do not sum cross-tool counts as unique defects. Store metadata privately
and provide an independent owner-approved action for any remediation task.

Exit 0 = REVIEW, 1 = BLOCK, 2 = INCOMPLETE (valid JSON may be emitted) or
invalid input (no JSON). Inspect and validate the output, not only exit
status. The receiver and authenticated dashboard are not implemented
by this producer. No real captures are transmitted by the tests.
