# Redacted correction proposal contract (v1)

The local aca-proposal command is the producer-only bridge between
aca-triage and an approved private coordination panel. It executes no
agent and sends nothing. Use a single explicitly reviewed target per plan.
Re-derive the exact inventory and decisions and compare the entire
prepared plan against the local bytes. Revalidate the original audit
manifest and evidence using aca-handoff. The audit's code channel must
match the same revision and full static signal count. This is only
a same-revision/count reference: matching totals do not establish matching
scope, membership in a differential report, or authenticated provenance.
The selected finding is independently re-read from committed source.

~~~sh
umask 077
aca-proposal . --commit FULL_BASE_SHA --languages php --limit 100 \
  --decisions decisions.json --plan plan.json --manifest manifest.json \
  --expected-project LOCAL_PROJECT_ID --alias APPROVED_OPAQUE_ALIAS > proposal.json
~~~

Use the same exact auditor revision, source root, languages and limit
as for triage. The plan and reviewed decision files stay private. Any
change in their content requires re-preparation; the exported plan digest
binds the exact bytes that aca-verify now identifies in its result.

## Receiver contract

Exact keys and values:

| Field | Contract |
|---|---|
| schemaVersion | Integer 1 |
| kind | Literal aca-remediation-proposal |
| projectAlias | p- plus 16 lowercase hex |
| base | Exact 40- or 64-character lowercase Git SHA |
| captureId | SHA-256 of revalidated ACA capture |
| captureBinding | Literal same-revision-count-only |
| inventoryId, decisionSha256, planSha256, targetFingerprint | 64 lowercase hex each |
| rule | Known rule ID from pinned auditor catalog |
| investigationPriority | high for SEC rules, medium otherwise |
| reviewedSeverity | low, medium or high (operator attestation) |
| requiredEvidence | exactly exact-candidate-junit, targeted-static-recheck, independent-functional-review, plus paired-performance-measurement for PERF rules (in that order) |
| operatorAttested | Literal true |
| provenanceVerified, authorizesExecution | Literal false |
| proposalId | SHA-256 of canonical payload without proposalId |

Canonicalization is identical to docs/private-handoff.md. No paths, scope
names, source excerpts, decision prose, file contents or commands are exported.
Hashes, aliases, rule IDs and severity are still potentially sensitive.
This is content identity, not an authenticated signature or approval.

The private receiver must validate exact schemas and enumerations, hash,
the operator-approved project alias, and referenced existing capture ID,
alias, base commit and provided code channel. Reject unexpected fields
and unknown/revoked aliases. Register idempotently; keep drafts separate
from executable tasks. A subsequent, independently authorized assignment
must resolve the alias to a local allowlisted checkout, revalidate the
exact plan bytes and decisions, and enforce existing role, budget, recovery
and execution controls. Do not copy the full local plan into a cloud task.

For closure retain the plan SHA-256, exact candidate commit and independent
tests. aca-verify identifies the exact plan bytes and (for triage plans)
inventory/decision IDs, but its result is operator-attested, not proof of
execution, functional correctness, benchmark success or approval to merge.
All required evidence and an independent reviewer decision remain necessary.
No receiver, agent dispatch, task-state transitions or automatic closure
are implemented by this producer. Exit 0 means successful export; 2 means
invalid or incomplete input and no JSON.
