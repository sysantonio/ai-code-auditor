# Supervised finding triage and local correction proposals

This pilot operates on the full static inventory of an exact Git revision,
without exception or architecture-policy evaluation. It does not import an
aggregate ACA capture as a list of defects, execute agents, modify any
repository, call providers, or change the PR gate. Code, scope, fingerprints
and decision prose remain local/private. Pin the reviewed auditor commit
as well as the project revision; the package version alone is not a
complete engine identity during development.

## 1. Inventory

~~~sh
umask 077
aca-triage inventory . --commit FULL_BASE_SHA --languages php --limit 100 > inventory.json
~~~

The bounded selection orders unique fingerprints by investigation priority;
ambiguous repeated fingerprints and unselected unique findings are explicitly
counted, not treated as cleared. The inventory ID hashes the full projected
inventory including revision, repository-relative source root, selected
languages, coverage, count/limit and finding locations. Local working-tree
edits are not analyzed. The command does not claim that every rule is
applicable or every possible defect is visible.

## 2. Attested decisions

Review exact committed code and actual callers locally. Use an operator-owned
decision JSON (not a file taken on trust from the proposed source revision).
An assistant may suggest decisions, but the operator must review the file.
Partial decisions are supported and remain visible as incomplete triage.
Example shape (replace the digest and fingerprint with the exact inventory):

~~~json
{"schemaVersion":1,"kind":"aca-triage-decisions","inventoryId":"EXACT_INVENTORY_ID",
 "decisions":[{"fingerprint":"EXACT_FULL_FINGERPRINT","verdict":"confirmed",
 "severity":"medium","evidence":"Observed in a controlled fixture.",
 "test":"Verify unchanged results and query counts.",
 "action":"Consider a bounded batching proposal."}]}
~~~

Allowed verdict/severity pairs: confirmed + low/medium/high; benign + none;
needs-context + unknown. All three evidence/test/action fields are required
bounded single-line text. A confirmed decision is only an operator
attestation, not a proof of runtime behavior. Unknown, duplicate or ambiguous
targets, changed inventory, and unexpected fields are rejected.

~~~sh
aca-triage classify . --commit FULL_BASE_SHA --languages php \
  --limit 100 --decisions decisions.json > classified.json
~~~

The classification ranks confirmed findings by reviewed severity and then
investigation priority. Unreviewed and needs-context remain investigation
work; benign is not a waiver. The command returns 0 for successful
structural processing, never as certification of a passing PR.

## 3. Prepare one explicitly chosen correction

~~~sh
aca-triage prepare . --commit FULL_BASE_SHA --languages php \
  --limit 100 --decisions decisions.json \
  --target EXACT_FULL_FINGERPRINT > plan.json
~~~

One to twenty distinct confirmed targets must be chosen explicitly. Use
one per PR whenever practical. The plan retains the revision and root,
inventory ID and digest of the decision file, local review context, and
required evidence. Performance rules require separate paired measurements.
The plan authorizes no agent or execution and is not suitable for public
artifacts or unrestricted MCP transfer.

After independently approving and executing a minimal correction and
functional tests in an authorized environment, use the same auditor:

~~~sh
aca-verify . --base FULL_BASE_SHA --head FULL_HEAD_SHA \
  --test-head FULL_HEAD_SHA --languages php --plan plan.json --junit tests.xml
~~~

Scoped triage plans also require the same repository-relative root at
verification. Legacy plans remain supported. JUnit and decisions are
operator-attested; disappearing signals or passing tests alone do not prove
a fix. Compare performance with aca-benchmark and review RLS, locking,
transaction retries, concurrency and API regressions separately where relevant.
Keep evidence and human approvals independent. No automated issue creation,
agent dispatch, policy exception or merge occurs. The next integration step
is an explicitly approved, redacted proposal interface to Agent Brain Cloud;
aggregate capture counts must never be treated as individual findings.
