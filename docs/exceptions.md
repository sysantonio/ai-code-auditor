# Expiring exceptions (v0.4)

A reviewed operator can record a unique exact finding fingerprint with a
responsible owner, reason and inclusive UTC expiry date. The full 64-character
fingerprint is available in JSON reports. Example:

~~~json
{"version":1,"exceptions":[{"id":"known-fixture","fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","owner":"Maintainer","reason":"Intentional test fixture; tracked for review","expires":"2027-01-31"}]}
~~~

Use --exceptions FILE for a trusted local file. For CI use --exceptions-base
PATH with both Git revisions, or the reusable Action's exceptions input.
The policy is read from the exact base commit, not a candidate or dirty
working tree. The base-file reader caps policy files at 64 KiB.

Only an exact fingerprint with one current occurrence can waive a new blocking
signal. Identical repeated occurrences are ambiguous and cannot be waived.
Expired and ambiguous exceptions block the gate even when the matched finding
is existing baseline debt. Unused exceptions are reported for housekeeping.
Waived findings remain visible in JSON/SARIF, counts and review tasks; the
workspace distinguishes waived rows and policy blocks. Exception owner and
reason stay in the policy file, not projected dashboard data.

An AI response cannot create an exception or waive a check. Keep approvals
under independent review; fingerprints are syntactic anchors and do not prove
semantic equivalence or complete coverage. A renamed or changed finding may
require a separately reviewed approval.
