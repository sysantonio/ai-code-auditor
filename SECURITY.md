# Security and trust

AI Code Auditor performs static analysis without executing the target application. It is not a vulnerability scanner or an independent security certification. Use isolated CI runners for untrusted source and keep the analyzer, Git executable and parser dependencies reviewed. Parser limits are not an OS sandbox. Keep reports and review tasks private when paths or identifiers are sensitive. Review responses cannot grant waivers or execute commands.

Report suspected issues through GitHub private vulnerability reporting if available; otherwise request a private channel without publishing exploit details or customer data. No production service or model API is used.


v0.3 external scanner/test report import verifies structure and matching inventory
or explicitly attested revisions; it does not authenticate report authors or
prove execution. MCP is a local read-only stdio process scoped to operator-approved
directories. Do not expose it directly to the network. The optional online
scanner commands are run separately by the operator; never execute untrusted
project code or send private inventories without authorization.

The v0.4 workspace is a single-operator loopback-only read-only HTTP service with a secret token via Basic authentication. Do not expose it directly or through a reverse proxy. Store reports and the database in an owner-controlled directory. External reports and named agent identities are not authenticated; exception policies must be independently approved and protected. No automatic scanner execution or patch application occurs.

## v0.5

The optional cache is operator-owned and not an authenticated evidence store; do not restore untrusted caches. Docker execution is opt-in with a trusted local daemon and approved exact image ID. Never run hostile candidate code on a shared or privileged host. The unittest profile intentionally executes reviewed Python code only after explicit approval; report hashes do not authenticate the test harness or runner. Agent Brain demo export is synthetic-only. PDF and portable outputs are local evaluation artifacts; Windows binaries are not code signed. No production deployment or independent security certification is asserted.

## v0.6

Secret/configuration checks are candidates only; never use them to test or validate a credential. Default security reports omit values, snippets and raw paths. Online dependency lookups are opt-in and send exact package identifiers to OSV; no private inventories in public CI. Consolidated reports are operator-attested, not cryptographic provenance, and never approve a merge. Maintain independently reviewed required channels. No exhaustive security certification.

## v0.7

The Gitleaks wrapper trusts an operator-reviewed local executable with exact binary SHA-256; it does not fetch tools automatically. The raw report is temporary and never uploaded. File hashes refer to names, not values. Selected-file staging is not independently verified scanner coverage. The portfolio revalidates original local manifests but cannot authenticate their authors or assert complete security. Laravel flow coverage is deliberately limited to direct typed request methods, straight-line assignments and known raw SQL APIs.
