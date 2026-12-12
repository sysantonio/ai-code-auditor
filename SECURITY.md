# Security and trust

AI Code Auditor performs static analysis without executing the target application. It is not a vulnerability scanner or an independent security certification. Use isolated CI runners for untrusted source and keep the analyzer, Git executable and parser dependencies reviewed. Parser limits are not an OS sandbox. Keep reports and review tasks private when paths or identifiers are sensitive. Review responses cannot grant waivers or execute commands.

Report suspected issues through GitHub private vulnerability reporting if available; otherwise request a private channel without publishing exploit details or customer data. No production service or model API is used.


v0.3 external scanner/test report import verifies structure and matching inventory
or explicitly attested revisions; it does not authenticate report authors or
prove execution. MCP is a local read-only stdio process scoped to operator-approved
directories. Do not expose it directly to the network. The optional online
scanner commands are run separately by the operator; never execute untrusted
project code or send private inventories without authorization.
