# Audit service: initial delivery scope

A proposed commercial service using the local ACA suite, rather than a
security certification or unattended remediation service. Pricing, terms,
client acceptance and SLAs are not established by this document.

## Intake and authorization

Record the authorized repository, revision, ownership, excluded paths,
allowed test environments, data retention and confidentiality requirements.
Agree which dependency inventories may be sent to advisory services. Default
to local analysis and synthetic inputs; never run migrations against client
production or upload private reports to a public repository.

## Deliverables

- Reproducible scope and exact revision, tool versions and coverage.
- Code and architecture review; dependency/secret/configuration review where
  authorized; SQL migration/performance and API regression evidence if relevant.
- Separate verified defects, likely risks, deliberate trade-offs and unresolved
  investigation candidates. Prioritize by measured impact, not alert totals.
- Correction proposals with regression tests, independent human approval and
  separately authorized changes in pull requests.
- Local client summary (HTML/PDF where supported), evidence appendix and
  portfolio overview for multiple projects or revisions.

## Acceptance

Missing required evidence remains explicit. A REVIEW result is not a
guarantee that software is safe, performant or compliant. Measured performance
must identify workload, environment and sample count. Any remediation quote
requires scope review, not a multiplier on unverified alerts. No automated
credentials access, agent approval, client production deployment or private
inventory transmission without explicit permission.
