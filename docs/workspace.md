# Local audit workspace (v0.4)

The workspace uses Python's standard-library SQLite and HTTP server. No web
framework, remote database, API keys or frontend build is required. Install a
reviewed checkout and the optional parser wheels for the languages you need.

~~~sh
ai-code-auditor src --languages all --format json > audit.json
aca-workspace register --project orders --name "Order service" --scope "src"
aca-workspace import --project orders --commit FULL_COMMIT_SHA --run review-1 --report audit.json
aca-workspace list --project orders
aca-workspace export --project orders --output client-report.html
~~~

An audit can exit 1 and still contain a valid report. Exit 2 means the analysis
was incomplete; do not import partial output. Use the same reviewed tool version
for collection and import. Prefer Git-mode reports to working-tree scans; the
latter use an operator-attested revision. The source scope is an explicit
operator-owned label, not a proof of repository identity. Reports from older
versions need recapturing rather than silently fabricating missing totals.

Use an owner-only database directory (0700) and database (0600) on POSIX.
Windows permissions are the operator's responsibility. The default database is
~/.ai-code-auditor/workspace.sqlite; use --db PATH before the subcommand to
choose a separate private workspace. SQLite WAL sidecars are sensitive; do not
copy a live database without using proper SQLite backup procedures.

The unique project/commit/run identity is immutable. Re-importing identical
projected evidence and exact report bytes is idempotent; conflicting evidence
is refused. The database holds counts, fixed rule identifiers, coverage,
revision IDs, policy/report hashes and summarized reviewer agreement. No raw
source, finding paths or scanner/reviewer prose is persisted. Operator-supplied
project names/scopes and metrics may still be sensitive.

~~~sh
export ACA_WORKSPACE_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
aca-workspace serve
~~~

Open http://127.0.0.1:8755 and use username auditor and the token as password.
On Windows set the environment variable in your terminal. The token must remain
private. The service binds to loopback, uses HTTP Basic authentication and serves
read-only HTML with no external resources. It is not designed for remote users,
reverse proxies or public deployment. The local browser may retain HTTP
authentication until it closes. There is one operator, no tenant isolation,
user-management or billing.

The trend compares identical analyzer version, scan mode, language selection,
policy digest and operator-defined scope within a project. It is recording order,
not Git ancestry. Counts of static signals are not verified defects, severity,
hours of repair work or financial debt. External analyzer records may overlap;
they are shown separately, never added to internal rule totals.

Import a local aca-evidence JSON with --external FILE on the same approved
capture. External provenance is not verified; missing evidence is shown
explicitly. HTML export is standalone and print-ready, writes exclusively to
a new file, and includes only the projected workspace evidence. Review the
project labels, counts and limitations before sharing with clients.

## v0.5: metrics and PDF reports

Python scans now include aggregate function count, explicit branch constructs, maximum per function, module and local import-edge counts, representative cycles, max local fan-out and exact duplicate groups. The workspace stores and displays these indicators; they are descriptive, not a cyclomatic complexity score or financial debt estimate. Other languages have coverage and rule counts only. Capture new v0.5 reports rather than importing older reports without metrics.

Install the optional PDF export with `python -m pip install '.[pdf]'`. Use `aca-workspace export --project orders --format pdf --output client-report.pdf`. Reports use projected local evidence, fixed advice, scope, coverage, metrics, exceptions, external evidence and recent comparable history. No raw source, diagnostic locations or reviewer prose is included. Reports use base PDF fonts; unsupported characters in labels are replaced visibly. Review the report before sharing. The CI demo generates HTML and PDF and renders the PDF to images; synthetic examples are not client evidence.
