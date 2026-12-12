# CI: committed source review

Use a reviewed release commit of this repository, pinned by full SHA, from a normal unprivileged pull_request workflow. Do not use pull_request_target with proposed code. The action installs exact parser wheel versions, invokes the analyzer from its own source path in Python isolated mode, and reads base/head Git blobs without importing the target application.

```yaml
name: AI Code Auditor
on: [pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 0
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      # Replace REVIEWED_40_CHARACTER_SHA with a reviewed full commit SHA.
      - uses: sysantonio/ai-code-auditor@REVIEWED_40_CHARACTER_SHA
        id: audit
        with:
          root: src
          languages: all
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
          fail-on: all
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
        if: always() && steps.audit.outputs.report-dir != ''
        with:
          name: code-review
          path: ${{ steps.audit.outputs.report-dir }}
          retention-days: 14
```

Use the actual import root for Python. The Action compares exact base and head snapshots, and requires complete Git objects. Keep workflow changes under independent review and configure the check as required separately. Report artifacts include paths, scope names and hashes: do not upload them to unapproved services. SARIF is produced but not automatically uploaded to GitHub code scanning. Configure that separately with appropriate permissions.

Incomplete scans return 2 and no successful report. The Action deliberately logs only fixed summaries and numeric coverage. Missing parser dependencies, syntax errors, nonregular selected Git sources and limit violations cannot silently produce a passing result.


## Trusted architecture policies (v0.3)

Example policy in the repository's trusted base, architecture.json:

~~~json
{"version":1,"boundaries":[{"id":"domain-no-infra","language":"php","from":"Domain","deny":"App\\Infrastructure"}]}
~~~

Set the Action input architecture: architecture.json (relative to repository
root). The action reads that exact regular Git blob from the supplied trusted
base, not the head or dirty checkout. Layer paths are relative to the scanned
source root. Use the same policy for both revisions; choose matching languages.
Local commands can use --architecture FILE, or --architecture-base PATH with
both Git revisions. The latter is recommended in CI. Baseline-file mode is
intentionally incompatible with architecture policies.

Policies match literal directory and namespace/module segment prefixes. Python
absolute imports and simple PHP class use declarations are covered; relative
Python imports, PHP group imports, dynamic dispatch and fully qualified calls
without an import are not covered by this rule. Keep the policy under independent
review. A clean result is not proof of architectural isolation.

For v0.4 use `exceptions: exceptions.json` on the same pinned Action. The policy is read from the exact base revision. See [exception policy](exceptions.md). A passing internal gate is not proof of no findings; totals, existing debt, waived rows and exception policy blocks are reported separately.
