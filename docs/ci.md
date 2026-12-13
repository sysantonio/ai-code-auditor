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

## Reusable pull-request workflow

The reusable workflow in this repository is an opt-in wrapper around the
reviewed v0.7 composite action. Pin the **workflow's** reviewed commit SHA
(not a moving branch) in the caller:

~~~yaml
name: ACA review
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
permissions:
  contents: read
concurrency:
  group: aca-pr-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  static-review:
    uses: sysantonio/ai-code-auditor/.github/workflows/reusable-pr-audit.yml@REVIEWED_WORKFLOW_SHA
    with:
      root: '.'
      languages: php
      fail-on: high
      upload-report: false
~~~

Replace REVIEWED_WORKFLOW_SHA with the full reviewed commit that actually
contains this reusable workflow. This example starts with high-priority
new code signals; select all once the team's triage policy is established.
Use the caller's actual language list and scan scope. For a cost-controlled
pilot use `types: [labeled]` and add a job condition
`github.event.label.name == 'aca-review'`. Do not make a label-only
workflow a required check: skipping a job is not evidence that an audit
ran on the current revision. Once runner availability is confirmed, enable
ordinary PR events and review the exact required check names.

The job runs on the caller's GitHub-hosted runner with read-only contents
permission, without inherited secrets, target dependency installation,
target application execution, or posting private source to this repository.
Only ordinary pull_request events are supported; other events fail before
checkout. The merge-ref checkout supplies Git objects, but the analyzer
reads the exact base/head SHAs from the PR event. Missing objects, merge
conflicts, missing directories and incomplete scans must not be interpreted
as a passing review. GitHub may not schedule a conflicted pull request.

Detailed report upload is OFF by default. If explicitly enabled in an
approved private caller, JSON and SARIF are stored as artifacts in that
caller repository for seven days, including on a completed blocking
analysis. Incomplete runs without a report remain failed. Do not pass
secrets, use pull_request_target, or enable public report upload for
private material. A separate review of the workflow and required-check
configuration is still necessary. This integration runs the static code
gate only: Gitleaks, dependency, infrastructure, SQL and API evidence
remain separate channels. No automatic fix, merge or deployment occurs.

The public auditor repository also uses this reusable workflow for
self-review of its Python source. That smoke check is intentionally
separate from the full test matrix and does not replace synthetic
positive/negative contracts.
