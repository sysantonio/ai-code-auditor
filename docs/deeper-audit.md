# v0.7 local deeper audit

## Laravel input flow

SEC006 recognizes imported/fully-qualified Illuminate\Http\Request parameter
types, a small set of direct input/query methods, simple local assignment and
concatenation/interpolated-string propagation to recognized Laravel DB facade
raw SQL calls. A constant SQL template with a separately bound value does not
match. Unknown calls, rebindings, branching and dynamic syntax stop propagation.
This is not a full framework type system, sanitizer analysis, cross-method
taint tracking or proof of injection. The two existing Python flow rules are
unchanged.

## Infrastructure candidates

CONF005, CONF006 and CONF007 cover literal Docker socket mounts, host-network
mode and host PID configuration in selected YAML lines. They do not resolve
Compose inheritance, Kubernetes schemas, Terraform, deployment state, aliases
or generated configuration. Some uses are intentional and require separate
trust-boundary review.

## Gitleaks

Install and independently review a Gitleaks executable. The synthetic CI
contract uses 8.30.1 with the published SHA-256 archive digest and checks the
extracted binary. For local use, pass its actual absolute path and verified
binary digest:

~~~sh
aca-secrets . --commit FULL_HEAD_SHA --gitleaks /absolute/path/gitleaks \
  --binary-sha256 VERIFIED_BINARY_SHA256 > secrets.json
~~~

The wrapper stages selected regular committed text in a private temporary
directory. Repository Gitleaks configuration and ignore files are excluded;
a fixed default-rule configuration and separate empty ignore file are used.
Inline allow comments are not honored. Stdout/stderr are discarded, redaction
is requested, and only validated rule IDs, line numbers and file-name hashes
are projected. Raw scanner output and secret values are not persisted to the
workspace or published. The subprocess has an explicit timeout, but this is
not an OS sandbox; the approved executable and host remain trusted. Archive
traversal is disabled. Selection bounds do not prove that the scanner evaluated
every byte. Exit 2 means incomplete; zero findings is REVIEW, not clean
certification. No history or untracked file scan, credential verification or
network advisory query is performed.

Add the report to an operator-owned consolidated manifest with channel
secrets, the same exact commit, and relative file path. It remains separate
from the built-in security channel.

## Portfolio overview

~~~json
{"schemaVersion":1,"manifests":["orders/manifest.json","booking/manifest.json"]}
~~~

~~~sh
aca-portfolio index.json --html portfolio.html > portfolio.json
~~~

Original manifests and evidence are revalidated, not just imported as a
summary. Up to 100 unique project/revision captures; each manifest is
relative to the index. Duplicate captures, traversal and symlinks are
rejected. Required missing evidence is INCOMPLETE; a channel not required
and not supplied is NOT_REQUIRED. The overview never adds overlapping
diagnostics as unique defects. It is a read-only HTML view with no browser
scripts, network resources or service deployment. No authentication or
multi-tenant server is introduced; share only approved projected reports.

## Private method context (v0.8 development)

PERF010 recognizes a direct `$this->privateMethod(...)` in a foreach
body when a bounded same-class helper chain reaches an explicit Laravel
DB facade read, write/statement or recognized query-builder terminal.
It does not treat the iterable expression, closure bodies, transaction
retry counts or merely constructing a raw expression as a repeated query.
Writes and generic statements carry a separate context hint. Even a
read may need to run repeatedly for consistency, so measure before
changing transaction, lock, isolation or retry semantics.

SEC007 follows typed Request values into supported private helper
parameters reaching a raw SQL text argument, or from a simple helper
return into such an argument. Constant templates with separately bound
values are not reported. SEC006 continues to own direct flows. The new
rules resolve explicit positional, arity-matching instance calls only.
Helpers must use a bounded straight-line subset (simple local assignments,
a final call or return, at most four helper levels and 32 statements).
Public/protected or static dispatch, traits, references, defaults, dynamic
calls, loops in helpers, unknown transformations and cross-class calls
are not inferred. No sanitizer analysis, alias proof, full call graph or
confirmed injection claim. Methods with unsupported shapes may be missed.
