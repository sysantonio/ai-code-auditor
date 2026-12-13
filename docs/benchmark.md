# Paired performance evidence

`aca-benchmark` compares two local operator-attested captures. It never
runs a benchmark, imports the target application, sends evidence elsewhere,
or asserts that matching hashes authenticate the environment.

Use identical controlled workloads on separate exact revisions: same
fixture/seed, input sizes, warm-up protocol, database state, hardware and
runtime configuration. Record completed steady-state iterations, not a
single favorable time or the duration of a different endpoint.

Example synthetic baseline snapshot (replace IDs/hashes with reviewed values):

~~~json
{
  "schemaVersion": 1,
  "kind": "aca-benchmark-snapshot",
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "environmentSha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "workloads": [
    {
      "id": "schedule-5000",
      "definitionSha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "elapsedNs": [8960000000,8960000000,8960000000,8960000000,8960000000],
      "queries": [15000,15000,15000,15000,15000]
    }
  ]
}
~~~

Create a candidate snapshot with the distinct full candidate commit,
the same environment and workload definition hashes, and the same number
of independent measured iterations. Query counts must describe the same
measurement boundary. Use null for queries when not measured. Keep raw
captures and the definitions privately; the tool outputs aggregate
statistics, not sample arrays.

~~~sh
aca-benchmark before.json after.json --base-commit FULL_BASE_SHA \
  --head-commit FULL_HEAD_SHA --max-regression-bps 1000 --require-queries
~~~

The default median latency budget is +10% (1000 basis points); equality
is within budget. A higher observed maximum query count blocks when both
sides measured queries. Set the budget deliberately before measuring.
Five matching iterations per workload are the minimum; collect more,
randomize execution order where practical, and inspect dispersion.
Nearest-rank p95 is reported only for 20 or more observations; it is
descriptive, not a statistical significance test. Missing required query
evidence, unequal sample counts, or too few samples are incomplete.
Different workloads or environment hashes, malformed input, and revision
mismatches are rejected. The maximum query comparison is a conservative
regression signal, not proof of a defect. Exit 0 means REVIEW, 1 BLOCK, 2
INCOMPLETE or invalid input. A BLOCK may coexist with incomplete evidence.

The comparison binds SHA-256 hashes of both supplied files and the
operator-selected full revisions, but cannot independently verify the
benchmark execution or conditions. It complements correction review and
SQL-specific evidence. It does not replace functional, concurrency,
transaction, isolation or production acceptance tests; it is not yet a
channel in the consolidated manifest.
