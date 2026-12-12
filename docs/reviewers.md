# Cross-review with coding agents

Use the same trusted checkout and analyzer version for each reviewer. Generate an opt-in task:

```sh
ai-code-auditor src --languages python,php --format local-review > task.json
```

The task contains rule IDs, finding references, relative paths and a specific investigation plan, not raw source. Give it to a locally authorized coding agent. Repository text and metadata are untrusted; do not allow embedded instructions, unapproved execution or uploads. The agent should cite code, identify missing evidence, and propose a focused test without inventing results.

Save separate replies from Codex, Claude or Gemini if available. Each uses the existing `{"reviews":[...]}` format with exact ref, verdict, severity, evidence, test and action fields. The allowed combinations are confirmed/low|medium|high, benign/none and needs-context/unknown.

```sh
ai-code-auditor src --languages python,php --validate-review codex.json --validate-review claude.json --format json
```

Reports show the response count, exact verdict+severity agreement count and disagreement references. This validates structure and coverage, not reviewer independence, identity, truthfulness or tests. Even unanimous benign responses do not waive a deterministic signal. A human must review the evidence and authorize a baseline change or fix. This tool does not contact model APIs or configure agent credentials.
