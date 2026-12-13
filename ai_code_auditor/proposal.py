"""Local export of a single revalidated correction proposal.

The aggregate audit capture is a same-revision reference, not a proof of
finding membership. No source paths, decision prose or execution authority
cross the interface. This module never sends the proposal anywhere.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .__main__ import language_selection
from .handoff import canonical, capture
from .io import decode_json
from .plan import need
from .scan import read_regular
from .triage import MAX_DECISIONS, MAX_SELECTION, inventory, decisions, prepare


def proposal(root, commit, languages, limit, decision_path, plan_path,
             manifest_path, expected_project, alias):
    current = inventory(root, commit, languages, limit)
    decision_raw = read_regular(Path(decision_path), MAX_DECISIONS)
    reviewed = decisions(decision_raw, current)
    decision_sha = sha256(decision_raw).hexdigest()
    plan_raw = read_regular(Path(plan_path), MAX_DECISIONS)
    doc = decode_json(plan_raw)
    need(isinstance(doc, dict) and isinstance(doc.get("proposals"), list)
         and len(doc["proposals"]) == 1 and isinstance(doc["proposals"][0], dict),
         "one explicit target per proposal")
    target = doc["proposals"][0].get("fingerprint")
    regenerated = prepare(current, reviewed, [target], decision_sha)
    need(canonical(regenerated) == canonical(doc), "plan differs from revalidated reviewed inventory")
    # Revalidate original manifest and evidence, not a supplied summary.
    audit = capture(manifest_path, expected_project, alias)
    code = audit["channels"]["code"]
    need(audit["commit"] == commit and code["revisionBinding"] == "report"
         and code["records"] == current["totalSignals"],
         "capture revision or static signal total does not match")
    chosen = regenerated["proposals"][0]
    payload = {
        "schemaVersion": 1, "kind": "aca-remediation-proposal",
        "projectAlias": audit["projectAlias"], "base": commit,
        "captureId": audit["captureId"],
        "captureBinding": "same-revision-count-only",
        "inventoryId": current["inventoryId"], "decisionSha256": decision_sha,
        "planSha256": sha256(plan_raw).hexdigest(),
        "targetFingerprint": chosen["fingerprint"], "rule": chosen["rule"],
        "investigationPriority": chosen["priority"],
        "reviewedSeverity": chosen["operatorDecision"]["severity"],
        "requiredEvidence": chosen["requiredEvidence"],
        "operatorAttested": True, "provenanceVerified": False,
        "authorizesExecution": False,
    }
    return {**payload, "proposalId": sha256(canonical(payload)).hexdigest()}


def main(argv=None):
    cli = argparse.ArgumentParser(description="Export a redacted single-target correction proposal for manual review")
    cli.add_argument("root", type=Path)
    cli.add_argument("--commit", required=True)
    cli.add_argument("--languages", default="python")
    cli.add_argument("--limit", type=int, default=MAX_SELECTION)
    cli.add_argument("--decisions", type=Path, required=True)
    cli.add_argument("--plan", type=Path, required=True)
    cli.add_argument("--manifest", type=Path, required=True)
    cli.add_argument("--expected-project", required=True)
    cli.add_argument("--alias", required=True)
    args = cli.parse_args(argv)
    try:
        row = proposal(args.root, args.commit, language_selection(args.languages), args.limit,
                       args.decisions, args.plan, args.manifest, args.expected_project, args.alias)
        print(json.dumps(row, indent=2))
        return 0
    except (ValueError, OSError, TypeError, RecursionError, KeyError):
        print("Proposal incomplete: verify the approved project, revision, inventory, plan and evidence.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
