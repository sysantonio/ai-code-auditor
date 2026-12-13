"""Local export of a revalidated, narrowly projected audit capture.

No network, source-code transfer, task creation or authorization.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from .consolidate import CHANNELS, consolidate, require
from .io import read_json

ALIAS = re.compile(r"p-[0-9a-f]{16}\Z")
PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")


def canonical(record):
    # All emitted keys and values are ASCII, integers, booleans or null.
    # This stable representation can be reproduced by a strict JS consumer.
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def capture(manifest_path, expected_project, alias):
    require(isinstance(alias, str) and ALIAS.fullmatch(alias),
            "opaque project alias required")
    require(isinstance(expected_project, str) and PROJECT.fullmatch(expected_project),
            "explicit source project required")
    path = Path(manifest_path)
    manifest = read_json(path, 64*1024)
    require(isinstance(manifest, dict) and manifest.get("project") == expected_project,
            "source project mismatch")
    report = consolidate(manifest, path.parent)
    channels = {}
    for key in sorted(CHANNELS):
        row = report["channels"].get(key)
        required = key in report["required"]
        if row is None:
            channels[key] = {"required": False, "verdict": "NOT_REQUIRED",
                             "records": None, "evidenceSha256": None,
                             "revisionBinding": "not-required"}
        elif row["revisionBinding"] == "missing":
            channels[key] = {"required": required, "verdict": "INCOMPLETE",
                             "records": None, "evidenceSha256": None,
                             "revisionBinding": "missing"}
        else:
            channels[key] = {"required": required, "verdict": row["verdict"],
                             "records": row["signals"], "evidenceSha256": row["reportSha256"],
                             "revisionBinding": row["revisionBinding"]}
    payload = {
        "schemaVersion": 1, "kind": "aca-audit-capture", "projectAlias": alias,
        "commit": report["commit"], "verdict": report["verdict"],
        "channels": channels, "provenanceVerified": False,
        "crossToolDeduplication": False,
    }
    return {**payload, "captureId": sha256(canonical(payload)).hexdigest()}


def main(argv=None):
    cli = argparse.ArgumentParser(description="Export a revalidated local audit capture for manual review")
    cli.add_argument("manifest", type=Path)
    cli.add_argument("--expected-project", required=True, help="Local manifest project identifier")
    cli.add_argument("--alias", required=True, help="Approved opaque p-<16 lowercase hex> alias")
    args = cli.parse_args(argv)
    try:
        result = capture(args.manifest, args.expected_project, args.alias)
        print(json.dumps(result, indent=2))
        return {"REVIEW": 0, "BLOCK": 1, "INCOMPLETE": 2}[result["verdict"]]
    except (ValueError, OSError, TypeError, RecursionError, KeyError):
        print("Audit capture incomplete: verify the approved manifest, project alias and evidence.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
