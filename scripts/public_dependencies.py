"""Explicit public-only live OSV pilot; never query private inventories."""
from pathlib import Path
import json
from ai_code_auditor.dependencies import lookup,read_inventory

def main():
    output=Path("dependency-pilot");output.mkdir()
    cases=[("sql-time-machine",Path("pilots/sql-time-machine/Cargo.lock")),
           ("migration-guard",Path("pilots/migration-guard/context/package-lock.json")),
           ("ai-code-auditor",Path("requirements-multilang.txt"))]
    for label,path in cases:
        report=lookup(read_inventory(path))
        (output/(label+".json")).write_text(json.dumps(report,indent=2),encoding="utf-8")
        summary={k:report[k] for k in ("verdict","expectedPackages","checkedPackages","missingPackages","inventoryScope","incompleteReason","checkedAt")}
        summary.update(project=label,signals=len(report["signals"]))
        print("ACA_OSV "+json.dumps(summary),flush=True)

if __name__=="__main__":
    main()
