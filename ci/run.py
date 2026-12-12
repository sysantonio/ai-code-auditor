"""GitHub Actions entrypoint: use this action's source, never target code."""
import contextlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ai_code_auditor.__main__ import main
from ai_code_auditor.report import sarif


def execute():
    root = os.environ.get("ACA_ROOT", ".")
    parts = PurePosixPath(root).parts
    if not root or root.startswith("/") or "\\" in root or ":" in root or ".." in parts:
        raise ValueError("choose a relative root in the checkout")
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    target = workspace
    for part in parts:
        target = target / part
        if target.is_symlink():
            raise ValueError("symlink source roots are not supported")
    if not target.is_dir() or not target.resolve().is_relative_to(workspace):
        raise ValueError("source root does not exist in workspace")
    base = os.environ["ACA_BASE"]
    head = os.environ["ACA_HEAD"]
    if not base or not head:
        raise ValueError("base and head are required")
    args = [str(target), "--languages", os.environ["ACA_LANGUAGES"],
            "--git-base", base, "--git-head", head, "--fail-on", os.environ["ACA_FAIL_ON"],
            "--format", "json"]
    if os.environ.get("ACA_ARCHITECTURE"):
        args += ["--architecture-base", os.environ["ACA_ARCHITECTURE"]]
    if os.environ.get("ACA_EXCEPTIONS"):
        args += ["--exceptions-base", os.environ["ACA_EXCEPTIONS"]]
    # Do not log repository-controlled identifiers into Actions command streams.
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as out, \
         tempfile.TemporaryFile(mode="w+", encoding="utf-8") as err:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        if code not in (0, 1):
            print("Audit incomplete: verify source root, revisions, parser support and scan limits.")
            return 2
        out.seek(0)
        report = json.load(out)
    directory = Path(tempfile.mkdtemp(prefix="aca-", dir=os.environ["RUNNER_TEMP"]))
    if "\n" in str(directory) or "\r" in str(directory):
        raise ValueError("invalid runner output directory")
    for filename, payload in (("report.json", report), ("report.sarif", sarif(report))):
        with (directory / filename).open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2)
            stream.write("\n")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"report-dir={directory}\nverdict={report['verdict']}\n")
    summary = (
        "## AI Code Auditor\n\n"
        f"{report['verdict']} · {report['files']} files · {report['new']} new signals · "
        f"{report['blocking']} blocking · {report['policyBlocking']} exception policy blocks · "
        f"{report['waived']} waived\n\n"
        + "\n".join(f"- {k}: {v} files" for k, v in report["coverage"].items())
        + "\n\nSignals require investigation; this is not a security certification.\n"
    )
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(summary)
    print(summary)
    return code


if __name__ == "__main__":
    try:
        sys.exit(execute())
    except (ValueError, OSError, KeyError) as exc:
        print("Audit incomplete: check trusted action configuration and report paths.")
        sys.exit(2)
