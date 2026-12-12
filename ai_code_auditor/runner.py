"""Opt-in Docker orchestration of fixed scanners on exact committed source.

Only an operator-approved, already present image ID can be used. No network,
target configuration, repository checkout, credentials or Docker socket enter
the scanner. Docker is defense in depth, not a hostile-code security boundary.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import os
import re
import subprocess
import sys
import tempfile
import uuid

from .analyzers import import_report
from .evidence import semgrep
from .git_source import committed_sources, SHA
from .io import decode_json
from .verify import junit

IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
LIMIT = 8 * 1024 * 1024
# Fixed, small local rule set for smoke / review. Not a complete security ruleset.
SEMGREP_RULES = b"""rules:
  - id: aca.python.broad-silent-except
    message: Review an ignored broad exception.
    severity: WARNING
    languages: [python]
    pattern: |
      try:
        ...
      except Exception:
        pass
"""
# Tests are executed only after explicit operator approval, using this fixed
# harness on a reviewed Python snapshot. This is not a trusted attestation.
TEST_HARNESS = b"""
import contextlib
import os
import sys
import unittest
import xml.etree.ElementTree as ET
sys.path.insert(0, "/source")
with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
    suite = unittest.defaultTestLoader.discover("/source", pattern="test*.py")
    class Result(unittest.TestResult):
        def __init__(self):
            super().__init__()
            self.rows = []
            self.current = None
            self.unattributed = False
        def startTest(self, test):
            super().startTest(test)
            self.rows.append([None])
            self.current = test
        def stopTest(self, test):
            self.current = None
            super().stopTest(test)
        def mark(self, test, state):
            if self.current is not test:
                self.unattributed = True
                return
            # A failing subtest must never be downgraded by a later skip.
            priority = {None: 0, "skipped": 1, "failure": 2, "error": 3}
            if priority[state] > priority[self.rows[-1][0]]:
                self.rows[-1][0] = state
        def addFailure(self, test, err):
            super().addFailure(test, err)
            self.mark(test,"failure")
        def addError(self, test, err):
            super().addError(test, err)
            self.mark(test,"error")
        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            self.mark(test,"skipped")
        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err:
                self.mark(test,"failure")
        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            self.mark(test,"skipped")
        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            self.mark(test,"failure")
    result = Result()
    suite.run(result)
rows = result.rows
if result.unattributed or not rows or len(rows) != result.testsRun or not result.wasSuccessful() and not any(r[0] in ("failure","error") for r in rows):
    sys.exit(2)
root = ET.Element("testsuite", tests=str(len(rows)))
for i, row in enumerate(rows):
    case = ET.SubElement(root,"testcase",name="case-"+str(i+1))
    if row[0]:
        ET.SubElement(case,row[0])
print(ET.tostring(root, encoding="unicode"))
sys.exit(0 if result.wasSuccessful() else 1)
"""
PROFILES = {
    "ruff": ("/usr/local/bin/ruff", ("check", "--isolated", "--no-cache",
                                    "--select", "F", "--output-format", "json", "/source"), {"python"}),
    "unittest": ("/usr/local/bin/python", ("-I", "-B", "/policy/tests.py"), {"python"}),
    "semgrep": ("/usr/local/bin/semgrep", ("scan", "--config", "/policy/rules.yml",
                 "--metrics", "off", "--disable-version-check", "--strict", "--json",
                 "--no-git-ignore", "--jobs", "1", "/source"), {"python"}),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stage(root, ref, languages, dest):
    _, _, sources = committed_sources(root, ref, languages)
    count = 0
    digest = sha256()
    for name, raw in sources:
        rel = PurePosixPath(name)
        # Reject Windows alternate streams, path separators and ambiguous names.
        require("\\" not in name and ":" not in name and all(
            part not in ("", ".", "..") and not part.endswith((".", " "))
            and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part)
            for part in rel.parts), "source name is unsafe to stage")
        target = dest.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        digest.update(name.encode("utf-8") + b"\0" + sha256(raw).digest())
        count += 1
    require(count > 0, "no supported committed files for scanner")
    return count, digest.hexdigest()


def command(profile, image, source, policy, container):
    require(profile in PROFILES and isinstance(image, str) and IMAGE.fullmatch(image), "use a local exact image ID")
    for path in (source, policy):
        require("," not in str(path) and "\n" not in str(path), "unsupported staging path")
    entry, args, _ = PROFILES[profile]
    return ["docker", "run", "--rm", "--pull=never", "--name", container,
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65534:65534", "--pids-limit=64", "--memory=1g", "--cpus=1",
            "--ulimit", "fsize=8388608:8388608", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
            "--env", "HOME=/tmp", "--env", "XDG_CACHE_HOME=/tmp",
            "--mount", f"type=bind,source={source},target=/source,readonly",
            "--mount", f"type=bind,source={policy},target=/policy,readonly",
            "--workdir", "/tmp", "--entrypoint", entry, image, *args]


def execute(root, ref, profile, image, reviewed_code=False, junit_output=None):
    require(os.name == "posix", "isolated runner requires Linux/WSL with a trusted Docker daemon")
    require(profile in PROFILES and IMAGE.fullmatch(image), "invalid scanner profile or local image ID")
    require(isinstance(ref, str) and SHA.fullmatch(ref), "use exact commit SHA")
    require(profile != "unittest" or reviewed_code and junit_output is not None, "explicit reviewed-code approval and JUnit output required")
    require(profile == "unittest" or junit_output is None and not reviewed_code, "test options require unittest profile")
    inspected = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                               capture_output=True, timeout=15, check=False)
    require(inspected.returncode == 0 and inspected.stdout.decode().strip() == image,
            "approved image ID must already exist locally")
    with tempfile.TemporaryDirectory(prefix="aca-isolated-") as tmp:
        base = Path(tmp).resolve()
        source, policy = base/"source", base/"policy"
        source.mkdir(); policy.mkdir()
        selected, source_digest = stage(root, ref, tuple(sorted(PROFILES[profile][2])), source)
        (policy/"rules.yml").write_bytes(SEMGREP_RULES)
        (policy/"tests.py").write_bytes(TEST_HARNESS)
        # Bind mounts expose only this disposable staged tree. Non-root scanner
        # can read it, regardless of the operator's umask.
        for path in [source, policy, *source.rglob("*"), *policy.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        name = "aca-" + uuid.uuid4().hex
        # Stream output with hard cap; timeout and cleanup apply on all paths.
        import selectors
        import time
        proc = subprocess.Popen(command(profile,image,source,policy,name), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            selector = selectors.DefaultSelector()
            with selector:
                selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
                selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
                output = bytearray()
                err_size = 0
                deadline = time.monotonic() + 120
                while selector.get_map():
                    remaining = deadline-time.monotonic()
                    require(remaining > 0, "scanner timeout")
                    events = selector.select(min(remaining, 1))
                    for key,_ in events:
                        chunk = os.read(key.fileobj.fileno(),65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data=="stdout":
                            output.extend(chunk)
                        else:
                            err_size += len(chunk)
                        require(len(output)<=LIMIT and err_size<=LIMIT,"scanner output exceeds bounds")
                status=proc.wait(timeout=max(0.1,deadline-time.monotonic()))
            if profile=="unittest":
                require(status in (0,1), "test harness incomplete")
                counts=junit(bytes(output))
                require((status==1)==bool(counts["failed"]), "test status and report disagree")
                fd=os.open(junit_output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"wb") as stream:
                    stream.write(output)
                verdict="BLOCK" if counts["failed"] else "INCOMPLETE" if counts["skipped"] else "REVIEW"
                return {"schemaVersion":1,"commit":ref,"profile":profile,"imageId":image,"selectedFiles":selected,
                        "sourceDigest":source_digest,"execution":"local-docker","network":"none","verdict":verdict,
                        "testEvidence":counts,"testReportSha256":sha256(output).hexdigest(),
                        "provenanceVerified":False}
            if profile=="ruff":
                require(status in (0,1), "Ruff failed or did not complete")
                report=import_report("ruff",bytes(output))
            else:
                require(status==0,"Semgrep failed or did not complete")
                report=dict(semgrep(decode_json(bytes(output))),reportSha256=sha256(output).hexdigest())
            return {"schemaVersion":1,"commit":ref,"profile":profile,"imageId":image,"selectedFiles":selected,
                    "sourceDigest":source_digest,"execution":"local-docker","network":"none",
                    "policyDigest":sha256(SEMGREP_RULES if profile=="semgrep" else repr(PROFILES[profile][1]).encode()).hexdigest(),
                    "verdict":"INCOMPLETE" if report["status"]=="INCOMPLETE" else "BLOCK" if report["signals"] else "REVIEW",
                    "signals":len(report["signals"]),"providers":[report],"provenanceVerified":False}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            proc.stdout.close();proc.stderr.close()
            # --rm normally cleans up; timeout/error also removes the named container.
            subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                   timeout=15,check=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description="Run an approved scanner against staged committed source")
    parser.add_argument("root",type=Path)
    parser.add_argument("--commit",required=True)
    parser.add_argument("--profile",choices=sorted(PROFILES),required=True)
    parser.add_argument("--image-id",required=True,help="locally installed, independently reviewed sha256 image ID")
    parser.add_argument("--reviewed-code",action="store_true",help="authorize execution of reviewed Python fixture")
    parser.add_argument("--junit-output",type=Path,help="new local output path for test evidence")
    args=parser.parse_args(argv)
    try:
        result=execute(args.root,args.commit,args.profile,args.image_id,args.reviewed_code,args.junit_output)
        print(json.dumps(result,indent=2))
        return {"REVIEW":0,"BLOCK":1,"INCOMPLETE":2}[result["verdict"]]
    except (ValueError,OSError,subprocess.SubprocessError,RecursionError) as exc:
        # Never echo scanner output or source.
        print("Isolated audit incomplete: verify approved image, source, limits and Docker.",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
