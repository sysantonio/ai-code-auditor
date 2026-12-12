"""Import bounded local diagnostics. Do not execute scanners or trust their prose."""
from hashlib import sha256
import re
from .io import decode_json

PROVIDERS = ("phpstan", "psalm", "ruff", "eslint", "clippy")
MAX = 20_000
CODE = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_.:/@+-]{0,255}\Z")


def need(ok, message="invalid analyzer report"):
    if not ok:
        raise ValueError(message)


def array(value):
    need(isinstance(value, list) and len(value) <= MAX)
    return value


def mapping(value):
    need(isinstance(value, dict))
    return value


def number(value, lower=0):
    need(type(value) is int and lower <= value <= 10_000_000)
    return value


def file_ref(path):
    need(isinstance(path, str) and 0 < len(path) <= 4096)
    return sha256(path.encode("utf-8")).hexdigest()


def signal(rule, severity, path, line):
    need(isinstance(rule, str) and CODE.fullmatch(rule), "unsupported diagnostic code")
    return {"rule": rule, "severity": severity, "fileRef": file_ref(path),
            "line": number(line, 1)}


def phpstan(doc):
    doc = mapping(doc)
    totals = mapping(doc.get("totals"))
    files = {} if doc.get("files") == [] else mapping(doc.get("files"))
    errors = array(doc.get("errors"))
    need(len(files) <= MAX and number(totals.get("errors")) == len(errors))
    signals = []
    observed = 0
    for path, value in files.items():
        value = mapping(value)
        rows = array(value.get("messages"))
        need(number(value.get("errors")) == len(rows))
        observed += len(rows)
        need(observed <= MAX)
        for row in rows:
            row = mapping(row)
            signals.append(signal(row.get("identifier") or "unclassified", "ERROR", path, row.get("line")))
    need(number(totals.get("file_errors")) == observed)
    return signals, bool(errors), None


def psalm(doc):
    signals = []
    for row in array(doc):
        row = mapping(row)
        level = row.get("severity")
        need(level in ("error", "info"))
        signals.append(signal(row.get("type"), level.upper(), row.get("file_name"), row.get("line_from")))
    return signals, False, None


def ruff(doc):
    signals, incomplete = [], False
    for row in array(doc):
        row = mapping(row)
        code = row.get("code")
        if code is None or code == "invalid-syntax":
            incomplete = True
            code = "invalid-syntax"
        signals.append(signal(code, "WARNING", row.get("filename"), mapping(row.get("location")).get("row")))
    return signals, incomplete, None


def eslint(doc):
    signals, paths, incomplete = [], set(), False
    for file in array(doc):
        file = mapping(file)
        path = file.get("filePath")
        ref = file_ref(path)
        need(ref not in paths, "duplicate ESLint file")
        paths.add(ref)
        errors = warnings = fatals = 0
        for row in array(file.get("messages")):
            row = mapping(row)
            severity = row.get("severity")
            need(type(severity) is int and severity in (1, 2))
            errors += severity == 2
            warnings += severity == 1
            fatal = row.get("fatal", False)
            need(type(fatal) is bool)
            fatals += fatal
            code = row.get("ruleId")
            if fatal or code is None:
                incomplete = True
                code = code or "unclassified"
            if row.get("line") is None:
                incomplete = True
                continue
            signals.append(signal(code, "ERROR" if severity == 2 else "WARNING", path, row["line"]))
            need(len(signals) <= MAX)
        need(number(file.get("errorCount")) == errors and number(file.get("warningCount")) == warnings
             and number(file.get("fatalErrorCount", 0)) == fatals, "ESLint totals disagree")
    return signals, incomplete or not paths, len(paths)


def clippy(raw):
    lines = raw.decode("utf-8").splitlines()
    need(0 < len(lines) <= MAX * 2, "invalid Cargo JSON lines")
    signals, complete, errors = [], None, False
    for line in lines:
        if not line.strip():
            continue
        row = mapping(decode_json(line.encode("utf-8")))
        reason = row.get("reason")
        need(complete is None, "Cargo data after build-finished")
        if reason == "build-finished":
            complete = row.get("success")
            need(type(complete) is bool)
        elif reason == "compiler-message":
            msg = mapping(row.get("message"))
            level = msg.get("level")
            need(isinstance(level, str))
            if level not in ("warning", "error", "failure-note"):
                continue
            errors |= level in ("error", "failure-note")
            code = msg.get("code")
            code = mapping(code).get("code") if code is not None else "unclassified"
            located = False
            for span in array(msg.get("spans")):
                span = mapping(span)
                if span.get("is_primary") is True:
                    signals.append(signal(code, level.upper(), span.get("file_name"), span.get("line_start")))
                    located = True
                    need(len(signals) <= MAX)
            if not located:
                need(isinstance(code, str) and CODE.fullmatch(code))
                signals.append({"rule": code, "severity": level.upper(), "fileRef": None, "line": None})
                need(len(signals) <= MAX)
        else:
            need(reason in ("compiler-artifact", "build-script-executed"), "unsupported Cargo record")
    return signals, complete is not True or errors, None


def import_report(provider, raw):
    need(provider in PROVIDERS and len(raw) <= 8 * 1024 * 1024)
    functions = {"phpstan": phpstan, "psalm": psalm, "ruff": ruff, "eslint": eslint}
    signals, incomplete, scanned = (clippy(raw) if provider == "clippy"
                                     else functions[provider](decode_json(raw)))
    need(len(signals) <= MAX)
    return {"provider": provider, "reportSha256": sha256(raw).hexdigest(),
            "status": "INCOMPLETE" if incomplete else "FINDINGS" if signals else "NO_REPORTED_FINDINGS",
            "scannedFiles": scanned, "coverageVerified": False, "signals": signals}
