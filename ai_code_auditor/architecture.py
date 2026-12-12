"""Explicit operator-owned path/import boundaries. No arbitrary glob or code execution."""
import ast
from hashlib import sha256
import re
from .checks import Finding

ID = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:[.\\][A-Za-z_][A-Za-z0-9_]*)*\Z")


def policy(raw):
    if not isinstance(raw, dict) or set(raw) != {"version", "boundaries"} or type(raw["version"]) is not int or raw["version"] != 1:
        raise ValueError("expected architecture policy version 1")
    rows = raw["boundaries"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise ValueError("expected 1–64 boundaries")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "language", "from", "deny"}:
            raise ValueError("invalid boundary fields")
        key, lang, src, dst = (row[k] for k in ("id", "language", "from", "deny"))
        if not isinstance(key, str) or not ID.fullmatch(key) or key in seen or lang not in ("python", "php"):
            raise ValueError("invalid or duplicate boundary")
        if not isinstance(src, str) or len(src) > 256 or any(
            not re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in src.split("/")
        ):
            raise ValueError("use a literal relative directory prefix")
        if not isinstance(dst, str) or len(dst) > 256 or not PREFIX.fullmatch(dst) or (
            lang == "python" and "\\" in dst or lang == "php" and "." in dst
        ):
            raise ValueError("invalid import prefix")
        seen.add(key)
    return rows


def match_boundaries(path, lang, imports, rules):
    result = []
    for row in rules:
        if row["language"] != lang or not path.startswith(row["from"] + "/"):
            continue
        sep = "." if lang == "python" else "\\"
        prefix = row["deny"] if lang == "python" else row["deny"].lower()
        for target, line in imports:
            name = target if lang == "python" else target.lower()
            if name == prefix or name.startswith(prefix + sep):
                identity = sha256((row["id"] + "\0" + row["deny"] + "\0" + name).encode()).hexdigest()
                result.append(Finding("ARCH003", path, line, "<module>",
                                      "configured boundary " + row["id"], identity))
                if len(result) > 1000:
                    raise ValueError("file exceeds architecture finding limit")
    return result


def python_imports(tree):
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                yield a.name, n.lineno
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
            # Match both the module and imported member without duplicating one import.
            for a in n.names:
                yield n.module + "." + a.name, n.lineno


def php_imports(raw, root):
    from .php_context import USE, value
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "namespace_use_declaration":
            match = USE.fullmatch(value(raw, n).strip())
            if match:
                yield match[1], n.start_point.row + 1
        stack.extend(n.named_children)
