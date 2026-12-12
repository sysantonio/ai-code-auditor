"""Walk one Python import root. Never import the target package."""

import ast
import os
from pathlib import Path

from .checks import Checks, Finding

SKIP = {"__pycache__", "build", "dist", "node_modules", "venv", "vendor"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def paths(root):
    def fail(error):
        raise error

    if root.is_symlink() or not root.is_dir():
        raise ValueError("choose a non-symlink directory as the import root")
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=fail):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith("."))
        for name in sorted(files):
            path = Path(parent, name)
            if name.endswith(".py") and not name.startswith(".") and not path.is_symlink():
                if path.is_file():
                    yield path


def imports(tree, package):
    # Only unconditional module-level imports contribute edges.
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                yield item.name, "", node.lineno
        if isinstance(node, ast.ImportFrom):
            prefix = []
            if node.level:
                if node.level > len(package):
                    continue
                prefix = package[:len(package) - node.level + 1]
            if node.module:
                prefix += node.module.split(".")
            for item in node.names:
                yield ".".join(prefix + [item.name]), ".".join(prefix), node.lineno


def cycles(edges):
    """Iterative DFS reports each edge back to an active ancestor."""
    done = set()
    for root in sorted(edges):
        if root in done:
            continue
        stack = [(root, iter(sorted(edges[root])))]
        active = {root: 0}
        while stack:
            source, targets = stack[-1]
            target = next(targets, None)
            if target is None:
                done.add(source)
                del active[source]
                stack.pop()
            elif target in active:
                # A new importer may change DFS entry without changing this cycle.
                names = [name for name, _ in stack[active[target]:]]
                start = names.index(min(names))
                yield names[start:] + names[:start] + [names[start]]
            elif target not in done:
                active[target] = len(stack)
                stack.append((target, iter(sorted(edges[target]))))


def scan(root: Path):
    modules, pending, findings = {}, {}, []
    prefix = [root.absolute().name] if (root / "__init__.py").is_file() else []
    for path in paths(root):
        rel = path.relative_to(root)
        parts = prefix + list(rel.with_suffix("").parts)
        package = parts[:-1]
        module = ".".join(package if parts[-1] == "__init__" else parts)
        if module in modules:
            raise ValueError(f"{rel}: ambiguous local module {module}")
        modules[module] = rel.as_posix()
        try:
            with path.open("rb") as source:
                raw = source.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("file exceeds 2 MiB")
            tree = ast.parse(raw.decode("utf-8-sig"), filename=str(rel))
            findings.extend(Checks(rel.as_posix(), tree).findings)
            pending[module] = list(imports(tree, package))
        except SyntaxError as exc:
            raise ValueError(f"{rel}:{exc.lineno}: {exc.msg}") from exc
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{rel}: {exc}") from exc

    if not modules:
        raise ValueError("no Python files found under the import root")
    edges = {module: {} for module in modules}
    for source, candidates in pending.items():
        for full, fallback, line in candidates:
            target = full if full in modules else fallback
            if target in modules and target != source:
                edges[source].setdefault(target, line)
    for cycle in cycles(edges):
        first = cycle[0]
        detail = " -> ".join(cycle)
        findings.append(Finding(
            "ARCH001", modules[first], edges[first][cycle[1]], "<module>", detail, detail,
        ))
    return len(modules), sorted(findings, key=lambda f: (f.path, f.line, f.rule))
