"""Syntactic checks and the data used to identify a finding across revisions."""

import ast
from dataclasses import dataclass
from hashlib import sha256
import json


# Only these authored strings and numeric counts appear in a review packet.
RULES = {
    "PERF001": (
        "Blocking call in an async function",
        "For delays use asyncio.sleep. For synchronous I/O use an async client "
        "or isolate the call with asyncio.to_thread after checking thread safety.",
    ),
    "PERF002": (
        "Possible database round trip per iteration",
        "Measure query count at two batch sizes. Consider a set-based query "
        "or executemany, preserving ordering and transaction boundaries.",
    ),
    "ARCH001": (
        "Local modules form an import cycle",
        "Move the shared contract to a dependency-free module or inject it "
        "at the composition root. Test both import orders in isolation.",
    ),
    "REL001": (
        "Broad exception silently discarded",
        "Catch the expected exception only, make the fallback explicit and "
        "test that unexpected failures still propagate.",
    ),
    "ARCH002": ("Duplicate nontrivial Python function body",
                "Review whether the repeated implementation shares a contract. Extract shared code only if behavior and ownership are equivalent."),
    "MAINT001": ("Python function with many branching constructs",
                 "Review responsibilities and branch coverage. Split only along meaningful contracts, not to satisfy a metric."),
    "SEC001": ("Explicit shell execution in subprocess", "Review command construction and input provenance. Prefer argument arrays with shell disabled where possible."),
    "SEC002": ("Potentially unsafe Python deserialization", "Only deserialize pickle from trusted, integrity-protected sources. Prefer validated data formats for external input."),
    "SEC004": ("Explicit Python input reaches a SQL-like execution argument", "Review receiver identity and data provenance; use parameter binding for values and explicit validation of SQL structure."),
    "SEC006": ("Laravel request input reaches a raw SQL text argument",
               "Verify the actual request origin and SQL API. Bind values rather than concatenate input; allowlist any required identifiers."),
    "SEC007": ("Laravel request input reaches raw SQL via a private helper",
               "Review the resolved helper and SQL text provenance; bind values and validate any required identifiers."),
    "SEC005": ("Explicit Python input reaches dynamic evaluation", "Replace dynamic evaluation of external input with a bounded parser or explicit operation dispatch."),
    "SEC003": ("Explicit PHP shell execution", "Review argument handling and authorization. Prefer a constrained API to shell execution."),
    "REL002": ("Empty exception handler", "Make the intended fallback explicit and test failure propagation; an empty handler may be intentional."),
    "REL004": ("Go JSON decoder may accept duplicate keys despite unknown-field rejection",
               "Review whether this input requires exact, unique keys. Test duplicate and case-variant keys; use an explicit schema/key-validation boundary when required."),
    "REL003": ("Rust unwrap or expect call", "Review whether the error is impossible by construction; propagate errors at recoverable boundaries."),
    "PERF003": ("Await inside a loop", "Measure latency and consider bounded concurrency or batching only if ordering and side effects permit it."),
    "PERF004": ("Possible PHP database call per iteration", "Verify receiver type and query count. Prefer a set-based query or bounded batch if equivalent."),
    "PERF005": ("Go defer inside a loop", "Deferred calls run when the function returns, not after each iteration. Check accumulated resource lifetime."),
    "PERF006": ("Java database-like execution inside a loop", "Verify receiver type and query count before considering batch execution."),
    "PERF007": ("Laravel database query inside a foreach", "Measure queries at two input sizes. Consider eager loading or a set-based query only if equivalent."),
    "PERF008": ("Doctrine query inside a foreach", "Measure actual DB round trips, including identity-map/cache behavior. Consider prefetching or batching."),
    "PERF009": ("Possible lazy Eloquent relationship in a foreach", "Measure query counts with multiple models. If equivalent, explicitly eager-load the relationship and assert result equality."),
    "PERF010": ("Laravel query reached through a private helper inside foreach",
                "Measure actual query counts and latency. Preserve locking, transaction retries, ordering and side effects before changing a query path."),
    "ARCH003": ("Configured layer dependency boundary crossed", "Review the dependency direction and move the contract or implementation to the appropriate layer."),
}

# Risk priority is an investigation priority, not a confirmed vulnerability.
PRIORITY = {rule: ('high' if rule.startswith('SEC') else 'medium') for rule in RULES}

BLOCKING = {
    "time.sleep", "urllib.request.urlopen", "urllib.request.urlretrieve",
    "requests.request", "requests.head", "requests.get", "requests.post",
    "requests.put", "requests.patch", "requests.delete",
}
DB_NAMES = {"cursor", "cur", "db", "conn", "connection", "session"}


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    scope: str
    detail: str
    anchor: str
    cached_fingerprint: str | None = None

    @property
    def fingerprint(self) -> str:
        if self.cached_fingerprint is not None:
            return self.cached_fingerprint
        key = [self.rule, self.path, self.scope, self.anchor]
        return sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()


class Bindings(ast.NodeVisitor):
    """Keep unambiguous imports, rejecting aliases rebound anywhere in a scope."""

    def __init__(self, inherited, body, args=None):
        self.aliases = inherited.copy()
        self.bound = set()
        if args:
            for node in ast.walk(args):
                if isinstance(node, ast.arg):
                    self.bind(node.arg)
        for stmt in body:
            self.visit(stmt)

    def bind(self, name, value=None):
        self.aliases[name] = None if name in self.bound else value
        self.bound.add(name)

    def visit_Import(self, node):
        for item in node.names:
            root = item.name.split(".")[0]
            self.bind(item.asname or root, item.name if item.asname else root)

    def visit_ImportFrom(self, node):
        for item in node.names:
            absolute = f"{node.module}.{item.name}" if not node.level else None
            self.bind(item.asname or item.name, absolute)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bind(node.id)

    def visit_ExceptHandler(self, node):
        if node.name:
            self.bind(node.name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.bind(node.name)

    visit_AsyncFunctionDef = visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node):
        pass

    def visit_ListComp(self, node):
        # A comprehension target is local to the comprehension.
        if node.generators:
            self.visit(node.generators[0].iter)

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted(node.value) + "." + node.attr
    return ""


class Checks(ast.NodeVisitor):
    def __init__(self, path, tree):
        self.path = path
        self.findings = []
        self.duplicate_candidates = []
        self.metrics = {"functions": 0, "branches": 0, "maxBranches": 0}
        self.scope = []
        self.aliases = Bindings({}, tree.body).aliases
        self.in_async = False
        self.in_loop = False
        self.visit(tree)

    def report(self, rule, node, detail):
        if len(self.findings) >= 1000:
            raise ValueError("file exceeds 1,000 findings")
        anchor = ast.dump(node, include_attributes=False)
        if len(anchor.encode("utf-8")) > 256 * 1024:
            raise ValueError("Python finding anchor exceeds 256 KiB")
        self.findings.append(Finding(
            rule, self.path, node.lineno, ".".join(self.scope) or "<module>",
            detail, anchor,
        ))

    def visit_FunctionDef(self, node):
        saved = self.aliases, self.in_async, self.in_loop
        self.scope.append(node.name)
        self.in_async = isinstance(node, ast.AsyncFunctionDef)
        self.in_loop = False
        # Methods do not inherit class-local bindings.
        if not isinstance(node, ast.ClassDef):
            self.aliases = Bindings(self.aliases, node.body, node.args).aliases
            self.maintainability(node)
        for stmt in node.body:
            self.visit(stmt)
        self.scope.pop()
        self.aliases, self.in_async, self.in_loop = saved

    visit_AsyncFunctionDef = visit_ClassDef = visit_FunctionDef

    def maintainability(self, node):
        # Count explicit branch constructs without traversing nested functions.
        body = node.body
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body = body[1:]
        stack = list(body)
        branches = statements = nodes = 0
        nested = False
        while stack:
            child = stack.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                nested = True
                continue
            nodes += 1
            statements += isinstance(child, ast.stmt)
            branches += isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                           ast.IfExp, ast.ExceptHandler, ast.match_case))
            stack.extend(ast.iter_child_nodes(child))
        self.metrics["functions"] += 1
        self.metrics["branches"] += branches
        self.metrics["maxBranches"] = max(self.metrics["maxBranches"], branches)
        if branches >= 12:
            # Hash the complete function to distinguish changed logic without exposing it.
            fingerprint = sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()
            self.findings.append(Finding(
                "MAINT001", self.path, node.lineno, ".".join(self.scope),
                f"{branches} explicit branch constructs", fingerprint,
            ))
        # Exact body duplicates only; exclude trivial wrappers and nested definitions.
        if not nested and statements >= 8 and nodes >= 60:
            normalized = ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False)
            key = sha256(normalized.encode()).hexdigest()
            self.duplicate_candidates.append((key, Finding(
                "ARCH002", self.path, node.lineno, ".".join(self.scope),
                "matching nontrivial function body", key,
            )))

    def visit_Lambda(self, node):
        # A deferred call is not necessarily invoked by its enclosing function.
        pass

    def visit_For(self, node):
        is_while = isinstance(node, ast.While)
        if not is_while:
            self.visit(node.iter)  # Evaluated once.
        saved = self.in_loop
        self.in_loop = True
        if is_while:
            self.visit(node.test)
        for stmt in node.body:
            self.visit(stmt)
        self.in_loop = saved
        for stmt in node.orelse:
            self.visit(stmt)

    visit_AsyncFor = visit_While = visit_For

    def visit_Call(self, node):
        name = dotted(node.func)
        root, sep, tail = name.partition(".")
        resolved = (self.aliases.get(root) or "") + sep + tail
        if resolved in {"subprocess.run", "subprocess.Popen", "subprocess.call",
                        "subprocess.check_call", "subprocess.check_output"} and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant)
            and kw.value.value is True for kw in node.keywords
        ):
            self.report("SEC001", node, resolved)
        if resolved in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"}:
            self.report("SEC002", node, resolved)
        if self.in_async and resolved in BLOCKING:
            self.report("PERF001", node, resolved)
        receiver, _, method = name.rpartition(".")
        if self.in_loop and method == "execute" and receiver.split(".")[-1] in DB_NAMES:
            self.report("PERF002", node, name)
        self.generic_visit(node)

    def visit_ListComp(self, node):
        saved, aliases = self.in_loop, self.aliases
        self.aliases = aliases.copy()
        for generator in node.generators:
            self.visit(generator.iter)
            for name in ast.walk(generator.target):
                if isinstance(name, ast.Name):
                    self.aliases[name.id] = None
            self.in_loop = True
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.in_loop, self.aliases = saved, aliases

    visit_SetComp = visit_DictComp = visit_ListComp

    def visit_ExceptHandler(self, node):
        caught = dotted(node.type)
        broad = node.type is None or caught in {"Exception", "BaseException"}
        only_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
        if broad and only_pass:
            self.report("REL001", node, caught or "bare except")
        self.generic_visit(node)
