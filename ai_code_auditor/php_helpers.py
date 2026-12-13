"""Bounded same-class private PHP method summaries.

Only explicit $this calls, simple positional parameters and straight-line
helpers are resolved. No dispatch through other objects, traits, or callbacks.
"""
from collections import Counter
from dataclasses import dataclass
import re

from .checks import Finding
from .eloquent import scope_info
from .native_context import named
from .php_context import (
    FACADE, FACADE_DIRECT, FUNCTIONS, from_facade, resolve_type, value,
)
from .php_flow import REQUEST, SOURCES, arguments, sink

IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
VAR = re.compile(r"\$[A-Za-z_][A-Za-z_0-9]*\Z")
PARAM = re.compile(r"(?:(\??\\?[A-Za-z_][A-Za-z_0-9\\]*)\s+)?(\$[A-Za-z_][A-Za-z_0-9]*)\Z")
READ = {"select", "selectone", "scalar"}
BUILDER_READ = {"get", "first", "find", "count", "exists", "pluck", "sum", "value"}
BUILDER_WRITE = {"insert", "insertgetid", "insertorignore", "upsert",
                 "update", "delete", "increment", "decrement"}
MAX_CHAIN = 4
MAX_METHODS = 128
MAX_PARAMS = 16
MAX_STATEMENTS = 32


@dataclass(frozen=True)
class Summary:
    returned: int | None
    sql: int
    query: str | None


def field(raw, node, key):
    return value(raw, node.child_by_field_name(key))


def simple_parameters(raw, method):
    params = method.child_by_field_name("parameters")
    if params is None or len(named(params)) > MAX_PARAMS:
        return None
    result = []
    for param in named(params):
        match = PARAM.fullmatch(value(raw, param).strip())
        if param.type != "simple_parameter" or not match:
            return None
        typ, name = match.groups()
        if name in {n for _, n in result} or name == "$this":
            return None
        result.append((typ or "", name))
    return result


def is_static(raw, method):
    return any(n.type == "static_modifier" or value(raw, n).lower() == "static"
               for n in named(method) if n.type.endswith("_modifier"))


def is_private(raw, method):
    return any(n.type == "visibility_modifier" and value(raw, n).lower() == "private"
               for n in named(method)) and not is_static(raw, method)


def positional(node):
    args = node.child_by_field_name("arguments")
    if args is None:
        return None
    out = arguments(node)
    return out if len(out) == len(named(args)) else None


def local_call(raw, node):
    if node is None or node.type != "member_call_expression":
        return None
    if field(raw, node, "object") != "$this":
        return None
    name = field(raw, node, "name")
    args = positional(node)
    return (name.lower(), args) if IDENT.fullmatch(name) and args is not None else None


def query_kind(raw, node, aliases):
    if node is None:
        return None
    name = field(raw, node, "name").lower()
    if positional(node) is None:
        return None
    if node.type == "scoped_call_expression" and resolve_type(field(raw, node, "scope"), aliases) == FACADE:
        if name in READ:
            return "read"
        if name in FACADE_DIRECT or name == "unprepared":
            return "write-or-statement"
    if node.type == "member_call_expression" and from_facade(raw, node.child_by_field_name("object"), aliases):
        if name in BUILDER_READ:
            return "read"
        if name in BUILDER_WRITE:
            return "write-or-statement"
    return None


def plain_mask(raw, node, env, requests, depth=0):
    """Known syntactic dependencies only; None means unsupported expression."""
    if node is None or depth > 32:
        return None
    kind = node.type
    if kind == "variable_name":
        return env.get(value(raw, node))
    if kind in {"integer", "float", "boolean", "null", "string", "string_content", "escape_sequence"}:
        # Single quoted strings and grammar literal fragments have no variable
        # interpolation. Double quoted interpolated strings are encapsed_string.
        if kind == "string" and any(n.type not in {"string_content", "escape_sequence"}
                                    for n in named(node)):
            return None
        return 0
    if kind == "member_call_expression":
        if field(raw, node, "object") in requests and field(raw, node, "name").lower() in SOURCES:
            return 1
        return None
    if kind == "binary_expression" and field(raw, node, "operator") != ".":
        return None
    if kind not in {"binary_expression", "encapsed_string", "parenthesized_expression"}:
        return None
    out = 0
    for part in named(node):
        mask = plain_mask(raw, part, env, requests, depth+1)
        if mask is None:
            return None
        out |= mask
    return out


def substitute(mask, args):
    if mask is None:
        return None
    out = 0
    for i, arg in enumerate(args):
        if mask & (1 << i):
            if arg is None:
                return None
            out |= arg
    return out


def statements(method):
    body = method.child_by_field_name("body")
    return named(body) if body is not None else []


def expression_of(stmt):
    parts = named(stmt)
    if stmt.type not in {"return_statement", "expression_statement"} or len(parts) != 1:
        return None, None
    expression = parts[0]
    target = None
    if expression.type == "assignment_expression":
        if stmt.type != "expression_statement":
            return None, None
        left = expression.child_by_field_name("left")
        if left is None or left.type != "variable_name":
            return None, None
        target = left
        expression = expression.child_by_field_name("right")
    return target, expression


class ClassAnalysis:
    def __init__(self, raw, methods, aliases):
        self.raw = raw
        self.aliases = aliases
        self.methods = methods
        self.params = {key: simple_parameters(raw, method) for key, method in methods.items()
                       if is_private(raw, method) and not key.startswith("__")}
        self.memo = {}

    def summary(self, name, remaining):
        if remaining <= 0 or self.params.get(name) is None:
            return None
        key = (name, remaining)
        if key in self.memo:
            return self.memo[key]
        # Remaining depth strictly decreases, so cycles can never establish
        # a positive summary. Memoization bounds repeated graph traversal.
        result = self.analyze(name, remaining)
        self.memo[key] = result
        return result

    def analyze(self, name, remaining):
        raw = self.raw
        params = self.params[name]
        # Only untyped, string, nullable string and mixed parameters are
        # propagated as potential SQL text. Other types remain outside this
        # narrow source-to-text model, but can participate in query summaries.
        env = {param: 1 << i if typ.lower() in {"", "string", "?string", "mixed"} else 0
               for i, (typ, param) in enumerate(params)}
        stmts = statements(self.methods[name])
        if not 1 <= len(stmts) <= MAX_STATEMENTS:
            return None
        for i, stmt in enumerate(stmts):
            target, expr = expression_of(stmt)
            if expr is None:
                return None
            last = i == len(stmts)-1
            if target is not None:
                name_of_target = value(raw, target)
                if not VAR.fullmatch(name_of_target) or name_of_target == "$this":
                    return None
                mask = plain_mask(raw, expr, env, set())
                # A pure helper return may be assigned locally.
                local = self.resolve(expr, remaining-1)
                if local is not None:
                    sub, args = local
                    if sub.query or sub.sql:
                        return None
                    masks = [plain_mask(raw, a, env, set()) for a in args]
                    if any(m is None for m in masks):
                        return None
                    mask = substitute(sub.returned, masks)
                if mask is None or last:
                    return None
                env[name_of_target] = mask
                continue
            if not last:
                return None
            returning = stmt.type == "return_statement"
            local = self.resolve(expr, remaining-1)
            if local is not None:
                sub, args = local
                masks = [plain_mask(raw, a, env, set()) for a in args]
                if any(m is None for m in masks):
                    # Unknown argument evaluation may have side effects. Keep
                    # only the syntactic repeated-query candidate, not taint.
                    return Summary(None, 0, sub.query) if sub.query else None
                sql = substitute(sub.sql, masks)
                return Summary(substitute(sub.returned, masks) if returning else None,
                               sql or 0, sub.query)
            query = query_kind(raw, expr, self.aliases)
            if sink(raw, expr, self.aliases) or query:
                args = positional(expr)
                sql = plain_mask(raw, args[0], env, set()) if args and sink(raw, expr, self.aliases) else 0
                return Summary(None, sql or 0, query)
            mask = plain_mask(raw, expr, env, set())
            return Summary(mask if returning else None, 0, None) if mask is not None else None
        return None

    def resolve(self, node, remaining=MAX_CHAIN):
        local = local_call(self.raw, node)
        if local is None:
            return None
        name, args = local
        params = self.params.get(name)
        if params is None or len(args) != len(params):
            return None
        summary = self.summary(name, remaining)
        return (summary, args) if summary is not None else None

    def performance(self, method, scope, path, anchor):
        raw = self.raw
        body = method.child_by_field_name("body")
        stack = [(body, False)] if body is not None else []
        while stack:
            node, repeated = stack.pop()
            if node.type in FUNCTIONS or node.type in {"class_declaration", "anonymous_class"}:
                continue
            if repeated:
                local = self.resolve(node)
                if local is not None and local[0].query:
                    kind = local[0].query
                    yield Finding("PERF010", path, node.start_point.row+1, scope,
                                  "private helper reaches Laravel " + kind + " query in foreach; measure and preserve transaction semantics",
                                  anchor(raw, node) + ":" + kind)
            loop_body = node.child_by_field_name("body") if node.type == "foreach_statement" else None
            for child in reversed(named(node)):
                stack.append((child, repeated or (loop_body is not None and child == loop_body)))

    def security(self, method, scope, path, anchor):
        raw = self.raw
        params = simple_parameters(raw, method)
        if params is None:
            return
        requests = {name for typ, name in params if resolve_type(typ, self.aliases) == REQUEST}
        if not requests:
            return
        # bit 1: direct request source; bit 2: value propagated by a helper.
        # 0 means no tracked dependency, not proof of sanitization.
        env = {name: 0 for _, name in params}
        stmts = statements(method)
        for stmt in stmts[:MAX_STATEMENTS]:
            target, expr = expression_of(stmt)
            if expr is None:
                break
            mask = plain_mask(raw, expr, env, requests)
            local = self.resolve(expr)
            if local is not None:
                sub, args = local
                masks = [plain_mask(raw, a, env, requests) for a in args]
                if all(m is not None for m in masks) and substitute(sub.sql, masks):
                    yield Finding("SEC007", path, expr.start_point.row+1, scope,
                                  "typed Laravel request reaches raw SQL text via private helper",
                                  anchor(raw, expr))
                returned = substitute(sub.returned, masks) if all(m is not None for m in masks) else None
                mask = None if returned is None else 2 if returned else 0
            elif sink(raw, expr, self.aliases):
                args = positional(expr)
                sql = plain_mask(raw, args[0], env, requests) if args else None
                # A mixed direct/helper expression also needs this signal:
                # SEC006 stops at the earlier unknown helper assignment.
                if sql is not None and sql & 2:
                    yield Finding("SEC007", path, expr.start_point.row+1, scope,
                                  "helper-derived request text reaches Laravel raw SQL",
                                  anchor(raw, expr))
            if target is None or mask is None:
                break
            name = value(raw, target)
            if not VAR.fullmatch(name) or name == "$this":
                break
            requests.discard(name)
            env[name] = mask


def findings(raw, root, path, anchor):
    context = scope_info(raw, root)
    if context is None:
        return []
    ns, aliases = context
    result = []
    classes = [n for n in named(root) if n.type == "class_declaration"]
    names = Counter(field(raw, c, "name").lower() for c in classes)
    for cls in classes:
        class_name = field(raw, cls, "name")
        if not IDENT.fullmatch(class_name) or names[class_name.lower()] != 1:
            continue
        body = cls.child_by_field_name("body")
        entries = named(body)
        # Reject trait use and unsupported class member shapes instead of
        # guessing method ownership.
        if any(e.type not in {"method_declaration", "property_declaration", "const_declaration"}
               for e in entries):
            continue
        methods = [e for e in entries if e.type == "method_declaration"]
        if len(methods) > MAX_METHODS:
            continue
        index = {field(raw, m, "name").lower(): m for m in methods}
        if len(index) != len(methods) or not all(IDENT.fullmatch(k) for k in index):
            continue
        analysis = ClassAnalysis(raw, index, aliases)
        for method in methods:
            if is_static(raw, method):
                continue
            name = field(raw, method, "name")
            scope = (ns + "\\" if ns else "") + class_name + "." + name
            result.extend(analysis.performance(method, scope, path, anchor))
            result.extend(analysis.security(method, scope, path, anchor))
            if len(result) > 1000:
                raise ValueError("PHP helper finding limit exceeded")
    return result
