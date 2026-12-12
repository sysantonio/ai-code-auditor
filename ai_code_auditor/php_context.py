"""Conservative PHP framework context; no application or container execution."""
import re

from .checks import Finding

LARAVEL = {
    "illuminate\\database\\eloquent\\builder": {"get", "first", "firstorfail", "find", "findorfail", "count", "exists", "pluck", "sum"},
    "illuminate\\database\\query\\builder": {"get", "first", "find", "count", "exists", "pluck", "sum", "value"},
    "illuminate\\database\\eloquent\\model": {"load", "loadmissing", "refresh", "fresh"},
}
DOCTRINE = {
    "doctrine\\orm\\entitymanagerinterface": {"find", "refresh"},
    "doctrine\\orm\\entitymanager": {"find", "refresh"},
    "doctrine\\persistence\\objectrepository": {"find", "findby", "findoneby", "findall"},
    "doctrine\\orm\\entityrepository": {"find", "findby", "findoneby", "findall"},
    "doctrine\\bundle\\doctrinebundle\\repository\\serviceentityrepository": {"find", "findby", "findoneby", "findall"},
    "doctrine\\orm\\query": {"getresult", "getoneresultornull", "getsingleresult", "getsinglescalarresult", "execute"},
    "doctrine\\dbal\\connection": {"executequery", "executestatement", "fetchallassociative", "fetchassociative", "fetchone"},
}
FACADE = "illuminate\\support\\facades\\db"
FACADE_DIRECT = {"select", "selectone", "scalar", "statement", "affectingstatement", "insert", "update", "delete"}
BUILDER_CHAIN = {"where", "wherein", "wherenull", "select", "orderby", "limit", "offset", "join", "leftjoin", "groupby"}
NAME = r"[A-Za-z_][A-Za-z_0-9]*(?:\\[A-Za-z_][A-Za-z_0-9]*)*"
USE = re.compile(r"use\s+\\?(" + NAME + r")(?:\s+as\s+([A-Za-z_][A-Za-z_0-9]*))?\s*;", re.I)
FUNCTIONS = {"function_definition", "method_declaration", "anonymous_function", "arrow_function", "anonymous_function_creation_expression"}


def value(raw, node):
    return "" if node is None else raw[node.start_byte:node.end_byte].decode("utf-8")


def simple_imports(raw, root):
    """Only unambiguous single-namespace, simple class imports are resolved."""
    namespaces = [n for n in root.named_children if n.type == "namespace_definition"]
    if len(namespaces) > 1 or any(n.child_by_field_name("body") is not None for n in namespaces):
        return {}
    aliases = {}
    for n in root.named_children:
        if n.type != "namespace_use_declaration":
            continue
        match = USE.fullmatch(value(raw, n).strip())
        if not match:
            continue
        target, alias = match.groups()
        key = (alias or target.split("\\")[-1]).lower()
        aliases[key] = target.lower() if key not in aliases else None
    return aliases


def resolve_type(text, aliases):
    if text.startswith("\\") and re.fullmatch(NAME, text[1:]):
        return text[1:].lower()
    if not re.fullmatch(NAME, text):
        return None
    first, _, tail = text.partition("\\")
    target = aliases.get(first.lower())
    return target + ("\\" + tail.lower() if tail else "") if target else None


def parameters(raw, function, aliases):
    params = function.child_by_field_name("parameters")
    body = function.child_by_field_name("body")
    if params is None or body is None:
        return {}
    types = {}
    for p in params.named_children:
        if p.type != "simple_parameter":
            continue
        name = value(raw, p.child_by_field_name("name"))
        typ = resolve_type(value(raw, p.child_by_field_name("type")), aliases)
        if typ in LARAVEL or typ in DOCTRINE:
            types[name] = typ
    if not types:
        return types
    # Invalidate types if the variable is syntactically reassigned, bound in
    # foreach/catch, passed by explicit reference or used in dynamic variable syntax.
    stack = [body]
    while stack and types:
        n = stack.pop()
        if n.type in FUNCTIONS:
            continue
        if n.type in {"assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"}:
            left = value(raw, n.child_by_field_name("left"))
            for k in list(types):
                if re.search(re.escape(k) + r"(?![A-Za-z_0-9])", left):
                    types.pop(k)
        if n.type in {"foreach_statement", "catch_clause", "unset_statement", "global_declaration", "dynamic_variable_name"}:
            body_node = n.child_by_field_name("body")
            pieces = [value(raw, c) for c in n.named_children if c != body_node]
            for k in list(types):
                if any(re.search(re.escape(k) + r"(?![A-Za-z_0-9])", part) for part in pieces):
                    types.pop(k)
        stack.extend(n.named_children)
    return types


def from_facade(raw, receiver, aliases):
    # Recognize DB::table(...)->where(...)->get(); do not infer arbitrary returns.
    for _ in range(32):
        if receiver is None:
            return False
        if receiver.type == "scoped_call_expression":
            scope = resolve_type(value(raw, receiver.child_by_field_name("scope")), aliases)
            return scope == FACADE and value(raw, receiver.child_by_field_name("name")).lower() == "table"
        if receiver.type != "member_call_expression":
            return False
        if value(raw, receiver.child_by_field_name("name")).lower() not in BUILDER_CHAIN:
            return False
        receiver = receiver.child_by_field_name("object")
    return False


def framework_findings(raw, root, path, anchor):
    aliases = simple_imports(raw, root)
    found = []
    stack = [(root, {}, False, ())]
    while stack:
        n, types, repeated, scope = stack.pop()
        if n.type in FUNCTIONS:
            types, repeated = parameters(raw, n, aliases), False
            scope = (*scope, value(raw, n.child_by_field_name("name")) or "<function>")
        rule = None
        if repeated and n.type == "scoped_call_expression":
            typ = resolve_type(value(raw, n.child_by_field_name("scope")), aliases)
            if typ == FACADE and value(raw, n.child_by_field_name("name")).lower() in FACADE_DIRECT:
                rule = "PERF007"
        if repeated and n.type == "member_call_expression":
            receiver = n.child_by_field_name("object")
            method = value(raw, n.child_by_field_name("name")).lower()
            typ = types.get(value(raw, receiver))
            if method in LARAVEL.get(typ, ()) or (
                method in LARAVEL["illuminate\\database\\query\\builder"] and from_facade(raw, receiver, aliases)
            ):
                rule = "PERF007"
            elif method in DOCTRINE.get(typ, ()):
                rule = "PERF008"
        if rule:
            found.append(Finding(rule, path, n.start_point.row + 1,
                                 ".".join(scope) or "<module>",
                                 "framework API in repeated foreach body", anchor(raw, n)))
            if len(found) > 1000:
                raise ValueError("file exceeds framework finding limit")
        body = n.child_by_field_name("body") if n.type == "foreach_statement" else None
        for c in reversed(n.named_children):
            stack.append((c, types, repeated or (body is not None and c == body), scope))
    return found
