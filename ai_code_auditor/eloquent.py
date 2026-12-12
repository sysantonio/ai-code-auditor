"""Cross-file Eloquent relationship candidates within a deliberately narrow syntax subset."""
import re
from .checks import Finding
from .php_context import value, simple_imports, resolve_type, USE, NAME, FUNCTIONS

MODEL = "illuminate\\database\\eloquent\\model"
RELATIONS = {"belongsto", "hasone", "hasmany", "belongstomany", "morphone", "morphmany",
             "morphto", "morphtomany", "morphedbymany", "hasmanythrough", "hasonethrough"}
IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
VAR = re.compile(r"\$[A-Za-z_][A-Za-z_0-9]*\Z")
LITERAL = re.compile(r"""(['"])([A-Za-z_][A-Za-z_0-9]*)\1\Z""")
COMMENTS = {"comment", "line_comment", "block_comment"}


def children(node):
    return [n for n in node.named_children if n.type not in COMMENTS]


def field(raw, node, key):
    return value(raw, node.child_by_field_name(key))


def literal_relations(raw, node):
    """Literal top-level names only; dynamic/qualified paths are not inferred."""
    if node is None:
        return set()
    match = LITERAL.fullmatch(value(raw, node))
    if match:
        return {match[2]}
    if node.type == "array_creation_expression":
        out = set()
        for item in children(node):
            parts = children(item)
            if len(parts) != 1:
                return None
            match = LITERAL.fullmatch(value(raw, parts[0]))
            if not match:
                return None
            out.add(match[2])
        return out
    return None


def scope_info(raw, root):
    namespaces = [n for n in children(root) if n.type == "namespace_definition"]
    if len(namespaces) > 1 or any(n.child_by_field_name("body") is not None for n in namespaces):
        return None
    if any(n.type == "namespace_use_declaration" and not USE.fullmatch(value(raw,n).strip())
           for n in children(root)):
        return None
    ns = field(raw,namespaces[0],"name") if namespaces else ""
    if ns and not re.fullmatch(NAME,ns):
        return None
    return ns, simple_imports(raw,root)


def resolve_local(name, namespace, aliases):
    if name.startswith("\\"):
        return resolve_type(name, aliases)
    if not re.fullmatch(NAME, name):
        return None
    first = name.split("\\")[0].lower()
    if first in aliases:
        return resolve_type(name, aliases)
    if name.lower() in ("self", "static", "parent"):
        return None
    return (namespace+"\\"+name if namespace else name).lower()


def model_info(raw, node, ns, aliases):
    name = field(raw,node,"name")
    if not IDENT.fullmatch(name):
        return None
    full = (ns+"\\"+name if ns else name).lower()
    base = next((n for n in children(node) if n.type=="base_clause"),None)
    base_children = children(base) if base is not None else []
    # Record nonmodels too, so duplicate class declarations are ambiguous.
    if len(base_children)!=1 or resolve_local(value(raw,base_children[0]),ns,aliases)!=MODEL:
        return full,None
    body = node.child_by_field_name("body")
    if body is None:
        return full,None
    relationships, eager, excluded = set(),set(),set()
    for entry in children(body):
        if entry.type=="property_declaration":
            for prop in children(entry):
                if prop.type!="property_element":
                    continue
                pname = field(raw,prop,"name")
                if pname=="$with":
                    names=literal_relations(raw,prop.child_by_field_name("default_value"))
                    if names is None:
                        return full,None
                    eager.update(names)
                elif pname.startswith("$"):
                    excluded.add(pname[1:])
        if entry.type!="method_declaration":
            continue
        method = field(raw,entry,"name")
        # A custom constructor or __get invalidates the narrow model assumption.
        if method.lower() in ("__construct","__get"):
            return full,None
        params = entry.child_by_field_name("parameters")
        mb = entry.child_by_field_name("body")
        stmts=children(mb) if mb is not None else []
        if not IDENT.fullmatch(method) or params is None or children(params) or len(stmts)!=1 or stmts[0].type!="return_statement":
            continue
        returned=children(stmts[0])
        if len(returned)==1 and returned[0].type=="member_call_expression":
            call=returned[0]
            if field(raw,call,"object")=="$this" and field(raw,call,"name").lower() in RELATIONS:
                relationships.add(method)
    return full,(relationships-excluded,eager)


def with_args(raw, call):
    args=call.child_by_field_name("arguments")
    if args is None:
        return None
    result=set()
    for arg in children(args):
        parts=children(arg)
        if len(parts)!=1:
            return None
        values=literal_relations(raw,parts[0])
        if values is None:
            return None
        result.update(values)
    return result if result else None


def query(raw, node, ns, aliases):
    """Model::all(), Model::query()->get(), Model::with(...)->where(...)->get()."""
    if node is None:
        return None
    eager=set()
    if node.type=="scoped_call_expression" and field(raw,node,"name").lower()=="all":
        model=resolve_local(field(raw,node,"scope"),ns,aliases)
        return (model,eager) if model else None
    if node.type!="member_call_expression" or field(raw,node,"name").lower()!="get":
        return None
    node=node.child_by_field_name("object")
    for _ in range(32):
        if node is None:
            return None
        name=field(raw,node,"name").lower()
        if name=="with":
            values=with_args(raw,node)
            if values is None:
                return None
            eager.update(values)
        if node.type=="scoped_call_expression":
            if name not in ("query","with"):
                return None
            model=resolve_local(field(raw,node,"scope"),ns,aliases)
            return (model,eager) if model else None
        if node.type!="member_call_expression" or name not in {"with","where","wherein","orderby","limit","offset","select"}:
            return None
        node=node.child_by_field_name("object")
    return None


def adjacent_query(raw, foreach, collection, ns, aliases):
    # Only an immediately preceding assignment in the same statement block.
    if collection.type!="variable_name":
        return None
    prev=foreach.prev_named_sibling
    while prev is not None and prev.type in COMMENTS:
        prev=prev.prev_named_sibling
    if prev is None or prev.type!="expression_statement":
        return None
    parts=children(prev)
    if len(parts)!=1 or parts[0].type!="assignment_expression":
        return None
    if field(raw,parts[0],"left")!=value(raw,collection):
        return None
    return query(raw,parts[0].child_by_field_name("right"),ns,aliases)


def loop_candidates(raw,node,path,scope,ns,aliases,anchor):
    body=node.child_by_field_name("body")
    fields=[c for c in children(node) if c!=body]
    if body is None or len(fields)!=2 or fields[1].type!="variable_name":
        return []
    var=value(raw,fields[1])
    if not VAR.fullmatch(var):
        return []
    resolved=query(raw,fields[0],ns,aliases) or adjacent_query(raw,node,fields[0],ns,aliases)
    if resolved is None:
        return []
    model,eager=resolved
    hits=[]
    stack=[body]
    seen=0
    while stack:
        n=stack.pop()
        seen+=1
        if seen>100_000:
            raise ValueError("relationship scan exceeds node budget")
        if n.type in FUNCTIONS:
            continue
        # Do not speculate about rebinding or in-loop explicit eager loading.
        if n.type in {"assignment_expression","augmented_assignment_expression","reference_assignment_expression"}:
            left=field(raw,n,"left")
            if re.search(re.escape(var)+r"(?![A-Za-z_0-9])",left):
                return []
        if n.type in {"foreach_statement","unset_statement","global_declaration","catch_clause","dynamic_variable_name"}:
            return []
        if n.type=="member_call_expression" and field(raw,n,"object")==var and field(raw,n,"name").lower() in {"load","loadmissing","setrelation","unsetrelation","refresh"}:
            return []
        if n.type in {"member_access_expression","nullsafe_member_access_expression"} and field(raw,n,"object")==var:
            relation=field(raw,n,"name")
            if IDENT.fullmatch(relation) and relation not in eager:
                hits.append((model,relation,Finding("PERF009",path,n.start_point.row+1,
                    ".".join(scope) or "<module>","local model relationship in repeated iteration",anchor(raw,n))))
        if len(hits)>1000:
            raise ValueError("relationship candidate limit exceeded")
        stack.extend(reversed(children(n)))
    return hits


class EloquentIndex:
    def __init__(self):
        self.models={}
        self.pending=[]
        self.budget=0

    def add(self,raw,root,path,anchor):
        info=scope_info(raw,root)
        if info is None:
            return
        ns,aliases=info
        for n in children(root):
            if n.type=="class_declaration":
                entry=model_info(raw,n,ns,aliases)
                if entry:
                    full,model=entry
                    self.models[full]=model if full not in self.models else None
        stack=[(root,())]
        while stack:
            n,scope=stack.pop()
            if n.type in FUNCTIONS or n.type=="class_declaration":
                scope=(*scope,field(raw,n,"name")[:128] or "<function>")
            if n.type=="foreach_statement":
                self.budget+=n.end_byte-n.start_byte
                if self.budget>64*1024*1024:
                    raise ValueError("relationship analysis exceeds aggregate work budget")
                self.pending.extend(loop_candidates(raw,n,path,scope,ns,aliases,anchor))
                if len(self.pending)>20_000:
                    raise ValueError("too many relationship candidates")
            stack.extend((c,scope) for c in reversed(children(n)))

    def findings(self):
        for model,relation,f in self.pending:
            entry=self.models.get(model)
            if entry is not None and relation in entry[0] and relation not in entry[1]:
                yield f
