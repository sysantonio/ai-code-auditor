"""Read-only loopback dashboard and standalone print-ready HTML report."""
import base64
from hashlib import sha256
from hmac import compare_digest
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from .checks import RULES
from .workspace import need

CSS = """
:root{color-scheme:light;--ink:#172b32;--muted:#526772;--edge:#dce5e8;--paper:#f1f5f6;--teal:#086c67;--red:#a03c32}
*{box-sizing:border-box}body{margin:0;background:var(--paper);font:15px/1.5 system-ui,sans-serif;color:var(--ink)}
main,header,footer{max-width:1180px;margin:auto;padding:24px}header{border-bottom:1px solid var(--edge)}
.eyebrow{font:600 11px/1.4 ui-monospace,monospace;letter-spacing:.1em;color:var(--teal)}
h1{font-size:clamp(24px,3vw,34px);line-height:1.2;margin:6px 0}h2{font-size:19px;margin:0 0 8px}h3{font-size:15px;margin:12px 0 4px}
p{margin:6px 0 12px;color:var(--muted)}a{color:var(--teal)}.panel,.stat{background:white;border:1px solid var(--edge);border-radius:12px;padding:18px;margin:0 0 16px}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.stat strong{font-size:27px;display:block;overflow-wrap:anywhere}
small,.meta{font-size:12px;color:var(--muted)}.BLOCK{color:var(--red);font-weight:700}.PASS{color:var(--teal);font-weight:700}
.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:9px 7px;border-bottom:1px solid var(--edge);vertical-align:top}
th{color:var(--muted);font-weight:600}.trend{display:grid;grid-template-columns:116px minmax(0,1fr) 70px;gap:12px;align-items:center;margin:8px 0}
meter{width:100%;height:14px}code{overflow-wrap:anywhere}footer{font-size:12px;color:var(--muted)}
@media(max-width:680px){main,header,footer{padding:16px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media print{body{background:white}main,header,footer{padding:8px}.panel,.stat{break-inside:avoid}.tablewrap{overflow:visible}table{font-size:10pt}a{text-decoration:none}nav{display:none}}
"""


def esc(value):
    return escape(str(value), quote=True)


def table(headers, rows):
    return '<div class="tablewrap"><table><thead><tr>' + "".join("<th>"+esc(h)+"</th>" for h in headers) + \
        "</tr></thead><tbody>" + "".join("<tr>"+"".join("<td>"+esc(c)+"</td>" for c in r)+"</tr>" for r in rows) + "</tbody></table></div>"


def render(store, selected=None, standalone=False, before=2**63-1):
    projects = store.projects()
    p = next((p for p in projects if p["id"] == selected), None) if selected else (projects[0] if projects else None)
    if selected and p is None:
        raise ValueError("unknown project")
    title = p["name"] if p else "Workspace"
    body = ['<header><div class="eyebrow">AI CODE AUDITOR / 0.6 · PRIVATE EVIDENCE</div>',
            "<h1>"+esc(title)+"</h1><p>Code quality and review evidence · local-first</p></header><main>"]
    if not standalone:
        body.append('<nav class="panel"><h2>Projects</h2>'+" · ".join(
            '<a href="/?project='+esc(item["id"])+'">'+esc(item["name"])+'</a>' for item in projects)+"</nav>")
    if p:
        body.append('<p>Scope: '+esc(p["scope"])+' · '+esc(p["runs"])+' recorded audits</p>')
        rows = store.history(p["id"], 50, before)
        if rows:
            latest = rows[0]
            body.append('<div class="stats">'+ "".join(
                '<div class="stat"><small>'+esc(label)+'</small><strong>'+esc(value)+'</strong></div>'
                for label,value in [("Review signals",latest["total"]),("High priority",latest["highPriority"]),
                    ("New blockers",latest["blocking"]),("Internal gate",latest["verdict"])])+'</div>')
            body.append('<section class="panel"><h2>Latest displayed audit</h2><p>Revision: <code>'+
                esc(latest["commit"])+'</code> · '+esc(latest["revisionEvidence"])+' · '+esc(latest["recorded"])+'</p>')
            body.append('<p>Analyzer '+esc(latest["toolVersion"])+' · '+esc(latest["scanMode"])+' scan · '+
                esc(latest["files"])+' files · '+esc(latest["new"])+' new · '+esc(latest["existing"])+
                ' existing · '+esc(latest["waived"])+' waived · '+esc(latest["policyBlocking"])+' policy blocks</p>')
            body.append(table(["Language","Scanned files"], latest["coverage"].items()))
            body.append('</section>')
            metrics=latest.get("metrics",{}).get("python",{})
            if metrics:
                body.append('<section class="panel"><h2>Python maintainability indicators</h2><p>Explicit AST branch counts and local import graph; not a universal quality score.</p>'+
                            table(["Indicator","Value"],[(label,metrics[key]) for key,label in [
                                ("functions","Functions"),("branches","Explicit branching constructs"),("maxBranches","Maximum per function"),
                                ("modules","Local modules"),("localEdges","Resolved import edges"),("representativeCycles","Representative cycles"),
                                ("maxFanOut","Maximum local fan-out"),("duplicateGroups","Exact duplicate groups")]])+'</section>')
            # Same project (scope immutable), version, mode, language selection and policy only.
            comparable = [r for r in rows if r["toolVersion"] == latest["toolVersion"]
                and r["scanMode"] == latest["scanMode"] and r["policyDigest"] == latest["policyDigest"]
                and list(r["coverage"]) == list(latest["coverage"])]
            body.append('<section class="panel"><h2>Observed signal history</h2><p>Comparable settings only; '
                        'recording order, not Git ancestry. Counts are signals, not measured repair cost.</p>')
            cap = max(1, *(r["total"] for r in comparable))
            for r in reversed(comparable[:15]):
                body.append('<div class="trend"><code>'+esc(r["commit"][:12])+'</code><meter min="0" max="'+
                            str(cap)+'" value="'+str(r["total"])+'" aria-label="Review signals"></meter><span>'+
                            str(r["total"])+'</span></div>')
            body.append('<p>'+str(len(rows)-len(comparable))+' displayed audit(s) excluded from this trend due to different settings.</p></section>')
            body.append('<section class="panel"><h2>Rule inventory and investigation plan</h2>'+
                        table(["Rule","Signal","Count","New","Recommended next step"], [
                          (rule, RULES[rule][0], n, latest["newByRule"].get(rule,0), RULES[rule][1])
                          for rule,n in sorted(latest["ruleTotals"].items(),key=lambda x:(-x[1],x[0]))])+'</section>')
            body.append('<section class="panel"><h2>Exceptions and independent review</h2>')
            body.append(table(["Exception state","Count"], latest["exceptionStates"].items()) if latest["exceptionStates"]
                        else "<p>No exception records supplied.</p>")
            a = latest["reviewers"]
            body.append("<p>"+(esc(a["responses"])+" responses · "+esc(a["agreements"])+" agreements · "+
                esc(a["disagreements"])+" disagreements. Reviewer identity and truth not verified." if a else
                "No structured reviewer responses imported.")+"</p></section>")
            body.append('<section class="panel"><h2>External analyzer evidence</h2>')
            external = latest["external"]
            if external:
                body.append("<p>"+esc(external["verdict"])+" · "+esc(external["signals"])+" reported records. Separate providers may overlap. Provenance not verified.</p>")
                body.append(table(["Provider","Status","Reported records"],[(x["provider"],x["status"],x["signals"]) for x in external["providers"]]))
            else:
                body.append("<p>No external evidence supplied. This is not a clean dependency or security audit.</p>")
            body.append("</section>")
            body.append('<section class="panel"><h2>Audit history</h2>'+
                table(["Revision","Recorded (UTC)","Mode","Signals","New","Gate"],
                      [(r["commit"][:12],r["recorded"][:19],r["scanMode"],r["total"],r["new"],r["verdict"]) for r in rows]))
            if not standalone and len(rows)==50:
                body.append('<a href="/?project='+esc(p["id"])+'&amp;before='+str(rows[-1]["id"])+'">Older audits</a>')
            body.append("</section>")
        else:
            body.append("<p>No imported audit evidence yet.</p>")
    else:
        body.append("<p>Register a project and import a report using aca-workspace.</p>")
    body.append("</main><footer>Scope-limited static review. No raw source, diagnostic messages, filenames, or reviewer prose stored in the workspace. Imported evidence is operator supplied; findings need human investigation. Not a security certification.</footer>")
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+ \
        '<title>'+esc(title)+' · AI Code Auditor</title><style>'+CSS+'</style></head><body>'+"".join(body)+"</body></html>"


def local_server(store, token, port=0):
    need(isinstance(token, str) and 32 <= len(token) <= 256 and token.isascii() and not any(c.isspace() for c in token),
         "set ACA_WORKSPACE_TOKEN to a random secret of at least 32 characters")
    need(type(port) is int and (port == 0 or 1024 <= port <= 65535), "invalid local port")
    auth = sha256(("auditor:"+token).encode("ascii")).digest()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Never log credentials, paths or query strings.

        def send(self, code, payload, content_type="text/plain; charset=utf-8", challenge=False):
            raw = payload.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            if challenge:
                self.send_header("WWW-Authenticate", 'Basic realm="AI Code Auditor"')
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            host = "127.0.0.1:"+str(self.server.server_port)
            if (self.headers.get_all("Host") != [host] or self.headers.get("Origin") not in (None, "http://"+host)
                or self.headers.get("Sec-Fetch-Site") == "cross-site"):
                self.send(403,"Forbidden")
                return
            try:
                headers = self.headers.get_all("Authorization") or []
                if len(headers)!=1 or not headers[0].startswith("Basic ") or len(headers[0])>1024:
                    raise ValueError("missing auth")
                raw = base64.b64decode(headers[0][6:], validate=True)
                if not compare_digest(sha256(raw).digest(),auth):
                    raise ValueError("bad auth")
            except (ValueError, TypeError):
                self.send(401,"Authentication required",challenge=True)
                return
            try:
                url = urlsplit(self.path)
                if url.scheme or url.netloc or url.path != "/":
                    self.send(404,"Not found")
                    return
                query = parse_qs(url.query, strict_parsing=True, max_num_fields=2) if url.query else {}
                if set(query)-{"project","before"} or any(len(v)!=1 for v in query.values()):
                    raise ValueError("invalid query")
                before = query.get("before", [str(2**63-1)])[0]
                if not before.isascii() or not before.isdigit() or len(before)>19:
                    raise ValueError("invalid cursor")
                self.send(200,render(store,query.get("project",[None])[0],before=int(before)), "text/html; charset=utf-8")
            except (ValueError, OverflowError):
                self.send(400,"Invalid project or request")

        def do_POST(self):
            self.send(405,"Read-only dashboard")

        do_PUT = do_PATCH = do_DELETE = do_POST

    class LocalHTTPServer(HTTPServer):
        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(5)
            return sock,address

    return LocalHTTPServer(("127.0.0.1",port),Handler)


def serve_local(store, port, token):
    server = local_server(store, token, port)
    print("Private workspace: http://127.0.0.1:"+str(server.server_port)+" (username auditor)",flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
