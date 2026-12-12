"""Local, programmatically generated client report; no browser, network or raw source."""
from io import BytesIO
from xml.sax.saxutils import escape

from .checks import RULES
from .workspace import need


def render_pdf(store, project_id):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError as exc:
        raise ValueError("PDF export requires the reviewed pdf extra") from exc
    p=next((x for x in store.projects() if x["id"]==project_id),None)
    need(p is not None,"unknown project")
    rows=store.history(project_id,50)
    need(bool(rows),"import audit evidence before exporting a PDF")
    latest=rows[0]
    ink=colors.HexColor("#172b32")
    muted=colors.HexColor("#526772")
    teal=colors.HexColor("#086c67")
    border=colors.HexColor("#dce5e8")
    bg=colors.HexColor("#f1f5f6")
    red=colors.HexColor("#a03c32")
    out=BytesIO()
    doc=SimpleDocTemplate(out,pagesize=A4,leftMargin=42,rightMargin=42,topMargin=66,bottomMargin=54,
        title="AI Code Auditor - review evidence",author="AI Code Auditor",pageCompression=1)
    styles={
        "title":ParagraphStyle("title",fontName="Helvetica-Bold",fontSize=24,leading=28,textColor=ink,spaceAfter=12),
        "heading":ParagraphStyle("heading",fontName="Helvetica-Bold",fontSize=13,leading=17,textColor=teal,spaceBefore=15,spaceAfter=7,keepWithNext=True),
        "body":ParagraphStyle("body",fontName="Helvetica",fontSize=10,leading=14,textColor=ink,spaceAfter=8,splitLongWords=True),
        "muted":ParagraphStyle("muted",fontName="Helvetica",fontSize=9,leading=12,textColor=muted,spaceAfter=8,splitLongWords=True),
        "cell":ParagraphStyle("cell",fontName="Helvetica",fontSize=8.5,leading=11,textColor=ink,splitLongWords=True),
        "header":ParagraphStyle("header",fontName="Helvetica-Bold",fontSize=8.5,leading=11,textColor=colors.white,splitLongWords=True),
        "metric":ParagraphStyle("metric",fontName="Helvetica-Bold",fontSize=20,leading=24,textColor=ink),
    }
    # Base PDF fonts support Windows-1252; use a visible replacement for
    # unsupported characters instead of generating missing-glyph boxes.
    def safe(s):
        return escape(str(s).encode("cp1252",errors="replace").decode("cp1252"))
    def para(s,kind="body"):
        return Paragraph(safe(s),styles[kind])
    story=[]
    def add(s,kind="body"):
        story.append(para(s,kind))
    def grid(headers,values,widths):
        data=[[para(x,"header") for x in headers]]
        data.extend([para(x,"cell") for x in row] for row in values)
        if len(data)==1:
            data.append([para("No records","cell")]+[para("","cell") for _ in headers[1:]])
        table=Table(data,colWidths=widths,repeatRows=1,hAlign="LEFT",splitByRow=1)
        table.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),teal),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,bg]),
            ("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),8),
            ("RIGHTPADDING",(0,0),(-1,-1),8),("TOPPADDING",(0,0),(-1,-1),7),
            ("BOTTOMPADDING",(0,0),(-1,-1),7),("LINEBELOW",(0,0),(-1,0),0.5,border),
        ]))
        story.append(table)
        story.append(Spacer(1,8))
    add(p["name"],"title")
    add("Scope: "+p["scope"],"muted")
    add("Revision "+latest["commit"]+" | "+latest["recorded"][:19]+" UTC","muted")
    add("Internal gate: "+latest["verdict"]+" | "+latest["revisionEvidence"]+" revision evidence")
    kpis=Table([[para(str(latest[x]),"metric") for x in ("total","new","blocking","waived")],
        [para(x,"cell") for x in ("Signals","New","Blocking","Waived")]],
        colWidths=[doc.width/4]*4)
    kpis.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),bg),("VALIGN",(0,0),(-1,-1),"TOP"),
        ("TOPPADDING",(0,0),(-1,-1),9),("BOTTOMPADDING",(0,0),(-1,-1),9)]))
    story.append(kpis)
    add("Executive interpretation","heading")
    add("The recorded audit contains "+str(latest["files"])+" source files and "+
        str(latest["highPriority"])+" high-investigation-priority signals. "+
        str(latest["policyBlocking"])+" expired or ambiguous exception-policy blocks were recorded. "+
        "These counts are review signals, not verified defects or estimated repair cost.")
    add("Coverage and maintainability","heading")
    grid(["Language","Scanned files"],sorted(latest["coverage"].items()),[doc.width*.7,doc.width*.3])
    metrics=latest.get("metrics",{}).get("python",{})
    if metrics and latest["coverage"].get("python",0):
        names={"functions":"Functions","branches":"Explicit branch constructs","maxBranches":"Max branches in one function",
               "modules":"Local modules","localEdges":"Resolved import edges","representativeCycles":"Representative cycles",
               "maxFanOut":"Max local fan-out","duplicateGroups":"Exact duplicate groups"}
        grid(["Python indicator","Value"],[(label,metrics[key]) for key,label in names.items()],[doc.width*.7,doc.width*.3])
    add("Investigation priorities","heading")
    grid(["Rule / signal","Total","New","Recommended investigation"],
        [(r+" - "+RULES[r][0],n,latest["newByRule"].get(r,0),RULES[r][1])
         for r,n in sorted(latest["ruleTotals"].items(),key=lambda x:(-x[1],x[0]))],
        [doc.width*.33,doc.width*.09,doc.width*.09,doc.width*.49])
    add("Exceptions and reviewer evidence","heading")
    grid(["Exception state","Count"],latest["exceptionStates"].items(),[doc.width*.7,doc.width*.3])
    a=latest["reviewers"]
    add(f'{a["responses"]} responses, {a["agreements"]} agreements, {a["disagreements"]} disagreements. Identity and truth not verified.'
        if a else "No structured reviewer responses imported.","muted")
    add("External analyzer evidence","heading")
    external=latest["external"]
    if external:
        add("Reported verdict: "+external["verdict"]+". External records may overlap. Provenance not verified.")
        grid(["Provider","Status","Reported records"],[(x["provider"],x["status"],x["signals"]) for x in external["providers"]],
            [doc.width*.28,doc.width*.44,doc.width*.28])
    else:
        add("No external evidence supplied. Do not interpret this as a clean security or dependency audit.","muted")
    add("Recent audit history","heading")
    comparable=[r for r in rows if r["toolVersion"]==latest["toolVersion"] and r["scanMode"]==latest["scanMode"]
                and r["policyDigest"]==latest["policyDigest"] and list(r["coverage"])==list(latest["coverage"])]
    add("Up to 15 captures with matching tool version, scan mode, language selection and policy. Recording order is not Git ancestry.","muted")
    grid(["Revision","Captured UTC","Signals","New","Gate"],
        [(r["commit"][:12],r["recorded"][:19],r["total"],r["new"],r["verdict"]) for r in comparable[:15]],
        [doc.width*.25,doc.width*.35,doc.width*.12,doc.width*.12,doc.width*.16])
    add("Scope and limitations","heading")
    add("This is an operator-supplied, scope-limited static review. It does not certify security, completeness, actual test execution or production behavior. Confirm each candidate and review fixes before merge. No raw source, paths or reviewer prose are included. Project labels use the PDF font's supported characters; unsupported characters appear as '?'.")
    def page(canvas,document):
        w,h=A4
        canvas.saveState()
        canvas.setFont("Helvetica-Bold",10);canvas.setFillColor(teal)
        canvas.drawString(42,h-32,"AI CODE AUDITOR  /  REVIEW EVIDENCE")
        canvas.setStrokeColor(border);canvas.line(42,h-43,w-42,h-43)
        canvas.line(42,43,w-42,43);canvas.setFont("Helvetica",8);canvas.setFillColor(muted)
        canvas.drawString(42,28,"Confidential evaluation  |  Not a security certification")
        canvas.drawRightString(w-42,28,"Page "+str(document.page))
        canvas.restoreState()
    doc.build(story,onFirstPage=page,onLaterPages=page)
    return out.getvalue()
