import copy
import io
import json
import shutil
import subprocess
import unittest
from pathlib import Path
from urllib.parse import unquote

from pypdf import PdfReader
from reportlab.pdfgen.canvas import Canvas
from app import reports, redaction


class PrivacyTests(unittest.TestCase):
    def test_conflict(self):
        with self.assertRaises(redaction.InvalidProtectionError):
            redaction.resolve_protection("standard", True)
        self.assertEqual(redaction.resolve_protection(None, True)[0], "strict")

    def test_final_output(self):
        guard = redaction.Redactor("strict", known_usernames=["demo-account"])
        stream = io.BytesIO()
        pdf = Canvas(stream)
        pdf.setTitle("demo-account")
        pdf.drawString(10, 10, "safe")
        pdf.save()
        for data in (stream.getvalue(), '<a href="/?q=demo%2Daccount">safe</a>'):
            with self.assertRaises(redaction.RedactionValidationError):
                reports._validate_rendered(data, guard)

    def test_formats(self):
        case = dict(id=1, title="Δοκιμή", created_by="demo-account",
                    created_at="2026-12-26T16:20:26Z", status="open")
        email = "qa-test@example.com"
        item = dict(label="Email", value=email, url="https://example.org/?q=qa-test%40example.com")
        result = dict(summary=email, sections=[dict(title="QA", items=[item], links=[])],
                      entities=[dict(type="username", value="qa-test"),
                                dict(type="domain", value="example.com")], sources=[], caveats=[])
        record = dict(case, sha256="a"*64, type="email", target=email, confidence="test", result=result)
        before = copy.deepcopy((case, record))
        for mode in ("standard", "partial", "strict"):
            for fmt in ("json", "txt", "html", "pdf"):
                with self.subTest(mode=mode, fmt=fmt):
                    data = getattr(reports, "report_"+fmt)(case, [record], [], [], protection=mode, demo=True)
                    if fmt == "pdf":
                        data = " ".join(page.extract_text() for page in PdfReader(io.BytesIO(data)).pages)
                    if fmt == "json":
                        json.loads(data)
                    for token in (email, "demo-account", "qa-test"):
                        self.assertEqual(token in unquote(data), mode == "standard")
                    if mode == "strict":
                        self.assertNotIn("example.com", unquote(data))
                    self.assertEqual((case, record), before)

    @unittest.skipUnless(shutil.which("node"), "requires node")
    def test_ui_protection(self):
        source = (Path(__file__).resolve().parents[1]/"static/app.js").read_text()
        functions = []
        for name in ("normalizeProtection", "selectedExportProtection", "setExportProtection", "copyInvestigation"):
            start = source.index("function "+name+"(")
            functions.append(("async " if name == "copyInvestigation" else "") +
                             source[start:source.index("\n}", start)+2])
        subprocess.run(["node"], input="\n".join(functions)+"""
const assert = require("node:assert");
const EXPORT_PROTECTIONS=["standard","partial","strict"];
const root = {querySelector:()=>({value:"strict"})};
assert.equal(setExportProtection(root,"dossier","partial"),"strict");
let copies=0, errors=0;
const t=x=>x, displayResult=x=>x.result, showToast=()=>errors++;
const copyWithFeedback=()=>copies++, buildInvestigationSummary=()=> "private";
const api=async()=>({mode:"partial",record:{result:{}}});
const button={isConnected:true,closest:()=>null};
copyInvestigation(button,{result:{}},"strict","copy").then(()=>{
  assert.equal(copies,0);
  assert.equal(errors,1);
  assert.equal(button.disabled,false);
});
""", text=True, encoding="utf-8", check=True)
