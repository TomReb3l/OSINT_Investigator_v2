"""Case report export: printable HTML, PDF (Greek via embedded DejaVu),
JSON and TXT. Reports are the court-facing artefact, so they include case
metadata, methodology, findings with confidence, sources, UTC timestamps,
evidence SHA-256 hashes and an audit summary."""
from __future__ import annotations

import base64
import html
import io
import json
from pathlib import Path

from .db import utcnow
from .paths import resource_base

METHODOLOGY = (
    "Η έρευνα βασίστηκε αποκλειστικά σε δημόσια διαθέσιμες πηγές (OSINT): δημόσιες σελίδες "
    "προφίλ, DNS/RDAP, certificate transparency, δημόσιες υπηρεσίες γεωεντοπισμού IP, "
    "Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, δημόσια on-chain δεδομένα "
    "wallet και ανάλυση μορφής τηλεφωνικών αριθμών/IBAN. Δεν έγινε πρόσβαση σε μη δημόσια "
    "δεδομένα, δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet και δεν εμφανίζονται "
    "κωδικοί ή δεδομένα διαρροών. Όταν μια πηγή δεν απάντησε, αυτό δηλώνεται ρητά ως "
    "«άγνωστο» και όχι ως απουσία ευρήματος. "
    "Κάθε εύρημα φέρει βαθμό βεβαιότητας (επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο) και hash "
    "SHA-256 του αποθηκευμένου αποτελέσματος για έλεγχο ακεραιότητας (chain of custody). "
    "Οι καταγραφές web διατηρούν HTML, κείμενο και screenshot της σελίδας όπως εμφανίστηκε "
    "τη στιγμή της καταγραφής (UTC), το καθένα με δικό του SHA-256 και manifest hash."
)


def _inv_lines(inv: dict) -> list[str]:
    result = inv["result"]
    lines = [
        f"[{inv['id']}] {inv['type'].upper()} — {inv['target']}",
        f"    Χρόνος (UTC): {inv['created_at']} · Ερευνητής: {inv['created_by']} · Βεβαιότητα: {inv['confidence']}",
        f"    SHA-256: {inv['sha256']}",
        f"    Περίληψη: {result.get('summary', '')}",
    ]
    for section in result.get("sections", []):
        lines.append(f"    ## {section['title']}")
        for item in section.get("items", []):
            lines.append(f"      - {item['label']}: {item['value']}" + (f" ({item['url']})" if item.get("url") else ""))
        for link in section.get("links", []):
            lines.append(f"      - Σύνδεσμος: {link['label']}: {link['url']}")
    for caveat in result.get("caveats", []):
        lines.append(f"    ! Επιφύλαξη: {caveat}")
    if inv.get("sources"):
        lines.append(f"    Πηγές: {', '.join(inv['sources'])}")
    return lines


def _evidence_lines(ev: dict) -> list[str]:
    return [
        f"[{ev['id']}] ΚΑΤΑΓΡΑΦΗ WEB — {ev['final_url']}",
        f"    Τίτλος: {ev.get('title') or '—'}",
        f"    Ζητήθηκε: {ev['url']} · HTTP {ev.get('status_code')} · "
        f"Καταγραφή: {ev['captured_at']} (UTC) από {ev['captured_by']}",
        f"    SHA-256 HTML: {ev.get('html_sha256') or '—'}",
        f"    SHA-256 screenshot: {ev.get('screenshot_sha256') or '— (μη διαθέσιμο)'}",
        f"    SHA-256 κειμένου: {ev.get('text_sha256') or '—'}",
        f"    SHA-256 manifest: {ev.get('manifest_sha256') or '—'}",
        f"    Σημείωση: {ev.get('note') or '—'}",
    ]


def _public_evidence(evidence: list | None) -> list[dict]:
    """Evidence dicts without internal filesystem paths, for JSON export."""
    return [{k: v for k, v in ev.items() if not k.startswith("_")}
            for ev in (evidence or [])]


def report_txt(case: dict, investigations: list, notes: list, audit: list,
               evidence: list | None = None) -> str:
    out = [
        "OSINT INVESTIGATOR — ΑΝΑΦΟΡΑ ΥΠΟΘΕΣΗΣ",
        "=" * 60,
        f"Υπόθεση: {case['title']}",
        f"Αριθμός αναφοράς: {case.get('reference') or '—'}",
        f"Κατάσταση: {case['status']} · Δημιουργία: {case['created_at']} (UTC) από {case['created_by']}",
        f"Νομική βάση / εξουσιοδότηση: {case.get('legal_basis') or '—'}",
        f"Περιγραφή: {case.get('description') or '—'}",
        f"Εξαγωγή αναφοράς: {utcnow()} (UTC)",
        "",
        "ΜΕΘΟΔΟΛΟΓΙΑ",
        METHODOLOGY,
        "",
        f"ΕΡΕΥΝΕΣ / ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ ({len(investigations)})",
        "-" * 60,
    ]
    for inv in investigations:
        out += _inv_lines(inv) + [""]
    evidence = evidence or []
    out += [f"ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ WEB ({len(evidence)})", "-" * 60]
    for ev in evidence:
        out += _evidence_lines(ev) + [""]
    out += [f"ΣΗΜΕΙΩΣΕΙΣ ({len(notes)})", "-" * 60]
    for n in notes:
        out.append(f"- [{n['created_at']}] {n['author']}: {n['body']}")
    out += ["", f"ΣΥΝΟΨΗ AUDIT LOG ({len(audit)} εγγραφές)", "-" * 60]
    for a in audit:
        out.append(f"- [{a['ts']}] {a['actor']} · {a['action']} · {a.get('details', '')}")
    return "\n".join(out) + "\n"


def report_json(case: dict, investigations: list, notes: list, audit: list,
                evidence: list | None = None) -> str:
    return json.dumps(
        {"case": case, "methodology": METHODOLOGY, "exported_at_utc": utcnow(),
         "investigations": investigations, "web_evidence": _public_evidence(evidence),
         "notes": notes, "audit_log": audit},
        ensure_ascii=False, indent=2,
    )


def report_html(case: dict, investigations: list, notes: list, audit: list,
                evidence: list | None = None) -> str:
    e = html.escape
    inv_html = ""
    for inv in investigations:
        result = inv["result"]
        sections = ""
        for section in result.get("sections", []):
            rows = "".join(
                f"<tr><td>{e(i['label'])}</td><td>{e(i['value'])}"
                + (f' <a href="{e(i["url"])}">σύνδεσμος</a>' if i.get("url") else "") + "</td></tr>"
                for i in section.get("items", [])
            )
            links = "".join(f'<li><a href="{e(l["url"])}">{e(l["label"])}</a> — {e(l["url"])}</li>'
                            for l in section.get("links", []))
            sections += f"<h4>{e(section['title'])}</h4>"
            if rows:
                sections += f"<table>{rows}</table>"
            if links:
                sections += f"<ul>{links}</ul>"
        caveats = "".join(f"<li>{e(c)}</li>" for c in result.get("caveats", []))
        inv_html += f"""
        <section class="inv">
          <h3>[{inv['id']}] {e(inv['type'].upper())} — {e(inv['target'])}</h3>
          <p class="meta">Χρόνος (UTC): {e(inv['created_at'])} · Ερευνητής: {e(inv['created_by'])}
             · Βεβαιότητα: <b>{e(inv['confidence'])}</b><br>SHA-256: <code>{e(inv['sha256'])}</code></p>
          <p>{e(result.get('summary', ''))}</p>
          {sections}
          {f'<p><b>Επιφυλάξεις:</b></p><ul>{caveats}</ul>' if caveats else ''}
          <p class="meta">Πηγές: {e(', '.join(inv.get('sources', [])))}</p>
        </section>"""
    evidence = evidence or []
    evidence_html = ""
    for ev in evidence:
        shot_html = ""
        shot_path = ev.get("_screenshot_path") or ""
        if shot_path:
            try:
                data = Path(shot_path).read_bytes()
                if len(data) <= 2 * 1024 * 1024:
                    shot_html = (f'<p><img alt="Screenshot καταγραφής #{ev["id"]}" '
                                 f'style="max-width:100%;border:1px solid #999" '
                                 f'src="data:image/png;base64,{base64.b64encode(data).decode()}"></p>')
            except Exception:
                shot_html = ""
        rows = "".join(f"<tr><td>{e(line.split(':', 1)[0].strip())}</td>"
                       f"<td>{e(line.split(':', 1)[1].strip()) if ':' in line else ''}</td></tr>"
                       for line in _evidence_lines(ev)[1:])
        evidence_html += f"""
        <section class="inv">
          <h3>[{ev['id']}] Καταγραφή web — {e(ev['final_url'])}</h3>
          <table>{rows}</table>
          {shot_html}
          <p class="meta">Απόσπασμα κειμένου: {e((ev.get('text_excerpt') or '')[:600])}</p>
        </section>"""
    notes_html = "".join(f"<li>[{e(n['created_at'])}] <b>{e(n['author'])}</b>: {e(n['body'])}</li>" for n in notes)
    audit_html = "".join(
        f"<tr><td>{e(a['ts'])}</td><td>{e(a['actor'])}</td><td>{e(a['action'])}</td><td>{e(a.get('details', ''))}</td></tr>"
        for a in audit)
    return f"""<!DOCTYPE html>
<html lang="el"><head><meta charset="utf-8">
<title>Αναφορά υπόθεσης — {e(case['title'])}</title>
<style>
 body {{ font-family: "DejaVu Sans", sans-serif; margin: 2rem; color: #111; line-height: 1.5; }}
 table {{ border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }}
 td, th {{ border: 1px solid #bbb; padding: .35rem .5rem; vertical-align: top; font-size: .92rem; }}
 td:first-child {{ width: 30%; font-weight: 600; background: #f4f4f4; }}
 .inv {{ border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; page-break-inside: avoid; }}
 .meta {{ color: #444; font-size: .88rem; }} code {{ word-break: break-all; }}
 @media print {{ body {{ margin: 1cm; }} a {{ color: #111; text-decoration: none; }} }}
</style></head><body>
<h1>OSINT Investigator — Αναφορά υπόθεσης</h1>
<table>
 <tr><td>Υπόθεση</td><td>{e(case['title'])}</td></tr>
 <tr><td>Αριθμός αναφοράς</td><td>{e(case.get('reference') or '—')}</td></tr>
 <tr><td>Κατάσταση</td><td>{e(case['status'])}</td></tr>
 <tr><td>Δημιουργία</td><td>{e(case['created_at'])} (UTC) από {e(case['created_by'])}</td></tr>
 <tr><td>Νομική βάση / εξουσιοδότηση</td><td>{e(case.get('legal_basis') or '—')}</td></tr>
 <tr><td>Περιγραφή</td><td>{e(case.get('description') or '—')}</td></tr>
 <tr><td>Εξαγωγή αναφοράς</td><td>{utcnow()} (UTC)</td></tr>
</table>
<h2>Μεθοδολογία</h2><p>{e(METHODOLOGY)}</p>
<h2>Έρευνες / αποδεικτικό υλικό ({len(investigations)})</h2>
{inv_html or '<p>Καμία έρευνα.</p>'}
<h2>Αποδεικτικό υλικό web ({len(evidence)})</h2>
{evidence_html or '<p>Καμία καταγραφή web.</p>'}
<h2>Σημειώσεις ({len(notes)})</h2><ul>{notes_html or '<li>—</li>'}</ul>
<h2>Σύνοψη audit log ({len(audit)} εγγραφές)</h2>
<table><tr><th>Χρόνος (UTC)</th><th>Χρήστης</th><th>Ενέργεια</th><th>Λεπτομέρειες</th></tr>{audit_html}</table>
</body></html>"""


def report_pdf(case: dict, investigations: list, notes: list, audit: list,
               evidence: list | None = None) -> bytes:
    """PDF with embedded DejaVu Sans so Greek renders correctly anywhere."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Image as RLImage, Paragraph, SimpleDocTemplate, Spacer

    # Font lookup: FONT_DIR override, bundled assets, system DejaVu
    # (Docker image installs fonts-dejavu-core), then Windows Arial —
    # the CI-built .exe has no bundled DejaVu (binary fonts stay out of
    # the Git repository), but every Windows PC ships Arial with Greek.
    import os
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidates = [
        (resource_base() / "assets" / "fonts",
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (Path("/usr/share/fonts/truetype/dejavu"),
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (Path("/usr/share/fonts/dejavu"),
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (windir / "Fonts", "arial.ttf", "arialbd.ttf"),
        (Path("/Library/Fonts"), "Arial.ttf", "Arial Bold.ttf"),
    ]
    if os.environ.get("FONT_DIR"):
        candidates.insert(
            0, (Path(os.environ["FONT_DIR"]),
                "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"))
    found = next(
        ((d / normal, d / bold) for d, normal, bold in candidates
         if (d / normal).exists() and (d / bold).exists()),
        None,
    )
    if found is None:
        raise RuntimeError(
            "Δεν βρέθηκε γραμματοσειρά με ελληνικά (DejaVu Sans ή Arial). "
            "Εγκαταστήστε το πακέτο fonts-dejavu-core ή τοποθετήστε τα "
            "DejaVuSans.ttf / DejaVuSans-Bold.ttf στον φάκελο assets/fonts/."
        )
    pdfmetrics.registerFont(TTFont("DejaVu", str(found[0])))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(found[1])))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold")

    def style(name, size, leading=None, bold=False, space_after=6):
        return ParagraphStyle(name, fontName="DejaVu-Bold" if bold else "DejaVu",
                              fontSize=size, leading=leading or size * 1.45, spaceAfter=space_after)

    h1, h2, h3 = style("h1", 17, bold=True, space_after=10), style("h2", 13, bold=True), style("h3", 11, bold=True)
    body, small = style("body", 9.5), style("small", 8.5)
    e = lambda s: html.escape(str(s))

    story = [Paragraph("OSINT Investigator — Αναφορά υπόθεσης", h1)]
    for label, value in [
        ("Υπόθεση", case["title"]), ("Αριθμός αναφοράς", case.get("reference") or "—"),
        ("Κατάσταση", case["status"]),
        ("Δημιουργία", f"{case['created_at']} (UTC) από {case['created_by']}"),
        ("Νομική βάση / εξουσιοδότηση", case.get("legal_basis") or "—"),
        ("Περιγραφή", case.get("description") or "—"),
        ("Εξαγωγή αναφοράς", f"{utcnow()} (UTC)"),
    ]:
        story.append(Paragraph(f"<b>{e(label)}:</b> {e(value)}", body))
    story += [Spacer(1, 8), Paragraph("Μεθοδολογία", h2), Paragraph(e(METHODOLOGY), body),
              Spacer(1, 8), Paragraph(f"Έρευνες / αποδεικτικό υλικό ({len(investigations)})", h2)]
    for inv in investigations:
        story.append(Paragraph(f"[{inv['id']}] {e(inv['type'].upper())} — {e(inv['target'])}", h3))
        for line in _inv_lines(inv)[1:]:
            story.append(Paragraph(e(line.strip()), small))
        story.append(Spacer(1, 8))
    evidence = evidence or []
    story.append(Paragraph(f"Αποδεικτικό υλικό web ({len(evidence)})", h2))
    for ev in evidence:
        story.append(Paragraph(f"[{ev['id']}] Καταγραφή web — {e(ev['final_url'])}", h3))
        for line in _evidence_lines(ev)[1:]:
            story.append(Paragraph(e(line.strip()), small))
        shot_path = ev.get("_screenshot_path") or ""
        if shot_path and Path(shot_path).exists():
            try:
                from PIL import Image as PILImage
                with PILImage.open(shot_path) as img:
                    width_px, height_px = img.size
                max_w, max_h = 15 * cm, 18 * cm
                scale = min(max_w / width_px, max_h / height_px)
                story.append(Spacer(1, 4))
                story.append(RLImage(shot_path, width=width_px * scale,
                                     height=height_px * scale))
                story.append(Paragraph(
                    f"Screenshot καταγραφής #{ev['id']} · {e(ev['captured_at'])} (UTC) · "
                    f"SHA-256: {e(ev.get('screenshot_sha256') or '—')}", small))
            except Exception:
                story.append(Paragraph("Screenshot: δεν ήταν δυνατή η ενσωμάτωση στο PDF.", small))
        story.append(Spacer(1, 8))
    story.append(Paragraph(f"Σημειώσεις ({len(notes)})", h2))
    for n in notes:
        story.append(Paragraph(f"[{e(n['created_at'])}] <b>{e(n['author'])}</b>: {e(n['body'])}", body))
    story += [Spacer(1, 8), Paragraph(f"Σύνοψη audit log ({len(audit)} εγγραφές)", h2)]
    for a in audit:
        story.append(Paragraph(f"[{e(a['ts'])}] {e(a['actor'])} · {e(a['action'])} · {e(a.get('details', ''))}", small))

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                      topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                      title=f"Αναφορά υπόθεσης — {case['title']}").build(story)
    return buf.getvalue()
