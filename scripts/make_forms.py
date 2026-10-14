"""Build the printable authorization forms in templates/forms/.

Two general purpose forms any organization can use, with or without Knight:
the security testing authorization (a client permits an outside tester) and
the internal security testing approval (a team tests its own organization).
Arial, solid black text, plain tables. Run:

    python scripts/make_forms.py

It writes a Word file per form, then converts each to PDF with LibreOffice
(`soffice`). The Markdown templates in templates/ hold the longer versions.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

OUT = Path(__file__).resolve().parent.parent / "templates/forms"
BLACK = RGBColor(0, 0, 0)
FONT = "Arial"
NOTICE = ("Template. This is not legal advice. Laws differ by state and country. "
          "Have your own counsel review and adapt this form before you rely on it.")


def style(doc: Document) -> None:
    for name in ("Normal", "Heading 1", "Heading 2", "Title"):
        s = doc.styles[name]
        s.font.name = FONT
        s.font.color.rgb = BLACK
        fonts = s.element.rPr.rFonts
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            fonts.set(qn(attr), FONT)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
            fonts.attrib.pop(qn(attr), None)
    doc.styles["Normal"].font.size = Pt(10.5)
    doc.styles["Normal"].paragraph_format.space_after = Pt(4)
    for name, size in (("Title", 16), ("Heading 1", 12), ("Heading 2", 10.5)):
        s = doc.styles[name]
        s.font.size = Pt(size)
        s.font.bold = True
        s.font.italic = False
        s.paragraph_format.space_before = Pt(12 if name == "Heading 1" else 6)
        s.paragraph_format.space_after = Pt(4)
    title_pr = doc.styles["Title"].element.pPr
    if title_pr is not None:
        for bdr in title_pr.findall(qn("w:pBdr")):
            title_pr.remove(bdr)
    for section in doc.sections:
        section.top_margin = section.bottom_margin = Inches(0.9)
        section.left_margin = section.right_margin = Inches(1)


def footer(doc: Document, name: str) -> None:
    p = doc.sections[0].footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"{name}    Page ")
    run.font.size = Pt(8)
    for code in ("PAGE",):
        r = p.add_run()
        r.font.size = Pt(8)
        for tag, text in (("begin", None), (None, code), ("end", None)):
            if tag:
                el = OxmlElement("w:fldChar")
                el.set(qn("w:fldCharType"), tag)
            else:
                el = OxmlElement("w:instrText")
                el.set(qn("xml:space"), "preserve")
                el.text = text
            r._r.append(el)


class Sections:
    """Numbers each section heading in order, so every form reads 1, 2, 3."""

    def __init__(self) -> None:
        self.n = 0

    def __call__(self, doc: Document, text: str) -> None:
        self.n += 1
        doc.add_heading(f"{self.n}. {text}", level=1)


heading = Sections()


def para(doc: Document, text: str, bold: bool = False, keep: bool = False) -> None:
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.bold = bold
    p.paragraph_format.keep_with_next = keep


def field(doc: Document, label: str) -> None:
    doc.add_paragraph(f"{label}: " + "_" * max(10, 70 - len(label)))


def checks(doc: Document, items: list[str]) -> None:
    for item in items:
        doc.add_paragraph(f"[   ]  {item}")


def numbered(doc: Document, items: list[str]) -> None:
    for i, item in enumerate(items, 1):
        doc.add_paragraph(f"{i}.  {item}")


def borders(table) -> None:
    tbl = table._tbl
    pr = tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "6")
        e.set(qn("w:color"), "000000")
        b.append(e)
    pr.append(b)


def fix(t, widths: list[float]) -> None:
    """Fixed column widths that LibreOffice and Word both honor, and a table that stays on one page."""
    t.autofit = False
    grid = t._tbl.tblGrid
    for i, col in enumerate(grid.findall(qn("w:gridCol"))):
        col.set(qn("w:w"), str(int(widths[i] * 1440)))
    for r, row in enumerate(t.rows):
        for i, w in enumerate(widths):
            row.cells[i].width = Inches(w)
            if r < len(t.rows) - 1:
                for para_ in row.cells[i].paragraphs:
                    para_.paragraph_format.keep_with_next = True


def table(doc: Document, headers: list[str], rows: int = 4, widths: list[float] | None = None) -> None:
    t = doc.add_table(rows=rows + 1, cols=len(headers))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    borders(t)
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = ""
        cell.paragraphs[0].add_run(h).bold = True
    for row in t.rows[1:]:
        row.height = Inches(0.32)
    fix(t, widths or [6.5 / len(headers)] * len(headers))
    doc.add_paragraph()


def signatures(doc: Document, left: str, right: str) -> None:
    t = doc.add_table(rows=5, cols=3)
    borders(t)
    labels = ["", "Name", "Title", "Signature", "Date"]
    for i, label in enumerate(labels):
        t.rows[i].cells[0].text = label
        t.rows[i].height = Inches(0.4)
    t.rows[0].cells[1].paragraphs[0].add_run(left).bold = True
    t.rows[0].cells[2].paragraphs[0].add_run(right).bold = True
    fix(t, [1.2, 2.65, 2.65])


def begin(title: str) -> Document:
    heading.n = 0
    doc = Document()
    style(doc)
    footer(doc, title)
    doc.add_paragraph(title, style="Title")
    p = doc.add_paragraph()
    r = p.add_run(NOTICE)
    r.italic = True
    r.font.size = Pt(9)
    return doc


NOT_PERMITTED = [
    "Denial of service or any test meant to slow or stop a system",
    "Social engineering of employees (phishing, phone calls, impersonation)",
    "Physical entry to buildings or devices",
    "Deleting, changing or encrypting real data",
    "Leaving persistent access behind after the test",
    "Testing a cloud or hosting provider's own infrastructure",
]
PERMITTED = [
    "External network testing (systems reachable from the internet)",
    "Internal network testing",
    "Web application and API testing",
    "Cloud configuration review",
    "Wireless testing",
    "AI application and chatbot testing",
    "Use of found credentials to show impact, with prior approval for each use",
    "Other: ______________________________________________",
]


def scope_sections(doc: Document) -> None:
    heading(doc, "Systems in scope")
    para(doc, "Only the systems listed here may be tested. Anything not listed is out of scope.", keep=True)
    table(doc, ["#", "Host, IP address or range", "Owner", "Environment", "Notes"], rows=5,
          widths=[0.35, 2.3, 1.3, 1.1, 1.45])
    heading(doc, "Systems excluded")
    table(doc, ["#", "Host, IP address or range", "Reason"], rows=3, widths=[0.35, 2.8, 3.35])
    heading(doc, "Testing window")
    field(doc, "Start (date, time and time zone)")
    field(doc, "End (date, time and time zone)")
    field(doc, "Hours testing may run, if limited")


def activities(doc: Document) -> None:
    heading(doc, "Permitted testing")
    para(doc, "Mark each activity that is allowed.")
    checks(doc, PERMITTED)
    heading(doc, "Not permitted unless marked here")
    checks(doc, NOT_PERMITTED)


def client_form() -> Document:
    doc = begin("Security Testing Authorization")
    para(doc, "Use this form when an organization (the Client) permits an outside person or company "
              "(the Tester) to test the security of its systems.")
    heading(doc, "Parties")
    for label in ("Client legal name", "Client address", "Tester legal name", "Tester address",
                  "Tester of record (person accountable for the work)", "Engagement or reference number"):
        field(doc, label)
    heading(doc, "Authority of the person signing for the Client")
    para(doc, "The person signing for the Client confirms that:")
    checks(doc, [
        "They have the authority to permit security testing of every system listed in this form.",
        "The Client owns or controls each listed system, or has written permission from the party that does (attached).",
        "Any hosting, cloud or service provider whose rules apply to a listed system has been checked or told.",
    ])
    scope_sections(doc)
    activities(doc)
    heading(doc, "Conditions")
    numbered(doc, [
        "The Tester stops all testing at once when any contact below asks.",
        "The Tester collects only the data needed to show a finding, and protects it.",
        "The Tester reverts every change it makes and confirms the cleanup in writing.",
        "Findings are confidential and go only to the people named by the Client.",
        "The Tester delivers a written report by: ____________________.",
    ])
    heading(doc, "Contacts")
    para(doc, "Anyone listed may stop the test at any time.", keep=True)
    table(doc, ["Name", "Organization", "Role", "Phone", "Email"], rows=3, widths=[1.4, 1.3, 1.2, 1.2, 1.4])
    heading(doc, "Permission, liability and governing law")
    para(doc, "The Client states that testing done under this form, within its scope, window and conditions, "
              "is authorized by the Client. This statement binds only the Client and not any other party, "
              "regulator or prosecutor.")
    field(doc, "Limitation of liability and indemnity (to be completed by counsel)")
    field(doc, "Tester insurance (insurer, policy number, limit)")
    field(doc, "Governing law and jurisdiction")
    heading(doc, "Signatures")
    signatures(doc, "Client", "Tester")
    return doc


def internal_form() -> Document:
    doc = begin("Internal Security Testing Approval")
    para(doc, "Use this form when a team tests the security of its own organization's systems "
              "and there is no outside client.")
    heading(doc, "Who is involved")
    for label in ("Organization", "Testing team", "Tester of record (person accountable for the work)",
                  "Approver name", "Approver title",
                  "Reference number (from any system: ticket, change request, email or form)"):
        field(doc, label)
    heading(doc, "Authority of the approver")
    para(doc, "The approver confirms that:")
    checks(doc, [
        "They have the authority, under company policy, to approve testing of every system listed in this form.",
        "Every listed system is owned or controlled by the organization.",
        "Systems run by an outside provider are listed below, and that provider's testing rules have been checked.",
    ])
    scope_sections(doc)
    activities(doc)
    heading(doc, "Who knows about the test")
    checks(doc, [
        "Security operations or IT has been told in advance.",
        "Security operations has not been told, because this test checks whether they detect it.",
    ])
    para(doc, "Stop contacts (anyone listed may stop the test at any time):", keep=True)
    table(doc, ["Name", "Role", "Phone", "Email"], rows=3, widths=[1.8, 1.5, 1.4, 1.8])
    heading(doc, "Outside providers involved")
    table(doc, ["System", "Provider", "Testing rules checked (yes or no)"], rows=2, widths=[2.2, 2.0, 2.3])
    heading(doc, "Conditions")
    numbered(doc, [
        "The team stops all testing at once when any stop contact asks.",
        "The team collects only the data needed to show a finding, and protects it.",
        "The team reverts every change it makes and records the cleanup.",
        "Findings go only to the people the approver names.",
    ])
    heading(doc, "Signatures")
    signatures(doc, "Approver", "Tester of record")
    return doc


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    forms = {"security-testing-authorization": client_form, "internal-security-testing-approval": internal_form}
    for name, build in forms.items():
        path = OUT / f"{name}.docx"
        build().save(path)
        print("wrote", path.relative_to(OUT.parent.parent))
    soffice = shutil.which("soffice")
    if not soffice:
        print("soffice not found: install LibreOffice to make the PDFs", file=sys.stderr)
        return 1
    for name in forms:
        subprocess.run([soffice, "--headless", "--convert-to", "pdf", "--outdir", str(OUT), str(OUT / f"{name}.docx")],
                       check=True, capture_output=True, timeout=180)
        print("wrote", (OUT / f"{name}.pdf").relative_to(OUT.parent.parent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
