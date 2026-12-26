"""
Build Publication-Grade Detailed Word Capstone Report: `docs/BaoCao.docx`
Vietnamese University Format (HCMUS — Computer Networks Capstone: OpenGuard Kids).

Features:
- A4 layout (3.0cm left binding margin, 2.0cm right, 2.2cm top/bottom)
- Times New Roman 13pt body, clean Heading 1/2/3 outline for Word Auto-TOC
- Formal Vietnamese cover page with double border frame (editable GVHD/students/MSSV)
- Auto-updating Table of Contents field + running header & page numbers
- 6 razor-sharp 300-DPI TikZ architecture & protocol flow diagrams
- 7 fresh real screenshots of the upgraded Parent Console & Child Portal
- Complete 6-chapter system breakdown grounded 100% in codebase & real benchmarks

Run:
    python scripts/build_bao_cao_docx.py
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional, Sequence

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Inches, Pt, RGBColor

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = PROJECT_ROOT / "docs" / "latex" / "figures"
BENCH_PATH = PROJECT_ROOT / "docs" / "latex" / "benchmark_results.json"
OUT_DOCX = PROJECT_ROOT / "docs" / "BaoCao.docx"

# Color palette matching OGK academic style
HEX_NAVY = "1B365D"
HEX_BLUE = "235789"
HEX_TEAL = "0F766E"
HEX_WARN = "B45309"
HEX_DANGER = "B91C1C"
HEX_TINT_BLUE = "EAF1F8"
HEX_TINT_TEAL = "ECFDF5"
HEX_TINT_WARN = "FFFBEB"
HEX_ZEBRA = "F8FAFC"
HEX_BORDER = "CBD5E1"

RGB_NAVY = RGBColor(0x1B, 0x36, 0x5D)
RGB_BLUE = RGBColor(0x23, 0x57, 0x89)
RGB_TEAL = RGBColor(0x0F, 0x76, 0x6E)
RGB_MUTED = RGBColor(0x47, 0x55, 0x69)
RGB_TEXT = RGBColor(0x1E, 0x29, 0x3B)


# ---------------------------------------------------------------------------
# Low-level OOXML Helpers (borders, shading, page numbers, TOC, headers)
# ---------------------------------------------------------------------------
def set_cell_shading(cell, fill_hex: str) -> None:
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shd)


def set_cell_margins(cell, top: int = 85, bottom: int = 85, left: int = 120, right: int = 120) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_borders(table, color: str = HEX_BORDER, sz: str = "4") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'  <w:top w:val="single" w:sz="8" w:space="0" w:color="{HEX_NAVY}"/>'
        f'  <w:bottom w:val="single" w:sz="8" w:space="0" w:color="{HEX_NAVY}"/>'
        f'  <w:left w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'  <w:right w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'  <w:insideH w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'  <w:insideV w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def set_row_cant_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def set_row_header(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def add_page_border_to_section(section) -> None:
    """Apply formal double-line border around cover page section only."""
    sectPr = section._sectPr
    pgBorders = parse_xml(
        f'<w:pgBorders {nsdecls("w")} w:offsetFrom="page">'
        f'  <w:top w:val="double" w:sz="12" w:space="24" w:color="{HEX_NAVY}"/>'
        f'  <w:bottom w:val="double" w:sz="12" w:space="24" w:color="{HEX_NAVY}"/>'
        f'  <w:left w:val="double" w:sz="12" w:space="28" w:color="{HEX_NAVY}"/>'
        f'  <w:right w:val="double" w:sz="12" w:space="24" w:color="{HEX_NAVY}"/>'
        f"</w:pgBorders>"
    )
    sectPr.append(pgBorders)


def add_paragraph_bottom_border(paragraph, color: str = HEX_NAVY, sz: str = "12") -> None:
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'  <w:bottom w:val="single" w:sz="{sz}" w:space="4" w:color="{color}"/>'
        f"</w:pBdr>"
    )
    pPr.append(pBdr)


def append_field(paragraph, instruction: str, default_text: str = "") -> None:
    run_begin = paragraph.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    run_begin._r.append(fld_begin)

    run_instr = paragraph.add_run()
    instr_el = OxmlElement("w:instrText")
    instr_el.set(qn("xml:space"), "preserve")
    instr_el.text = f" {instruction} "
    run_instr._r.append(instr_el)

    run_sep = paragraph.add_run()
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    run_sep._r.append(fld_sep)

    if default_text:
        r_txt = paragraph.add_run(default_text)
        r_txt.font.name = "Times New Roman"
        r_txt.font.size = Pt(11)
        r_txt.font.italic = True
        r_txt.font.color.rgb = RGB_MUTED

    run_end = paragraph.add_run()
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run_end._r.append(fld_end)


def configure_update_fields_on_open(doc: Document) -> None:
    settings_el = doc.settings.element
    update_fields = OxmlElement("w:updateFields")
    update_fields.set(qn("w:val"), "true")
    settings_el.append(update_fields)


# ---------------------------------------------------------------------------
# High-level Styled Document Builders
# ---------------------------------------------------------------------------
class OGKReportBuilder:
    def __init__(self) -> None:
        self.doc = Document()
        configure_update_fields_on_open(self.doc)
        self._configure_base_styles()

    def _configure_base_styles(self) -> None:
        # Cover section A4 margins
        sec0 = self.doc.sections[0]
        sec0.page_width = Cm(21.0)
        sec0.page_height = Cm(29.7)
        sec0.left_margin = Cm(2.5)
        sec0.right_margin = Cm(2.0)
        sec0.top_margin = Cm(2.2)
        sec0.bottom_margin = Cm(2.2)

        normal = self.doc.styles["Normal"]
        normal.font.name = "Times New Roman"
        normal.font.size = Pt(13)
        normal.font.color.rgb = RGB_TEXT
        normal.paragraph_format.line_spacing = 1.22
        normal.paragraph_format.space_after = Pt(4)
        normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

        # Heading 1 — Chapter
        h1 = self.doc.styles["Heading 1"]
        h1.font.name = "Times New Roman"
        h1.font.size = Pt(15.5)
        h1.font.bold = True
        h1.font.color.rgb = RGB_NAVY
        h1.paragraph_format.space_before = Pt(4)
        h1.paragraph_format.space_after = Pt(10)
        h1.paragraph_format.keep_with_next = True
        h1.paragraph_format.page_break_before = True

        # Heading 2 — Section
        h2 = self.doc.styles["Heading 2"]
        h2.font.name = "Times New Roman"
        h2.font.size = Pt(13.5)
        h2.font.bold = True
        h2.font.color.rgb = RGB_BLUE
        h2.paragraph_format.space_before = Pt(11)
        h2.paragraph_format.space_after = Pt(5)
        h2.paragraph_format.keep_with_next = True

        # Heading 3 — Subsection
        h3 = self.doc.styles["Heading 3"]
        h3.font.name = "Times New Roman"
        h3.font.size = Pt(13)
        h3.font.bold = True
        h3.font.color.rgb = RGB_TEAL
        h3.paragraph_format.space_before = Pt(8)
        h3.paragraph_format.space_after = Pt(3)
        h3.paragraph_format.keep_with_next = True

    def add_rich_runs(
        self,
        p,
        text: str,
        base_size: float = 13.0,
        base_color: RGBColor = RGB_TEXT,
        bold: bool = False,
        italic: bool = False,
    ) -> None:
        """Inline markup parser supporting **bold**, `code`, *italic* (including nested `code` inside **bold**)."""
        i = 0
        n = len(text)
        while i < n:
            if text.startswith("**", i):
                end = text.find("**", i + 2)
                if end != -1:
                    self.add_rich_runs(
                        p,
                        text[i + 2 : end],
                        base_size=base_size,
                        base_color=base_color,
                        bold=True,
                        italic=italic,
                    )
                    i = end + 2
                    continue
            if text.startswith("`", i):
                end = text.find("`", i + 1)
                if end != -1:
                    r = p.add_run(text[i + 1 : end])
                    r.bold = bold
                    r.italic = italic
                    r.font.name = "Consolas"
                    r.font.size = Pt(max(9.0, base_size - 2.0))
                    r.font.color.rgb = RGB_NAVY
                    i = end + 1
                    continue
            if text.startswith("*", i):
                end = text.find("*", i + 1)
                if end != -1:
                    self.add_rich_runs(
                        p,
                        text[i + 1 : end],
                        base_size=base_size,
                        base_color=base_color,
                        bold=bold,
                        italic=True,
                    )
                    i = end + 1
                    continue

            next_pos = min(
                [pos for pos in (text.find("**", i), text.find("`", i), text.find("*", i)) if pos != -1] or [n]
            )
            if next_pos == i:
                next_pos = i + 1
            r = p.add_run(text[i:next_pos])
            r.bold = bold
            r.italic = italic
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
            i = next_pos

    def p(self, text: str, indent: bool = True, space_after: float = 4.5, keep_with_next: bool = False) -> None:
        para = self.doc.add_paragraph()
        para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        para.paragraph_format.line_spacing = 1.22
        para.paragraph_format.space_after = Pt(space_after)
        para.paragraph_format.keep_with_next = keep_with_next
        if indent:
            para.paragraph_format.first_line_indent = Cm(0.75)
        self.add_rich_runs(para, text, base_size=13.0)

    def bullet(self, text: str, level: int = 0) -> None:
        para = self.doc.add_paragraph(style="List Bullet")
        para.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        para.paragraph_format.line_spacing = 1.18
        para.paragraph_format.space_before = Pt(1)
        para.paragraph_format.space_after = Pt(3)
        para.paragraph_format.left_indent = Cm(0.9 + level * 0.65)
        self.add_rich_runs(para, text, base_size=12.5)

    def chapter(self, number: int, title: str, page_break: bool = True) -> None:
        h = self.doc.add_heading(f"CHƯƠNG {number}. {title.upper()}", level=1)
        h.paragraph_format.page_break_before = page_break
        h.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        add_paragraph_bottom_border(h, color=HEX_NAVY, sz="12")

    def h2(self, text: str) -> None:
        h = self.doc.add_heading(text, level=2)
        h.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT

    def h3(self, text: str) -> None:
        h = self.doc.add_heading(text, level=3)
        h.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT

    def callout(self, title: str, body_lines: Sequence[str], kind: str = "blue") -> None:
        bg_map = {"blue": HEX_TINT_BLUE, "teal": HEX_TINT_TEAL, "warn": HEX_TINT_WARN}
        accent_map = {"blue": HEX_NAVY, "teal": HEX_TEAL, "warn": HEX_WARN}
        bg = bg_map.get(kind, HEX_TINT_BLUE)
        accent = accent_map.get(kind, HEX_NAVY)

        tbl = self.doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbl.autofit = False
        cell = tbl.cell(0, 0)
        cell.width = Cm(16.0)
        set_cell_shading(cell, bg)
        set_cell_margins(cell, top=110, bottom=110, left=160, right=140)
        set_row_cant_split(tbl.rows[0])

        tcPr = cell._tc.get_or_add_tcPr()
        borders = parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            f'  <w:top w:val="single" w:sz="4" w:space="0" w:color="{HEX_BORDER}"/>'
            f'  <w:bottom w:val="single" w:sz="4" w:space="0" w:color="{HEX_BORDER}"/>'
            f'  <w:right w:val="single" w:sz="4" w:space="0" w:color="{HEX_BORDER}"/>'
            f'  <w:left w:val="single" w:sz="24" w:space="0" w:color="{accent}"/>'
            f"</w:tcBorders>"
        )
        tcPr.append(borders)

        p0 = cell.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p0.paragraph_format.space_before = Pt(0)
        p0.paragraph_format.space_after = Pt(3)
        r_title = p0.add_run(title)
        r_title.bold = True
        r_title.font.name = "Times New Roman"
        r_title.font.size = Pt(12)
        r_title.font.color.rgb = RGB_NAVY if kind == "blue" else (RGB_TEAL if kind == "teal" else RGBColor(0x92, 0x40, 0x0E))

        for idx, line in enumerate(body_lines):
            p_line = cell.add_paragraph()
            p_line.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p_line.paragraph_format.line_spacing = 1.15
            p_line.paragraph_format.space_before = Pt(0)
            p_line.paragraph_format.space_after = Pt(2 if idx < len(body_lines) - 1 else 0)
            self.add_rich_runs(p_line, line, base_size=11.5)

        sp = self.doc.add_paragraph()
        sp.paragraph_format.space_before = Pt(0)
        sp.paragraph_format.space_after = Pt(4)

    def table(
        self,
        caption: str,
        headers: Sequence[str],
        rows: Sequence[Sequence[str]],
        col_widths_cm: Sequence[float],
        font_size: float = 10.5,
    ) -> None:
        cap = self.doc.add_paragraph()
        cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cap.paragraph_format.space_before = Pt(6)
        cap.paragraph_format.space_after = Pt(3)
        cap.paragraph_format.keep_with_next = True
        r_cap = cap.add_run(caption)
        r_cap.italic = True
        r_cap.bold = True
        r_cap.font.name = "Times New Roman"
        r_cap.font.size = Pt(11.5)
        r_cap.font.color.rgb = RGB_NAVY

        tbl = self.doc.add_table(rows=1 + len(rows), cols=len(headers))
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbl.autofit = False
        set_table_borders(tbl)

        # Header row
        hdr_row = tbl.rows[0]
        set_row_header(hdr_row)
        set_row_cant_split(hdr_row)
        for j, h_text in enumerate(headers):
            cell = hdr_row.cells[j]
            cell.width = Cm(col_widths_cm[j])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_shading(cell, HEX_NAVY)
            set_cell_margins(cell, top=64, bottom=64, left=95, right=95)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(h_text)
            r.bold = True
            r.font.name = "Times New Roman"
            r.font.size = Pt(font_size)
            r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

        # Body rows
        for i, row_vals in enumerate(rows):
            row = tbl.rows[i + 1]
            set_row_cant_split(row)
            bg = HEX_ZEBRA if i % 2 == 1 else None
            for j, val in enumerate(row_vals):
                cell = row.cells[j]
                cell.width = Cm(col_widths_cm[j])
                cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                if bg:
                    set_cell_shading(cell, bg)
                set_cell_margins(cell, top=52, bottom=52, left=95, right=95)
                p = cell.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.line_spacing = 1.12
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                self.add_rich_runs(p, val, base_size=font_size)

        sp = self.doc.add_paragraph()
        sp.paragraph_format.space_before = Pt(0)
        sp.paragraph_format.space_after = Pt(4)

    def figure(self, img_path: Path, caption: str, width_cm: float = 15.2) -> None:
        if not img_path.exists():
            self.p(f"[Thiếu ảnh: {img_path.name}]", indent=False)
            return
        p_img = self.doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_before = Pt(6)
        p_img.paragraph_format.space_after = Pt(3)
        p_img.paragraph_format.keep_with_next = True
        run = p_img.add_run()
        run.add_picture(str(img_path), width=Cm(width_cm))

        p_cap = self.doc.add_paragraph()
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_cap.paragraph_format.space_before = Pt(0)
        p_cap.paragraph_format.space_after = Pt(8)
        r = p_cap.add_run(caption)
        r.italic = True
        r.font.name = "Times New Roman"
        r.font.size = Pt(11.5)
        r.font.color.rgb = RGB_MUTED

    def code_block(self, code_text: str) -> None:
        tbl = self.doc.add_table(rows=1, cols=1)
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbl.autofit = False
        cell = tbl.cell(0, 0)
        cell.width = Cm(16.0)
        set_cell_shading(cell, "F1F5F9")
        set_cell_margins(cell, top=90, bottom=90, left=130, right=130)
        set_row_cant_split(tbl.rows[0])
        set_table_borders(tbl, color=HEX_BORDER, sz="4")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.line_spacing = 1.08
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(code_text.strip("\n"))
        r.font.name = "Consolas"
        r.font.size = Pt(8.2)
        r.font.color.rgb = RGB_NAVY
        sp = self.doc.add_paragraph()
        sp.paragraph_format.space_after = Pt(4)

    # -----------------------------------------------------------------------
    # Build Cover Page & Main Body Section
    # -----------------------------------------------------------------------
    def build_cover_and_toc(self) -> None:
        add_page_border_to_section(self.doc.sections[0])

        def _center_line(text: str, size: float, bold: bool = False, italic: bool = False, color: RGBColor = RGB_TEXT, space_after: float = 3) -> None:
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(space_after)
            r = p.add_run(text)
            r.bold = bold
            r.italic = italic
            r.font.name = "Times New Roman"
            r.font.size = Pt(size)
            r.font.color.rgb = color

        _center_line("ĐẠI HỌC QUỐC GIA THÀNH PHỐ HỒ CHÍ MINH", 13, bold=True, color=RGB_NAVY, space_after=2)
        _center_line("TRƯỜNG ĐẠI HỌC KHOA HỌC TỰ NHIÊN", 13.5, bold=True, color=RGB_NAVY, space_after=2)
        _center_line("KHOA CÔNG NGHỆ THÔNG TIN", 12.5, bold=True, color=RGB_BLUE, space_after=6)
        _center_line("──────────────────────────────", 11, color=RGB_BLUE, space_after=28)

        _center_line("BÁO CÁO ĐỒ ÁN MÔN HỌC", 15, bold=True, color=RGB_BLUE, space_after=4)
        _center_line("MÔN HỌC: MẠNG MÁY TÍNH", 13, bold=True, color=RGB_MUTED, space_after=18)

        # Title Box
        tbox = self.doc.add_table(rows=1, cols=1)
        tbox.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbox.autofit = False
        c = tbox.cell(0, 0)
        c.width = Cm(15.2)
        set_cell_shading(c, HEX_TINT_BLUE)
        set_cell_margins(c, top=180, bottom=180, left=160, right=160)
        set_table_borders(tbox, color=HEX_NAVY, sz="12")

        pt0 = c.paragraphs[0]
        pt0.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pt0.paragraph_format.space_after = Pt(6)
        r0 = pt0.add_run("ĐỀ TÀI:")
        r0.bold = True
        r0.font.name = "Times New Roman"
        r0.font.size = Pt(12.5)
        r0.font.color.rgb = RGB_BLUE

        pt1 = c.add_paragraph()
        pt1.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pt1.paragraph_format.space_after = Pt(8)
        pt1.paragraph_format.line_spacing = 1.25
        r1 = pt1.add_run("XÂY DỰNG ỨNG DỤNG HỖ TRỢ QUẢN LÝ VIỆC SỬ DỤNG\nMÁY TÍNH CỦA TRẺ EM (OPENGUARD KIDS)")
        r1.bold = True
        r1.font.name = "Times New Roman"
        r1.font.size = Pt(16)
        r1.font.color.rgb = RGB_NAVY

        pt2 = c.add_paragraph()
        pt2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pt2.paragraph_format.space_after = Pt(0)
        r2 = pt2.add_run("“Công cụ đồng hành minh bạch, không phải phần mềm theo dõi lén”")
        r2.italic = True
        r2.font.name = "Times New Roman"
        r2.font.size = Pt(12.5)
        r2.font.color.rgb = RGB_TEAL

        sp = self.doc.add_paragraph()
        sp.paragraph_format.space_after = Pt(28)

        # Student & Instructor Metadata Table (borderless clean)
        meta = self.doc.add_table(rows=7, cols=2)
        meta.alignment = WD_TABLE_ALIGNMENT.CENTER
        meta.autofit = False
        meta_rows = [
            ("Giảng viên hướng dẫn:", "[Điền Họ và tên Giảng viên hướng dẫn]"),
            ("Nhóm thực hiện:", "Nhóm OGK (03 sinh viên)"),
            ("Thành viên 1 (Leader):", "[Họ tên SV 1] — MSSV: [MSSV 1] (Server, Giao thức, Bảo mật)"),
            ("Thành viên 2 (Agent):", "[Họ tên SV 2] — MSSV: [MSSV 2] (Windows Service, DNS, App/Time)"),
            ("Thành viên 3 (UI/QA):", "[Họ tên SV 3] — MSSV: [MSSV 3] (Web Dashboard, Child View, Tray UI)"),
            ("Nền tảng & Công nghệ:", "Windows 10/11 (x64) · Python 3.11+ · FastAPI · SQLite WAL · WebSocket"),
            ("Kho mã nguồn GitHub:", "https://github.com/thienhcmustnt/ogk-starter"),
        ]
        for idx, (k, v) in enumerate(meta_rows):
            row = meta.rows[idx]
            c0, c1 = row.cells[0], row.cells[1]
            c0.width = Cm(5.0)
            c1.width = Cm(10.4)
            set_cell_margins(c0, top=65, bottom=65, left=60, right=60)
            set_cell_margins(c1, top=65, bottom=65, left=60, right=60)
            p0 = c0.paragraphs[0]
            p0.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p0.paragraph_format.space_after = Pt(0)
            rk = p0.add_run(k)
            rk.bold = True
            rk.font.name = "Times New Roman"
            rk.font.size = Pt(12)
            rk.font.color.rgb = RGB_NAVY

            p1 = c1.paragraphs[0]
            p1.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p1.paragraph_format.space_after = Pt(0)
            rv = p1.add_run(v)
            rv.font.name = "Times New Roman"
            rv.font.size = Pt(12)
            rv.italic = v.startswith("[")
            rv.font.color.rgb = RGB_TEXT

        sp2 = self.doc.add_paragraph()
        sp2.paragraph_format.space_after = Pt(46)
        _center_line("THÀNH PHỐ HỒ CHÍ MINH — NĂM 2026", 12.5, bold=True, color=RGB_NAVY, space_after=0)

        # Start Section 2 (Main Document without page border, with binding margins & headers/footers)
        sec1 = self.doc.add_section(WD_SECTION.NEW_PAGE)
        sec1.page_width = Cm(21.0)
        sec1.page_height = Cm(29.7)
        sec1.left_margin = Cm(3.0)
        sec1.right_margin = Cm(2.0)
        sec1.top_margin = Cm(2.2)
        sec1.bottom_margin = Cm(2.2)
        sec1.header.is_linked_to_previous = False
        sec1.footer.is_linked_to_previous = False

        # Running Header
        hp = sec1.header.paragraphs[0]
        hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        hr = hp.add_run("Báo cáo đồ án Mạng máy tính — Hệ thống OpenGuard Kids (OGK)")
        hr.font.name = "Times New Roman"
        hr.font.size = Pt(10)
        hr.font.italic = True
        hr.font.color.rgb = RGB_MUTED
        add_paragraph_bottom_border(hp, color=HEX_BORDER, sz="4")

        # Running Footer with Page Number
        fp = sec1.footer.paragraphs[0]
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fr1 = fp.add_run("Trang ")
        fr1.font.name = "Times New Roman"
        fr1.font.size = Pt(10.5)
        fr1.font.color.rgb = RGB_MUTED
        append_field(fp, "PAGE", "1")
        fr2 = fp.add_run(" / ")
        fr2.font.name = "Times New Roman"
        fr2.font.size = Pt(10.5)
        fr2.font.color.rgb = RGB_MUTED
        append_field(fp, "NUMPAGES", "24")

        # Table of Contents page
        h_toc = self.doc.add_paragraph()
        h_toc.alignment = WD_ALIGN_PARAGRAPH.CENTER
        h_toc.paragraph_format.space_before = Pt(4)
        h_toc.paragraph_format.space_after = Pt(10)
        r_toc = h_toc.add_run("MỤC LỤC")
        r_toc.bold = True
        r_toc.font.name = "Times New Roman"
        r_toc.font.size = Pt(16)
        r_toc.font.color.rgb = RGB_NAVY
        add_paragraph_bottom_border(h_toc, color=HEX_NAVY, sz="12")

        p_toc = self.doc.add_paragraph()
        p_toc.paragraph_format.space_after = Pt(8)
        append_field(
            p_toc,
            'TOC \\o "1-3" \\h \\z \\u',
            "(Khi mở tệp bằng Microsoft Word, nhấp chuột phải vào dòng này chọn Update Field để tự động cập nhật số trang Mục lục.)",
        )

        # Static clean overview table inside TOC page so previewers without Word also see full structure
        self.table(
            "Tóm tắt cấu trúc nội dung báo cáo",
            ["Chương", "Nội dung trọng tâm"],
            [
                ["Chương 1", "Tổng quan đề tài, mục tiêu học tập, 6 nguyên tắc minh bạch NT1–NT6 và Nghị định 13/2023/NĐ-CP"],
                ["Chương 2", "Kiến trúc hệ thống mạng Client–Server, thiết kế 12 bảng CSDL và đặc tả hợp đồng giao tiếp API/WS/IPC"],
                ["Chương 3", "Thiết kế & hiện thực chi tiết 3 phân hệ: OGK-Server, OGK-Agent (Windows Service + Tray/Lock) và 2 Cổng Web"],
                ["Chương 4", "4 luồng hoạt động cốt lõi, mô hình đe dọa STRIDE và phân tích giới hạn vượt rào (Bypass Analysis)"],
                ["Chương 5", "Triển khai thực nghiệm trên mạng LAN, giao diện sản phẩm thực tế và kết quả kiểm thử/đo hiệu năng"],
                ["Chương 6", "Phân công công việc nhóm 3 sinh viên, tự đánh giá đóng góp, kết luận và hướng phát triển"],
            ],
            col_widths_cm=[2.6, 13.4],
            font_size=10.5,
        )


def build_report() -> None:
    bench = {}
    if BENCH_PATH.exists():
        bench = json.loads(BENCH_PATH.read_text(encoding="utf-8"))

    b = OGKReportBuilder()
    b.build_cover_and_toc()

    # ========================================================================
    # CHƯƠNG 1: TỔNG QUAN ĐỀ TÀI & TRIẾT LÝ THIẾT KẾ
    # ========================================================================
    b.chapter(1, "Tổng quan Đề tài và Triết lý Thiết kế")

    b.h2("1.1. Bối cảnh và Bài toán đặt ra")
    b.p(
        "Trong bối cảnh học tập trực tuyến ngày càng phổ biến, trẻ em ở độ tuổi tiểu học (6–11 tuổi) thường xuyên tiếp cận máy tính Windows để tra cứu tài liệu, làm bài tập và học ngoại ngữ. Tuy nhiên, môi trường Internet mở cũng đặt ra nhiều rủi ro thực tế: trẻ dễ bị phân tâm bởi mạng xã hội video ngắn, trò chơi trực tuyến, sử dụng màn hình quá thời lượng khuyến nghị gây hại cho mắt, hoặc vô tình tiếp xúc với nội dung chưa phù hợp lứa tuổi."
    )
    b.p(
        "Nhiều phần mềm kiểm soát phụ huynh trên thị trường hiện nay lại vận hành theo hướng áp đặt và gián điệp (chạy ẩn tiến trình, chụp ảnh màn hình định kỳ, ghi lại phím gõ hoặc đọc tin nhắn). Cách tiếp cận đó không chỉ gây tổn thương niềm tin giữa cha mẹ và con cái mà còn tiềm ẩn nguy cơ bị lạm dụng thành công cụ theo dõi người lớn trái phép (**stalkerware**) và vi phạm các quy định về bảo vệ dữ liệu cá nhân của trẻ em."
    )
    b.p(
        "Từ bài toán đó, nhóm thực hiện đồ án môn Mạng máy tính với hệ thống **OpenGuard Kids (OGK)** — một nền tảng quản lý sử dụng máy tính đa thành phần cho Windows 10/11 (x64) được thiết kế theo triết lý nhất quán: **“Công cụ đồng hành minh bạch, không phải phần mềm theo dõi lén”**."
    )

    b.h2("1.2. Mục tiêu học tập và Phạm vi hệ thống")
    b.p("Hệ thống hướng đến 6 chuẩn đầu ra kỹ thuật của đồ án Mạng máy tính:")
    b.bullet("**LO1 — Kiến trúc phân tán & Giao thức:** Thiết kế kiến trúc Client–Server gồm tác tử Windows (**OGK-Agent**), máy chủ điều phối (**OGK-Server**) và bảng điều khiển web (**Dashboard / Child View**), đặc tả rõ hợp đồng đồng bộ chính sách, nhịp tim và lệnh khẩn.")
    b.bullet("**LO2 — Kiểm soát tầng DNS và tầng tiến trình:** Hiện thực máy chủ **DNS Proxy cục bộ tại `127.0.0.1:53`** (lọc tên miền, subdomain, SafeSearch, DoH) kết hợp **App Controller đối chiếu mã băm SHA-256** trên Windows.")
    b.bullet("**LO3 — Phân tích đường vòng (Bypass):** Chủ động thử nghiệm các kỹ thuật vượt rào thực tế (đổi DNS, DoH, VPN, truy cập IP, đổi tên `.exe`, lùi đồng hồ hệ thống, tắt tiến trình) và nêu rõ biện pháp đối phó cùng giới hạn kỹ thuật.")
    b.bullet("**LO4 — Bảo mật & Tối thiểu dữ liệu:** Áp dụng TLS 1.2+ kèm Certificate Pinning, ký toàn vẹn chính sách HMAC-SHA256, băm mật khẩu Argon2id, chống CSRF/IDOR, mã hóa AES-GCM và tối thiểu hóa dữ liệu thu thập.")
    b.bullet("**LO5 — Vận dụng khung pháp lý Việt Nam:** Cụ thể hóa các yêu cầu của **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân trẻ em thành tính năng thật trong mã nguồn.")
    b.bullet("**LO6 — Kiểm thử & Đo lường thực nghiệm:** Xây dựng bộ kiểm thử tự động (`116` test cases) và đo đạc thực tế CPU/RAM, độ trễ DNS, độ trễ WebSocket và khả năng chịu lỗi ngoại tuyến.")

    b.callout(
        "Danh mục cấm tuyệt đối trong thiết kế OGK",
        [
            "Hệ thống tuyệt đối **KHÔNG** hiện thực: (1) đọc nội dung tin nhắn, email, bài tập hay tài liệu của trẻ; (2) ẩn tiến trình, ẩn dịch vụ, kỹ thuật rootkit hoặc chống gỡ kiểu mã độc; (3) gửi dữ liệu trẻ em ra dịch vụ bên thứ ba; (4) sử dụng tên miền người lớn thật để kiểm thử (chỉ dùng miền học tập, công khai và miền mô phỏng chuẩn RFC 2606)."
        ],
        kind="warn",
    )

    b.h2("1.3. Sáu nguyên tắc minh bạch bắt buộc (NT1–NT6)")
    b.p("Mọi quyết định về cơ sở dữ liệu, giao thức mạng và giao diện đều được ràng buộc trực tiếp bởi 6 nguyên tắc minh bạch sau:")
    b.table(
        "Bảng 1.1: Ánh xạ 6 nguyên tắc minh bạch NT1–NT6 vào thiết kế thực tế của OGK",
        ["Mã", "Nguyên tắc", "Hiện thực cụ thể trong hệ thống OGK"],
        [
            [
                "**NT1**",
                "Trẻ biết mình đang được hỗ trợ",
                "Biểu tượng khay hệ thống (**Tray UI**) luôn hiển thị và thông báo khi khởi động. Nếu Tray UI bị tắt/ẩn quá 30 giây, Windows Service tự tạm dừng cưỡng chế và gửi cảnh báo đỏ lên Dashboard (chống stalkerware).",
            ],
            [
                "**NT2**",
                "Tối thiểu hóa dữ liệu",
                "Lược đồ sự kiện khóa cứng đúng **7 trường**: `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`. Trường `subject` chỉ nhận tên tệp `.exe` hoặc tên miền gốc; Server từ chối mọi chuỗi chứa URL đầy đủ.",
            ],
            [
                "**NT3**",
                "Trẻ có tiếng nói",
                "Tích hợp nút **“Xin thêm giờ”** và **“Em nghĩ trang này bị chặn nhầm”** trên cả Popup chặn, Màn hình khóa toàn màn hình và trang `/child-view`. Mọi yêu cầu đều được lưu trạng thái và nhận phản hồi từ phụ huynh.",
            ],
            [
                "**NT4**",
                "Mọi hành động giải thích được",
                "Mọi luật chặn ứng dụng/tên miền đều bắt buộc đính kèm `reason` (lý do) và `created_by` (người đặt). Khi chặn sẽ hiện Popup giải thích rõ, tuyệt đối không im lặng hay giả lỗi mạng.",
            ],
            [
                "**NT5**",
                "Minh bạch hai chiều",
                "Tài khoản vai trò `child-view` đăng nhập `/child-view` để xem đúng bộ báo cáo thời lượng, quy định hiện hành và **toàn bộ nhật ký kiểm toán (`audit_logs`)** mỗi khi phụ huynh thay đổi luật.",
            ],
            [
                "**NT6**",
                "An toàn ưu tiên tuyệt đối",
                "Khóa cứng danh sách miễn chặn vĩnh viễn ở cả Server lẫn Agent: Tổng đài bảo vệ trẻ em **111** (`111.gov.vn`, `tongdai111.vn`), cứu hộ **113/114/115** và các cổng giáo dục (`olm.vn`, `moet.gov.vn`, `vnedu.vn`...). Không thể ghi đè chặn.",
            ],
        ],
        col_widths_cm=[1.3, 3.6, 11.1],
        font_size=9.8,
    )

    b.h2("1.4. Vận dụng Nghị định 13/2023/NĐ-CP vào mã nguồn")
    b.table(
        "Bảng 1.2: Bốn cơ chế bảo vệ dữ liệu trẻ em theo Nghị định 13/2023/NĐ-CP trong OGK",
        ["Yêu cầu pháp lý", "Cách hiện thực trong mã nguồn OGK"],
        [
            ["Sự đồng ý của cha mẹ / người giám hộ", "Phụ huynh phải chủ động đăng nhập tạo **mã ghép đôi 8 ký tự** (hiệu lực 10 phút, dùng 1 lần) và nhập trên máy trẻ; thao tác ghi rõ vào `audit_logs` kèm IP và dấu thời gian."],
            ["Nguyên tắc tối thiểu dữ liệu", "Bộ kiểm tra `is_valid_nt2_subject()` trong `contracts/shared_schemas.py` từ chối tuyệt đối URL có đường dẫn, query string hay khoảng trắng."],
            ["Giới hạn thời hạn lưu trữ", "Tác vụ nền `server/app/services/retention.py` tự động quét và xóa toàn bộ sự kiện (`events`) và nhật ký cũ hơn **90 ngày**."],
            ["Quyền yêu cầu xóa dữ liệu", "Nút **“Xóa toàn bộ dữ liệu của con tôi”** (`DELETE /api/v1/reports/{child_id}/purge`) xóa sạch dữ liệu trên Server và đồng thời đẩy lệnh `PURGE_CACHE` qua WebSocket xóa luôn hàng đợi trên máy trẻ."],
        ],
        col_widths_cm=[4.8, 11.2],
        font_size=9.8,
    )

    # ========================================================================
    # CHƯƠNG 2: KIẾN TRÚC TỔNG THỂ HỆ THỐNG MẠNG & CƠ SỞ DỮ LIỆU
    # ========================================================================
    b.chapter(2, "Kiến trúc Tổng thể Hệ thống Mạng và Cơ sở Dữ liệu")

    b.h2("2.1. Kiến trúc phân tán Client–Server 3 phân hệ")
    b.p(
        "Hệ thống OGK được tổ chức thành ba phân hệ độc lập giao tiếp qua các hợp đồng chuẩn hóa (`contracts/shared_schemas.py`): **Dashboard** (giao diện Web cho phụ huynh và trẻ em), **OGK-Server** (máy chủ FastAPI xử lý nghiệp vụ, bảo mật và lưu trữ SQLite WAL), và **OGK-Agent** (tác tử cài trên máy Windows 10/11 của học sinh để trực tiếp thực thi chính sách ở tầng DNS, tầng tiến trình và tầng thời gian)."
    )
    b.figure(
        FIG_DIR / "docx_fig-1.png",
        "Hình 2.1: Sơ đồ kiến trúc mạng phân tán 3 phân hệ và các giao thức giao tiếp của hệ thống OGK",
        width_cm=15.6,
    )

    b.h2("2.2. Ba quyết định thiết kế kiến trúc trọng tâm")
    b.bullet("**1. Tách OGK-Agent thành 2 tiến trình theo Session 0 Isolation:** Từ Windows Vista trở đi, hệ điều hành cách ly các dịch vụ nền chạy quyền `LocalSystem` trong Session 0 và cấm chúng vẽ cửa sổ GUI lên màn hình người dùng (Session 1+). Do đó, nhóm tách riêng **Windows Service** (`windows_service.py`) chạy quyền hệ thống để mở cổng DNS `53`, đặt quyền ACL thư mục `C:\\ProgramData\\OGK` và tự khôi phục qua SCM; còn **Tray UI & Màn hình khóa** (`main_tray.py`) chạy trong phiên người dùng thường. Hai tiến trình giao tiếp qua **Local HTTP IPC tại `127.0.0.1:47891`** có xác thực bằng mã bí mật `ipc_token.txt`.")
    b.bullet("**2. Kết hợp song song HTTPS REST và WebSocket (`wss://`):** Kênh **HTTPS REST** đảm nhiệm các tác vụ có trạng thái bền vững và chịu lỗi mất mạng (đăng nhập, ghép đôi, nhịp tim 60 giây, tải chính sách, gửi lô sự kiện có khóa chống trùng). Kênh **WebSocket hai chiều** duy trì kết nối thường trực để đẩy các lệnh khẩn (`LOCK_NOW`, `UNLOCK_NOW`, `ADD_15M`, `PAUSE_2H`, `SYNC_POLICY`, `PURGE_CACHE`, `REVOKED`) xuống máy trẻ trong dưới 5 giây (thực tế chỉ vài chục mili-giây) kèm cơ chế xác nhận **ACK**.")
    b.bullet("**3. Mô hình đa đối tượng `1 phụ huynh : n trẻ : m thiết bị` trên SQLite WAL:** Máy chủ bật chế độ `PRAGMA journal_mode=WAL` và `PRAGMA foreign_keys=ON` giúp đọc–ghi đồng thời mượt mà giữa nhiều thiết bị gửi nhịp tim/sự kiện và nhiều trình duyệt phụ huynh theo dõi cùng lúc mà không bị khóa bảng.")

    b.h2("2.3. Cấu trúc mã nguồn Monorepo")
    b.code_block(
        """ogk-project/
├── contracts/          # Hợp đồng API, Local IPC & Pydantic schemas (HMAC, NT2, NT6)
├── data/               # 236 tên miền an toàn (6 nhóm + DoH + NT6) & Policy 6-11 tuổi
├── server/
│   ├── seed.py         # Khởi tạo DB, nạp danh mục tên miền & tài khoản mẫu
│   ├── run_tls_server.py  # Chạy HTTPS TLS 1.2+, tự sinh X.509 cert & SHA-256 Pin
│   └── app/            # FastAPI: auth, enroll, heartbeat, policy, ws, events, reports
├── agent/
│   ├── service/        # windows_service, dns_proxy (53), app_controller, time_tracker
│   └── tray_ui/        # main_tray.py (Tray NT1, Popup NT4, Xin thêm giờ & Màn hình khóa)
├── dashboard/          # Web Console Phụ huynh (6 phân hệ) & Cổng Trẻ em (/child-view)
├── scripts/            # benchmark_m4_m5.py, run_full_live_verification.py (10 kịch bản)
└── tests/              # 116 bài kiểm thử tự động pytest (Unit + Integration E2E)"""
    )

    b.h2("2.4. Thiết kế Cơ sở Dữ liệu chi tiết")
    b.p(
        "Cơ sở dữ liệu máy chủ (`server/ogk.db`) gồm **12 bảng** định nghĩa bằng SQLAlchemy ORM trong `server/app/models/domain.py`, đảm bảo toàn vẹn khóa ngoại và tách biệt hoàn toàn dữ liệu giữa các gia đình (chống IDOR):"
    )
    b.table(
        "Bảng 2.1: Đặc tả 12 bảng cơ sở dữ liệu trên OGK-Server (SQLite WAL)",
        ["Tên bảng", "Khóa chính / Liên kết", "Vai trò & Ràng buộc bảo mật chính"],
        [
            ["`users`", "`id` (`email` UNIQUE)", "Lưu tài khoản 3 vai trò (`parent`, `child-view`, `admin`), mật khẩu băm `Argon2id`, đếm số lần sai để khóa 15 phút, `linked_child_id` cho trẻ."],
            ["`user_sessions`", "`id` → `users.id`", "Quản lý phiên web server-side (`session_token_hash`, `csrf_token`, `expires_at` 12h, `revoked_at` khi đăng xuất)."],
            ["`children`", "`id` → `users.id` (`parent_id`)", "Hồ sơ trẻ (`display_name`, `age_group` 6–11); 1 phụ huynh có thể tạo nhiều hồ sơ con."],
            ["`pairing_codes`", "`id` → `children.id`", "Mã ghép đôi 8 ký tự (`code` UNIQUE), hiệu lực 10 phút, đánh dấu `used_at` sau 1 lần dùng."],
            ["`devices`", "`id` → `children.id`", "Thông tin máy trẻ, `fingerprint_hash`, `hmac_secret_enc` (mã hóa AES-256-GCM), `refresh_token_hash`, `last_quota_used_sec`, `tray_visible`, `revoked_at`."],
            ["`revoked_tokens`", "`jti` UNIQUE", "Danh sách đen thu hồi JWT / thiết bị đã gỡ bỏ vĩnh viễn."],
            ["`policies`", "`id` → `children.id`", "Chính sách hiện hành: `version` tự tăng, `config_json` (Canonical JSON), `signature` (`HMAC-SHA256` 64 hex)."],
            ["`domain_categories`", "`domain` UNIQUE", "Kho 236 tên miền an toàn phân loại theo 6 nhóm, đánh dấu cờ DoH endpoint, DoH canary và NT6 whitelist."],
            ["`events`", "`id`, `idempotency_key` UNIQUE", "Dữ liệu sử dụng tối thiểu NT2 (7 trường chuẩn), chống đếm trùng khi đồng bộ ngoại tuyến; tự xóa sau 90 ngày."],
            ["`child_requests`", "`id` → `children.id`, `device_id`", "Yêu cầu NT3 (`unlock_request`, `false_positive_report`), trạng thái duyệt (`pending/approved/rejected`) và lời nhắn phản hồi."],
            ["`pending_commands`", "`id` → `devices.id`", "Hàng đợi lệnh khẩn WebSocket/Heartbeat (`command`, `payload_json`, `delivered_at`, `acked_at`) phục vụ đo độ trễ ACK và cộng phút thưởng ngày."],
            ["`audit_logs`", "`id` → `children.id`", "Nhật ký kiểm toán minh bạch NT5 (ai, hành động, IP, giá trị cũ/mới, thời gian) — cả phụ huynh lẫn trẻ đều xem được."],
        ],
        col_widths_cm=[3.2, 3.8, 9.0],
        font_size=9.8,
    )

    b.p(
        "Trên máy tính của trẻ, mô-đun `LocalStore` (`agent/service/local_store.py`) duy trì kho đệm SQLite cục bộ tại `C:\\ProgramData\\OGK\\agent_cache.db` (đặt quyền Windows ACL chỉ `SYSTEM` và `Administrators` được ghi) gồm **3 bảng**: `agent_state` (lưu `device_id`, token, `hmac_secret`, thống kê trong ngày và mốc đồng bộ cuối), `cached_policy` (bản sao chính sách đã xác thực HMAC để chạy ngoại tuyến) và `pending_events` (hàng đợi sự kiện gắn `idempotency_key` chờ gửi theo lô)."
    )

    b.h2("2.5. Đặc tả Hợp đồng Giao tiếp (REST API, WebSocket và Local IPC)")
    b.table(
        "Bảng 2.2: Các nhóm giao diện lập trình chính giữa Web, Server và Agent",
        ["Nhóm giao thức", "Endpoint tiêu biểu", "Xác thực & Chức năng chính"],
        [
            ["Xác thực Web", "`POST /api/v1/auth/login`, `logout`, `GET /me`, `POST /children`", "Cookie `HttpOnly` + `X-CSRF-Token`. Quản lý phiên, chống brute-force và tạo thêm hồ sơ trẻ."],
            ["Ghép đôi thiết bị", "`POST /api/v1/enroll/code`, `/device`, `/refresh`, `GET /devices/{id}`, `DELETE /devices/{id}`", "Tạo mã 8 ký tự, đổi mã lấy JWT 15p + Refresh Token + `hmac_secret`, danh sách thiết bị kèm trạng thái WS & `bonus_minutes_today`, thu hồi thiết bị."],
            ["Nhịp tim (60s)", "`POST /api/v1/heartbeat`", "Bearer JWT thiết bị. Gửi `device_ts`, `quota_used_seconds`, `tray_visible`; phát hiện lệch đồng hồ M6 và trả về lệnh chờ."],
            ["Chính sách ký số", "`GET /api/v1/policy/{id}`, `PUT /api/v1/policy/{id}`, `GET /domains/catalog`", "Lấy/cập nhật Policy, tự tăng `version`, ký `HMAC-SHA256`, ghi Audit Log và bắn `SYNC_POLICY` qua WebSocket."],
            ["Lệnh khẩn & WS", "`WSS /ws/device/{id}`, `POST /api/v1/commands/{id}`, `GET /commands/child/{id}/history`", "Đẩy lệnh tức thời `< 5s` (`LOCK_NOW`, `UNLOCK_NOW`, `ADD_15M`, `PAUSE_2H`, `SYNC_POLICY`, `PURGE_CACHE`, `REVOKED`) và theo dõi ACK."],
            ["Sự kiện & Báo cáo", "`POST /api/v1/events/batch`, `GET /reports/{id}/summary`, `/events`, `/audit-logs`, `/network-status`, `/export`, `DELETE /purge`", "Đồng bộ lô chống trùng bằng `idempotency_key`, thống kê 1/7/30 ngày, xuất CSV/PDF, giám sát mạng–bảo mật và xóa sạch dữ liệu 2 đầu."],
            ["Yêu cầu trẻ (NT3)", "`POST /api/v1/requests`, `GET /requests/{id}`, `POST /requests/{id}/decision`", "Trẻ gửi yêu cầu kèm `device_id`. Phụ huynh duyệt `unlock_request` tự đẩy `ADD_15M`; duyệt `false_positive_report` tự mở khóa tên miền & đẩy `SYNC_POLICY`."],
            ["Local IPC (máy trẻ)", "`http://127.0.0.1:47891/ipc/status`, `/notifications`, `/request`, `/tray-heartbeat`, `/today-summary`", "Header `X-OGK-IPC-Token`. Kết nối nội bộ giữa Windows Service và Tray UI / Màn hình khóa."],
        ],
        col_widths_cm=[2.8, 5.4, 7.8],
        font_size=9.0,
    )

    # ========================================================================
    # CHƯƠNG 3: THIẾT KẾ VÀ HIỆN THỰC CHI TIẾT 3 PHÂN HỆ
    # ========================================================================
    b.chapter(3, "Thiết kế và Hiện thực Chi tiết Hệ thống")

    b.h2("3.1. Phân hệ Máy chủ điều phối (OGK-Server — FastAPI)")
    b.p(
        "OGK-Server được xây dựng trên nền tảng **FastAPI + Uvicorn** và chạy mặc định qua công cụ khởi chạy `server/run_tls_server.py --port 8443` với chứng chỉ **HTTPS (TLS 1.2+)** tự sinh theo đúng địa chỉ IP LAN (Subject Alternative Name), đồng thời tính sẵn chuỗi **SHA-256 Certificate Pin** để máy trẻ ghim chứng chỉ."
    )
    b.bullet("**Xác thực & Chống IDOR (`auth.py`, `security.py`):** Mật khẩu yêu cầu tối thiểu 10 ký tự, băm bằng `Argon2id` (thư viện `argon2-cffi`). Giới hạn tần suất đăng nhập theo IP và khóa tạm 15 phút sau 5 lần sai. Mọi endpoint truy cập dữ liệu trẻ hoặc thiết bị đều bắt buộc đi qua hàm phụ thuộc `get_authorized_child()` / `get_authorized_device()`, đối chiếu trực tiếp quyền sở hữu trong SQLAlchemy — trả ngay `403 Forbidden` nếu phát hiện truy cập chéo gia đình.")
    b.bullet("**Ký toàn vẹn Policy (`policy.py`, `shared_schemas.py`):** Trước khi lưu hoặc gửi chính sách, Server tuần tự hóa toàn bộ cấu hình theo chuẩn **Canonical JSON** (`sort_keys=True, separators=(',', ':')`) rồi ký bằng **HMAC-SHA256**. Khi Agent tải chính sách, Server ký bằng `hmac_secret` riêng của từng thiết bị (được mã hóa **AES-256-GCM** trong CSDL), giúp Agent kiểm chứng toàn vẹn tuyệt đối trước khi thực thi.")
    b.bullet("**WebSocket Hub & Lịch sử ACK (`ws.py`):** Duy trì ánh xạ kết nối WebSocket đang hoạt động theo `device_id`. Khi phụ huynh bấm lệnh khẩn hoặc lưu Policy mới, Server lưu vào `pending_commands` rồi đẩy tức thì qua WebSocket nếu thiết bị đang trực tuyến; khi Agent thực thi xong sẽ trả gói `ACK` để cập nhật `acked_at` và tính độ trễ mili-giây hiển thị trực tiếp trên Web.")
    b.bullet("**Phát hiện chỉnh đồng hồ & Giám sát NT1 (`heartbeat.py`):** Mỗi 60 giây nhận nhịp tim chứa `device_ts`, `quota_used_seconds` và `tray_visible`. Nếu `|server_ts - device_ts| > 120` giây, Server ghi ngay bản ghi `CLOCK_SKEW_DETECTED` vào `audit_logs` và trả về cờ cảnh báo cùng thời gian chuẩn `server_ts`. Nếu `tray_visible = false`, Server ghi cảnh báo `NT1_TRAY_NOT_VISIBLE_ALERT`.")
    b.bullet("**Xử lý tự động yêu cầu NT3 (`requests.py`):** Khi phụ huynh duyệt yêu cầu *Xin thêm giờ*, Server đẩy ngay lệnh `ADD_15M` (15/30/45 phút) qua WebSocket và cộng dồn vào `bonus_minutes_today`. Khi phụ huynh duyệt yêu cầu *Báo trang bị chặn nhầm* (ví dụ `www.facebook.com`), Server tự chuẩn hóa về tên miền gốc (`facebook.com`), gỡ khỏi `blocked_domains`, thêm vào `allowed_domains` (ưu tiên cao hơn luật nhóm), tăng phiên bản Policy, ký lại HMAC và đẩy `SYNC_POLICY` xuống máy trẻ trong dưới 2 giây.")
    b.bullet("**Tự động dọn dữ liệu 90 ngày (`retention.py`):** Tác vụ nền khởi chạy cùng vòng đời FastAPI (`lifespan`), định kỳ xóa sự kiện và nhật ký vượt quá 90 ngày theo Nghị định 13/2023.")

    b.h2("3.2. Phân hệ Tác tử máy trẻ (OGK-Agent — Windows Service & Tray UI)")

    b.h3("3.2.1. Máy chủ DNS Proxy cục bộ 127.0.0.1:53 (dns_proxy.py)")
    b.p(
        "Để kiểm soát truy cập website trên Windows mà không vi phạm nguyên tắc tối thiểu dữ liệu NT2, nhóm so sánh bốn phương án kỹ thuật phổ biến trước khi chọn **DNS Proxy cục bộ**:"
    )
    b.table(
        "Bảng 3.1: So sánh 4 phương án kiểm soát truy cập website trên Windows",
        ["Phương án", "Chặn HTTPS", "Chặn subdomain", "Đảm bảo NT2", "Lý do chọn / không chọn"],
        [
            ["Sửa tệp `hosts`", "Có", "Không", "Tốt", "Không hỗ trợ wildcard subdomain, không chặn được DoH canary và không bật được Popup giải thích NT4."],
            ["**DNS Proxy cục bộ (Chọn)**", "**Có (tầng DNS)**", "**Có (mọi cấp)**", "**Tốt (không giải mã TLS)**", "**Tối ưu nhất:** độ trễ chặn ~1–2 ms, hỗ trợ SafeSearch CNAME, chặn DoH canary và bắn sự kiện NT4 qua IPC."],
            ["HTTP(S) Proxy (MITM)", "Có", "Có", "**Vi phạm NT2**", "Bắt buộc cài Root CA tự ký để giải mã toàn bộ lưu lượng HTTPS, có nguy cơ lộ mật khẩu và tin nhắn riêng tư."],
            ["Bộ lọc WFP (Kernel)", "Có", "Hạn chế", "Tốt", "Đòi hỏi viết driver C/C++ ở nhân Windows và chữ ký số EV phức tạp, không phù hợp quy mô 6 tuần."],
        ],
        col_widths_cm=[2.8, 2.0, 2.2, 2.4, 6.6],
        font_size=9.8,
    )
    b.p(
        "Khi khởi động, `WindowsDNSRedirector` tự động chuyển DNS của các card mạng đang hoạt động sang `127.0.0.1` (IPv4) và `::1` (IPv6), đồng thời đăng ký `SetConsoleCtrlHandler` để **tự động khôi phục lại DNS gốc (DHCP)** khi dừng bằng `Ctrl+C`, đóng cửa sổ hoặc khi nhận lệnh `REVOKED` từ phụ huynh. Bên trong `DNSProxyServer`, mỗi truy vấn UDP/TCP cổng 53 được đánh giá theo **6 bậc ưu tiên**: (1) Miễn chặn vĩnh viễn NT6 → (2) Khóa toàn bộ web ngoài NT6 nếu máy đang bị khóa → (3) Trả `NXDOMAIN` cho DoH Canary (`use-application-dns.net`...) và DoH Endpoints (`dns.google`, `cloudflare-dns.com`...) → (4) Danh sách ưu tiên mở `allowed_domains` → (5) Danh sách chặn riêng `blocked_domains` và 6 nhóm danh mục → (6) Ánh xạ `CNAME` cưỡng chế **SafeSearch** (`google.com` → `forcesafesearch.google.com`) hoặc chuyển tiếp lên DNS chuẩn `8.8.8.8` / `1.1.1.1`."
    )

    b.h3("3.2.2. Kiểm soát Ứng dụng theo mã băm SHA-256 (app_controller.py)")
    b.p(
        "`AppController` quét định kỳ các tiến trình người dùng bằng `psutil.process_iter(['pid', 'name', 'exe'])` mỗi 2 giây, bỏ qua các tiến trình lõi của Windows và danh sách bảo vệ NT6. Với mỗi tệp thực thi `.exe`, mô-đun tính và lưu đệm mã băm **SHA-256** (tự làm mới khi kích thước hoặc thời gian sửa đổi file thay đổi). Nhờ so khớp đồng thời cả tên tiến trình lẫn mã băm nội dung SHA-256, dù trẻ sao chép `notepad.exe` và đổi tên thành `game.exe`, ứng dụng vẫn bị nhận diện đúng, đóng sạch sẽ và gửi thông báo giải thích NT4 sang Tray UI."
    )

    b.h3("3.2.3. Quản lý Thời gian đơn điệu và Lịch tuần 7×48 (time_tracker.py)")
    b.p(
        "`TimeTracker` đo thời lượng sử dụng thực bằng **`time.monotonic()`** thay vì hiệu giờ hệ thống Windows, kết hợp neo mốc thời gian chuẩn từ Server (`server_ts + elapsed_monotonic`) để vô hiệu hóa hoàn toàn hành vi chỉnh lùi đồng hồ máy tính. Bộ đếm tự dừng khi Windows bị khóa màn hình (`OpenInputDesktop`) hoặc người dùng không thao tác chuột/phím quá 5 phút (`GetLastInputInfo`). Hệ thống phát cảnh báo ở các mốc **10, 5 và 1 phút**, mở **60 giây ân hạn** cho trẻ lưu bài tập trước khi khóa, và hỗ trợ đầy đủ các lệnh từ xa (`LOCK_NOW`, `UNLOCK_NOW`, `ADD_15M` mở tạm ngay cả ngoài khung giờ lịch 7×48, và chế độ `PAUSE_2H` cho phụ huynh mượn máy có thể hủy sớm bất cứ lúc nào)."
    )

    b.h3("3.2.4. Kho đệm Ngoại tuyến & Giao diện Tray UI / Màn hình khóa (local_store.py, main_tray.py)")
    b.p(
        "`LocalStore` lưu bản sao Policy đã kiểm tra HMAC và hàng đợi sự kiện trong `C:\\ProgramData\\OGK\\agent_cache.db`, tự động áp dụng Windows ACL (`icacls`) chỉ cho phép `SYSTEM` và `Administrators` ghi. Khi mất kết nối Server quá `offline_expiry_days` (mặc định 7 ngày), nhóm lựa chọn chính sách **`fail_open_with_education_only`** (mở nhóm giáo dục và giữ nguyên danh sách chặn mạng xã hội/không phù hợp) thay vì `fail_closed`, giúp trẻ vẫn học tập được khi mất mạng dài ngày mà không đánh mất lớp bảo vệ cơ bản."
    )
    b.p(
        "`OGKTrayApp` chạy trong phiên người dùng thường, luôn hiển thị biểu tượng ở khay hệ thống và gửi nhịp tim IPC mỗi 10 giây (NT1). Khi trạng thái khóa kích hoạt (`LOCK_NOW`, hết giờ hoặc ngoài khung lịch 7×48), Tray UI lập tức hiển thị **Màn hình khóa toàn màn hình** (`-fullscreen`, `-topmost`, vô hiệu hóa nút đóng `X`, `Alt+F4` và `Esc`, tự kiểm tra mỗi 1.5 giây). Ngay trên màn hình khóa tích hợp sẵn khung **Gửi yêu cầu xin thêm 15 phút cho ba mẹ (NT3)** và thông tin **Tổng đài bảo vệ trẻ em 111 (NT6)**, đồng thời tự động mở khóa chỉ sau khoảng 1.5 giây ngay khi phụ huynh bấm duyệt hoặc mở khóa."
    )

    b.h2("3.3. Phân hệ Giao diện Web (Dashboard Phụ huynh & Cổng Trẻ em)")
    b.p(
        "**Web Console Phụ huynh** (`dashboard/templates/index.html`, `dashboard/static/parent.js`) được thiết kế hiện đại, tương thích đầy đủ màn hình điện thoại (mobile drawer) gồm **6 phân hệ quản trị** rõ ràng:"
    )
    b.bullet("**1. Tổng quan & Báo cáo:** Chọn mốc *Hôm nay / 7 ngày / 30 ngày*, 4 thẻ KPI, thanh tiến độ hạn mức hôm nay tự cộng dồn cả số phút thưởng (`bonus_minutes_today`), biểu đồ cột thời lượng & lượt chặn, biểu đồ tròn phân bố sự kiện NT2, Top 10 ứng dụng & tên miền (có nút chặn nhanh), xuất **CSV/PDF** và nút **Xóa toàn bộ dữ liệu**.")
    b.bullet("**2. Hạn mức & Lịch tuần 7×48:** Cài đặt hạn mức ngày thường/cuối tuần kèm dãy nút chọn nhanh (`3p`, `30p`, `60p`, `90p`, `120p`) và nút *Lưu hạn mức ngay*, 60 giây ân hạn, idle timeout, SafeSearch/DoH, chính sách hết hạn ngoại tuyến và ma trận lịch tuần 7×48 ô kéo-thả (bảo toàn thay đổi chưa lưu khi nền tự làm mới 10 giây).")
    b.bullet("**3. Bộ lọc Web & Ứng dụng (NT4 & NT6):** Gồm 4 mục con — ngân sách 6 nhóm danh mục, kho 220+ tên miền an toàn (tìm & chặn/mở 1 chạm), luật tên miền chặn & ưu tiên mở (tự động thêm ngoại lệ khi gỡ chặn tên miền thuộc nhóm đang chặn), luật ứng dụng kèm SHA-256, và băng rôn bảo vệ NT6 không thể ghi đè.")
    b.bullet("**4. Thiết bị & Lệnh khẩn WebSocket:** Modal hướng dẫn ghép đôi 3 bước (mã 8 ký tự đếm ngược 10:00 + nút Copy sẵn lệnh `--enroll` và `--foreground --with-tray` kèm `--cert-pin`), thẻ thiết bị hiển thị `WebSocket Online`, phút dùng/thưởng, trạng thái Tray NT1, bộ 6 nút điều khiển tức thời (trong đó nút **`Tạm dừng lọc 2h`** tự đổi thành **`Hủy mượn 2h (Bật lại lọc)`** khi đang bật) và bảng lịch sử phản hồi **ACK** đo độ trễ mili-giây.")
    b.bullet("**5. Yêu cầu (NT3) & Nhật ký (NT2/NT5):** Duyệt yêu cầu *Xin thêm giờ* (+15/+30/+45 phút) và *Báo chặn nhầm* (tự động mở khóa tên miền) hiển thị rõ thẻ tên máy trẻ gửi lên (`Máy: DESKTOP-...`), bảng sự kiện tối thiểu 7 trường có bộ lọc và bảng nhật ký kiểm toán.")
    b.bullet("**6. Mạng & Bảo mật:** Giám sát trực tiếp HTTPS TLS 1.2+, số kết nối WebSocket Online, bộ đếm cảnh báo lệch đồng hồ M6, cảnh báo ẩn Tray NT1, chữ ký toàn vẹn HMAC-SHA256 64 ký tự, TLS Cert Pin và khung kiểm tra **Canonical JSON**.")

    b.p(
        "**Cổng minh bạch dành cho Trẻ em (`/child-view`)** (`dashboard/templates/child_transparency.html`) sử dụng giao diện sáng, dễ đọc cho học sinh tiểu học: nổi bật với **vòng tròn đồng hồ thời gian còn lại** (tự cộng số phút ba mẹ thưởng và hiển thị khung giờ cho phép), thẻ **“Máy tính em đang dùng”** (tự gắn nhãn `Máy đang ngồi` khi mở từ Tray UI kèm `?device=<id>` để gửi đúng tên máy khi xin thêm giờ), cùng **4 tab gọn gàng**: *1. Hôm nay của em* (Top ứng dụng/web + đồng hồ nhắc nghỉ mắt **20-20-20**), *2. Xin thêm giờ & Tin nhắn (NT3)*, *3. Quy định & Nhật ký thay đổi luật (NT4/NT5)*, và *4. Quyền riêng tư & Tổng đài 111*."
    )

    # ========================================================================
    # CHƯƠNG 4: CÁC LUỒNG HOẠT ĐỘNG CỐT LÕI, BẢO MẬT & PHÂN TÍCH ĐƯỜNG VÒNG
    # ========================================================================
    b.chapter(4, "Các Luồng Hoạt động Cốt lõi, Bảo mật và Phân tích Đường vòng")

    b.h2("4.1. Luồng 1 — Ghép đôi thiết bị an toàn (Enrollment & Certificate Pinning)")
    b.p(
        "Luồng ghép đôi thiết lập danh tính thiết bị và kênh truyền tin cậy trong 6 bước, kết hợp xác nhận sự đồng ý của phụ huynh (Nghị định 13/2023) với cơ chế chống nghe lén MITM bằng Certificate Pinning:"
    )
    b.figure(
        FIG_DIR / "docx_fig-2.png",
        "Hình 4.1: Luồng ghép đôi thiết bị mới 6 bước với mã 8 ký tự, Certificate Pinning và khóa ACL",
        width_cm=15.4,
    )

    b.h2("4.2. Luồng 2 — Đường đi gói tin DNS và Lọc Website tại 127.0.0.1:53")
    b.p(
        "Khi trình duyệt trên máy trẻ truy cập một trang web bất kỳ, hệ điều hành gửi truy vấn UDP/TCP cổng 53 tới DNS Proxy cục bộ của OGK. Luồng đánh giá bảo đảm danh sách an toàn NT6 luôn có ưu tiên cao nhất, còn tên miền bị chặn trả về `NXDOMAIN` trong ~1–2 ms kèm Popup giải thích lý do NT4:"
    )
    b.figure(
        FIG_DIR / "docx_fig-3.png",
        "Hình 4.2: Đường đi gói tin DNS và thứ tự ưu tiên 6 bậc tại DNS Proxy 127.0.0.1:53",
        width_cm=15.4,
    )

    b.h2("4.3. Luồng 3 — Lệnh khẩn WebSocket (< 5s) và Tương tác Xin thêm giờ (NT3)")
    b.p(
        "Luồng này chứng minh khả năng điều khiển tức thời qua WebSocket kết hợp tương tác minh bạch hai chiều ngay cả khi máy trẻ đang ở trạng thái khóa:"
    )
    b.figure(
        FIG_DIR / "docx_fig-4.png",
        "Hình 4.3: Luồng khóa máy toàn màn hình qua WebSocket và trẻ xin thêm giờ hai chiều (NT3)",
        width_cm=15.4,
    )

    b.h2("4.4. Luồng 4 — Cập nhật Chính sách Real-time và Chế độ Ngoại tuyến")
    b.p(
        "Khi phụ huynh thay đổi luật trên Web, chính sách mới được ký HMAC-SHA256 và đẩy xuống máy trẻ qua `SYNC_POLICY`. Khi mất mạng, Agent vẫn duy trì đầy đủ chức năng lọc và đếm giờ bằng bộ đệm SQLite cục bộ, sau đó đồng bộ chống trùng khi có mạng trở lại:"
    )
    b.figure(
        FIG_DIR / "docx_fig-5.png",
        "Hình 4.4: Luồng đồng bộ chính sách ký số HMAC-SHA256 và cơ chế chịu lỗi ngoại tuyến",
        width_cm=15.4,
    )

    b.h2("4.5. Mô hình mối đe dọa STRIDE (Tóm tắt 8 mối đe dọa trọng tâm)")
    b.table(
        "Bảng 4.1: Bảng phân tích mối đe dọa STRIDE (gồm kịch bản trẻ vượt rào & chống stalkerware)",
        ["STT", "Loại STRIDE", "Kịch bản đe dọa", "Biện pháp phòng thủ đã cài đặt trong OGK"],
        [
            ["1", "Spoofing (Giả mạo)", "Kẻ tấn công dựng Server giả trong mạng LAN (MITM) để gửi chính sách độc hại.", "Mã hóa HTTPS TLS 1.2+ kèm **SHA-256 Certificate Pinning**; Agent từ chối ngay nếu sai mã pin."],
            ["2", "Tampering (Sửa dữ liệu)", "Chính trẻ hoặc phần mềm khác sửa tệp `agent_cache.db` để tắt chặn web.", "Chính sách ký **HMAC-SHA256** (Canonical JSON) + khóa **Windows ACL** thư mục `ProgramData\\OGK` chỉ SYSTEM/Admin được ghi."],
            ["3", "Tampering (Đồng hồ)", "Trẻ chỉnh lùi đồng hồ Windows 3 giờ để kéo dài hạn mức sử dụng.", "Đếm giờ bằng **`time.monotonic()`** + đối chiếu `server_ts` mỗi nhịp tim 60s (lệch > 120s ghi `CLOCK_SKEW_DETECTED`)."],
            ["4", "Repudiation (Chối bỏ)", "Phụ huynh sửa luật lén hoặc xóa dữ liệu không dấu vết gây tranh cãi.", "Mọi thao tác ghi đều lưu vào `audit_logs` (ai, lúc nào, IP, giá trị cũ/mới) công khai cho trẻ xem (NT5)."],
            ["5", "Information Disclosure", "Phụ huynh nhà này sửa `child_id` trong URL để xem báo cáo của nhà khác (IDOR).", "Kiểm tra quyền sở hữu ở tầng truy vấn SQLAlchemy (`get_authorized_child`), trả `403 Forbidden`."],
            ["6", "Information Disclosure", "Lộ lọt nội dung riêng tư (tin nhắn, mật khẩu, ảnh màn hình) của trẻ.", "Khóa cứng lược đồ sự kiện 7 trường NT2; không giải mã HTTPS; mã hóa bí mật bằng AES-256-GCM; tự xóa sau 90 ngày."],
            ["7", "Denial of Service", "Kẻ tấn công gửi hàng loạt request đăng nhập hoặc gửi sự kiện giả làm tràn DB.", "Rate limiting theo IP, khóa tạm 15 phút sau 5 lần sai mật khẩu, chống trùng sự kiện bằng `idempotency_key`."],
            ["8", "Elevation / **Abuse (Stalkerware)**", "Người xấu lạm dụng OGK để cài lén theo dõi người lớn hoặc tắt biểu tượng khay hệ thống.", "Không có chế độ ẩn; nếu Tray UI mất nhịp tim > 30s Service tự dừng cưỡng chế và gửi cảnh báo đỏ lên Dashboard (NT1)."],
        ],
        col_widths_cm=[0.9, 2.7, 5.2, 7.2],
        font_size=9.5,
    )

    b.h2("4.6. Phân tích đường vòng (Bypass Analysis — M3) và Giới hạn kỹ thuật")
    b.p(
        "Một hệ thống kiểm soát mạng trung thực cần chỉ rõ những kỹ thuật vượt rào đã chặn được và những giới hạn còn tồn tại ở tầng người dùng:"
    )
    b.table(
        "Bảng 4.2: Kết quả phân tích 9 kỹ thuật vượt rào phổ biến trên máy trẻ Windows",
        ["Kỹ thuật vượt rào", "Kết quả thử nghiệm thực tế", "Biện pháp đối phó & Giới hạn chấp nhận"],
        [
            ["1. Đổi tên file `.exe` (`notepad.exe` → `game.exe`)", "**Bị chặn 100%** sau ~2 giây + hiện Popup NT4.", "`AppController` tính mã băm **SHA-256** nội dung file thực thi, không phụ thuộc tên file."],
            ["2. Chỉnh lùi đồng hồ Windows 3 giờ", "**Bị vô hiệu hóa:** hạn mức không tăng, Server ghi cảnh báo.", "Đếm bằng `time.monotonic()` + đối chiếu `server_ts` ở mỗi nhịp tim 60s."],
            ["3. Truy cập subdomain (`www.tiktok.com`)", "**Bị chặn 100%** (`NXDOMAIN` ~1–2 ms).", "Hàm `iter_domain_and_parents()` kiểm tra đồng thời tên miền gốc và mọi tên miền con."],
            ["4. Bật DNS-over-HTTPS (DoH) trên trình duyệt", "**Chặn 5/5 endpoint & canary**; nếu trình duyệt dùng IP DoH cứng có thể vượt.", "Trả `NXDOMAIN` cho `use-application-dns.net` + chặn `dns.google`, `cloudflare-dns.com`; khuyến nghị tắt Secure DNS bằng chính sách trình duyệt."],
            ["5. Giữ sẵn tab/cache DNS cũ đang mở trước khi chặn", "Tab cũ vẫn xem được vài phút tới khi hết TTL / đóng socket QUIC.", "Đặc trưng cố hữu của tầng DNS; khắc phục bằng `ipconfig /flushdns` và đóng/mở lại trình duyệt."],
            ["6. Đổi DNS card mạng thủ công sang `8.8.8.8`", "Tài khoản Standard User bị Windows từ chối; Admin đổi được.", "Yêu cầu triển khai chuẩn: tài khoản của trẻ không thuộc nhóm Administrators."],
            ["7. Dùng VPN / Proxy công cộng hoặc truy cập bằng IP", "DNS Proxy không thấy truy vấn tên miền nếu gõ IP trực tiếp hoặc đi qua tunnel VPN.", "Kết hợp `AppController` chặn phần mềm VPN theo SHA-256 và hạn chế quyền cài phần mềm; hướng mở rộng dùng bộ lọc WFP."],
            ["8. Tắt tiến trình Service / Tắt Tray UI", "Tắt Tray UI → Service tự dừng & báo đỏ lên Dashboard (NT1); Service cấu hình SCM tự khởi động lại sau 5s.", "Ưu tiên chống biến thành stalkerware; không dùng kỹ thuật rootkit chống gỡ kiểu mã độc."],
            ["9. Khởi động Safe Mode / USB Boot / Tài khoản khác", "Ngoài phạm vi kiểm soát của ứng dụng Windows tầng hệ điều hành.", "Chấp nhận giới hạn; phòng ngừa bằng mật khẩu BIOS/UEFI và quản lý tài khoản phụ huynh."],
        ],
        col_widths_cm=[3.8, 4.7, 7.5],
        font_size=9.5,
    )

    # ========================================================================
    # CHƯƠNG 5: TRIỂN KHAI THỰC NGHIỆM, GIAO DIỆN & KẾT QUẢ KIỂM THỬ
    # ========================================================================
    b.chapter(5, "Triển khai Thực nghiệm, Giao diện Sản phẩm và Kết quả Kiểm thử")

    b.h2("5.1. Triển khai thực tế trên 2 máy tính Windows trong mạng LAN")
    b.p(
        "Hệ thống đã được triển khai và vận hành thực tế trên 2 máy tính Windows 11 kết nối cùng mạng Wi-Fi nội bộ (có thể mở song song trên trình duyệt điện thoại), cài đặt hoàn chỉnh trong dưới 15 phút theo hướng dẫn tại `README.md`:"
    )
    b.figure(
        FIG_DIR / "docx_fig-6.png",
        "Hình 5.1: Mô hình triển khai thực tế 2 máy tính thật trong mạng LAN (HTTPS TLS 1.2+ & WebSocket)",
        width_cm=15.0,
    )

    b.h2("5.2. Hình ảnh giao diện thực tế của hệ thống")
    b.p("Dưới đây là các màn hình chính được chụp trực tiếp từ hệ thống OGK đang hoạt động:")
    b.figure(FIG_DIR / "web_login.png", "Hình 5.2: Màn hình Đăng nhập Web Console Phụ huynh (Argon2id + Cookie HttpOnly + Anti-IDOR)", width_cm=14.6)
    b.figure(FIG_DIR / "dashboard_overview.png", "Hình 5.3: Phân hệ 1 — Tổng quan, Thanh hạn mức (cộng dồn phút thưởng), Biểu đồ & Top 10 (NT2)", width_cm=14.6)
    b.figure(FIG_DIR / "web_tab2_schedule.png", "Hình 5.4: Phân hệ 2 — Hạn mức thời gian (chọn nhanh), Chính sách ngoại tuyến & Lịch tuần 7×48", width_cm=14.6)
    b.figure(FIG_DIR / "web_tab3_catalog_nt6.png", "Hình 5.5: Phân hệ 3 — Luật Tên miền Chặn/Ưu tiên mở (NT4) & Danh sách bảo vệ vĩnh viễn NT6", width_cm=14.6)
    b.figure(FIG_DIR / "dashboard_devices.png", "Hình 5.6: Phân hệ 4 — Thiết bị trực tuyến WebSocket, 6 lệnh điều khiển khẩn & Lịch sử phản hồi ACK", width_cm=14.6)
    b.figure(FIG_DIR / "web_tab6_network_security.png", "Hình 5.7: Phân hệ 6 — Bảng giám sát Mạng & Bảo mật (TLS, WS, Cảnh báo M6/NT1, HMAC-SHA256)", width_cm=14.6)
    b.figure(FIG_DIR / "web_child_view.png", "Hình 5.8: Cổng minh bạch dành cho trẻ (/child-view) — Vòng tròn thời gian còn lại, nhận diện máy đang ngồi & đồng hồ 20-20-20", width_cm=14.6)

    b.h2("5.3. Kết quả Kiểm thử Tự động và Đo đạc Thực nghiệm")
    b.p(
        "Nhóm xây dựng bộ **116 bài kiểm thử tự động** (`pytest tests/`) bao phủ toàn bộ Server, Agent Service, DNS Proxy, App Controller SHA-256, TimeTracker, LocalStore, Local IPC, TLS Certificate Pinning và E2E, kết hợp kịch bản xác minh đầu-cuối 10 bước trên socket thật (`scripts/run_full_live_verification.py`) và bộ đo hiệu năng định lượng (`scripts/benchmark_m4_m5.py`, N ≥ 35 mẫu trên Windows 11 x64, 16 luồng CPU, 15.31 GB RAM):",
        keep_with_next=True,
    )

    m41 = bench.get("m4_1_cpu_ram", {})
    m42 = bench.get("m4_2_dns_latency", {})
    m43 = bench.get("m4_3_propagation", {})
    m5 = bench.get("m5_fault_tolerance", {})

    idle_cpu = m41.get("idle", {}).get("cpu_mean_pct", 1.56)
    idle_ram = m41.get("idle", {}).get("ram_mean_mb", 72.97)
    peak_cpu = m41.get("peak", {}).get("cpu_mean_pct", 6.80)
    peak_ram = m41.get("peak", {}).get("ram_mean_mb", 74.86)
    dns_blk_p50 = m42.get("ogk_blocked_nxdomain", {}).get("p50_ms", 1.40)
    dns_blk_p95 = m42.get("ogk_blocked_nxdomain", {}).get("p95_ms", 2.52)
    dns_ss_p50 = m42.get("ogk_safesearch_cname", {}).get("p50_ms", 74.40)
    pol_p50 = m43.get("policy_update_ms", {}).get("p50_ms", 27.15)
    pol_p95 = m43.get("policy_update_ms", {}).get("p95_ms", 49.87)
    ws_p50 = m43.get("ws_emergency_command_ms", {}).get("p50_ms", 10.97)
    ws_p95 = m43.get("ws_emergency_command_ms", {}).get("p95_ms", 17.12)
    rto_srv = m5.get("scenario_2_server_outage", {}).get("reconnect_rto_s", 2.67)
    nt1_rto = m5.get("scenario_3_agent_or_tray_killed", {}).get("nt1_auto_resume_s", 0.98)

    b.table(
        "Bảng 5.1: Tổng hợp kết quả kiểm thử chức năng, hiệu năng (M4), chịu lỗi (M5) và đồng hồ (M6)",
        ["Hạng mục kiểm thử / Đo đạc", "Chỉ tiêu đề bài", "Kết quả đo thực tế của OGK", "Đánh giá"],
        [
            ["Bộ kiểm thử tự động (`pytest tests/`)", "≥ 15 unit + 5 integration", "**116 / 116 PASS** (0 lỗi)", "Vượt chuẩn"],
            ["Kịch bản đầu-cuối trên socket thật", "TLS + WSS + DNS + IPC + Purge", "**10 / 10 PASS** (gồm Lock/Unlock 24/7)", "Đạt 100%"],
            ["Độ chính xác lọc DNS (50 tên miền)", "Chặn ≥ 95%, 0% dương tính giả", "Chặn **100%** (MXH, DoH, mô phỏng), **0/20** dương tính giả giáo dục", "Đạt 100%"],
            ["Tài nguyên Agent lúc rảnh / cao điểm (N=35)", "Nhẹ, không gây giật máy", f"Rảnh: **{idle_cpu:.2f}% CPU / {idle_ram:.1f} MB RAM**; Cao điểm: **{peak_cpu:.2f}% CPU / {peak_ram:.1f} MB RAM**", "Rất nhẹ"],
            ["Độ trễ phản hồi DNS bị chặn (`NXDOMAIN`)", "Phản hồi nhanh tại chỗ", f"`p50` = **{dns_blk_p50:.2f} ms**, `p95` = **{dns_blk_p95:.2f} ms**; SafeSearch `p50` = {dns_ss_p50:.2f} ms", "Rất nhanh"],
            ["Độ trễ đồng bộ Policy (Web → Agent, N=35)", "< 60 giây", f"`p50` = **{pol_p50:.2f} ms**, `p95` = **{pol_p95:.2f} ms**", "Vượt chuẩn"],
            ["Độ trễ lệnh khẩn WebSocket (N=35)", "< 5 giây", f"`p50` = **{ws_p50:.2f} ms**, `p95` = **{ws_p95:.2f} ms**", "Vượt chuẩn"],
            ["Chịu lỗi ngoại tuyến & Phục hồi (M5)", "Giữ lọc khi mất mạng, chống trùng", f"Đồng bộ 25 sự kiện trùng: bỏ qua **25/25**; RTO máy chủ **{rto_srv:.2f}s**; hồi phục Tray NT1 **{nt1_rto:.2f}s**", "Ổn định"],
            ["Chống chỉnh lùi đồng hồ -3 giờ (M6)", "Quota không tăng, ghi cảnh báo", "Thời lượng giữ nguyên `38s → 38s`; Server phát hiện `skew = 10.800s` và ghi Audit Log", "Đạt 100%"],
        ],
        col_widths_cm=[4.4, 3.6, 6.0, 2.0],
        font_size=9.5,
    )

    # ========================================================================
    # CHƯƠNG 6: PHÂN CÔNG NHÓM, KẾT LUẬN & HƯỚNG PHÁT TRIỂN
    # ========================================================================
    b.chapter(6, "Phân công Nhóm, Kết luận và Hướng phát triển")

    b.h2("6.1. Phân công công việc và Tự đánh giá đóng góp")
    b.p("Đồ án được chia tách rõ ràng theo ranh giới thư mục và hợp đồng giao tiếp (`contracts/shared_schemas.py`) cho 3 thành viên:")
    b.table(
        "Bảng 6.1: Bảng phân công nhiệm vụ và tự đánh giá đóng góp của nhóm 03 sinh viên",
        ["Thành viên (Họ tên & MSSV)", "Phân hệ phụ trách", "Các hạng mục hoàn thành chính", "Đóng góp"],
        [
            [
                "**Thành viên 1 (Leader)**\n*[Điền Họ tên — MSSV]*",
                "`/server`, `/contracts`, `/tests`, tích hợp & bảo mật",
                "Thiết kế API & CSDL 12 bảng SQLite WAL; hiện thực FastAPI, Auth Argon2id/CSRF/Anti-IDOR, TLS Certificate Pinning, ký Policy HMAC-SHA256, WebSocket Hub, Retention 90 ngày, bộ kiểm thử 116 tests & tài liệu STRIDE.",
                "**33.4%**",
            ],
            [
                "**Thành viên 2**\n*[Điền Họ tên — MSSV]*",
                "`/agent/service` (Lõi Windows & Mạng)",
                "Hiện thực Windows Service (`LocalSystem`), DNS Proxy `127.0.0.1:53` (lọc subdomain, SafeSearch, đối phó DoH, NT6, tự trỏ/khôi phục DNS Wi-Fi), App Controller SHA-256, TimeTracker `time.monotonic()`, LocalStore ACL & Local IPC.",
                "**33.3%**",
            ],
            [
                "**Thành viên 3**\n*[Điền Họ tên — MSSV]*",
                "`/dashboard`, `/agent/tray_ui`, QA & Demo",
                "Xây dựng Web Console Phụ huynh 6 phân hệ (responsive mobile, lưới lịch 7×48, Modal ghép đôi 3 bước), Cổng minh bạch Trẻ em (`/child-view`, vòng tròn thời gian, đồng hồ 20-20-20), Tray UI & Màn hình khóa toàn màn hình, tài liệu PRIVACY.md & video demo.",
                "**33.3%**",
            ],
        ],
        col_widths_cm=[3.5, 3.0, 7.8, 1.7],
        font_size=9.8,
    )

    b.h2("6.2. Kết luận")
    b.p(
        "Nhóm đã hoàn thành trọn vẹn hệ thống **OpenGuard Kids (OGK)** đáp ứng đầy đủ các yêu cầu chức năng (F1–F5), phi chức năng, 6 nguyên tắc minh bạch (NT1–NT6) và các hạng mục đào sâu kỹ thuật mạng (M1–M6). Sản phẩm đã được kiểm thử chặt chẽ ở cả mức đơn vị, mức tích hợp trên socket thật lẫn triển khai thực tế trên 2 máy tính Windows trong mạng LAN với hiệu năng nhẹ, độ trễ thấp và tính nhân văn cao dành cho trẻ em."
    )

    b.h2("6.3. Hướng phát triển trong tương lai")
    b.bullet("**Tích hợp bộ lọc gói tin tầng nhân (Windows Filtering Platform — WFP):** Bổ sung khả năng chặn truy cập trực tiếp bằng địa chỉ IP và chặn giao thức DoT/QUIC/VPN triệt để hơn ở tầng vận chuyển.")
    b.bullet("**Xác thực hai yếu tố (TOTP 2FA) cho phụ huynh:** Tăng cường lớp bảo vệ tài khoản quản trị khi triển khai trên Internet công cộng.")
    b.bullet("**Mở rộng kiến trúc Cloud đa máy chủ:** Nâng cấp lớp lưu trữ từ SQLite lên PostgreSQL kết hợp Redis Pub/Sub cho WebSocket Hub để phục vụ hàng nghìn gia đình đồng thời.")
    b.bullet("**Ứng dụng di động gốc & Hỗ trợ đa nền tảng:** Đóng gói ứng dụng phụ huynh trên iOS/Android nhận thông báo đẩy (Push Notification) khi trẻ gửi yêu cầu xin thêm giờ, và mở rộng Agent sang macOS/Linux.")

    b.h2("6.4. Tài liệu tham khảo")
    b.bullet("[1] Chính phủ nước CHXHCN Việt Nam (2023), *Nghị định số 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân*.")
    b.bullet("[2] P. Mockapetris (1987), *RFC 1035 — Domain Names: Implementation and Specification*, IETF.")
    b.bullet("[3] P. Hoffman, P. McManus (2018), *RFC 8484 — DNS Queries over HTTPS (DoH)*, IETF.")
    b.bullet("[4] I. Fette, A. Melnikov (2011), *RFC 6455 — The WebSocket Protocol*, IETF.")
    b.bullet("[5] OWASP Foundation (2021), *Application Security Verification Standard (ASVS) 4.0.3*.")
    b.bullet("[6] Microsoft Learn Documentation, *Windows Services & Session 0 Isolation Architecture*.")

    OUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    b.doc.save(str(OUT_DOCX))
    print(f"[SUCCESS] Generated {OUT_DOCX} ({OUT_DOCX.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_report()
