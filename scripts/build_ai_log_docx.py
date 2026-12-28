"""
Generate publication-grade Word document: docs/NhatKySuDungAI.docx
Reads docs/AI_INTERACTION_LOG.md directly (single source of truth — 50 implementation turns + 10 Computer Networks deep-dive verification topics)
and applies consistent HCMUS academic styling matching docs/BaoCao.docx.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_bao_cao_docx import (  # noqa: E402
    HEX_BORDER,
    HEX_NAVY,
    HEX_TINT_BLUE,
    HEX_ZEBRA,
    OGKReportBuilder,
    RGB_BLUE,
    RGB_MUTED,
    RGB_NAVY,
    RGB_TEAL,
    RGB_TEXT,
    append_field,
    add_page_border_to_section,
    add_paragraph_bottom_border,
    set_cell_margins,
    set_cell_shading,
    set_row_cant_split,
    set_row_header,
    set_table_borders,
)

SRC_MD = ROOT / "docs" / "AI_INTERACTION_LOG.md"
OUT_DOCX = ROOT / "docs" / "NhatKySuDungAI.docx"


def parse_md_table(lines: list[str]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for raw in lines:
        s = raw.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if all(re.fullmatch(r"[-:\s]+", c) for c in cells):
            continue
        rows.append(cells)
    if not rows:
        return [], []
    return rows[0], rows[1:]


def build_ai_log_docx(out_path: Path | None = None) -> None:
    b = OGKReportBuilder()
    sec0 = b.doc.sections[0]
    sec0.left_margin = Cm(2.0)
    sec0.right_margin = Cm(1.8)
    sec0.top_margin = Cm(2.0)
    sec0.bottom_margin = Cm(2.0)
    add_page_border_to_section(sec0)

    # Header & Footer on all pages (skipping cover via different_first_page_header_footer)
    sec0.different_first_page_header_footer = True
    hdr = sec0.header
    hp = hdr.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("Nhật ký sử dụng AI — Đồ án Mạng máy tính (OpenGuard Kids)")
    hr.italic = True
    hr.font.name = "Times New Roman"
    hr.font.size = Pt(10)
    hr.font.color.rgb = RGB_MUTED
    add_paragraph_bottom_border(hp, color=HEX_BORDER, sz="4")

    ftr = sec0.footer
    fp = ftr.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = fp.add_run("Trang ")
    r1.font.name = "Times New Roman"
    r1.font.size = Pt(10.5)
    r1.font.color.rgb = RGB_MUTED
    append_field(fp, "PAGE")
    r2 = fp.add_run(" / ")
    r2.font.name = "Times New Roman"
    r2.font.size = Pt(10.5)
    r2.font.color.rgb = RGB_MUTED
    append_field(fp, "NUMPAGES")

    # Compact Academic Banner Header on Page 1
    def _center(text: str, size: float, bold: bool = False, italic: bool = False, color: RGBColor = RGB_TEXT, space_after: float = 2) -> None:
        p = b.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(space_after)
        r = p.add_run(text)
        r.bold = bold
        r.italic = italic
        r.font.name = "Times New Roman"
        r.font.size = Pt(size)
        r.font.color.rgb = color

    _center("ĐẠI HỌC QUỐC GIA THÀNH PHỐ HỒ CHÍ MINH — TRƯỜNG ĐẠI HỌC KHOA HỌC TỰ NHIÊN", 11.5, bold=True, color=RGB_NAVY, space_after=1)
    _center("KHOA CÔNG NGHỆ THÔNG TIN · MÔN HỌC: MẠNG MÁY TÍNH", 11, bold=True, color=RGB_BLUE, space_after=10)

    tbox = b.doc.add_table(rows=1, cols=1)
    tbox.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbox.autofit = False
    c = tbox.cell(0, 0)
    c.width = Cm(16.8)
    set_cell_shading(c, HEX_TINT_BLUE)
    set_cell_margins(c, top=130, bottom=130, left=150, right=150)
    set_table_borders(tbox, color=HEX_NAVY, sz="12")
    p0 = c.paragraphs[0]
    p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p0.paragraph_format.space_after = Pt(4)
    rt = p0.add_run("NHẬT KÝ SỬ DỤNG CÔNG CỤ AI TRONG QUÁ TRÌNH TẠO PHẦN MỀM")
    rt.bold = True
    rt.font.name = "Times New Roman"
    rt.font.size = Pt(14.5)
    rt.font.color.rgb = RGB_NAVY
    p1 = c.add_paragraph()
    p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p1.paragraph_format.space_after = Pt(0)
    rs = p1.add_run("Đề tài: Xây dựng Ứng dụng Hỗ trợ Quản lý Việc sử dụng Máy tính của Trẻ em (OpenGuard Kids)")
    rs.italic = True
    rs.font.name = "Times New Roman"
    rs.font.size = Pt(11.5)
    rs.font.color.rgb = RGB_TEAL

    sp = b.doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(6)

    # Metadata block
    meta = b.doc.add_table(rows=5, cols=2)
    meta.alignment = WD_TABLE_ALIGNMENT.CENTER
    meta.autofit = False
    meta_rows = [
        ("Nhóm thực hiện:", "[Điền Họ tên & MSSV 03 thành viên]"),
        ("Thời gian ghi nhận:", "26/11/2026 – 28/12/2026 (50 lượt triển khai–gỡ lỗi tiêu biểu + 10 chủ đề tự kiểm chứng Mạng máy tính ngày 28/12)"),
        ("Công cụ AI sử dụng:", "Antigravity (AI Coding & Architecture Assistant)"),
        ("Kho mã nguồn & Tài liệu:", "https://github.com/thienhcmustnt/ogk-starter  (xem thêm docs/AI_USAGE.md)"),
        ("Cam kết trung thực:", "100% các mốc thời gian, tình huống gỡ lỗi và phiên rà soát lý thuyết mạng được ghi nhận từ lịch sử làm việc thật."),
    ]
    for i, (k, v) in enumerate(meta_rows):
        row = meta.rows[i]
        set_row_cant_split(row)
        c0, c1 = row.cells[0], row.cells[1]
        c0.width, c1.width = Cm(4.4), Cm(12.4)
        set_cell_margins(c0, top=42, bottom=42, left=60, right=60)
        set_cell_margins(c1, top=42, bottom=42, left=60, right=60)
        pk = c0.paragraphs[0]
        pk.paragraph_format.space_after = Pt(0)
        rk = pk.add_run(k)
        rk.bold = True
        rk.font.name = "Times New Roman"
        rk.font.size = Pt(11)
        rk.font.color.rgb = RGB_NAVY
        pv = c1.paragraphs[0]
        pv.paragraph_format.space_after = Pt(0)
        rv = pv.add_run(v)
        rv.italic = v.startswith("[")
        rv.font.name = "Times New Roman"
        rv.font.size = Pt(11)
        rv.font.color.rgb = RGB_TEXT

    # Parse docs/AI_INTERACTION_LOG.md
    md_lines = SRC_MD.read_text(encoding="utf-8").splitlines()
    i = 0
    # Skip top title/meta block until "## 1."
    while i < len(md_lines) and not md_lines[i].startswith("## 1."):
        i += 1

    def _add_styled_table(headers: list[str], rows: list[list[str]], widths_cm: list[float], font_size: float = 9.0) -> None:
        tbl = b.doc.add_table(rows=1 + len(rows), cols=len(headers))
        tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        tbl.autofit = False
        set_table_borders(tbl)

        hdr_row = tbl.rows[0]
        set_row_header(hdr_row)
        set_row_cant_split(hdr_row)
        for j, h_text in enumerate(headers):
            cell = hdr_row.cells[j]
            cell.width = Cm(widths_cm[j])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_shading(cell, HEX_NAVY)
            set_cell_margins(cell, top=55, bottom=55, left=75, right=75)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(h_text)
            r.bold = True
            r.font.name = "Times New Roman"
            r.font.size = Pt(font_size)
            r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

        for r_idx, r_vals in enumerate(rows):
            row = tbl.rows[r_idx + 1]
            set_row_cant_split(row)
            bg = HEX_ZEBRA if r_idx % 2 == 1 else None
            for j, val in enumerate(r_vals):
                cell = row.cells[j]
                cell.width = Cm(widths_cm[j])
                cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
                if bg:
                    set_cell_shading(cell, bg)
                set_cell_margins(cell, top=46, bottom=46, left=70, right=70)
                p = cell.paragraphs[0]
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER if (j == 0 and len(headers) >= 4) else WD_ALIGN_PARAGRAPH.LEFT
                p.paragraph_format.line_spacing = 1.12
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                b.add_rich_runs(p, val, base_size=font_size)

        sp_t = b.doc.add_paragraph()
        sp_t.paragraph_format.space_before = Pt(0)
        sp_t.paragraph_format.space_after = Pt(4)

    while i < len(md_lines):
        line = md_lines[i].strip()
        if not line or line == "---":
            i += 1
            continue
        if line.startswith("## "):
            h = b.doc.add_heading(line[3:].strip(), level=2)
            h.paragraph_format.space_before = Pt(10)
            h.paragraph_format.space_after = Pt(4)
            add_paragraph_bottom_border(h, color=HEX_NAVY, sz="6")
            i += 1
            continue
        if line.startswith("### "):
            h = b.doc.add_heading(line[4:].strip(), level=3)
            h.paragraph_format.space_before = Pt(8)
            h.paragraph_format.space_after = Pt(3)
            i += 1
            continue
        if line.startswith("|"):
            tbl_lines = []
            while i < len(md_lines) and md_lines[i].strip().startswith("|"):
                tbl_lines.append(md_lines[i])
                i += 1
            headers, rows = parse_md_table(tbl_lines)
            if len(headers) == 3:
                _add_styled_table(headers, rows, [5.5, 3.0, 8.5], font_size=9.5)
            elif len(headers) == 5:
                _add_styled_table(headers, rows, [0.9, 2.0, 4.3, 4.9, 4.9], font_size=8.8)
            elif len(headers) == 4:
                _add_styled_table(headers, rows, [1.0, 4.4, 5.6, 6.0], font_size=9.2)
            continue
        if re.match(r"^\d+\.\s+", line):
            b.bullet(re.sub(r"^\d+\.\s+", "", line))
            i += 1
            continue
        b.p(line, indent=False, space_after=4.0)
        i += 1

    # Final commitment callout
    b.callout(
        "Cam kết trách nhiệm học thuật của nhóm sinh viên",
        [
            "Cả 03 thành viên đều nắm rõ toàn bộ kiến trúc hệ thống, cơ chế mạng–bảo mật và mã nguồn thuộc phần phụ trách; sẵn sàng giải thích, sửa mã trực tiếp và bảo vệ mọi quyết định kỹ thuật trước giảng viên trong buổi vấn đáp cá nhân."
        ],
        kind="teal",
    )

    target = out_path or OUT_DOCX
    target.parent.mkdir(parents=True, exist_ok=True)
    b.doc.save(str(target))
    print(f"[SUCCESS] Generated {target} ({target.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_ai_log_docx()
