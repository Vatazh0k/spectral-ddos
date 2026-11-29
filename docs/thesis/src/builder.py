# -*- coding: utf-8 -*-
"""Форматувальник магістерської роботи за методичними рекомендаціями ЛНУ (2023).

A4; поля: ліве 25 мм, верхнє і нижнє 20 мм, праве 10 мм; Times New Roman 14;
міжрядковий інтервал 1,5; абзацний відступ 12,5 мм; вирівнювання за шириною.
Нумерація сторінок — арабськими цифрами у правому верхньому куті, без знака №;
на титульному аркуші номер не проставляється.
"""
import copy
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_TAB_ALIGNMENT, WD_BREAK
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

FONT = "Times New Roman"
MONO = "Courier New"
SIZE = Pt(14)
INDENT = Cm(1.25)
TEXT_W = 17.5  # см, ширина набору


# ---------------------------------------------------------------- низькорівневе
def _set_font(run, name=FONT, size=SIZE, bold=False, italic=False):
    run.font.name = name
    run.font.size = size
    run.font.bold = bold
    run.font.italic = italic
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.append(rFonts)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rFonts.set(qn(a), name)


def _page_field(paragraph):
    """Поле PAGE — автоматичний номер сторінки."""
    r = paragraph.add_run()
    _set_font(r)
    for el, attr, txt in (("w:fldChar", "w:fldCharType", "begin"),
                          ("w:instrText", None, " PAGE "),
                          ("w:fldChar", "w:fldCharType", "end")):
        e = OxmlElement(el)
        if attr:
            e.set(qn(attr), txt)
        else:
            e.set(qn("xml:space"), "preserve")
            e.text = txt
        r._element.append(e)


def _no_spacing(pf, line=1.5):
    pf.space_before = Pt(0)
    pf.space_after = Pt(0)
    pf.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
    pf.line_spacing = line


def _keep_with_next(p):
    p.paragraph_format.keep_with_next = True


# ---------------------------------------------------------------- документ
class Thesis:
    def __init__(self):
        self.doc = Document()
        self._setup_styles()
        self._setup_section(self.doc.sections[0], numbered=False)
        self.body_started = False

    def _setup_styles(self):
        st = self.doc.styles["Normal"]
        st.font.name = FONT
        st.font.size = SIZE
        st.font.color.rgb = RGBColor(0, 0, 0)
        rPr = st.element.get_or_add_rPr()
        rFonts = rPr.find(qn("w:rFonts"))
        if rFonts is None:
            rFonts = OxmlElement("w:rFonts")
            rPr.append(rFonts)
        for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rFonts.set(qn(a), FONT)
        pf = st.paragraph_format
        pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pf.first_line_indent = INDENT
        _no_spacing(pf)

    def _setup_section(self, s, numbered=True):
        s.page_width, s.page_height = Cm(21.0), Cm(29.7)
        s.left_margin, s.right_margin = Cm(2.5), Cm(1.0)
        s.top_margin, s.bottom_margin = Cm(2.0), Cm(2.0)
        s.header_distance, s.footer_distance = Cm(1.25), Cm(1.25)
        hdr = s.header
        hdr.is_linked_to_previous = False
        p = hdr.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        p.paragraph_format.first_line_indent = Cm(0)
        _no_spacing(p.paragraph_format, line=1.0)
        for r in list(p.runs):
            r._element.getparent().remove(r._element)
        if numbered:
            _page_field(p)

    def start_body(self):
        """Друга секція: та сама розмітка, але з нумерацією сторінок."""
        s = self.doc.add_section(WD_SECTION.NEW_PAGE)
        self._setup_section(s, numbered=True)
        self.body_started = True
        return s

    # ------------------------------------------------------------ абзаци
    def p(self, text="", align=WD_ALIGN_PARAGRAPH.JUSTIFY, indent=True,
          bold=False, italic=False, size=SIZE, line=1.5, font=FONT, keep=False):
        par = self.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = align
        pf.first_line_indent = INDENT if indent else Cm(0)
        _no_spacing(pf, line)
        if keep:
            pf.keep_with_next = True
        if text:
            self._rich(par, text, bold=bold, italic=italic, size=size, font=font)
        return par

    def _rich(self, par, text, bold=False, italic=False, size=SIZE, font=FONT):
        """Підтримка **жирного** та *курсиву* всередині абзацу."""
        import re
        for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*)", text):
            if not part:
                continue
            b, i, body = bold, italic, part
            if part.startswith("**") and part.endswith("**"):
                b, body = True, part[2:-2]
            elif part.startswith("*") and part.endswith("*") and len(part) > 2:
                i, body = True, part[1:-1]
            r = par.add_run(body)
            _set_font(r, name=font, size=size, bold=b, italic=i)

    def blank(self, line=1.5):
        self.p("", indent=False, line=line)

    # ------------------------------------------------------------ заголовки
    def struct_heading(self, text, page_break=True):
        """Структурний елемент (ЗМІСТ, ВСТУП, ВИСНОВКИ…) — не нумерується."""
        if page_break:
            self._page_break()
        p = self.p(text.upper(), align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, bold=True)
        _keep_with_next(p)
        self.blank()
        return p

    def appendix_heading(self, letter, title):
        """Додаток за п. 6.13: слово «Додаток Х» і назва — малими літерами
        з першої великої, симетрично відносно тексту, з нової сторінки."""
        self._page_break()
        p = self.p(f"Додаток {letter}", align=WD_ALIGN_PARAGRAPH.CENTER,
                   indent=False, bold=True)
        _keep_with_next(p)
        p2 = self.p(title, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, bold=True)
        _keep_with_next(p2)
        self.blank()
        return p

    def h1(self, number, title):
        """Заголовок розділу: з нового аркуша, посередині, великими літерами."""
        self._page_break()
        p = self.p(f"{number} {title}".upper(), align=WD_ALIGN_PARAGRAPH.CENTER,
                   indent=False, bold=True)
        _keep_with_next(p)
        self.blank()
        return p

    def h2(self, number, title):
        """Заголовок підрозділу: з абзацного відступу, малими літерами."""
        self.blank()
        p = self.p(f"{number} {title}", align=WD_ALIGN_PARAGRAPH.LEFT, bold=True)
        _keep_with_next(p)
        return p

    def h3(self, number, title):
        self.blank()
        p = self.p(f"{number} {title}", align=WD_ALIGN_PARAGRAPH.LEFT, bold=True)
        _keep_with_next(p)
        return p

    def _page_break(self):
        if len(self.doc.paragraphs) == 0:
            return
        p = self.doc.add_paragraph()
        _no_spacing(p.paragraph_format)
        p.paragraph_format.first_line_indent = Cm(0)
        p.add_run().add_break(WD_BREAK.PAGE)

    # ------------------------------------------------------------ переліки
    def bullets(self, items, indent_cm=1.25):
        for it in items:
            par = self.doc.add_paragraph()
            pf = par.paragraph_format
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.first_line_indent = Cm(indent_cm)
            _no_spacing(pf)
            self._rich(par, it)

    def sublist(self, items):
        for it in items:
            par = self.doc.add_paragraph()
            pf = par.paragraph_format
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.left_indent = Cm(1.25)
            pf.first_line_indent = Cm(1.25)
            _no_spacing(pf)
            self._rich(par, it)

    # ------------------------------------------------------------ формули
    def formula(self, body, number):
        """Формула посередині, номер — у крайньому правому положенні рядка."""
        self.blank()
        par = self.doc.add_paragraph()
        pf = par.paragraph_format
        pf.first_line_indent = Cm(0)
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _no_spacing(pf)
        pf.tab_stops.add_tab_stop(Cm(TEXT_W / 2), WD_TAB_ALIGNMENT.CENTER)
        pf.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT)
        r = par.add_run("\t" + body + "\t" + number)
        _set_font(r, italic=False)
        self.blank()
        return par

    def where(self, lines):
        """Пояснення позначень під формулою: перший рядок — словом «де»."""
        for i, ln in enumerate(lines):
            par = self.doc.add_paragraph()
            pf = par.paragraph_format
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.first_line_indent = INDENT if i == 0 else Cm(0)
            _no_spacing(pf)
            self._rich(par, ln)
        self.blank()

    # ------------------------------------------------------------ рисунки
    def figure(self, path, caption, width_cm=15.5):
        self.blank()
        par = self.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pf.first_line_indent = Cm(0)
        _no_spacing(pf, line=1.0)
        pf.keep_with_next = True
        par.add_run().add_picture(path, width=Cm(width_cm))
        cap = self.p(caption, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, line=1.0)
        self.blank()
        return cap

    # ------------------------------------------------------------ лістинги коду
    def code(self, text, caption=None, size=Pt(11)):
        self.blank()
        for ln in text.rstrip("\n").split("\n"):
            par = self.doc.add_paragraph()
            pf = par.paragraph_format
            pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pf.first_line_indent = Cm(0)
            pf.left_indent = Cm(1.0)
            _no_spacing(pf, line=1.0)
            r = par.add_run(ln if ln else " ")
            _set_font(r, name=MONO, size=size)
        if caption:
            self.p(caption, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, line=1.0)
        self.blank()

    # ------------------------------------------------------------ таблиці
    def table(self, caption, headers, rows, widths=None, size=Pt(12), align_first_left=True):
        """Назва таблиці — над таблицею, вирівняна за правим краєм (п. 6.5)."""
        self.blank()
        if caption:
            cap = self.p(caption, align=WD_ALIGN_PARAGRAPH.RIGHT, indent=False, line=1.0)
            _keep_with_next(cap)
        t = self.doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        t.autofit = False
        hdr = t.rows[0].cells
        for i, h in enumerate(headers):
            hdr[i].text = ""
            par = hdr[i].paragraphs[0]
            par.alignment = WD_ALIGN_PARAGRAPH.CENTER
            par.paragraph_format.first_line_indent = Cm(0)
            _no_spacing(par.paragraph_format, line=1.0)
            r = par.add_run(h)
            _set_font(r, size=size, bold=True)
        self._repeat_header(t.rows[0])
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].text = ""
                par = cells[i].paragraphs[0]
                par.alignment = (WD_ALIGN_PARAGRAPH.LEFT if (i == 0 and align_first_left)
                                 else WD_ALIGN_PARAGRAPH.CENTER)
                par.paragraph_format.first_line_indent = Cm(0)
                _no_spacing(par.paragraph_format, line=1.0)
                r = par.add_run(str(v))
                _set_font(r, size=size)
        if widths:
            self._apply_widths(t, widths)
        self.blank()
        return t

    @staticmethod
    def _apply_widths(table, widths_cm):
        """Фіксована розкладка: ширини треба записати і в клітинки, і в w:tblGrid,
        інакше LibreOffice розкладає стовпці рівномірно."""
        table.autofit = False
        tbl = table._tbl
        tblPr = tbl.find(qn("w:tblPr"))
        grid = tbl.find(qn("w:tblGrid"))
        if grid is not None:
            tbl.remove(grid)
        grid = OxmlElement("w:tblGrid")
        for w in widths_cm:
            col = OxmlElement("w:gridCol")
            col.set(qn("w:w"), str(int(Cm(w).twips)))
            grid.append(col)
        tblPr.addnext(grid)
        layout = OxmlElement("w:tblLayout")
        layout.set(qn("w:type"), "fixed")
        tblPr.append(layout)
        for row in table.rows:
            for i, w in enumerate(widths_cm):
                row.cells[i].width = Cm(w)

    @staticmethod
    def _repeat_header(row):
        trPr = row._tr.get_or_add_trPr()
        el = OxmlElement("w:tblHeader")
        el.set(qn("w:val"), "true")
        trPr.append(el)

    # ------------------------------------------------------------ титульний аркуш
    def title_line(self, text, align=WD_ALIGN_PARAGRAPH.CENTER, bold=False,
                   size=SIZE, line=1.0, underline=False, indent=False):
        par = self.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = align
        pf.first_line_indent = Cm(0) if not indent else INDENT
        _no_spacing(pf, line)
        r = par.add_run(text)
        _set_font(r, size=size, bold=bold)
        r.font.underline = underline
        return par

    def save(self, path):
        self.doc.save(path)
