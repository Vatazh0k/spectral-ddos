# -*- coding: utf-8 -*-
"""Найпростіше пояснення роботи — для тих, хто чує про це вперше.
Без формул, без матриць, без слова «спектр»."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "explainer"))

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY, TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph,
                                Spacer, Image, Table, TableStyle, PageBreak)

from build_explainer import register_fonts

INK = colors.HexColor("#1a1a1a")
BLUE = colors.HexColor("#1f6f8b")
RED = colors.HexColor("#c1434f")
SOFT = colors.HexColor("#eef4f6")
SAND = colors.HexColor("#fdf3e0")
LINE = colors.HexColor("#c9d6db")
MUTED = colors.HexColor("#5d6b70")
FIG = os.path.join(HERE, "figures")
W = 16.0 * cm

S = {}


def styles():
    S["title"] = ParagraphStyle("t", fontName="DJV-B", fontSize=28, leading=35,
                                textColor=BLUE, alignment=TA_CENTER)
    S["sub"] = ParagraphStyle("s", fontName="DJV", fontSize=13, leading=20,
                              textColor=MUTED, alignment=TA_CENTER)
    S["h1"] = ParagraphStyle("h1", fontName="DJV-B", fontSize=17, leading=23,
                             textColor=BLUE, spaceBefore=20, spaceAfter=10)
    S["body"] = ParagraphStyle("b", fontName="DJV", fontSize=11.5, leading=18.5,
                               textColor=INK, alignment=TA_JUSTIFY, spaceAfter=9)
    S["big"] = ParagraphStyle("big", parent=S["body"], fontSize=13.5, leading=21,
                              textColor=INK, alignment=TA_LEFT, spaceAfter=11)
    S["li"] = ParagraphStyle("li", parent=S["body"], leftIndent=18,
                             bulletIndent=5, spaceAfter=5)
    S["cap"] = ParagraphStyle("c", fontName="DJV", fontSize=9.5, leading=14,
                              textColor=MUTED, alignment=TA_CENTER, spaceAfter=12)
    S["co"] = ParagraphStyle("co", parent=S["body"], alignment=TA_LEFT, spaceAfter=0)
    S["th"] = ParagraphStyle("th", fontName="DJV-B", fontSize=10.5, leading=14,
                             textColor=INK, alignment=TA_CENTER)
    S["td"] = ParagraphStyle("td", fontName="DJV", fontSize=10.5, leading=14,
                             textColor=INK, alignment=TA_CENTER)
    S["tdl"] = ParagraphStyle("tdl", parent=S["td"], alignment=TA_LEFT)


def P(t, st="body"):
    return Paragraph(t, S[st])


def bullets(items):
    return [Paragraph(t, S["li"], bulletText="—") for t in items]


def box(title, text, bg=SAND, border=LINE):
    inner = []
    if title:
        inner += [Paragraph(f"<b>{title}</b>", S["co"]), Spacer(1, 5)]
    inner.append(Paragraph(text, S["co"]))
    t = Table([[inner]], colWidths=[W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), 0.6, border),
        ("LEFTPADDING", (0, 0), (-1, -1), 14),
        ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))
    return [Spacer(1, 4), t, Spacer(1, 13)]


def table(header, rows, widths):
    data = [[Paragraph(h, S["th"]) for h in header]]
    for r in rows:
        data.append([Paragraph(str(c), S["tdl"] if i == 0 else S["td"])
                     for i, c in enumerate(r)])
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SOFT),
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return [Spacer(1, 4), t, Spacer(1, 13)]


def figure(name, caption, width=16.0):
    from PIL import Image as PILImage
    path = os.path.join(FIG, name)
    with PILImage.open(path) as im:
        w, h = im.size
    img = Image(path, width=width * cm, height=width * cm * h / w)
    out = [Spacer(1, 6), img]
    if caption:
        out += [Spacer(1, 5), Paragraph(caption, S["cap"])]
    return out


class Doc(BaseDocTemplate):
    def __init__(self, path):
        super().__init__(path, pagesize=A4,
                         leftMargin=2.5 * cm, rightMargin=2.5 * cm,
                         topMargin=2.2 * cm, bottomMargin=2.0 * cm,
                         title="Про що ця робота", author="Урбановський А. С.")
        frame = Frame(2.5 * cm, 2.0 * cm, W, A4[1] - 4.2 * cm, id="f",
                      leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        self.addPageTemplates([PageTemplate(id="p", frames=[frame],
                                            onPage=self._decorate)])

    @staticmethod
    def _decorate(canvas, doc):
        if doc.page == 1:
            return
        canvas.saveState()
        canvas.setFont("DJV", 9)
        canvas.setFillColor(MUTED)
        canvas.drawCentredString(A4[0] / 2, 1.3 * cm, str(doc.page))
        canvas.restoreState()


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, "Про що ця робота.pdf")
    register_fonts()
    styles()
    import build_simple
    build_simple.S = S
    from content_simple import story
    Doc(out).build(story(P, bullets, box, table, figure))
    print("створено", out)
