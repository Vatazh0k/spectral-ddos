# -*- coding: utf-8 -*-
"""Шпаргалка до захисту: що говорити на кожному слайді + окремий розділ про λ₁."""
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
GREEN = colors.HexColor("#2f7a52")
SOFT = colors.HexColor("#eef4f6")
SAND = colors.HexColor("#fdf3e0")
PINK = colors.HexColor("#fdecee")
LINE = colors.HexColor("#c9d6db")
MUTED = colors.HexColor("#5d6b70")
W = 16.4 * cm

S = {}


def styles():
    S["title"] = ParagraphStyle("t", fontName="DJV-B", fontSize=26, leading=32,
                                textColor=BLUE, alignment=TA_CENTER)
    S["sub"] = ParagraphStyle("s", fontName="DJV", fontSize=12.5, leading=18,
                              textColor=MUTED, alignment=TA_CENTER)
    S["h1"] = ParagraphStyle("h1", fontName="DJV-B", fontSize=18, leading=23,
                             textColor=BLUE, spaceBefore=20, spaceAfter=9)
    S["h2"] = ParagraphStyle("h2", fontName="DJV-B", fontSize=13, leading=17,
                             textColor=INK, spaceBefore=14, spaceAfter=6)
    S["body"] = ParagraphStyle("b", fontName="DJV", fontSize=10.5, leading=16,
                               textColor=INK, alignment=TA_JUSTIFY, spaceAfter=6)
    S["say"] = ParagraphStyle("say", parent=S["body"], fontSize=11, leading=17.5,
                              leftIndent=10, spaceAfter=8)
    S["li"] = ParagraphStyle("li", parent=S["body"], leftIndent=16,
                             bulletIndent=4, spaceAfter=3)
    S["cap"] = ParagraphStyle("c", fontName="DJV", fontSize=9, leading=13,
                              textColor=MUTED, alignment=TA_CENTER, spaceAfter=10)
    S["mono"] = ParagraphStyle("m", fontName="DJV-M", fontSize=9, leading=13.5,
                               textColor=INK, spaceAfter=0)
    S["slideno"] = ParagraphStyle("sn", fontName="DJV-B", fontSize=20, leading=22,
                                  textColor=colors.white, alignment=TA_CENTER)
    S["slidetitle"] = ParagraphStyle("st", fontName="DJV-B", fontSize=13.5,
                                     leading=17, textColor=colors.white)
    S["slidemeta"] = ParagraphStyle("sm", fontName="DJV", fontSize=9.5,
                                    leading=13, textColor=colors.HexColor("#d6e6ec"))
    S["th"] = ParagraphStyle("th", fontName="DJV-B", fontSize=9.5, leading=13,
                             textColor=INK, alignment=TA_CENTER)
    S["td"] = ParagraphStyle("td", fontName="DJV", fontSize=9.5, leading=13,
                             textColor=INK, alignment=TA_CENTER)
    S["tdl"] = ParagraphStyle("tdl", parent=S["td"], alignment=TA_LEFT)
    S["callout"] = ParagraphStyle("co", parent=S["body"], alignment=TA_LEFT,
                                  spaceAfter=0)


def P(t, st="body"):
    return Paragraph(t, S[st])


def bullets(items):
    return [Paragraph(t, S["li"], bulletText="•") for t in items]


def box(title, text, bg=SAND, border=LINE):
    inner = []
    if title:
        inner += [Paragraph(f"<b>{title}</b>", S["callout"]), Spacer(1, 4)]
    if isinstance(text, str):
        inner.append(Paragraph(text, S["callout"]))
    else:
        inner.extend(text)
    t = Table([[inner]], colWidths=[W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), 0.6, border),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    return [Spacer(1, 3), t, Spacer(1, 11)]


def code(lines, bg=colors.HexColor("#f4f6f7")):
    rows = [[Paragraph(ln.replace(" ", "&nbsp;") or "&nbsp;", S["mono"])] for ln in lines]
    t = Table(rows, colWidths=[W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), 0.5, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 1),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
    ]))
    return [Spacer(1, 4), t, Spacer(1, 11)]


def table(header, rows, widths, highlight=None):
    data = [[Paragraph(h, S["th"]) for h in header]]
    for r in rows:
        data.append([Paragraph(str(c), S["tdl"] if i == 0 else S["td"])
                     for i, c in enumerate(r)])
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), SOFT),
          ("GRID", (0, 0), (-1, -1), 0.5, LINE),
          ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
          ("TOPPADDING", (0, 0), (-1, -1), 5),
          ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    for r in (highlight or []):
        st.append(("BACKGROUND", (0, r), (-1, r), colors.HexColor("#fff4d6")))
    t.setStyle(TableStyle(st))
    return [Spacer(1, 4), t, Spacer(1, 11)]


def slide_head(n, title, secs):
    """Смужка з номером слайда, його назвою і хронометражем."""
    num = Table([[Paragraph(str(n), S["slideno"])]], colWidths=[1.5 * cm],
                rowHeights=[1.5 * cm])
    num.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), RED),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ]))
    right = [Paragraph(title, S["slidetitle"]), Spacer(1, 3),
             Paragraph(f"приблизно {secs} с", S["slidemeta"])]
    t = Table([[num, right]], colWidths=[1.5 * cm, W - 1.5 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (1, 0), (1, 0), BLUE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (1, 0), (1, 0), 12),
        ("RIGHTPADDING", (1, 0), (1, 0), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    return [Spacer(1, 8), t, Spacer(1, 9)]


def figure(path, caption, width=16.0):
    from PIL import Image as PILImage
    with PILImage.open(path) as im:
        w, h = im.size
    img = Image(path, width=width * cm, height=width * cm * h / w)
    out = [Spacer(1, 5), img]
    if caption:
        out += [Spacer(1, 4), Paragraph(caption, S["cap"])]
    return out


# ================================================================ зміст історії
def story():
    F = []

    def a(*items):
        for it in items:
            F.extend(it) if isinstance(it, list) else F.append(it)

    # ------------------------------------------------ обкладинка
    a(Spacer(1, 5.0 * cm))
    a(P("Що говорити на захисті", "title"))
    a(Spacer(1, 0.7 * cm))
    a(P("Промова до кожного з 18 слайдів,<br/>запитання комісії та окремий "
        "розділ про λ₁", "sub"))
    a(Spacer(1, 2.4 * cm))
    a(*box("Як цим користуватися",
           "Текст у блоках «Кажете» написаний так, щоб його можна було "
           "промовити вголос: короткі речення, числа словами там, де їх треба "
           "вимовляти. Це не текст для читання з аркуша — це те, що ви "
           "розповідаєте, дивлячись на комісію. Прочитайте двічі вголос із "
           "секундоміром, і третього разу аркуш уже не знадобиться.", bg=SAND))
    a(Spacer(1, 0.5 * cm))
    a(P("Урбановський Антон Сергійович · ПМіМ-23с · 2026", "cap"))
    a(PageBreak())

    # ------------------------------------------------ хронометраж
    a(P("Хронометраж", "h1"))
    a(P("Сума — приблизно 15 хвилин. Якщо регламент коротший, скорочуйте в "
        "такому порядку: спершу слайд 10 (стек) до двох речень, потім слайд 5 "
        "(завдання) до однієї фрази «усі сім виконано», потім слайд 6 "
        "(порівняння) до двох рядків таблиці. Це дає близько 11 хвилин. "
        "Слайди 9, 13 і 15 не скорочуйте ніколи — це ядро роботи."))
    a(*table(["№", "Слайд", "Секунд", "№", "Слайд", "Секунд"],
             [["1", "Титул", "30", "10", "Технології 1/3", "30"],
              ["2", "Актуальність", "60", "11", "Технології 2/3", "50"],
              ["3", "Дві форми атаки", "60", "12", "Технології 3/3", "45"],
              ["4", "Постановка задачі", "60", "13", "Теорія ★", "75"],
              ["5", "Мета і завдання", "45", "14", "Результати E1", "60"],
              ["6", "Порівняння", "50", "15", "AUC ★", "55"],
              ["7", "Новизна", "60", "16", "Продуктивність", "40"],
              ["8", "Конвеєр", "55", "17", "Висновки", "60"],
              ["9", "Вікно — це граф ★", "55", "18", "Подяка", "15"]],
             [0.8, 3.6, 1.6, 0.8, 3.6, 1.6]))
    a(*box("★ — три слайди, на яких тримається доповідь",
           "<b>Слайд 9</b> показує проблему на числах: Δ не змінився, λ₁ "
           "подвоївся. <b>Слайд 13</b> доводить, що так буде завжди, а не лише "
           "в цьому прикладі. <b>Слайд 15</b> міряє, скільки це коштує "
           "конкурентові: AUC 0,091 — гірше за монетку. Решта слайдів "
           "обслуговує ці три.", bg=SOFT))
    a(PageBreak())

    # ------------------------------------------------ слайди
    a(P("Промова до слайдів", "h1"))
    from content_slides import slides
    slides(F, a)

    # ------------------------------------------------ запитання
    a(PageBreak())
    from content_qa import qa
    qa(F, a)

    # ------------------------------------------------ лямбда
    from content_lambda import lambda_part
    lambda_part(F, a)

    return F


class Doc(BaseDocTemplate):
    HEADER = "Що говорити на захисті"

    def __init__(self, path, header=None):
        if header:
            self.HEADER = header
        super().__init__(path, pagesize=A4,
                         leftMargin=2.3 * cm, rightMargin=2.3 * cm,
                         topMargin=2.1 * cm, bottomMargin=2.0 * cm,
                         title=self.HEADER,
                         author="Урбановський А. С.")
        frame = Frame(2.3 * cm, 2.0 * cm, W, A4[1] - 4.1 * cm, id="f",
                      leftPadding=0, rightPadding=0,
                      topPadding=0, bottomPadding=0)
        self.addPageTemplates([PageTemplate(id="p", frames=[frame],
                                            onPage=self._decorate)])

    @staticmethod
    def _decorate(canvas, doc):
        if doc.page == 1:
            return
        canvas.saveState()
        canvas.setFont("DJV", 9)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(A4[0] - 2.3 * cm, 1.3 * cm, str(doc.page))
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.5)
        canvas.line(2.3 * cm, A4[1] - 1.5 * cm, A4[0] - 2.3 * cm, A4[1] - 1.5 * cm)
        canvas.drawString(2.3 * cm, A4[1] - 1.3 * cm, doc.HEADER)
        canvas.restoreState()


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        HERE, "Що говорити на захисті.pdf")
    register_fonts()
    styles()
    import build_notes
    build_notes.S = S
    Doc(out).build(story())
    print("створено", out)
