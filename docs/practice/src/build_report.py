# -*- coding: utf-8 -*-
"""Звіт з практики: збірка, зміст із фактичними номерами сторінок, PDF."""
import sys, os, subprocess, shutil, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx.enum.text import WD_ALIGN_PARAGRAPH as AL, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.shared import Cm

from builder import Thesis, TEXT_W, _set_font, _no_spacing
import content_report as R

SOFFICE = "/Applications/LibreOffice.app/Contents/MacOS/soffice"
# (рівень, рядок у змісті, ключ для пошуку в тілі)
TOC = [
    (0, "Вступ", "ВСТУП"),
    (0, "Мета та завдання виробничої практики", "МЕТА ТА ЗАВДАННЯ ВИРОБНИЧОЇ ПРАКТИКИ"),
    (0, "3 Індивідуальне завдання", "3 ІНДИВІДУАЛЬНЕ ЗАВДАННЯ"),
    (1, "3.1 Тема завдання", None),
    (1, "3.2 Постановка завдання", None),
    (1, "3.3 Структура даних", None),
    (1, "3.4 Необхідні інструменти для виконання поставленої задачі", None),
    (1, "3.5 Опис програми", None),
    (0, "Висновок", "ВИСНОВОК"),
]


def contents(t, pages):
    # нову сторінку вже відкрила друга секція — ще один розрив дав би порожню
    t.struct_heading("Зміст", page_break=False)
    for i, (lvl, title, _k) in enumerate(TOC):
        par = t.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = AL.LEFT
        pf.first_line_indent = Cm(0)
        pf.left_indent = Cm(1.0 if lvl else 0.0)
        _no_spacing(pf)
        pf.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        r = par.add_run(f"{title}\t{pages.get(i, '')}")
        _set_font(r, bold=(lvl == 0))


def build(path, pages=None):
    pages = pages or {}
    t = Thesis()
    R.title_page(t)
    t.start_body()
    contents(t, pages)
    R.intro(t)
    R.goals(t)
    R.task(t)
    R.conclusion(t)
    t.save(path)
    return path


def page_texts(pdf):
    raw = subprocess.run(["pdftotext", "-layout", pdf, "-"],
                         capture_output=True, text=True, check=True).stdout
    chunks = raw.split("\f")
    if chunks and not chunks[-1].strip():
        chunks.pop()
    return [re.sub(r"\s+", " ", c).strip() for c in chunks]


def resolve(pdf):
    pages = page_texts(pdf)
    out, problems = {}, []
    for i, (lvl, title, key) in enumerate(TOC):
        if key is None:
            continue
        hits = [n for n, txt in enumerate(pages, 1) if key in txt]
        if hits:
            out[i] = hits[0]
        else:
            problems.append(title)
    start = out.get(2)
    for i, (lvl, title, key) in enumerate(TOC):
        if key is not None or start is None:
            continue
        needle = re.sub(r"\s+", " ", title)
        hits = [n for n, txt in enumerate(pages, 1) if n >= start and needle in txt]
        if hits:
            out[i] = hits[0]
        else:
            problems.append(title)
    return out, problems, len(pages)


def main(docx):
    work = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_pdf")
    pages = {}
    for attempt in range(1, 5):
        build(docx, pages)
        os.makedirs(work, exist_ok=True)
        subprocess.run([SOFFICE, "--headless", "--convert-to", "pdf",
                        "--outdir", work, docx], capture_output=True, check=True)
        pdf = os.path.join(work, os.path.basename(docx).replace(".docx", ".pdf"))
        found, problems, total = resolve(pdf)
        if problems:
            print("не знайдено заголовків:", problems)
            return 1
        if found == pages:
            shutil.copy(pdf, docx.replace(".docx", ".pdf"))
            shutil.rmtree(work, ignore_errors=True)
            print(f"прохід {attempt}: зміст збігся; сторінок — {total}")
            return 0
        print(f"прохід {attempt}: зміст уточнено; сторінок — {total}")
        pages = found
    print("зміст не збігся")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
