# -*- coding: utf-8 -*-
"""Пошук фактичних номерів сторінок заголовків у згенерованому PDF."""
import re, subprocess, sys
from toc_data import TOC


def page_texts(pdf):
    raw = subprocess.run(["pdftotext", "-layout", pdf, "-"],
                         capture_output=True, text=True, check=True).stdout
    chunks = raw.split("\f")
    if chunks and not chunks[-1].strip():
        chunks.pop()          # pdftotext лишає порожній хвіст після останньої сторінки
    return chunks


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


def resolve(pdf):
    pages = [norm(p) for p in page_texts(pdf)]
    out, problems = {}, []
    # 1) структурні елементи й розділи — за великими літерами (у змісті вони малими)
    for i, (lvl, title, key, parent) in enumerate(TOC):
        if key is None:
            continue
        found = [n for n, txt in enumerate(pages, 1) if norm(key) in txt]
        if not found:
            problems.append(("не знайдено", title, key)); continue
        out[i] = found[0]
    # 2) підрозділи — шукаємо від сторінки їхнього розділу й далі
    for i, (lvl, title, key, parent) in enumerate(TOC):
        if key is not None:
            continue
        start = out.get(parent)
        if start is None:
            problems.append(("немає розділу", title, parent)); continue
        needle = norm(title)
        found = [n for n, txt in enumerate(pages, 1) if n >= start and needle in txt]
        if not found:
            problems.append(("не знайдено підрозділ", title, None)); continue
        out[i] = found[0]
    return out, problems, len(pages)


if __name__ == "__main__":
    pages, problems, total = resolve(sys.argv[1])
    print(f"сторінок у документі: {total}")
    print(f"розвʼязано заголовків: {len(pages)} з {len(TOC)}")
    for kind, title, extra in problems:
        print("  ПРОБЛЕМА:", kind, "|", title, "|", extra)
    for i, (lvl, title, _k, _p) in enumerate(TOC):
        if lvl == 0:
            print(f"  с. {pages.get(i,'?'):>4}  {title}")
