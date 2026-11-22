# -*- coding: utf-8 -*-
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from docx.enum.text import WD_ALIGN_PARAGRAPH as AL, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.shared import Cm, Pt

from builder import Thesis, TEXT_W, _set_font, _no_spacing
from toc_data import TOC
import content_front as front
import content_intro as intro_mod
import content_ch1, content_ch2, content_ch3, content_ch4, content_back


def contents(t, pages):
    t.struct_heading("Зміст")
    for i, (lvl, title, _key, _parent) in enumerate(TOC):
        par = t.doc.add_paragraph()
        pf = par.paragraph_format
        pf.alignment = AL.LEFT
        pf.first_line_indent = Cm(0)
        pf.left_indent = Cm({0: 0.0, 1: 1.0, 2: 2.0}[lvl])
        _no_spacing(pf)
        pf.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
        num = pages.get(i, "")
        r = par.add_run(f"{title}\t{num}")
        _set_font(r, bold=(lvl == 0))


def build(out_path, pages=None):
    pages = pages or {}
    t = Thesis()
    front.title_page(t)
    t.start_body()
    front.task_page(t)
    contents(t, pages)
    front.abbreviations(t)
    intro_mod.intro(t)
    content_ch1.chapter1(t)
    content_ch2.chapter2(t)
    content_ch3.chapter3(t)
    content_ch4.chapter4(t)
    content_back.conclusions(t)
    content_back.references(t)
    content_back.appendix_a(t)
    content_back.appendix_b(t)
    t.save(out_path)
    return out_path


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/thesis.docx"
    build(out)
    print("створено", out)
