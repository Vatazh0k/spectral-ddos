# -*- coding: utf-8 -*-
"""Збирає роботу, вимірює сторінки заголовків у PDF і перебудовує зміст,
поки нумерація не збіжиться. Будує документ ПЕРЕД кожним вимірюванням,
інакше вимірюється попередня версія."""
import subprocess, sys, os, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build import build
from resolve_pages import resolve

SOFFICE = "/Applications/LibreOffice.app/Contents/MacOS/soffice"
DOCX = os.path.expanduser("~/Desktop/University/spectral-ddos/docs/thesis/magistratura.docx")
WORK = os.path.dirname(os.path.abspath(__file__))


def to_pdf(docx, outdir):
    os.makedirs(outdir, exist_ok=True)
    subprocess.run([SOFFICE, "--headless", "--convert-to", "pdf", "--outdir", outdir, docx],
                   capture_output=True, check=True)
    return os.path.join(outdir, os.path.basename(docx).replace(".docx", ".pdf"))


def main():
    pages = {}
    for attempt in range(1, 5):
        build(DOCX, pages)
        pdf = to_pdf(DOCX, os.path.join(WORK, f"pdf_pass{attempt}"))
        found, problems, total = resolve(pdf)
        if problems:
            print("НЕРОЗВ'ЯЗАНІ ЗАГОЛОВКИ:")
            for p in problems:
                print("   ", p)
            return 1
        if found == pages:
            shutil.copy(pdf, DOCX.replace(".docx", ".pdf"))
            print(f"прохід {attempt}: нумерація збіглася; сторінок у роботі — {total}")
            return 0
        print(f"прохід {attempt}: нумерація уточнена; сторінок — {total}")
        pages = found
    print("нумерація не збіглася за чотири проходи")
    return 1


if __name__ == "__main__":
    sys.exit(main())
