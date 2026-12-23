"""Genere docs/rapport.pdf a partir de docs/rapport.md (Markdown -> HTML -> PDF via Edge/Chrome headless).

Usage :
    python docs/build_pdf.py
Prerequis : pip install markdown ; Microsoft Edge ou Google Chrome installe.
"""
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import markdown

DOCS = Path(__file__).resolve().parent
SRC = DOCS / "rapport.md"
HTML = DOCS / "_rapport_print.html"
PDF = DOCS / "rapport.pdf"

BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "msedge", "google-chrome", "chromium",
]

CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: "Times New Roman", Times, serif; font-size: 11pt; line-height: 1.4; color: #1d2327; }
h1 { font-size: 22pt; color: #000; margin: 0 0 6pt; }
h2 { font-size: 16pt; color: #000; border-bottom: 1.5px solid #000; padding-bottom: 3pt; margin-top: 18pt; }
h3 { font-size: 13.5pt; color: #000; margin-top: 14pt; }
h4, h5, h6 { color: #000; }
h1, h2, h3, h4 { page-break-after: avoid; }
h2.section { page-break-before: always; }
code { font-family: "Times New Roman", Times, serif; font-size: 1em; background: #f2f4f7; padding: 0 2px; border-radius: 2px; }
table { border-collapse: collapse; width: 100%; margin: 8pt 0; font-size: 9.5pt; page-break-inside: avoid; }
th, td { border: 1px solid #c9d1d9; padding: 3pt 5pt; vertical-align: top; }
th { background: #e8eef5; }
tr:nth-child(even) td { background: #fafbfc; }
blockquote { border-left: 3px solid #2a6f97; margin: 8pt 0; padding: 2pt 10pt; color: #33404d; background: #f5f8fb; }
figure { margin: 10pt 0; text-align: center; page-break-inside: avoid; }
figure img { max-width: 100%; max-height: 85mm; }
figcaption { font-size: 10pt; color: #555; font-style: italic; margin-top: 3pt; }
hr { display: none; }
.cover { height: 250mm; display: flex; flex-direction: column; justify-content: center; text-align: center; page-break-after: always; }
.cover .logo { width: 70mm; margin: 0 auto 8mm; }
.cover .school { font-size: 13pt; color: #000; margin-bottom: 24mm; }
.cover h1 { font-size: 26pt; }
.cover .subtitle { font-size: 15pt; color: #000; margin: 6mm 0 25mm; }
.cover .meta { font-size: 12pt; line-height: 1.9; }
.cover .authors { font-size: 14pt; font-weight: 600; margin-bottom: 6mm; }
.toctitle { font-size: 16pt; color: #000; font-weight: 600; border-bottom: 1.5px solid #000; padding-bottom: 3pt; margin-bottom: 8pt; }
.toc ul { list-style: none; padding-left: 14pt; }
.toc > ul { padding-left: 0; }
.toc a { color: #1d2327; text-decoration: none; }
a { color: #2a6f97; }
"""


LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+\.)\s")


def add_blank_line_before_lists(md: str) -> str:
    """Python-Markdown exige une ligne vide avant une liste (contrairement a GitHub)."""
    out = []
    for line in md.split("\n"):
        prev = out[-1] if out else ""
        if LIST_ITEM.match(line) and prev.strip() and not LIST_ITEM.match(prev) and not prev.startswith(("|", "  ")):
            out.append("")
        out.append(line)
    return "\n".join(out)


def build_html() -> str:
    text = SRC.read_text(encoding="utf-8")
    body_md = text[text.index("## Table des matières"):].replace("## Table des matières\n", "", 1)
    body = markdown.markdown(
        add_blank_line_before_lists(body_md),
        extensions=["tables", "toc", "md_in_html", "sane_lists"],
        extension_configs={"toc": {"toc_depth": "2-3", "title": "Table des matières"}},
    )
    # saut de page avant chaque grande partie numerotee (## 1. ... ## 10.)
    for i in range(1, 11):
        body = body.replace(f'<h2 id="{i}-', f'<h2 class="section" id="{i}-')
    cover = """
<div class="cover">
  <img class="logo" src="figures/logo_ensabm.png" alt="Logo de l'ENSA Béni Mellal">
  <div class="school">Université Sultan Moulay Slimane<br>École Nationale des Sciences Appliquées — Béni Mellal<br>Cycle d'Ingénieur IACS — Semestre 3</div>
  <h1>Prédiction automatique de la sévérité CVSS des vulnérabilités logicielles (CVE / NVD)</h1>
  <div class="subtitle">Projet intégrateur — NLP &amp; Text Mining<br>De la collecte des données à l'application des modèles</div>
  <div class="meta">
    <div class="authors">Réalisé par : Othmane LAARICH &amp; Mohammed KHAMRICH</div>
    Encadrant : Pr. Y. MADANI<br>
    Année universitaire 2026–2027
  </div>
</div>"""
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8">
<title>Rapport — Prédiction de la sévérité CVSS (CVE/NVD)</title><style>{CSS}</style></head>
<body>{cover}<div class="toc-wrap">{body}</div></body></html>"""


def find_browser() -> str:
    for b in BROWSERS:
        if Path(b).exists() or shutil.which(b):
            return b
    raise SystemExit("Edge ou Chrome introuvable : installez l'un des deux.")


def main():
    # Impression dans un dossier temporaire local : le navigateur headless n'ecrit pas
    # toujours sur les lecteurs reseau/amovibles, et un profil vierge evite qu'une
    # fenetre deja ouverte intercepte la commande.
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        shutil.copytree(DOCS / "figures", work / "figures")
        html, pdf = work / HTML.name, work / PDF.name
        html.write_text(build_html(), encoding="utf-8")
        subprocess.run([
            find_browser(), "--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
            f"--user-data-dir={work / 'profile'}", f"--print-to-pdf={pdf}", html.as_uri(),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
        # le lanceur peut rendre la main avant la fin de l'impression
        for _ in range(120):
            if pdf.exists() and pdf.stat().st_size > 0:
                time.sleep(1)
                break
            time.sleep(1)
        if not pdf.exists():
            raise SystemExit("Le navigateur n'a pas produit de PDF.")
        shutil.copyfile(pdf, PDF)
    print(f"PDF genere : {PDF} ({PDF.stat().st_size / 1024:.0f} Ko)")


if __name__ == "__main__":
    main()
