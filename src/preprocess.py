"""Pipeline de nettoyage et pretraitement NLP pour les corpus CVE (Etape 2).

Produit deux colonnes nettoyees complementaires :
- text_bert    : texte naturel nettoye (sans HTML, URLs, ni fuites CVSS) pour BERT/SBERT/ELMo.
- text_classic : texte normalise, tokenise, sans stopwords (hors negations) et lemmatise
                 pour BoW, TF-IDF, Word2Vec, GloVe, FastText, Doc2Vec et LSTM/GRU.

Usage :
    python src/preprocess.py
"""
import html
import json
import re
from functools import lru_cache
from pathlib import Path

import nltk
import pandas as pd
from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer
from nltk.tokenize import word_tokenize

ROOT = Path(__file__).resolve().parent.parent
PROC_DIR = ROOT / "data" / "processed"

VALID_CLASSES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

def ensure_nltk_resources():
    """Telecharge automatiquement les ressources NLTK manquantes."""
    required = (
        (("corpora/stopwords", "corpora/stopwords.zip"), "stopwords"),
        (("corpora/wordnet", "corpora/wordnet.zip"), "wordnet"),
        (("corpora/omw-1.4", "corpora/omw-1.4.zip"), "omw-1.4"),
        (("tokenizers/punkt_tab", "tokenizers/punkt_tab.zip"), "punkt_tab"),
    )
    for paths, pkg in required:
        found = False
        for res in paths:
            try:
                nltk.data.find(res)
                found = True
                break
            except LookupError:
                continue
        if not found:
            nltk.download(pkg, quiet=True)


ensure_nltk_resources()

# Mots de negation conserves car critiques en securite (ex: "not authenticated")
NEGATIONS = {"no", "not", "nor", "without", "neither", "never", "none", "cannot", "against"}
STOP_WORDS = set(stopwords.words("english")) - NEGATIONS

LEMMATIZER = WordNetLemmatizer()

# Termes et acronymes cybersécurité à ne pas déformer par la lemmatisation
PROTECTED_TERMS = {
    "os", "dos", "ddos", "xss", "ios", "iis", "dns", "tls", "cms",
    "aws", "junos", "macos", "windows", "bios", "nfs", "smb", "ssh",
    "https", "http", "csrf", "ssrf", "rce", "lfi", "rfi", "sqli",
}

# Expressions regulieres de nettoyage et d'anti-fuite (Data Leakage)
RE_HTML_TAG = re.compile(r"<[^>]+>")
RE_URL = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)
RE_CVSS_VECTOR = re.compile(r"\(?\s*CVSS\s*:\s*\d\.\d/[A-Za-z0-9:/_.-]+\s*\)?", re.IGNORECASE)
RE_CVSS_SCORE = re.compile(
    r"(?:CVSS\s*(?:v?\d\.\d\s*)?(?:Base\s*)?Score\s*(?:of\s*)?:?\s*\d+(?:\.\d+)?|"
    r"Score\s*:\s*\d+(?:\.\d+)?\s*(?:LOW|MEDIUM|HIGH|CRITICAL|NONE)?)",
    re.IGNORECASE,
)
RE_CVSS_LABEL = re.compile(r"\bCVSS\s*(?:Vector|v?\d\.\d)?\s*:?", re.IGNORECASE)
RE_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
RE_VERSION = re.compile(r"\bv?\d+(?:\.\d+){1,3}(?:-[a-z0-9]+)?\b", re.IGNORECASE)
RE_NON_ALPHA = re.compile(r"[^a-z\s]")
RE_SPACES = re.compile(r"\s+")


@lru_cache(maxsize=100_000)
def lemmatize_cached(token: str) -> str:
    """Lemmatise d'abord comme verbe puis comme nom, en preservant les acronymes cyber."""
    if token in PROTECTED_TERMS:
        return token
    v = LEMMATIZER.lemmatize(token, pos="v")
    return LEMMATIZER.lemmatize(v, pos="n")


def clean_text_bert(text: str) -> str:
    """Nettoyage leger conservant syntaxe et contexte, tout en supprimant bruit et fuites."""
    if not isinstance(text, str):
        return ""
    t = html.unescape(text)
    t = RE_HTML_TAG.sub(" ", t)
    t = RE_URL.sub(" ", t)
    t = RE_CVSS_VECTOR.sub(" ", t)
    t = RE_CVSS_SCORE.sub(" ", t)
    t = RE_CVSS_LABEL.sub(" ", t)
    t = RE_SPACES.sub(" ", t).strip()
    return t


def clean_text_classic(bert_text: str) -> str:
    """Normalisation complete : minuscules, tokenisation, stopwords (hors negations), lemmatisation."""
    t = bert_text.lower()
    t = RE_CVE_ID.sub(" ", t)
    t = RE_VERSION.sub(" ", t)
    t = RE_NON_ALPHA.sub(" ", t)
    tokens = word_tokenize(t)
    kept = []
    for tok in tokens:
        if len(tok) > 1 and tok not in STOP_WORDS:
            lem = lemmatize_cached(tok)
            if len(lem) > 1:
                kept.append(lem)
    return " ".join(kept)


def preprocess_corpus(name: str, require_valid_label: bool) -> tuple[pd.DataFrame, dict]:
    """Applique le pipeline complet sur un corpus brut extrait et retourne (df_clean, stats)."""
    df = pd.read_parquet(PROC_DIR / f"{name}_raw.parquet")
    n_raw = len(df)

    # 1. Supprimer les CVE rejetees
    df = df[df["vuln_status"] != "Rejected"].copy()
    n_active = len(df)

    # 2. Supprimer descriptions vides
    df["description"] = df["description"].fillna("").astype(str)
    df = df[df["description"].str.strip().str.len() > 0].copy()

    # 3. Filtrer les labels invalides/manquants pour le corpus de reference (Corpus B)
    if require_valid_label:
        df = df[df["severity"].isin(VALID_CLASSES)].copy()
    n_after_label = len(df)

    # 4. Supprimer les doublons exacts de description (anti Data Leakage)
    df = df.drop_duplicates(subset=["description"]).copy()
    n_after_dedup = len(df)

    # 5. Nettoyage leger (BERT) puis classique (BoW / TF-IDF / Embeddings / LSTM)
    df["text_bert"] = df["description"].map(clean_text_bert)
    df["text_classic"] = df["text_bert"].map(clean_text_classic)

    # Retirer les textes devenus vides apres nettoyage
    df = df[(df["text_bert"].str.len() > 0) & (df["text_classic"].str.len() > 0)].copy()

    # 6. Dedupliquer aussi sur text_bert (cas de descriptions ne differant que par une URL/score)
    df = df.drop_duplicates(subset=["text_bert"]).reset_index(drop=True)
    n_final = len(df)

    stats = {
        "corpus": name,
        "lignes_brutes": n_raw,
        "apres_retrait_rejected": n_active,
        "apres_filtre_labels": n_after_label,
        "apres_dedup_brute": n_after_dedup,
        "lignes_finales": n_final,
        "lignes_supprimees_total": n_raw - n_final,
    }
    return df, stats


def main():
    ensure_nltk_resources()

    all_stats = []
    for name, req_label in (("corpus_B", True), ("corpus_A", False)):
        df_clean, st = preprocess_corpus(name, require_valid_label=req_label)
        out_path = PROC_DIR / f"{name}_clean.parquet"
        df_clean.to_parquet(out_path, index=False)
        all_stats.append(st)
        print(f"{name} -> {out_path.name} : {st['lignes_brutes']} -> {st['lignes_finales']} lignes")

    (PROC_DIR / "preprocess_stats.json").write_text(
        json.dumps(all_stats, indent=2), encoding="utf-8"
    )


if __name__ == "__main__":
    main()
