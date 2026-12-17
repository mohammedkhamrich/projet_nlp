"""Extraction des fichiers JSON bruts NVD vers des tables Parquet structurees.

Usage :
    python src/extract_cve.py
"""
import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
OUT_DIR = ROOT / "data" / "processed"

CVSS_PRIORITY = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def extract_cvss(metrics: dict) -> tuple:
    """Retourne (version, score, severity, source_type) selon la priorite NVD."""
    for key in CVSS_PRIORITY:
        entries = metrics.get(key)
        if not entries:
            continue
        # Privilegier l'evaluation officielle NVD (Primary) sur celle du CNA (Secondary)
        ordered = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        best = ordered[0]
        cvss_data = best.get("cvssData", {})
        version = cvss_data.get("version") or key.replace("cvssMetricV", "")
        score = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity") or best.get("baseSeverity")
        source_type = best.get("type")
        return str(version), score, severity, source_type
    return None, None, None, None


def extract_cwe(weaknesses: list) -> str | None:
    """Retourne le premier identifiant CWE-xxx ; a defaut, la valeur NVD (NVD-CWE-noinfo / NVD-CWE-Other)."""
    fallback = None
    for w in weaknesses:
        for desc in w.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                return val
            if val and fallback is None:
                fallback = val
    return fallback


def parse_corpus(name: str) -> pd.DataFrame:
    """Lit tous les JSON bruts d'un corpus et retourne un DataFrame plat."""
    files = sorted((RAW_DIR / name).glob("2*.json"))
    rows = []
    for path in files:
        payload = json.loads(path.read_text(encoding="utf-8"))
        for item in payload.get("vulnerabilities", []):
            cve = item["cve"]
            desc_en = next(
                (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
            ver, score, sev, src_type = extract_cvss(cve.get("metrics", {}))
            rows.append({
                "cve_id": cve["id"],
                "published": cve.get("published"),
                "vuln_status": cve.get("vulnStatus"),
                "description": desc_en,
                "cvss_version": ver,
                "cvss_score": score,
                "severity": sev,
                "cvss_source": src_type,
                "cwe": extract_cwe(cve.get("weaknesses", [])),
            })
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], errors="coerce", utc=True)
    return df


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("corpus_B", "corpus_A"):
        df = parse_corpus(name)
        out_path = OUT_DIR / f"{name}_raw.parquet"
        df.to_parquet(out_path, index=False)
        print(f"{name} -> {out_path.name} : {len(df)} lignes, {df.shape[1]} colonnes")


if __name__ == "__main__":
    main()
