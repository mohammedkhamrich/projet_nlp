"""Collecte des CVE via l'API NVD 2.0.

Usage :
    python src/collect_nvd.py --name corpus_A --start 2025-01-01 --end 2026-11-30
"""
import os
import time
import json
import logging
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

# --- Configuration -----------------------------------------------------------
load_dotenv()                                  # lit le fichier .env
API_KEY = os.getenv("NVD_API_KEY")             # None si la cle est absente
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000                               # maximum autorise par l'API
STEP_DAYS = 119                                # l'API limite a 120 jours
DELAY = 0.8 if API_KEY else 6.5                # pause entre requetes (quota)
MAX_TRIES = 5
RETRY_CODES = (403, 429, 503)                  # quota depasse / serveur occupe

# --- Journalisation ----------------------------------------------------------
Path("logs").mkdir(exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler("logs/collecte.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("collecte")


def windows(start, end):
    """Decoupe [start, end] en fenetres de 119 jours maximum."""
    cur = start
    while cur < end:
        nxt = min(cur + timedelta(days=STEP_DAYS), end)
        yield cur, nxt
        cur = nxt + timedelta(milliseconds=1)  # evite de dupliquer la borne


def fetch(params):
    """Un appel API, avec nouvelles tentatives en cas de probleme temporaire."""
    headers = {"apiKey": API_KEY} if API_KEY else {}
    for attempt in range(1, MAX_TRIES + 1):
        try:
            r = requests.get(URL, params=params, headers=headers, timeout=60)
        except (requests.ConnectionError, requests.Timeout) as e:
            log.warning("Erreur reseau : %s (tentative %s)", e, attempt)
            time.sleep(10 * attempt)
            continue
        if r.status_code == 200:
            return r.json()
        if r.status_code in RETRY_CODES:
            wait = 30 * attempt
            log.warning("HTTP %s, attente de %ss (tentative %s)",
                        r.status_code, wait, attempt)
            time.sleep(wait)
            continue
        r.raise_for_status()                   # autre erreur : on s'arrete net
    raise RuntimeError(f"Echec apres {MAX_TRIES} tentatives : {params}")


def main():
    ap = argparse.ArgumentParser(description="Collecte NVD")
    ap.add_argument("--name", required=True, help="corpus_A, corpus_B ou test")
    ap.add_argument("--start", required=True, help="date de debut YYYY-MM-DD")
    ap.add_argument("--end", required=True, help="date de fin YYYY-MM-DD")
    args = ap.parse_args()

    start = datetime.fromisoformat(args.start)
    end = datetime.fromisoformat(args.end).replace(hour=23, minute=59, second=59)
    out = Path("data/raw") / args.name
    out.mkdir(parents=True, exist_ok=True)

    if not API_KEY:
        log.warning("Aucune cle API : collecte lente (5 requetes / 30 s)")
    log.info("Debut collecte %s (%s -> %s), cle API : %s",
             args.name, args.start, args.end, "oui" if API_KEY else "non")

    n_cve, n_files = 0, 0
    for w_start, w_end in windows(start, end):
        idx = 0
        while True:
            f = out / f"{w_start:%Y%m%d}_{idx:06d}.json"
            if f.exists():                     # reprise : page deja telechargee
                data = json.loads(f.read_text(encoding="utf-8"))
            else:
                params = {
                    "pubStartDate": w_start.isoformat(timespec="milliseconds"),
                    "pubEndDate": w_end.isoformat(timespec="milliseconds"),
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": idx,
                }
                data = fetch(params)
                f.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                time.sleep(DELAY)              # respect du quota
            n_files += 1
            n_cve += len(data["vulnerabilities"])
            idx += PAGE_SIZE
            log.info("fenetre %s : %s/%s CVE recuperees",
                     w_start.date(), min(idx, data["totalResults"]),
                     data["totalResults"])
            if idx >= data["totalResults"]:
                break

    manifest = {
        "corpus": args.name,
        "source": URL,
        "periode": [args.start, args.end],
        "date_collecte_utc": datetime.now(timezone.utc).isoformat(),
        "resultsPerPage": PAGE_SIZE,
        "fenetre_jours": STEP_DAYS,
        "cle_api_utilisee": bool(API_KEY),
        "fichiers": n_files,
        "enregistrements": n_cve,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    log.info("Termine : %s enregistrements dans %s fichiers", n_cve, n_files)


if __name__ == "__main__":
    main()