# Documentation de la procédure de collecte — Projet NLP & Text Mining (CVE / NVD)

## 1. Objectif et problématique
Ce document décrit la procédure de collecte des données pour l'**Étape 1** du projet intégrateur (Module *NLP & Text Mining*, Cycle d'Ingénieur IACS – S3, ENSA Béni Mellal).

**Problématique choisie :** Prédire automatiquement le niveau de sévérité CVSS (et analyser les types de vulnérabilités) d'une faille logicielle à partir de sa description textuelle en anglais.

Pour respecter la méthodologie du projet, deux corpus distincts ont été collectés :
- **Corpus B (données de référence étiquetées, `2018-01-01` → `2024-12-31`)** : vulnérabilités historiques majoritairement analysées et validées par le NVD, utilisées pour entraîner, valider et comparer les modèles NLP.
- **Corpus A (données réelles récentes, `2025-01-01` → `2026-11-30`)** : vulnérabilités récentes (comprenant des CVE en attente d'analyse NVD ou sans score CVSS), sur lesquelles le meilleur modèle est appliqué en conditions réelles.

---

## 2. Source de données et paramètres techniques

- **Source officielle :** NIST National Vulnerability Database (NVD) — API REST CVE 2.0  
  Endpoint : `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **Script de collecte :** `src/collect_nvd.py`
- **Environnement :** Python 3.13 dans `.venv` isolé (`requirements.txt` : 99 dépendances figées, incluant `requests` et `python-dotenv`).

### Paramètres d'appel API
| Paramètre | Valeur | Justification |
|---|---|---|
| `fenetre_jours` (`STEP_DAYS`) | `119` jours | L'API NVD refuse toute plage `pubStartDate`/`pubEndDate` supérieure à 120 jours. |
| Décalage inter-fenêtres | `+1 ms` | Évite de récupérer deux fois une CVE publiée exactement sur une borne temporelle. |
| `resultsPerPage` (`PAGE_SIZE`) | `2000` | Maximum autorisé par l'API, minimisant le nombre de requêtes. |
| `DELAY` entre requêtes | `0.8 s` (avec clé) / `6.5 s` (sans clé) | Reste sous le quota NVD (50 req / 30 s avec clé, 5 req / 30 s sans clé). |
| Nouvelles tentatives (`MAX_TRIES`) | `5` | Attente progressive (`10s * attempt` sur erreur réseau, `30s * attempt` sur HTTP `403`, `429`, `503`). |
| Reprise sur interruption | Vérification `f.exists()` | Si une page JSON existe déjà sur disque, elle n'est pas retéléchargée. |

---

## 3. Commandes exécutées et reproductibilité

```powershell
# 1. Test de validation sur 10 jours
python src\collect_nvd.py --name test --start 2025-01-01 --end 2025-01-10

# 2. Collecte du Corpus A (données récentes d'application)
python src\collect_nvd.py --name corpus_A --start 2025-01-01 --end 2026-11-30

# 3. Collecte du Corpus B (données historiques de référence)
python src\collect_nvd.py --name corpus_B --start 2018-01-01 --end 2024-12-31
```

---

## 4. Bilan quantitatif et contrôle qualité (vérifié dans `notebooks/projet_nlp_cve.ipynb`)

| Corpus | Période | Fichiers JSON | Taille brute | Enregistrements | IDs uniques | Doublons | Desc. EN manquantes | Date collecte (UTC) |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `test` | `2025-01-01` → `2025-01-10` | 1 | 4,52 Mo | 1 381 | — | — | — | `2026-12-01T13:58:31Z` |
| `corpus_A` | `2025-01-01` → `2026-11-30` | 83 | 668,03 Mo | 160 041 | 160 041 | 0 | 0 | `2026-12-01T14:20:04Z` |
| `corpus_B` | `2018-01-01` → `2024-12-31` | 100 | 883,20 Mo | 176 348 | 176 348 | 0 | 0 | `2026-12-01T14:46:32Z` |
| **Total (A + B)** | **2018 – 2026** | **183** | **1 551,23 Mo** | **336 389** | **336 389** | **0** | **0** | — |

### Répartition des statuts (`vulnStatus`) et couverture des étiquettes
| Indicateur | `corpus_A` (2025–2026) | `corpus_B` (2018–2024) |
|---|---:|---:|
| `Rejected` (à filtrer à l'étape 2) | 4 823 | 10 220 |
| `Analyzed` | 61 868 | 19 373 |
| `Modified` | 12 691 | 138 964 |
| `Deferred` | 58 459 | 7 762 |
| `Undergoing Analysis` | 1 020 | 29 |
| `Awaiting Analysis` | 12 677 | 0 |
| `Received` | 8 503 | 0 |
| Avec un score CVSS (tout fournisseur) | 149 737 | 166 117 |
| Avec un score CVSS officiel NVD (`Primary`) | 32 351 | 146 197 |
| CVE actives sans aucun score CVSS | 5 481 | 11 |
| Avec identifiant CWE (`weaknesses`) | 146 862 | 165 179 |

**Constat méthodologique :** Dans `corpus_B`, la quasi-totalité des CVE actives disposent d'un score CVSS (`146 197` avec score officiel NVD `Primary`, et seulement `11` actives sans CVSS). À l'inverse, `corpus_A` comporte `5 481` CVE actives sans aucun CVSS ainsi que `21 180` CVE en statut `Awaiting Analysis` / `Received` et `58 459` `Deferred`, justifiant pleinement l'application d'un modèle NLP prédictif entraîné sur `corpus_B`.

---

## 5. Respect des bonnes pratiques de collecte

1. **Respect des conditions d'utilisation :** Utilisation de l'API officielle NVD 2.0 conformément aux recommandations du NIST.
2. **Sécurité et confidentialité des données :** Les CVE sont des données techniques publiques ne contenant aucune donnée personnelle (PII).
3. **Protection des clés API :** La clé `NVD_API_KEY` est stockée uniquement dans `.env` (exclu de Git via `.gitignore`), transmise via l'en-tête HTTP `apiKey` (et jamais dans l'URL ni dans le code source). Un modèle public `.env.example` est fourni sans secret.
4. **Respect des quotas :** Délai de `0,8 s` entre requêtes et gestion automatique des codes HTTP `403`, `429` et `503`.
5. **Documentation :** Paramètres, environnement (`requirements.txt`), notebook d'audit et présent document `docs/collecte.md`.
6. **Traçabilité :**
   - Données brutes conservées intactes dans `data/raw/<corpus>/` (`AAAAMMJJ_NNNNNN.json`).
   - Fiche d'identité `manifest.json` générée pour chaque corpus.
   - Journal complet horodaté dans `logs/collecte.log` (`190` lignes enregistrées, `0` avertissement et `0` erreur).
