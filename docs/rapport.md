# Rapport Final — Projet Intégrateur NLP & Text Mining
## Prédiction Automatique de la Sévérité CVSS des Vulnérabilités Logicielles (CVE / NVD)

**Établissement :** ENSA Béni Mellal — Cycle d'Ingénieur IAC (Semestre 3)  
**Module :** NLP & Text Mining — *De la Collecte des Données à l'Application des Modèles de Text Mining*  
**Réalisé par :** Othmane LAARICH & Mohammed KHAMRICH  
**Encadrant :** Pr. Y. MADANI  
**Année universitaire :** 2026–2027  

---

## Table des matières
1. [Introduction et problématique](#1-introduction-et-problématique)
2. [Étape 1 — Collecte des données, sécurité et traçabilité](#2-étape-1--collecte-des-données-sécurité-et-traçabilité)
3. [Étape 2 — Exploration et prétraitement NLP](#3-étape-2--exploration-et-prétraitement-nlp)
4. [Étape 3 — Représentations numériques du texte (9 méthodes)](#4-étape-3--représentations-numériques-du-texte-9-méthodes)
5. [Étape 4 — Constitution du corpus étiqueté et protocole anti-fuite](#5-étape-4--constitution-du-corpus-étiqueté-et-protocole-anti-fuite)
6. [Étape 5 — Modélisation et comparaison des 11 modèles](#6-étape-5--modélisation-et-comparaison-des-11-modèles)
7. [Étape 6 — Application en conditions réelles sur le Corpus A (2025–2026)](#7-étape-6--application-en-conditions-réelles-sur-le-corpus-a-20252026)
8. [Étape 7 — Évaluation critique, limites et guide d'amélioration](#8-étape-7--évaluation-critique-limites-et-guide-damélioration)
9. [Conclusion](#9-conclusion)

---

## 1. Introduction et problématique

Chaque jour, des dizaines de nouvelles vulnérabilités logicielles (**CVE** — *Common Vulnerabilities and Exposures*) sont publiées dans la **National Vulnerability Database (NVD)** du NIST. Avant qu'un analyste de sécurité ne rédige manuellement le vecteur d'évaluation officiel **CVSS** (*Common Vulnerability Scoring System*), une faille peut rester plusieurs jours ou semaines en statut `Received`, `Awaiting Analysis` ou `Deferred` sans aucun score de criticité, retardant la priorisation des correctifs en entreprise.

**Problématique adressée :**  
> *Dans quelle mesure des modèles de NLP et de Text Mining entraînés sur l'historique validé de la NVD peuvent-ils prédire automatiquement le niveau de sévérité CVSS (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) d'une vulnérabilité uniquement à partir de sa description textuelle en anglais ?*

Pour répondre de manière rigoureuse à cette question, l'architecture du projet repose sur la séparation entre deux corpus temporellement disjoints :
- **Corpus B (2018–2024)** : base historique consolidée et majoritairement évaluée par le NVD, utilisée pour l'entraînement, la validation et le test.
- **Corpus A (2025–2026)** : flux réel récent contenant à la fois des CVE évaluées et des CVE sans aucun score CVSS, utilisé pour l'application en conditions réelles et la mesure de la généralisation temporelle.

---

## 2. Étape 1 — Collecte des données, sécurité et traçabilité

### 2.1 Architecture de collecte (`src/collect_nvd.py`)
La collecte s'appuie sur l'API REST officielle **NVD CVE 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`), avec une conception robuste et reproductible :
- Découpage automatique en fenêtres de **`119` jours** (respectant la limite stricte de 120 jours de l'API) avec décalage de **`+1 ms`** entre fenêtres pour éviter tout doublon sur les bornes temporelles.
- Pagination maximale `resultsPerPage=2000`, temporisation de **`0,8 s`** avec clé API NVD (`50 req / 30 s` autorisées), reprise automatique sur interruption (`f.exists()`) et jusqu'à `5` tentatives sur erreur HTTP `403/429/503` ou erreur réseau.
- **Bonnes pratiques et sécurité :** la clé `NVD_API_KEY` est stockée exclusivement dans `.env` (exclu de Git via `.gitignore`), transmise par en-tête HTTP `apiKey`, et accompagnée d'un modèle public `.env.example`.

### 2.2 Bilan quantitatif de la collecte (vérifié dans `manifest.json` et `logs/collecte.log`)

| Corpus | Période couverte | Fichiers JSON | Taille brute | Enregistrements | IDs uniques | Doublons ID | Desc. EN manquantes |
|---|---|---:|---:|---:|---:|---:|---:|
| `test` | `2025-01-01` → `2025-01-10` | 1 | 4,52 Mo | 1 381 | — | — | — |
| `corpus_A` | `2025-01-01` → `2026-11-30` | 83 | 668,03 Mo | 160 041 | 160 041 | 0 | 0 |
| `corpus_B` | `2018-01-01` → `2024-12-31` | 100 | 883,20 Mo | 176 348 | 176 348 | 0 | 0 |
| **Total (A + B)** | **2018 – 2026** | **183** | **1 551,23 Mo** | **336 389** | **336 389** | **0** | **0** |

Le journal horodaté `logs/collecte.log` comporte `190` lignes avec **`0` avertissement et `0` erreur**.  
L'extraction des 183 fichiers JSON vers Parquet via `src/extract_cve.py` (en priorisant les métriques `cvssMetricV31 > V30 > V40 > V2` et la source officielle NVD `Primary` avant `Secondary`) a produit `corpus_B_raw.parquet` (`176 348 × 9`) et `corpus_A_raw.parquet` (`160 041 × 9`).

**Justification de la séparation Corpus B / Corpus A :**  
Dans `corpus_B`, `166 117` CVE disposent d'un score CVSS (dont `146 197` officiels NVD `Primary`) et seulement `11` CVE actives sont sans score. À l'inverse, `corpus_A` contient **`5 481` CVE actives sans aucun score CVSS** (en plus de `21 180` CVE en statut `Awaiting Analysis`/`Received` et `58 459` `Deferred`).

---

## 3. Étape 2 — Exploration et prétraitement NLP

### 3.1 Audit exploratoire et découvertes critiques (`src/preprocess.py`)
L'exploration sur les données extraites a révélé trois phénomènes majeurs à traiter avant toute modélisation :
1. **CVE rejetées et doublons :** `10 220` CVE `Rejected` dans Corpus B (`4 823` dans Corpus A) et `9 976` descriptions dupliquées exactement dans Corpus B (`7 377` dans Corpus A).
2. **Bruit technique :** présence d'entités HTML, balises HTML (`1 679` en B, `3 020` en A), URLs (`1 136` en B, `1 244` en A) et sauts de ligne.
3. **Fuite de données (*Data Leakage*) dans les textes :** **`3 941`** descriptions du Corpus B et **`5 303`** du Corpus A mentionnaient explicitement leur propre score ou vecteur CVSS (ex. `Score: 5.7 MEDIUM (CVSS:3.0/...)`). Laisser ces chaînes dans les textes aurait faussé l'évaluation en permettant au modèle de « lire la réponse » au lieu de comprendre la vulnérabilité.

### 3.2 Pipeline à double sortie (`text_bert` vs `text_classic`)
Plutôt que d'appliquer un nettoyage destructeur unique, deux colonnes adaptées aux familles de modèles ont été générées par `src/preprocess.py` :
- **`text_bert` (nettoyage léger) :** décodage HTML, suppression des balises HTML, URLs et **regex anti-fuite CVSS** (`RE_CVSS_VECTOR`, `RE_CVSS_SCORE`, `RE_CVSS_LABEL`), tout en préservant la ponctuation, la casse et la syntaxe naturelle nécessaires aux modèles contextuels (ELMo, DistilBERT, SecBERT, SBERT).
- **`text_classic` (normalisation complète) :** passage en minuscules, retrait des identifiants `CVE-YYYY-NNNN` et numéros de version (`RE_VERSION`), filtrage non-alphabétique, tokenisation NLTK (`punkt_tab`), retrait des stopwords anglais **en conservant les négations** (`no`, `not`, `nor`, `without`, `neither`, `never`, `none`, `cannot`, `against` — critiques en sécurité pour distinguer *authenticated* de *not authenticated*), puis lemmatisation WordNet verbe+nom protégée par `PROTECTED_TERMS` (`os`, `dos`, `ddos`, `xss`, `dns`, `tls`, `windows`, `junos`, `rce`, `sqli`, etc., évitant `dos → do` ou `os → o`).

### 3.3 Impact quantifié du prétraitement (`preprocess_stats.json`)

| Corpus | Lignes brutes | Après retrait `Rejected` | Après filtre labels | Après dédup brute | **Lignes finales (post-clean)** | Supprimées |
|---|---:|---:|---:|---:|---:|---:|
| `corpus_B` | 176 348 | 166 128 | 166 116 | 156 140 | **155 999** | 20 349 |
| `corpus_A` | 160 041 | 155 218 | 155 218 | 147 841 | **147 784** | 12 257 |

Sur `corpus_B` (`155 999` lignes finales) :
- **Vocabulaire unique :** `361 410` (brut) → `356 671` (`text_bert`) → **`82 396`** (`text_classic`, soit **-77,2 %**).
- **Longueur moyenne :** `47,90` mots (médiane `37`) → **`31,67` mots** (`text_classic`, médiane `25`).
- **Mentions CVSS :** `3 064` → **`0`** (`text_bert`) / `1` (`text_classic`).
- **URLs :** `1 125` → **`0`** (`text_classic`).

---

## 4. Étape 3 — Représentations numériques du texte (9 méthodes)

L'ensemble des **9 approches** de vectorisation du cours ont été implémentées, mesurées et comparées dans `notebooks/projet_nlp_cve.ipynb` :

| # | Méthode | Niveau | Dimension | Nature | Contextuel | Gère OOV | Résultat clé observé sur Corpus B |
|---|---|---|---:|---|---|---|---|
| 1 | **BoW (1–2 grammes)** | Document (comptage) | 20 000 | Creuse (CSR) | Non | Non | `99,803 %` zéros (`70,9 Mo` sparse vs `23,25 Go` dense) |
| 2 | **TF-IDF (1–2 grammes)** | Document (pondéré) | 20 000 | Creuse (CSR) | Non | Non | Met en évidence `xss`/`script` (`MEDIUM`) et `sql injection` (`CRITICAL`) |
| 3 | **Word2Vec (Skip-gram CVE)** | Mot | 100 | Dense `float32` | Non | Non | `20 343` mots (`181,6 s`), associe `injection → sql, sqli, blind` (`59,51 Mo` mean pool) |
| 4 | **GloVe (`wiki-gigaword-100`)** | Mot (co-occurrence) | 100 | Dense `float32` | Non | Non | `400 000` mots (`169,8 s`), **décalage de domaine prouvé** (`injection → lethal, dose, infusion`) |
| 5 | **FastText (sous-mots CVE)** | Sous-mot (n-grammes) | 100 | Dense `float32` | Non | **Oui** | `230,3 s`, gère le mot inconnu `sqliinjection_custom` (norme `1,889`) et variantes `rxss/uxss` |
| 6 | **Doc2Vec (PV-DM)** | Document | 100 | Dense `float32` | Partiel | Via `infer` | `221,0 s` (`59,51 Mo`), retrouve `CVE-2018-3811` (`cos=0,668`) proche de `CVE-2018-3810` |
| 7 | **ELMo (BiLM PyTorch)** | Mot contextuel (BiLSTM) | 256 | Dense `float32` | **Oui** | Possible (char) | Entraîné sur 15k CVE (`901,9 s`, vocab `8 002`), `cos('root' user vs dir) = 0,996` |
| 8 | **BERT (`distilbert-base-uncased`)** | Token / Phrase (Attention) | 768 | Dense `float32` | **Oui** | **Oui** (WordPiece) | Sur 1 000 CVE (`385,9 s`), sépare nettement la polysémie : `cos('root') = 0,822` |
| 9 | **SBERT (`all-MiniLM-L6-v2`)** | Phrase siamoise | 384 | Dense `float32` | **Oui** | **Oui** (WordPiece) | `140,7 s`, recherche sémantique pertinente (`cos=0,610` sur SQLi RCE) |

**Enseignement clé :** L'expérience GloVe vs Word2Vec démontre l'importance cruciale d'un entraînement sur le domaine cybersécurité : sur Wikipédia, `injection` relève du domaine médical, alors que sur le corpus NVD il relève immédiatement de l'injection SQL.

---

## 5. Étape 4 — Constitution du corpus étiqueté et protocole anti-fuite

### 5.1 Split stratifié par groupes (`train.parquet`, `val.parquet`, `test.parquet`)
Après suppression des numéros de version dans `text_classic`, des CVE d'un même logiciel ne différant que par la version (ex. *before 3.5* vs *before 3.6*) deviennent identiques. Pour empêcher qu'une quasi-copie ne soit présente à la fois dans Train et dans Test, le découpage `70 % / 15 % / 15 %` a été effectué par **groupes sur `text_classic`**, stratifié sur la sévérité :

| Split | Total CVE | `LOW` (0) | `MEDIUM` (1) | `HIGH` (2) | `CRITICAL` (3) |
|---|---:|---:|---:|---:|---:|
| **Train (~70 %)** | **109 248** | 2 078 (1,90 %) | 47 664 (43,63 %) | 42 840 (39,21 %) | 16 666 (15,26 %) |
| **Validation (~15 %)** | **23 333** | 446 (1,91 %) | 10 161 (43,55 %) | 9 160 (39,26 %) | 3 566 (15,28 %) |
| **Test (~15 %)** | **23 418** | 444 (1,90 %) | 10 200 (43,56 %) | 9 215 (39,35 %) | 3 559 (15,20 %) |
| **Total Corpus B** | **155 999** | **2 968 (1,90 %)** | **68 025 (43,61 %)** | **61 215 (39,24 %)** | **23 791 (15,25 %)** |

### 5.2 Audit anti-fuite et déséquilibre des classes
- **Audit de chevauchement :** **`0` chevauchement** vérifié entre `(Train vs Val)`, `(Train vs Test)` et `(Val vs Test)` sur les trois colonnes `cve_id`, `text_bert` et `text_classic`.
- **Déséquilibre sévère de `LOW` (`1,90 %`) :** Les poids inverses complets (`balanced`) attribuent un coefficient `13,143` à `LOW` contre `0,573` à `MEDIUM`. Des tests initiaux sur CPU ont montré qu'un poids de `13,14×` effondrait la précision de `LOW` à `12,86 %` (trop de faux positifs). Sur les modèles GPU (DL & Transformers), une pondération adoucie par racine carrée **`sqrt(balanced)`** (`~[3,625, 0,757, 0,799, 1,280]`) a offert un compromis nettement supérieur entre rappel de `LOW` et précision globale.

---

## 6. Étape 5 — Modélisation et comparaison des 11 modèles

Pour couvrir l'ensemble du spectre demandé par le sujet malgré une contrainte matérielle locale (PC sans GPU CUDA, `7,66 Go` RAM utile), les modèles ML classiques et DL séquentiels réduits ont été entraînés en local, tandis que les architectures DL séquentielles complètes (`109 248` CVE) et les Transformers (`DistilBERT` et `SecBERT`) ont été fine-tunés sur **GPU NVIDIA T4 (Google Colab)** via `notebooks/colab_gpu_train.ipynb` en précision mixte (`AMP`) et graine fixe (`seed=42`).

### 6.1 Tableau comparatif global sur le jeu de Test (`n = 23 418` CVE)

| Rang | Modèle | Famille | Représentation | Val F1-macro | Test Accuracy | Test F1-macro | Test F1-weighted | Temps (s) |
|---:|---|---|---|---:|---:|---:|---:|---:|
| **1** | **DistilBERT (Fine-Tuned)** | Transformer | `distilbert-base-uncased` (128 tok, 3 ep) | 0,6471 | **0,7441** | **0,6414** | **0,7465** | 1 048,8 |
| **2** | **SecBERT (Cyber Fine-Tuned)** | Transformer | `jackaduma/SecBERT` (128 tok, 3 ep) | **0,6472** | 0,7405 | 0,6400 | 0,7433 | 1 086,4 |
| **3** | **BiLSTM GPU (109k, 8 ep)** | DL Séquentiel | Word2Vec seq (80 tok) | 0,6251 | 0,7253 | 0,6132 | 0,7278 | 177,2 |
| **4** | **BiGRU GPU (109k, 8 ep)** | DL Séquentiel | Word2Vec seq (80 tok) | 0,6270 | 0,7206 | 0,6128 | 0,7254 | 115,6 |
| **5** | **LinearSVC (`C=0.25`)** | ML Classique | TF-IDF (25k, 1–2 gr) | 0,6069 | 0,7073 | 0,5947 | 0,7127 | 74,7 |
| **6** | **Régression Logistique (TF-IDF)** | ML Classique | TF-IDF (25k, 1–2 gr) | 0,5891 | 0,6949 | 0,5850 | 0,7058 | 44,7 |
| **7** | **Random Forest (W2V)** | ML Classique | Word2Vec mean (100d) | 0,5816 | 0,6940 | 0,5777 | 0,6902 | 175,5 |
| **8** | **Multinomial Naive Bayes** | ML Classique | TF-IDF (25k) | 0,5306 | 0,6641 | 0,5316 | 0,6623 | **0,2** |
| **9** | BiGRU (W2V, CPU 30k, 4 ep) | DL Séquentiel | Word2Vec seq (50 tok) | 0,5208 | 0,6278 | 0,5276 | 0,6435 | 284,1 |
| **10** | BiLSTM (W2V, CPU 30k, 4 ep) | DL Séquentiel | Word2Vec seq (50 tok) | 0,4966 | 0,5972 | 0,5050 | 0,6238 | 240,3 |
| **11** | Régression Logistique (W2V) | ML Classique | Word2Vec mean (100d) | 0,4293 | 0,4999 | 0,4355 | 0,5445 | 15,5 |

### 6.2 Détail par classe du modèle champion (`DistilBERT`) vs `LinearSVC` et `SecBERT`

| Classe | Support Test | `LinearSVC` F1 | `SecBERT` F1 | `DistilBERT` Précision | `DistilBERT` Rappel | **`DistilBERT` F1** |
|---|---:|---:|---:|---:|---:|---:|
| `LOW` | 444 | 0,2719 | **0,3584** | 0,3200 | **0,3964** | 0,3541 |
| `MEDIUM` | 10 200 | 0,7829 | 0,8027 | 0,8281 | 0,7868 | **0,8069** |
| `HIGH` | 9 215 | 0,6846 | 0,7215 | 0,7350 | 0,7135 | **0,7241** |
| `CRITICAL` | 3 559 | 0,6393 | 0,6772 | 0,6262 | **0,7446** | **0,6803** |
| **Global (Test)** | **23 418** | **Acc 70,73 %** | **Acc 74,05 %** | — | — | **Acc 74,41 %** |

### 6.3 Observations scientifiques majeures de l'Étape 5
1. **Hiérarchie nette des familles :** Transformers (`74,41 %`) > DL Séquentiel GPU (`72,53 %`) > ML Classique TF-IDF (`70,73 %`) > ML sur moyenne Word2Vec (`49,99 %`).
2. **Effet de la représentation :** en ML linéaire, la moyenne simple des vecteurs Word2Vec (`49,99 %`) perd l'ordre et les n-grammes critiques (`unauthenticated remote` vs `authenticated local`), là où TF-IDF bigrammes atteint `70,73 %` et le BiLSTM séquentiel `72,53 %`.
3. **Effet du volume d'entraînement :** passer le `BiLSTM` de `30 000` exemples (CPU, 4 ep) à `109 248` exemples (GPU, 8 ep) fait bondir l'Accuracy de **`+12,81` points** (`59,72 % → 72,53 %`) et le F1-macro de **`+0,1082`**.
4. **DistilBERT vs SecBERT :** `SecBERT` obtient un F1 légèrement supérieur sur la classe rare `LOW` (`0,3584` vs `0,3541`) et une Validation quasi identique (`0,6472` vs `0,6471`), tandis que `DistilBERT` l'emporte légèrement sur `Test_F1_macro` (`0,6414` vs `0,6400`) et `Test_Accuracy` (`74,41 %` vs `74,05 %`), ce qui en fait le champion retenu pour l'Étape 6.

---

## 7. Étape 6 — Application en conditions réelles sur le Corpus A (`2025–2026`)

Le modèle champion **`DistilBERT (Fine-Tuned)`** a été appliqué à l'intégralité des **`147 784` CVE nettoyées** du Corpus A (`corpus_A_predictions.parquet`).

### 7.1 Prédictions sur les `5 517` CVE sans aucun score CVSS
- **Confiance moyenne du modèle (probabilité softmax maximale) :** **`0,815` (`81,5 %`)**.
- **Répartition prédite sur ces 5 517 CVE non scorées :**
  - `LOW` : `3` CVE (`0,05 %`)
  - `MEDIUM` : `4 579` CVE (`83,00 %`)
  - `HIGH` : `899` CVE (`16,30 %`)
  - `CRITICAL` : `36` CVE (`0,65 %`)
- **Exemples qualitatifs vérifiés :**
  - `CVE-2026-125896` (`Deferred`) → **`CRITICAL` (`95,03 %`)** : absence de contrôle d'authentification et de capacité sur plugin WordPress.
  - `CVE-2026-98309` (`Received`) → **`HIGH` (`97,90 %`)** : vulnérabilité *Use-After-Free (UAF)* dans le noyau Linux (`drm/vc4`).
  - `CVE-2026-126734` (`Received`) → **`MEDIUM` (`99,40 %`)** : *Stored Cross-Site Scripting (XSS)* dans Drupal.
  - `CVE-2026-136228` (`Deferred`) → **`LOW` (`57,43 %`)** : défaut mineur de comparaison d'horodatage de signature OpenPGP dans Thunderbird.

### 7.2 Généralisation temporelle (`2018–2024` → `2025–2026`) et effet `Primary` vs `Secondary`
Sur les CVE du Corpus A disposant déjà d'une étiquette CVSS :
- **Sous-ensemble `Primary` (évaluations officielles NVD, `n = 31 468`) :** `Accuracy = 0,6813`, `F1_macro = 0,5469`.
- **Sous-ensemble `Secondary` (évaluations hétérogènes des CNA/fournisseurs, `n = 110 799`) :** `Accuracy = 0,5815`, `F1_macro = 0,4637`.

Cette différence nette de **+10 points** s'explique scientifiquement : le modèle a appris sur `Corpus B` (dont `88 %` des scores sont `Primary` NVD) la politique stricte de notation du NIST. En 2025–2026, les scores `Secondary` fournis directement par différents éditeurs (CNA) présentent une variance de sévérité plus hétérogène, expliquant l'écart entre `Primary` et `Secondary`.

---

## 8. Étape 7 — Évaluation critique, limites et guide d'amélioration

### 8.1 Analyse des matrices de confusion et gravité des erreurs (`n = 23 418`)

| Modèle | Prédiction exacte | Erreur adjacente (±1 niveau) | Erreur grave (≥ 2 niveaux) | Part des erreurs à ±1 niveau |
|---|---:|---:|---:|---:|
| ML : `LinearSVC (C=0.25)` | 70,73 % | 25,19 % | 4,08 % | 86,1 % |
| DL Seq : `BiLSTM GPU` | 72,53 % | 24,49 % | 2,98 % | 89,1 % |
| **Transformer : `DistilBERT`** | **74,41 %** | **22,86 %** | **2,72 %** | **89,4 %** |

Chez `DistilBERT`, la quasi-totalité des erreurs (`89,4 %`) se situe à **un seul niveau d'écart** (`MEDIUM ↔ HIGH` ou `HIGH ↔ CRITICAL`), et le taux de confusion critique extrême (`CRITICAL` prédit `LOW`) n'est que de **`0,1 %`**.

### 8.2 Interprétation des erreurs réelles
L'examen qualitatif des erreurs sur le jeu de Test met en évidence la limite intrinsèque du texte seul :
- `CVE-2018-3814` (*Vrai=`HIGH` → Prédit=`CRITICAL`*) : exécution de code PHP arbitraire via upload de fichier dans Craft CMS — le modèle prédit `CRITICAL` sur la présence d'exécution de code arbitraire, alors que la nécessité d'être authentifié administrateur abaisse le score CVSS à `HIGH`.
- `CVE-2017-1000487` (*Vrai=`CRITICAL` → Prédit=`HIGH`*) : injection de commandes dans `plexus-utils` — description très courte (`19` mots) sans mention explicite d'accessibilité réseau sans authentification.

### 8.3 Limites identifiées
1. **Information partielle dans les descriptions NVD :** les 8 métriques du vecteur CVSS (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`) ne sont pas systématiquement explicitées dans la prose.
2. **Déséquilibre extrême sur `LOW` (`1,90 %`) :** responsable à lui seul de l'écart entre l'Accuracy (`74,41 %`) et le F1-macro (`0,6414`).
3. **Troncature à `128` tokens sur Transformers :** en `2025–2026`, le 95e percentile atteint `162` mots (vs `112` dans Corpus B), tronquant les fins de descriptions longues.
4. **Dérive temporelle et hétérogénéité CNA (`Secondary`) :** l'apparition massive des CNA en 2025–2026 modifie le style rédactionnel et les seuils de notation.

### 8.4 Guide d'améliorations reproductibles (pour la suite du binôme)
Toute amélioration doit réutiliser les fichiers figés `train.parquet`, `val.parquet`, `test.parquet` et `corpus_A_clean.parquet` (`seed=42`, sélection sur `Val_F1_macro`) :
1. **Passage à `max_len=256` et Transformers plus performants (`microsoft/deberta-v3-base`, `roberta-base`, ou `SecBERT` sur 4–5 époques).**
2. **Intégration de la métadonnée `cwe` (non fuyarde, disponible sur >94 % des CVE sans CVSS) :** préfixer `text_bert` par `f"[{cwe}] {text_bert}"` afin de fournir au Transformer la famille de faiblesse (ex. `CWE-89`, `CWE-79`, `CWE-787`).
3. **Fonction de perte adaptée au déséquilibre et à l'ordre (`LOW < MEDIUM < HIGH < CRITICAL`) :** Focal Loss ou perte ordinale + calibration des seuils sur `val.parquet`.
4. **Ensembling (`Soft Voting`) :** fusionner les probabilités de `DistilBERT`, `SecBERT` et `LinearSVC` calibré.

---

## 9. Conclusion

Ce projet démontre la mise en œuvre complète d'une chaîne industrielle de NLP & Text Mining sur `336 389` vulnérabilités officielles issues de la NVD : collecte incrémentale sécurisée et journalisée, nettoyage sans fuite de données (`-77,2 %` de vocabulaire tout en préservant les négations et acronymes cyber), comparaison méthodique de `9` représentations vectorielles et `11` modèles issus de trois familles, jusqu'au déploiement sur `147 784` vulnérabilités récentes (`2025–2026`).

Le modèle champion **`DistilBERT (Fine-Tuned)`** atteint **`74,41 %` d'Accuracy** (`0,6414` F1-macro, `0,7465` F1-weighted), avec **`89,4 %` d'erreurs limitées à un palier adjacent** et une confiance moyenne de **`81,5 %`** sur les `5 517` vulnérabilités récentes dépourvues de score CVSS officiel.
