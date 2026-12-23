# Rapport Final — Projet Intégrateur NLP & Text Mining
## Prédiction Automatique de la Sévérité CVSS des Vulnérabilités Logicielles (CVE / NVD)

**Établissement :** ENSA Béni Mellal — Cycle d'Ingénieur IACS (Semestre 3)  
**Module :** NLP & Text Mining — *De la Collecte des Données à l'Application des Modèles de Text Mining*  
**Réalisé par :** Othmane LAARICH & Mohammed KHAMRICH  
**Encadrant :** Pr. Y. MADANI  
**Année universitaire :** 2026–2027  

---

## Table des matières

[TOC]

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


<figure><img src="figures/eda_classes_longueurs.png" alt="Figure 1 — Distribution des classes de sévérité (Corpus B) et longueur des descriptions (Corpus B vs Corpus A)."><figcaption>Figure 1 — Distribution des classes de sévérité (Corpus B) et longueur des descriptions (Corpus B vs Corpus A).</figcaption></figure>


<figure><img src="figures/pretraitement_avant_apres.png" alt="Figure 2 — Tokens les plus fréquents et longueur des textes avant et après prétraitement (Corpus B)."><figcaption>Figure 2 — Tokens les plus fréquents et longueur des textes avant et après prétraitement (Corpus B).</figcaption></figure>

---

## 4. Étape 3 — Représentations numériques du texte (9 méthodes)

Un modèle d'apprentissage ne traite que des nombres : chaque description doit donc être convertie en vecteur. Les **9 approches** demandées ont été implémentées, mesurées et comparées dans `notebooks/projet_nlp_cve.ipynb`.

### 4.1 Principe de chaque méthode

**Représentations par fréquence (vecteurs creux)**

- **BoW (*Bag-of-Words*) :** chaque texte est décrit par le nombre d'occurrences de chaque terme du vocabulaire. L'ordre des mots est ignoré. Nous ajoutons les bigrammes pour conserver des expressions comme *buffer overflow*.
- **TF-IDF :** le comptage est multiplié par un poids de rareté, `ln((1 + N) / (1 + df)) + 1`, où `N` est le nombre de textes et `df` le nombre de textes contenant le terme. Un mot banal (*vulnerability*) est atténué, un terme spécifique (*sql injection*) est renforcé.

**Embeddings statiques (un vecteur dense fixe par mot)**

- **Word2Vec (Skip-gram) :** un petit réseau de neurones apprend à prédire les mots voisins d'un mot dans une fenêtre de 5 mots. Les mots employés dans des contextes semblables obtiennent des vecteurs proches.
- **GloVe :** les vecteurs sont ajustés pour reproduire les co-occurrences des mots comptées sur tout le corpus. Nous utilisons une version préentraînée sur Wikipédia et Gigaword.
- **FastText :** reprend Word2Vec, mais représente chaque mot par la somme de ses n-grammes de caractères. Un mot jamais vu reçoit ainsi un vecteur à partir de ses morceaux.

Pour ces trois méthodes, le vecteur d'une description est la moyenne des vecteurs de ses mots.

**Embedding de document**

- **Doc2Vec (PV-DM) :** étend Word2Vec en apprenant un vecteur propre à chaque document, utilisé avec les mots du contexte pour prédire le mot suivant.

**Représentations contextuelles (le vecteur dépend de la phrase)**

- **ELMo :** deux LSTM lisent la phrase, l'un de gauche à droite, l'autre de droite à gauche, et apprennent à prédire le mot suivant ou précédent. Le vecteur d'un mot combine les couches du réseau.
- **BERT :** un Transformer relie chaque token à tous les autres par *self-attention*. Il est préentraîné à retrouver des mots masqués, puis peut être ajusté à une tâche (*fine-tuning*). Nous utilisons DistilBERT, sa version allégée.
- **SBERT :** ajuste un modèle de type BERT avec une architecture siamoise sur des paires de phrases, afin que deux phrases de sens proche aient une similarité cosinus élevée.

### 4.2 Représentations obtenues

| # | Méthode | Niveau | Dimension | Nature | Contextuel | Gère OOV | Résultat clé observé sur Corpus B |
|---|---|---|---:|---|---|---|---|
| 1 | **BoW (1–2 grammes)** | Document (comptage) | 20 000 | Creuse (CSR) | Non | Non | `99,803 %` zéros (`70,9 Mo` sparse vs `23,25 Go` dense) |
| 2 | **TF-IDF (1–2 grammes)** | Document (pondéré) | 20 000 | Creuse (CSR) | Non | Non | Met en évidence `xss`/`script` (`MEDIUM`) et `sql injection` (`CRITICAL`) |
| 3 | **Word2Vec (Skip-gram CVE)** | Mot | 100 | Dense `float32` | Non | Non | `20 343` mots (`181,6 s`), associe `injection → sql, sqli, blind` (`59,51 Mo` mean pool) |
| 4 | **GloVe (`wiki-gigaword-100`)** | Mot (co-occurrence) | 100 | Dense `float32` | Non | Non | `400 000` mots (`169,8 s`), **décalage de domaine prouvé** (`injection → lethal, dose, infusion`) |
| 5 | **FastText (sous-mots CVE)** | Sous-mot (n-grammes) | 100 | Dense `float32` | Non | **Oui** | `230,3 s`, gère le mot inconnu `sqliinjection_custom` (norme `1,889`) et variantes `rxss/uxss` |
| 6 | **Doc2Vec (PV-DM)** | Document | 100 | Dense `float32` | Partiel | Via `infer` | `221,0 s` (`59,51 Mo`), retrouve `CVE-2018-3811` (`cos=0,668`) proche de `CVE-2018-3810` |
| 7 | **ELMo (BiLM PyTorch)** | Mot contextuel (BiLSTM) | 256 | Dense `float32` | **Oui** | Non ici (sans caractères) | Entraîné sur 15k CVE (`901,9 s`, vocab `8 002`), `cos('root' user vs dir) = 0,996` : contexte très peu capté |
| 8 | **BERT (`distilbert-base-uncased`)** | Token / Phrase (Attention) | 768 | Dense `float32` | **Oui** | **Oui** (WordPiece) | Sur 1 000 CVE (`385,9 s`), sépare nettement la polysémie : `cos('root') = 0,822` |
| 9 | **SBERT (`all-MiniLM-L6-v2`)** | Phrase siamoise | 384 | Dense `float32` | **Oui** | **Oui** (WordPiece) | `140,7 s`, recherche sémantique pertinente (`cos=0,610` sur SQLi RCE) |

<figure><img src="figures/tfidf_top_termes.png" alt="Figure 3 — Termes TF-IDF moyens les plus élevés pour chaque classe de sévérité."><figcaption>Figure 3 — Termes TF-IDF moyens les plus élevés pour chaque classe de sévérité.</figcaption></figure>

**ELMo vs BERT :** la similarité de `0,996` entre les deux occurrences de `root` montre que notre mini-BiLM (2 époques sur 15 000 descriptions, sans couche de caractères) **capte très peu le contexte**, contrairement à BERT (`0,822`) qui sépare nettement les deux sens. Ce résultat illustre l'avantage du pré-entraînement massif des Transformers sur un BiLM entraîné localement (l'ELMo original est appris sur environ un milliard de mots).

**Enseignement clé :** L'expérience GloVe vs Word2Vec démontre l'importance cruciale d'un entraînement sur le domaine cybersécurité : sur Wikipédia, `injection` relève du domaine médical, alors que sur le corpus NVD il relève immédiatement de l'injection SQL.

### 4.3 Avantages et limites

| Méthode | Avantages | Limites |
|---|---|---|
| **BoW** | Simple, rapide, interprétable | Ignore l'ordre et le sens ; les mots banals dominent |
| **TF-IDF** | Fait ressortir les termes discriminants ; léger et interprétable | Deux synonymes n'ont aucun lien ; grande dimension |
| **Word2Vec** | Capture le vocabulaire cyber (`sql` proche de `sqli`) ; vecteurs compacts | Un seul vecteur par mot ; mots inconnus ignorés ; la moyenne efface l'ordre |
| **GloVe** | Prêt à l'emploi ; vocabulaire très large (400 000 mots) | Décalage de domaine : `injection` y est un terme médical |
| **FastText** | Gère les mots inconnus et les variantes (`rxss`, `uxss`) | Rapproche parfois des mots par leur forme plutôt que par leur sens ; un seul vecteur par mot |
| **Doc2Vec** | Vecteur direct par document, sans moyenne de mots | Un nouveau texte exige une étape d'inférence, au résultat légèrement variable |
| **ELMo** | Distingue en principe les sens d'un mot selon la phrase | Lent (lecture séquentielle) ; exige un très grand corpus, d'où notre résultat faible |
| **BERT** | Contexte complet dans les deux sens ; adaptable par fine-tuning | Coûteux sans GPU ; textes tronqués (128 tokens ici) ; peu interprétable |
| **SBERT** | Phrases directement comparables ; vecteurs plus compacts que BERT | Non spécialisé en cybersécurité sans fine-tuning |

### 4.4 Choix retenus pour la modélisation

Aucune représentation n'est la meilleure dans tous les cas : elle doit convenir au modèle qui la reçoit. Trois associations ont donc été retenues pour l'étape 5.

- **TF-IDF avec les modèles classiques :** les modèles linéaires exploitent bien les vecteurs creux de grande dimension. Avec la même régression logistique, TF-IDF atteint `69,49 %` d'accuracy, contre `49,99 %` pour la moyenne Word2Vec. Cette moyenne a aussi été testée avec Random Forest (`69,40 %`).
- **Word2Vec avec BiLSTM et BiGRU :** ces réseaux lisent les vecteurs mot après mot et conservent l'ordre perdu par la moyenne.
- **BERT avec fine-tuning :** la représentation s'adapte elle-même à la prédiction de la sévérité.

GloVe, FastText, Doc2Vec, ELMo et SBERT ont servi à la comparaison des représentations ; ils n'ont pas été utilisés pour entraîner un classifieur.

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
- **Audit de chevauchement :** **`0` chevauchement exact** vérifié entre `(Train vs Val)`, `(Train vs Test)` et `(Val vs Test)` sur les trois colonnes `cve_id`, `text_bert` et `text_classic`.
- **Limite : quasi-doublons (*templates*).** Beaucoup de CVE suivent un même modèle de rédaction et ne diffèrent que par le nom du produit (ex. *« Improper Neutralization of Input During Web Page Generation… vulnerability in [plugin] »*). Ces quasi-doublons ne sont pas exclus par le split groupé : `24,6 %` des CVE de Test partagent leurs 80 premiers caractères avec une CVE de Train. Leur effet sur les scores est mesuré en section 8.2.
- **Déséquilibre sévère de `LOW` (`1,90 %`) :** Les poids inverses complets (`balanced`) attribuent un coefficient `13,143` à `LOW` contre `0,573` à `MEDIUM`. Des tests initiaux sur CPU ont montré qu'un poids de `13,14×` effondrait la précision de `LOW` à `12,86 %` (trop de faux positifs). Sur les modèles GPU (DL & Transformers), une pondération adoucie par racine carrée **`sqrt(balanced)`** (`~[3,625, 0,757, 0,799, 1,280]`) a offert un compromis nettement supérieur entre rappel de `LOW` et précision globale.


<figure><img src="figures/stratification_split.png" alt="Figure 4 — Répartition des quatre classes dans Train, Validation et Test (stratification)."><figcaption>Figure 4 — Répartition des quatre classes dans Train, Validation et Test (stratification).</figcaption></figure>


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

<figure><img src="figures/comparaison_modeles.png" alt="Figure 5 — Accuracy et F1-macro sur Test des 11 modèles."><figcaption>Figure 5 — Accuracy et F1-macro sur Test des 11 modèles.</figcaption></figure>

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
4. **Choix du champion (sur Validation, jamais sur Test) :** toutes les sélections (valeur de `C` du SVM, meilleure époque, meilleur modèle) sont faites sur `Val_F1_macro`. `SecBERT` (`0,6472`) et `DistilBERT` (`0,6471`) sont à égalité sur Validation : l'écart de `0,0001` est très inférieur à la variance d'un réentraînement. La règle fixée est : *si l'écart est < `0,001`, on retient le modèle le plus léger*. **`DistilBERT`** (6 couches Transformer contre 12, inférence environ 2× plus rapide) est donc le champion appliqué à l'Étape 6. Son score de Test (`74,41 %`) est rapporté à titre d'évaluation, pas utilisé pour le choix.

---

## 7. Étape 6 — Application en conditions réelles sur le Corpus A (`2025–2026`)

Le modèle champion **`DistilBERT (Fine-Tuned)`** a été appliqué à l'intégralité des **`147 784` CVE nettoyées** du Corpus A (`corpus_A_predictions.parquet`).

**Nature réelle du Corpus A :** au moment de la collecte, le NVD avait déjà publié un score CVSS pour **`142 267` CVE (96 %)** du Corpus A — `31 468` scores `Primary` (NVD) et `110 799` scores `Secondary` (fournis par le CNA, l'organisme qui publie la CVE). Seules **`5 517` CVE** n'ont aucun score. Le Corpus A a donc deux usages : (1) **application réelle** sur les `5 517` CVE non notées ; (2) **test de généralisation temporelle** sur des CVE de 2025–2026 jamais vues à l'entraînement (2018–2024).

### 7.1 Prédictions sur les `5 517` CVE sans aucun score CVSS
- **Confiance moyenne du modèle (probabilité softmax maximale) :** **`0,815` (`81,5 %`)**.
- **Répartition prédite sur ces 5 517 CVE non scorées :**
  - `LOW` : `3` CVE (`0,05 %`)
  - `MEDIUM` : `4 579` CVE (`83,00 %`)
  - `HIGH` : `899` CVE (`16,30 %`)
  - `CRITICAL` : `36` CVE (`0,65 %`)
- **Lecture critique :** `83 %` de `MEDIUM` contre `44 %` dans le Corpus B. Ces CVE ne sont pas représentatives : **`96 %` sont des correctifs du noyau Linux** (*« In the Linux kernel, the following vulnerability has been resolved… »*), très longs (médiane `115` mots, donc tronqués à 128 tokens) et décrivant le correctif plutôt que l'impact. Le modèle se replie alors sur la classe majoritaire. Ces prédictions sont une **aide au tri**, pas une notation officielle.
- **Exemples qualitatifs vérifiés :**
  - `CVE-2026-125896` (`Deferred`) → **`CRITICAL` (`95,03 %`)** : absence de contrôle d'authentification et de capacité sur plugin WordPress.
  - `CVE-2026-98309` (`Received`) → **`HIGH` (`97,90 %`)** : vulnérabilité *Use-After-Free (UAF)* dans le noyau Linux (`drm/vc4`).
  - `CVE-2026-126734` (`Received`) → **`MEDIUM` (`99,40 %`)** : *Stored Cross-Site Scripting (XSS)* dans Drupal.
  - `CVE-2026-136228` (`Deferred`) → **`LOW` (`57,43 %`)** : défaut mineur de comparaison d'horodatage de signature OpenPGP dans Thunderbird.

### 7.2 Généralisation temporelle (`2018–2024` → `2025–2026`) et effet `Primary` vs `Secondary`
Sur les CVE du Corpus A disposant déjà d'une étiquette CVSS :
- **Sous-ensemble `Primary` (évaluations officielles NVD, `n = 31 468`) :** `Accuracy = 0,6813`, `F1_macro = 0,5469`.
- **Sous-ensemble `Secondary` (évaluations hétérogènes des CNA/fournisseurs, `n = 110 799`) :** `Accuracy = 0,5815`, `F1_macro = 0,4637`.

| Jeu d'évaluation | n | Accuracy | F1-macro |
|---|---:|---:|---:|
| Test aléatoire 2018–2024 | 23 418 | 0,7441 | 0,6414 |
| Test propre sans templates (section 8.2) | 17 650 | 0,7262 | 0,6086 |
| Corpus A 2025–2026, scores NVD `Primary` | 31 468 | 0,6813 | 0,5469 |
| Corpus A 2025–2026, scores CNA `Secondary` | 110 799 | 0,5815 | 0,4637 |

1. **Dérive temporelle :** à source d'étiquettes identique (NVD `Primary`), l'accuracy baisse d'environ **6 points** entre le Test aléatoire et les CVE de 2025–2026. Les descriptions récentes sont plus longues (médiane `52` mots contre `37`) et couvrent de nouveaux produits : un split aléatoire surestime la performance en production.
2. **Désaccord NVD / CNA :** l'écart supplémentaire d'environ **10 points** sur les scores `Secondary` vient surtout de la source des étiquettes. Le modèle a appris sur le Corpus B (dont `87 %` des scores sont `Primary`) la façon de noter du NVD, alors que les CNA notent différemment : par exemple `11 %` de `CRITICAL` côté CNA, contre `18 %` prédits par le modèle sur ces CVE. Une partie de « l'erreur » reflète donc une incohérence entre sources plutôt qu'une erreur du modèle.


<figure><img src="figures/corpusA_distribution.png" alt="Figure 6 — Distribution des sévérités : Corpus B réel (2018–2024) vs Corpus A prédit (2025–2026)."><figcaption>Figure 6 — Distribution des sévérités : Corpus B réel (2018–2024) vs Corpus A prédit (2025–2026).</figcaption></figure>


---

## 8. Étape 7 — Évaluation critique, limites et guide d'amélioration

### 8.1 Analyse des matrices de confusion et gravité des erreurs (`n = 23 418`)

| Modèle | Prédiction exacte | Erreur adjacente (±1 niveau) | Erreur grave (≥ 2 niveaux) | Part des erreurs à ±1 niveau |
|---|---:|---:|---:|---:|
| ML : `LinearSVC (C=0.25)` | 70,73 % | 25,19 % | 4,08 % | 86,1 % |
| DL Seq : `BiLSTM GPU` | 72,53 % | 24,49 % | 2,98 % | 89,1 % |
| **Transformer : `DistilBERT`** | **74,41 %** | **22,86 %** | **2,72 %** | **89,4 %** |

<figure><img src="figures/matrices_confusion.png" alt="Figure 7 — Matrices de confusion normalisées (rappel par classe) des champions de chaque famille."><figcaption>Figure 7 — Matrices de confusion normalisées (rappel par classe) des champions de chaque famille.</figcaption></figure>

Chez `DistilBERT`, la quasi-totalité des erreurs (`89,4 %`) se situe à **un seul niveau d'écart** (`MEDIUM ↔ HIGH` ou `HIGH ↔ CRITICAL`), et le taux de confusion critique extrême (`CRITICAL` prédit `LOW`) n'est que de **`0,1 %`**.

### 8.2 Robustesse : effet des quasi-doublons (*templates*)

Une CVE de Test est considérée comme *quasi-doublon* si ses 80 premiers caractères (en minuscules) apparaissent au début d'une description de Train. C'est le cas de `5 768` CVE sur `23 418` (`24,6 %`). Les métriques ont été recalculées sur le **Test propre** (`17 650` CVE), à partir des prédictions déjà sauvegardées :

| Modèle | Acc. Test complet | Acc. quasi-doublons | Acc. Test propre | F1-macro complet | F1-macro propre |
|---|---:|---:|---:|---:|---:|
| LinearSVC (`C=0.25`) | 0,7073 | 0,7687 | 0,6872 | 0,5947 | 0,5631 |
| BiLSTM GPU | 0,7253 | 0,7826 | 0,7066 | 0,6132 | 0,5796 |
| **DistilBERT** | **0,7441** | 0,7989 | **0,7262** | **0,6414** | **0,6086** |
| SecBERT | 0,7405 | 0,7999 | 0,7211 | 0,6400 | 0,6026 |

Sur les quasi-doublons, tous les modèles sont nettement meilleurs (~`0,77–0,80`) : une partie de la performance vient de la reconnaissance de templates. Sur le Test propre, les scores baissent d'environ **2 points d'accuracy et 3 points de F1-macro**, mais **le classement des modèles est inchangé**. Les conclusions comparatives restent donc valides, et les chiffres du Test propre sont l'estimation la plus honnête sur des descriptions réellement nouvelles.


<figure><img src="figures/quasi_doublons.png" alt="Figure 8 — F1-macro sur le Test complet et sur le Test propre (sans quasi-doublons)."><figcaption>Figure 8 — F1-macro sur le Test complet et sur le Test propre (sans quasi-doublons).</figcaption></figure>

### 8.3 Interprétation des erreurs réelles
L'examen qualitatif des erreurs sur le jeu de Test met en évidence la limite intrinsèque du texte seul :
- `CVE-2018-3814` (*Vrai=`HIGH` → Prédit=`CRITICAL`*) : exécution de code PHP arbitraire via upload de fichier dans Craft CMS — le modèle prédit `CRITICAL` sur la présence d'exécution de code arbitraire, alors que la nécessité d'être authentifié administrateur abaisse le score CVSS à `HIGH`.
- `CVE-2017-1000487` (*Vrai=`CRITICAL` → Prédit=`HIGH`*) : injection de commandes dans `plexus-utils` — description très courte (`19` mots) sans mention explicite d'accessibilité réseau sans authentification.

### 8.4 Limites identifiées
1. **Information partielle dans les descriptions NVD :** les 8 métriques du vecteur CVSS (`AV`, `AC`, `PR`, `UI`, `S`, `C`, `I`, `A`) ne sont pas systématiquement explicitées dans la prose.
2. **Déséquilibre extrême sur `LOW` (`1,90 %`) :** responsable à lui seul de l'écart entre l'Accuracy (`74,41 %`) et le F1-macro (`0,6414`).
3. **Troncature à `128` tokens sur Transformers :** en `2025–2026`, le 95e percentile atteint `162` mots (vs `112` dans Corpus B), tronquant les fins de descriptions longues.
4. **Dérive temporelle et hétérogénéité CNA (`Secondary`) :** l'apparition massive des CNA en 2025–2026 modifie le style rédactionnel et les seuils de notation.
5. **Quasi-doublons :** environ un quart du Test reprend un template vu en Train, ce qui gonfle les scores d'environ 2 à 3 points (section 8.2).
6. **Embeddings non supervisés appris avant le split :** `Word2Vec`, `FastText` et `Doc2Vec` ont été entraînés sur tout le Corpus B, donc aussi sur les textes (sans étiquettes) de Validation et de Test. Cette fuite est faible mais concerne les modèles `RF/LR (W2V)` et `BiLSTM/BiGRU`.
7. **Hétérogénéité des étiquettes :** `99,8 %` viennent de CVSS v3.x, mais `312` viennent de CVSS v4.0 et `10` de CVSS v2 (dont l'échelle n'a pas de classe `CRITICAL`).

### 8.5 Difficultés rencontrées
- **Fuites cachées dans les textes bruts :** `3 064` descriptions contenaient leur propre score CVSS → nettoyage par expressions régulières.
- **Déséquilibre (`LOW = 1,90 %`) :** les poids `balanced` complets faisaient chuter la précision de `LOW` → poids adoucis `sqrt(balanced)`.
- **Contrainte matérielle (CPU, 8 Go de RAM) :** entraînement des modèles lourds sur GPU T4 (Google Colab), modèles CPU sur un sous-échantillon de 30 000 CVE.

### 8.6 Pistes d'amélioration
Toute amélioration doit réutiliser les fichiers figés `train.parquet`, `val.parquet`, `test.parquet` et `corpus_A_clean.parquet` (`seed=42`, sélection sur `Val_F1_macro`) :
1. **Passage à `max_len=256` et Transformers plus performants (`microsoft/deberta-v3-base`, `roberta-base`, ou `SecBERT` sur 4–5 époques).**
2. **Intégration de la métadonnée `cwe` (non fuyarde, disponible sur >94 % des CVE sans CVSS) :** préfixer `text_bert` par `f"[{cwe}] {text_bert}"` afin de fournir au Transformer la famille de faiblesse (ex. `CWE-89`, `CWE-79`, `CWE-787`).
3. **Fonction de perte adaptée au déséquilibre et à l'ordre (`LOW < MEDIUM < HIGH < CRITICAL`) :** Focal Loss ou perte ordinale + calibration des seuils sur `val.parquet`.
4. **Ensembling (`Soft Voting`) :** fusionner les probabilités de `DistilBERT`, `SecBERT` et `LinearSVC` calibré.
5. **Split temporel et anti-templates :** entraîner sur 2018–2022, valider sur 2023, tester sur 2024, et regrouper les quasi-doublons (*MinHash* ou similarité SBERT) avant le découpage.
6. **Réentraîner `Word2Vec` sur Train uniquement** pour supprimer la fuite non supervisée.

---

## 9. Conclusion

Ce projet démontre la mise en œuvre complète d'une chaîne industrielle de NLP & Text Mining sur `336 389` vulnérabilités officielles issues de la NVD : collecte incrémentale sécurisée et journalisée, nettoyage sans fuite de données (`-77,2 %` de vocabulaire tout en préservant les négations et acronymes cyber), comparaison méthodique de `9` représentations vectorielles et `11` modèles issus de trois familles, jusqu'au déploiement sur `147 784` vulnérabilités récentes (`2025–2026`).

Le modèle champion **`DistilBERT (Fine-Tuned)`** atteint **`74,41 %` d'Accuracy** (`0,6414` F1-macro, `0,7465` F1-weighted), avec **`89,4 %` d'erreurs limitées à un palier adjacent**. L'analyse critique nuance ce résultat : sur des descriptions réellement nouvelles (Test sans quasi-doublons) il obtient `72,6 %` d'accuracy, et sur les CVE de 2025–2026 notées par le NVD `68,1 %`. La prédiction de sévérité à partir du texte seul est donc **utile pour un premier tri** des vulnérabilités non encore notées, mais ne remplace pas l'évaluation CVSS d'un analyste. Les pistes les plus prometteuses sont l'ajout de la métadonnée CWE, un contexte plus long et un protocole d'évaluation temporel.

---

## 10. Références

**Données et normes**

- NIST, *National Vulnerability Database — CVE API 2.0*, https://nvd.nist.gov/developers/vulnerabilities
- FIRST, *Common Vulnerability Scoring System v3.1: Specification Document*, https://www.first.org/cvss/v3.1/specification-document
- MITRE, *Common Weakness Enumeration (CWE)*, https://cwe.mitre.org

**Méthodes et modèles**

- T. Mikolov et al., *Efficient Estimation of Word Representations in Vector Space*, 2013 (Word2Vec).
- J. Pennington, R. Socher, C. Manning, *GloVe: Global Vectors for Word Representation*, EMNLP 2014.
- P. Bojanowski et al., *Enriching Word Vectors with Subword Information*, TACL 2017 (FastText).
- Q. Le, T. Mikolov, *Distributed Representations of Sentences and Documents*, ICML 2014 (Doc2Vec).
- M. Peters et al., *Deep Contextualized Word Representations*, NAACL 2018 (ELMo).
- J. Devlin et al., *BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding*, NAACL 2019.
- V. Sanh et al., *DistilBERT, a distilled version of BERT*, 2019.
- N. Reimers, I. Gurevych, *Sentence-BERT: Sentence Embeddings using Siamese BERT-Networks*, EMNLP 2019.
- S. Hochreiter, J. Schmidhuber, *Long Short-Term Memory*, 1997 ; K. Cho et al., *Learning Phrase Representations using RNN Encoder–Decoder*, 2014 (GRU).
- Modèles Hugging Face `jackaduma/SecBERT`, `distilbert-base-uncased`, `sentence-transformers/all-MiniLM-L6-v2`.

**Bibliothèques :** scikit-learn, gensim, NLTK, PyTorch, Hugging Face Transformers, sentence-transformers, pandas, matplotlib, seaborn.

