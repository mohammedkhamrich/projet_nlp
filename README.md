# Projet Intégrateur NLP & Text Mining — Prédiction de la Sévérité CVSS des Vulnérabilités (CVE / NVD)

**Module :** NLP & Text Mining (Cycle d'Ingénieur IACS – S3, ENSA Béni Mellal)  
**Réalisé par :** Othmane LAARICH & Mohammed KHAMRICH  
**Encadrant :** Pr. Y. MADANI — Année universitaire 2026-2027  

Ce dépôt contient l'ensemble du pipeline NLP de bout en bout permettant de collecter les vulnérabilités officielles de la **National Vulnerability Database (NVD API 2.0)**, nettoyer les textes sans fuite de données (*data leakage*), comparer **9 méthodes de représentation numérique**, entraîner et évaluer **11 modèles** (ML Classique, Deep Learning Séquentiel et Transformers), puis appliquer le modèle champion sur les CVE récentes (`2025–2026`).

---

## 1. Structure du dépôt et fichiers disponibles

```text
projet_nlp_cve/
├── .env.example                 # Modèle de configuration (sans clé secrète)
├── .gitignore                   # Exclut .env, .venv/, data/raw/, logs/ et FastText > 100 Mo
├── requirements.txt             # Dépendances Python figées (Python 3.13.7)
├── README.md                    # Ce guide (reproduction & améliorations binôme)
│
├── src/                         # Scripts Python reproductibles (Étapes 1 & 2)
│   ├── collect_nvd.py           # Collecte incrémentale NVD API 2.0 (fenêtres 119 j)
│   ├── extract_cve.py           # Extraction JSON -> Parquet plat (raw)
│   └── preprocess.py            # Nettoyage dual (text_bert & text_classic) + anti-fuite
│
├── notebooks/
│   ├── projet_nlp_cve.ipynb     # Notebook principal complet (Étapes 1 à 7, 39 cellules)
│   └── colab_gpu_train.ipynb    # Notebook GPU T4 (BiLSTM/BiGRU 109k, DistilBERT, SecBERT, Corpus A)
│
├── docs/                        # Livrables documentaires & soutenance
│   ├── collecte.md              # Documentation détaillée de la collecte (Étape 1)
│   ├── rapport.md               # Rapport scientifique & technique complet (Livrable 4)
│   └── presentation.md          # Plan de soutenance & questions/réponses jury (Livrable 5)
│
├── data/processed/              # TOUS LES CORPUS PARQUET & RÉSULTATS (prêts à l'emploi)
│   ├── corpus_B_raw.parquet     # 176 348 CVE brutes (2018-2024)
│   ├── corpus_A_raw.parquet     # 160 041 CVE brutes (2025-2026)
│   ├── corpus_B_clean.parquet   # 155 999 CVE nettoyées (référence)
│   ├── corpus_A_clean.parquet   # 147 784 CVE nettoyées (application)
│   ├── train.parquet            # 109 248 CVE (~70 %, split groupé anti-fuite)
│   ├── val.parquet              #  23 333 CVE (~15 %)
│   ├── test.parquet             #  23 418 CVE (~15 %)
│   ├── corpus_A_predictions.parquet # Prédictions DistilBERT sur 147 784 CVE récentes
│   ├── preprocess_stats.json    # Statistiques exactes du prétraitement
│   ├── results_e5_*.json        # Scores Val/Test des 11 modèles
│   └── test_preds_*.parquet     # Prédictions Test (23 418 lignes) de tous les modèles
│
└── models/                      # Modèles sauvegardés (< 100 Mo)
    ├── w2v_cve_100d.model       # Word2Vec Skip-gram 100d entraîné sur Corpus B
    ├── doc2vec_cve_100d.model*  # Doc2Vec PV-DM 100d
    ├── ml_tfidf_models.joblib   # LinearSVC, RegLog, Naive Bayes + TfidfVectorizer
    └── best_seq_model.pt        # Meilleur modèle séquentiel local
```

> **Note sur les fichiers exclus de Git (volontairement) :**
> - `.env` et `.venv/` : secrets et environnement local.
> - `data/raw/` (`~1,55 Go`, 183 JSON) : déjà intégralement extrait dans `corpus_A_raw.parquet` et `corpus_B_raw.parquet`. Re-téléchargeable via `src/collect_nvd.py`.
> - `models/ft_cve_100d.model*` (`762,94 Mo`) : dépasse la limite GitHub de `100 Mo`. Utilisé uniquement dans une cellule d'exploration FastText (Étape 3) et facilement régénérable en relançant la cellule `e3-w2v-train` de `projet_nlp_cve.ipynb`.
> - `ckpt_distilbert/` et `ckpt_secbert/` : conservés sur Google Drive (trop lourds pour GitHub).

---

## 2. Prise en main rapide pour le binôme

### Étape A — Cloner et préparer l'environnement Python
```powershell
git clone https://github.com/mohammedkhamrich/projet_nlp.git
cd projet_nlp

# Créer et activer l'environnement virtuel (Python 3.13 recommandé)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Installer les dépendances
pip install -r requirements.txt
```

### Étape B — Configuration `.env` (seulement si tu relances la collecte NVD)
```powershell
Copy-Item .env.example .env
# Éditer .env et ajouter : NVD_API_KEY=ta_cle_api_nvd
```
Tu n'as **pas besoin** de relancer la collecte ni le prétraitement pour entraîner de nouveaux modèles : `data/processed/train.parquet`, `val.parquet`, `test.parquet` et `corpus_A_clean.parquet` sont déjà fournis dans le dépôt.

### Étape C — Créer ta branche de travail Git
```powershell
git checkout -b amelio-nom-feature
```

---

## 3. Conditions expérimentales de référence (à conserver pour comparer équitablement)

Pour que tes améliorations soient **scientifiquement comparables** aux scores de référence (`DistilBERT = 74,41 % Acc / 0,6414 F1-macro`), garde impérativement les mêmes données et règles d'évaluation :

1. **Jeux de données fixes :** utilise strictement `data/processed/train.parquet` (`109 248`), `val.parquet` (`23 333`) et `test.parquet` (`23 418`).
   - Ne jamais re-splitter `corpus_B_clean.parquet` différemment (sinon la comparaison n'est plus valide).
   - Le split actuel garantit **`0` fuite** entre `Train`, `Val` et `Test` sur `cve_id`, `text_bert` et `text_classic`.
2. **Encodage des classes (`label` / `LABEL_ORDER`) :**
   `0 = LOW`, `1 = MEDIUM`, `2 = HIGH`, `3 = CRITICAL`.
3. **Colonnes d'entrée :**
   - `text_classic` → modèles BoW, TF-IDF, Word2Vec, BiLSTM/BiGRU.
   - `text_bert` → modèles Transformers (`DistilBERT`, `SecBERT`, `RoBERTa`, `DeBERTa`, etc.).
4. **Graine aléatoire & pondération :**
   - `seed = 42` (`torch.manual_seed(42)`, `random_state=42`).
   - Pondération de perte utilisée pour les GPU DL/Transformers : `sqrt(compute_class_weight('balanced', ...))` (poids `~[3.625, 0.757, 0.799, 1.280]`).
5. **Métrique de sélection :**
   - Toujours sélectionner la meilleure époque sur **`Val_F1_macro`**, puis rapporter sur `test.parquet` : `Test_Accuracy`, `Test_F1_macro`, `Test_F1_weighted` et le détail par classe.
6. **Règle d'or :** ne jamais réinjecter `cvss_score`, `cvss_version` ou les chaînes `CVSS:...` en entrée.

---

## 4. Pistes d'amélioration prioritaires à tester

Pour gagner des points de **F1-macro** (actuellement tiré vers le bas par la classe minoritaire `LOW` à `1,90 %`) et d'**Accuracy** :

1. **Allonger `max_len` sur Transformers (`128` → `256` ou `384` tokens) :** le 95e percentile des CVE récentes dépasse 160 mots ; tronquer à 128 coupe parfois la fin de la description (impact réel).
2. **Modèles Transformers plus riches (sur Colab T4 GPU) :**
   - Tester `microsoft/deberta-v3-base`, `roberta-base` ou `ehsanaghaei/SecureBERT` / `jackaduma/SecBERT` sur **4–5 époques** avec `lr=2e-5` et `max_len=256`.
3. **Enrichissement multimodal légitime (sans leakage) :**
   - Combiner `text_bert` avec l'identifiant **CWE** (`df["cwe"]`, disponible pour > 94 % des CVE sans score CVSS !), par exemple en préfixant le texte : `"[CWE-79] " + text_bert`.
4. **Cibler la classe `LOW` et l'ordinalité :**
   - Remplacer la `CrossEntropyLoss` classique par une **Focal Loss** ou une perte **ordinale** (pénaliser plus fortement `CRITICAL ↔ LOW` que `MEDIUM ↔ HIGH`), ou ajuster les seuils de probabilité (*threshold tuning*) sur `val.parquet`.
5. **Optimisation des hyperparamètres & Ensembling :**
   - Combiner les probabilités (`soft voting`) de `DistilBERT` + `SecBERT` + `LinearSVC` (TF-IDF).

---

## 5. Résultats de référence actuels (sur Test, `n = 23 418`)

| Rang | Modèle | Famille | Val F1-macro | Test Accuracy | Test F1-macro | Test F1-weighted |
|---:|---|---|---:|---:|---:|---:|
| 1 | **DistilBERT (Fine-Tuned)** | Transformer | 0.6471 | **0.7441** | **0.6414** | **0.7465** |
| 2 | **SecBERT (Cyber Fine-Tuned)** | Transformer | **0.6472** | 0.7405 | 0.6400 | 0.7433 |
| 3 | BiLSTM GPU (109k, 8 ep) | DL Séquentiel | 0.6251 | 0.7253 | 0.6132 | 0.7278 |
| 4 | BiGRU GPU (109k, 8 ep) | DL Séquentiel | 0.6270 | 0.7206 | 0.6128 | 0.7254 |
| 5 | LinearSVC (`C=0.25`, TF-IDF 25k) | ML Classique | 0.6069 | 0.7073 | 0.5947 | 0.7127 |
| 6 | Régression Logistique (TF-IDF) | ML Classique | 0.5891 | 0.6949 | 0.5850 | 0.7058 |
| 7 | Random Forest (Word2Vec 100d) | ML Classique | 0.5816 | 0.6940 | 0.5777 | 0.6902 |
| 8 | Multinomial Naive Bayes (TF-IDF) | ML Classique | 0.5306 | 0.6641 | 0.5316 | 0.6623 |
| 9 | BiGRU CPU (W2V, 30k, 4 ep) | DL Séquentiel | 0.5208 | 0.6278 | 0.5276 | 0.6435 |
| 10 | BiLSTM CPU (W2V, 30k, 4 ep) | DL Séquentiel | 0.4966 | 0.5972 | 0.5050 | 0.6238 |
| 11 | Régression Logistique (W2V 100d) | ML Classique | 0.4293 | 0.4999 | 0.4355 | 0.5445 |

---

## 6. Rappels Git pour le travail en équipe

Avant de pousser tes modifications :
```powershell
git status
```
Vérifie toujours :
1. Que `.env` et `.venv/` n'apparaissent **jamais** dans `git status`.
2. Qu'aucun fichier modifié/ajouté ne dépasse **100 Mo** (limite stricte GitHub).
3. Enregistrer systématiquement les résultats de nouveaux modèles dans `data/processed/results_e5_<nom>.json` et les métriques de reproduction dans [docs/rapport.md](docs/rapport.md).
