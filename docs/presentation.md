# Support de Soutenance — Projet Intégrateur NLP & Text Mining
## Prédiction de la Sévérité CVSS des Vulnérabilités Logicielles (CVE / NVD)

**Durée cible :** 12 à 15 minutes + 5 minutes de questions  
**Visuels à intégrer :** directement exportables depuis les sorties graphiques de `notebooks/projet_nlp_cve.ipynb`.

---

## Plan détaillé des diapositives (11 slides)

### Slide 1 — Page de titre
- **Titre :** Prédiction Automatique de la Sévérité CVSS des Vulnérabilités (CVE) par NLP & Text Mining
- **Sous-titre :** De la Collecte NVD API 2.0 à la Comparaison de 11 Modèles (ML, DL Séquentiel, Transformers)
- **Réalisé par :** Othmane LAARICH & Mohammed KHAMRICH
- **Contexte :** ENSA Béni Mellal — Cycle d'Ingénieur IAC S3 — Encadrant : Pr. Y. MADANI (2026–2027)
- **Message oral :** Présenter l'objectif : automatiser le triage de criticité des vulnérabilités dès leur publication avant même la notation manuelle CVSS.

### Slide 2 — Problématique et architecture Corpus B / Corpus A
- **Constat métier :** Sur `corpus_A` (2025–2026), **`5 481` CVE actives** (nettoyées à `5 517` avec un champ manquant) et `21 180` CVE en statut `Awaiting Analysis` / `Received` n'ont aucun score CVSS.
- **Architecture à deux corpus :**
  - **Corpus B (2018–2024)** : `176 348` brutes → `155 999` nettoyées (Apprentissage, Validation, Test).
  - **Corpus A (2025–2026)** : `160 041` brutes → `147 784` nettoyées (Application réelle & généralisation temporelle).

### Slide 3 — Étape 1 : Collecte API NVD 2.0, Traçabilité et Sécurité
- **Points clés :** Script `src/collect_nvd.py`, fenêtres `119 j` (`+1 ms`), reprise sur interruption, clé API sécurisée dans `.env` (`.gitignore`), `183` fichiers JSON (`1 551,23 Mo`), `0` doublon ID, `0` description EN manquante, `190` lignes de logs sans erreur.

### Slide 4 — Étape 2 : Nettoyage dual & Détection de Data Leakage
- **Visuel :** Graphique comparatif avant/après nettoyage + Top 15 lemmes (notebook cellule `e2-compare-plots`).
- **Découverte clé :** `3 941` CVE (Corpus B) et `5 303` (Corpus A) contenaient déjà leur score/vecteur CVSS dans le texte brut → supprimés par regex anti-fuite.
- **Double sortie :** `text_bert` (syntaxe intacte) vs `text_classic` (lemmatisé, négations conservées, vocabulaire réduit de `361 410` à **`82 396`**, `-77,2 %`).

### Slide 5 — Étape 3 : Benchmark des 9 représentations numériques
- **Tableau synthétique :** BoW, TF-IDF (`99,8 %` sparse), Word2Vec, GloVe, FastText, Doc2Vec, ELMo, DistilBERT, SBERT.
- **Preuve visuelle / exemple marquant :**
  - **GloVe (Wikipédia)** associe `injection → lethal, dose, infusion` (médical) alors que **Word2Vec CVE** associe `injection → sql, sqli, blind`.
  - **DistilBERT** distingue la polysémie (`root user` vs `web root directory`, cosinus `0,822`).

### Slide 6 — Étape 4 : Protocole d'évaluation strict (Anti-Leakage & Déséquilibre)
- **Split par groupes (`text_classic`) :** Train `109 248` / Val `23 333` / Test `23 418` avec **`0` chevauchement** (`cve_id`, `text_bert`, `text_classic`).
- **Défi majeur :** Classe `LOW = 1,90 %` (`444` CVE en Test). Solution retenue : pondération adoucie `sqrt(balanced)` évitant l'effondrement de précision.

### Slide 7 — Étape 5 : Comparaison globale des 11 modèles (3 familles)
- **Visuel :** Graphique en barres horizontales comparant les 11 modèles (`e5-final-compare`).
- **Chiffres clés (Test `n = 23 418`) :**
  1. **DistilBERT (Fine-Tuned)** : **Acc `74,41 %`**, **F1-macro `0,6414`**, F1-weighted `0,7465`
  2. **SecBERT (Cyber)** : Acc `74,05 %`, F1-macro `0,6400`
  3. **BiLSTM GPU (109k, 8 ep)** : Acc `72,53 %`, F1-macro `0,6132`
  4. **LinearSVC (TF-IDF 25k)** : Acc `70,73 %`, F1-macro `0,5947`
  11. Régression Logistique (W2V mean) : Acc `49,99 %` (preuve que la moyenne détruit l'ordre des mots).

### Slide 8 — Contraintes matérielles & Ingénierie hybride CPU/GPU
- **Problème rencontré :** PC local sans GPU CUDA et `7,66 Go` RAM (`BiLSTM` complet ou `DistilBERT` infaisables en temps raisonnable sur CPU).
- **Solution professionnelle :** Pipeline modulaire en Parquet permettant d'exécuter ML/baselines en local et de déporter l'entraînement complet DL/Transformers sur **Google Colab T4 GPU (`AMP`)** avec réintégration des prédictions dans le notebook local.

### Slide 9 — Étape 6 : Application réelle sur Corpus A (`2025–2026`, `n = 147 784`)
- **Visuel :** Histogramme comparatif Corpus B réel vs Corpus A prédit (`e6-apply-analysis`).
- **Résultats clés :**
  - Sur les **`5 517` CVE sans score CVSS** : confiance moyenne **`81,5 %`**, prédictions cohérentes (ex. `CVE-2026-125896` sans auth → `CRITICAL` à `95,03 %`).
  - Généralisation `Primary` NVD (`68,13 %`) vs `Secondary` CNA (`58,15 %`) → le modèle capture fidèlement le standard officiel du NVD.

### Slide 10 — Étape 7 : Matrices de confusion et analyse fine des erreurs
- **Visuel :** Les 3 matrices de confusion normalisées (`LinearSVC` vs `BiLSTM GPU` vs `DistilBERT`).
- **Argument fort :** `DistilBERT` fait **`89,4 %` de ses erreurs à seulement ±1 niveau adjacent** (`MEDIUM ↔ HIGH`), seulement `2,72 %` d'erreurs ≥ 2 niveaux, et **`0,1 %`** de `CRITICAL → LOW`.

### Slide 11 — Limites, Perspectives d'amélioration & Conclusion
- **Limites :** Infos CVSS absentes du texte court, rareté de `LOW` (`1,90 %`), troncature `128` tokens, variabilité des CNA.
- **Améliorations prêtes pour la suite :** Intégration du champ `cwe`, `max_len=256`, `DeBERTa-v3` / `SecBERT` 5 époques, Focal Loss / perte ordinale.

---

## Banque de Questions / Réponses probables du jury (Soutenance)

1. **Q : Pourquoi `74,41 %` d'Accuracy et pas `90 %`+ ?**
   > **R :** Nous sommes sur une classification à 4 classes (aléatoire = `25 %`, majorité = `43,6 %`), sur des descriptions courtes où des paramètres déterminants du score CVSS (privilèges requis, vecteur réseau exact) ne sont pas toujours écrits. De plus, `89,4 %` des erreurs sont à un seul palier d'écart et seules `2,72 %` sautent deux paliers. En recherche académique sur NVD sans fuite de données, `70–76 %` est l'état de l'art sur texte brut seul.

2. **Q : Pourquoi `DistilBERT` (généraliste) fait-il quasi jeu égal avec `SecBERT` (`74,41 %` vs `74,05 %`) ?**
   > **R :** Avec `109 248` exemples d'entraînement dans Corpus B, `DistilBERT` dispose de suffisamment de données pour adapter complètement ses poids au vocabulaire CVE lors du fine-tuning. On note toutefois que `SecBERT` obtient un meilleur score de validation (`0,6472`) et un meilleur F1 sur la classe rare `LOW` (`0,3584` vs `0,3541`) grâce à son pré-entraînement cybersécurité.

3. **Q : Pourquoi `TF-IDF + LinearSVC` (`70,73 %`) bat-il largement `Word2Vec + Régression Logistique` (`49,99 %`) ?**
   > **R :** En moyennant les 100 dimensions de Word2Vec sur toute la phrase, on perd l'ordre des mots, la négation et la saillance de termes rares très discriminants. À l'inverse, TF-IDF avec bigrammes (`1–2`) capture directement des expressions clés comme `sql injection`, `arbitrary code` ou `unauthenticated attacker`. Dès que Word2Vec est traité séquentiellement par un `BiLSTM GPU`, il repasse devant TF-IDF (`72,53 %`).

4. **Q : Pourquoi le score `F1-macro` (`0,6414`) est-il inférieur à l'`Accuracy` (`74,41 %`) ?**
   > **R :** Parce que la classe `LOW` ne représente que `1,90 %` du dataset (`444` exemples en Test). Le F1-macro accorde un poids de `25 %` à chaque classe quelle que soit sa taille : `LOW` (`0,3541`) tire la moyenne vers le bas alors que `MEDIUM` (`0,8069`), `HIGH` (`0,7241`) et `CRITICAL` (`0,6803`) sont élevés (F1-weighted = `0,7465`).

5. **Q : Comment avez-vous garanti l'absence de *Data Leakage* (fuite de données) ?**
   > **R :** À deux niveaux : (1) Suppression par regex de `3 064` mentions explicites de scores/vecteurs CVSS dans les descriptions nettoyées, et (2) Split par groupes sur `text_classic` afin qu'aucune CVE quasi identique (différant uniquement par le numéro de version logicielle) ne soit partagée entre Train, Validation et Test (`0` chevauchement vérifié).

6. **Q : Pourquoi conserver les mots de négation dans `text_classic` ?**
   > **R :** En cybersécurité, `not authenticated` / `without authentication` caractérise une faille `CRITICAL` exploitable sans compte, à l'opposé de `authenticated user`. Supprimer `not` ou `without` avec les stopwords classiques inverse littéralement le sens sécuritaire.

7. **Q : Comment expliquer la baisse entre `Primary` (`68,13 %`) et `Secondary` (`58,15 %`) sur Corpus A ?**
   > **R :** Corpus B contient à `88 %` des scores `Primary` validés par le NIST/NVD. En 2025–2026 (`Corpus A`), la majorité des nouvelles CVE ne portent encore qu'une note `Secondary` attribuée par divers fournisseurs (CNA) dont les pratiques de notation varient. Le modèle reste donc fidèle au référentiel officiel NVD.

8. **Q : Pourquoi n'avez-vous pas utilisé le champ `CWE` directement dans le modèle ?**
   > **R :** Le cahier des charges demandait d'évaluer la prédiction **à partir des descriptions textuelles** pour comparer équitablement les 9 représentations NLP. C'est précisément notre première piste d'amélioration (modèle multimodal texte + CWE), car l'identifiant CWE est déjà disponible sur plus de `94 %` des CVE récentes sans score CVSS.
