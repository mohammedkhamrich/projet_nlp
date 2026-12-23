# Support de Soutenance — Projet Intégrateur NLP & Text Mining
## Prédiction de la Sévérité CVSS des Vulnérabilités Logicielles (CVE / NVD)

**Réalisé par :** Othmane LAARICH & Mohammed KHAMRICH  
**Encadrant :** Pr. Y. MADANI — ENSA Béni Mellal, Cycle d'Ingénieur IACS S3, 2026–2027  
**Durée cible :** 12 à 15 minutes + 5 minutes de questions  
**Diapositives :** `docs/presentation.pdf` (14 slides, notes orales incluses dans la version en ligne).

---

## Plan des diapositives

| # | Slide | Message à faire passer |
|---:|---|---|
| 1 | Titre | Prédire la sévérité CVSS d'une CVE à partir de sa seule description. |
| 2 | Problématique | 5 517 CVE récentes sans score ; classification à 4 classes (LOW → CRITICAL). |
| 3 | Deux corpus | Corpus B (2018–2024) pour apprendre, Corpus A (2025–2026) pour appliquer et tester dans le temps. |
| 4 | Étape 1 — Collecte | API officielle NVD 2.0, clé protégée, quotas, reprise sur erreur, traçabilité. |
| 5 | Étape 2 — Prétraitement | 3 941 descriptions contenaient leur score CVSS : supprimé ; deux versions du texte. |
| 6 | Étape 3 — Représentations | 9 méthodes ; effet du domaine (GloVe vs Word2Vec) et du contexte (BERT vs ELMo). |
| 7 | Étape 4 — Dataset étiqueté | Split 70/15/15 stratifié, 0 chevauchement exact, LOW = 1,9 %. |
| 8 | Étape 5 — Modèles | 11 modèles ; DistilBERT 74,4 % / 0,641 ; choix du champion sur Validation. |
| 9 | Robustesse | 24,6 % de quasi-doublons ; −2 à −3 points ; classement inchangé. |
| 10 | Étape 6 — Corpus A | 68,1 % sur les scores NVD 2025–2026 ; 58,2 % sur les scores CNA ; aide au tri. |
| 11 | Étape 7 — Erreurs | 89,4 % des erreurs à ±1 niveau ; LOW reste le point faible (F1 0,35). |
| 12 | Message clé | 72,6 % sur des descriptions réellement nouvelles : premier tri, pas remplacement de l'analyste. |
| 13 | Limites et pistes | CWE en entrée, 256 tokens, perte ordinale, split temporel, ensemble. |
| 14 | Merci / Questions | |

---

## Questions probables du jury et réponses

1. **Q : Pourquoi `74,4 %` d'Accuracy et pas `90 %` ?**
   > **R :** C'est une classification à 4 classes (hasard = `25 %`, classe majoritaire = `43,6 %`). Le score CVSS dépend de 8 sous-métriques (vecteur d'accès, privilèges requis, interaction…) qui ne sont pas toujours écrites dans la description. Les erreurs sont presque toujours entre niveaux voisins : `89,4 %` à un seul palier, `2,7 %` seulement à deux paliers ou plus.

2. **Q : Pourquoi `DistilBERT` (généraliste) fait-il jeu égal avec `SecBERT` (cybersécurité) ?**
   > **R :** Avec `109 248` exemples, le fine-tuning adapte suffisamment DistilBERT au vocabulaire des CVE. Sur Validation, les deux sont à égalité (`0,6471` vs `0,6472`). Notre règle, fixée avant de regarder le Test : à égalité (écart < `0,001`), on garde le plus léger, DistilBERT (6 couches contre 12).

3. **Q : Pourquoi `TF-IDF + LinearSVC` (`70,7 %`) bat-il `Word2Vec moyen + Régression Logistique` (`50,0 %`) ?**
   > **R :** La moyenne des vecteurs Word2Vec perd l'ordre des mots et dilue les termes rares mais décisifs. TF-IDF avec bigrammes garde des expressions comme `sql injection` ou `unauthenticated attacker`. Quand Word2Vec alimente un BiLSTM qui lit la séquence, il repasse devant TF-IDF (`72,5 %`).

4. **Q : Pourquoi le F1-macro (`0,641`) est-il inférieur à l'Accuracy (`74,4 %`) ?**
   > **R :** Le F1-macro donne le même poids aux 4 classes. La classe LOW ne représente que `1,9 %` des données et obtient un F1 de `0,35`, ce qui tire la moyenne vers le bas, alors que MEDIUM (`0,81`), HIGH (`0,72`) et CRITICAL (`0,68`) sont élevés.

5. **Q : Comment avez-vous évité la fuite de données (*Data Leakage*) ?**
   > **R :** (1) Suppression par regex des scores et vecteurs CVSS écrits dans les descriptions ; (2) déduplication et split par groupes de textes normalisés : `0` chevauchement exact entre Train, Validation et Test ; (3) vectoriseur TF-IDF ajusté sur Train seulement, et sélection des modèles sur Validation seulement. Nous avons aussi mesuré une fuite plus subtile : `24,6 %` du Test reprend un template vu en Train. Sans ces cas, les scores baissent de 2 à 3 points mais le classement des modèles ne change pas. Limite reconnue : Word2Vec a été appris sur tout le Corpus B (sans étiquettes).

6. **Q : Pourquoi conserver les mots de négation dans `text_classic` ?**
   > **R :** En sécurité, `not authenticated` ou `without authentication` décrit une faille exploitable sans compte, donc plus grave. Supprimer `not` ou `without` avec les stopwords inverserait le sens.

7. **Q : Pourquoi la baisse sur le Corpus A, et pourquoi entre `Primary` (`68,1 %`) et `Secondary` (`58,2 %`) ?**
   > **R :** Deux effets. La dérive temporelle : à source identique (scores du NVD), on perd 6 points car les descriptions récentes sont plus longues et couvrent de nouveaux produits. La source des étiquettes : `87 %` des scores du Corpus B viennent du NVD ; les scores `Secondary` sont donnés par les CNA, qui notent différemment. Une partie de l'« erreur » reflète donc une incohérence entre sources.

8. **Q : Pourquoi le CWE n'est-il pas utilisé en entrée ?**
   > **R :** Le projet évalue la prédiction à partir du texte seul, pour comparer équitablement les représentations NLP. Le CWE est notre première piste d'amélioration : il est disponible dès la publication pour la grande majorité des CVE et n'est pas une fuite du score.

9. **Q : Pourquoi votre ELMo donne-t-il `0,996` de similarité pour « root » ?**
   > **R :** Notre BiLM a été entraîné localement sur CPU (2 époques, 15 000 textes) : il capte très peu le contexte. BERT, pré-entraîné sur un très grand corpus, sépare bien les deux sens (`0,822`). C'est une limite que nous présentons comme telle.
