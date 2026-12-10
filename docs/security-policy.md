# Politique de blocage (security gate)

Appliquée par `scripts/security_gate.py` à la fin du pipeline. **Les scanners ne bloquent jamais eux-mêmes** : ils produisent des rapports, la gate prend une décision unique, lisible et testée.

## Règles

| # | Source | Condition | Décision | Pourquoi |
|---|---|---|---|---|
| 1 | Gitleaks | tout secret trouvé | **BLOQUE** | Un secret commité est compromis, quelle que soit sa « gravité » |
| 2 | Semgrep | `ERROR` / `CRITICAL` | **BLOQUE** | Faille probable dans notre propre code (ex. injection SQL) |
| 3 | Bandit | `HIGH` avec confiance ≥ `MEDIUM` | **BLOQUE** | Faille grave et signalement fiable |
| 4 | ZAP | `riskcode` 3 (High) | **BLOQUE** | Faille exploitable observée sur l'application en marche |
| 5 | Trivy, pip-audit | CVE `CRITICAL` **avec** version corrigée | **BLOQUE** | Grave, et nous pouvons agir : mettre à jour |
| 6 | Semgrep, Bandit | `MEDIUM` (et `HIGH` Bandit à confiance `LOW`) | Avertit | À examiner ; risque de faux positif plus élevé |
| 7 | ZAP | Medium | Avertit | Souvent du durcissement (en-têtes) |
| 8 | Trivy, pip-audit | CVE `HIGH`, ou `CRITICAL` sans correctif | Avertit | Suivi ; bloquer sans correctif figerait le projet |
| 9 | Trivy | mauvaise configuration (Dockerfile) | Avertit | Bonnes pratiques, pas une faille directe |
| 10 | Gate | rapport manquant ou illisible, ou job en échec | **BLOQUE** | *Fail closed* : un scanner planté ne doit pas passer pour « aucune faille » |
| 11 | Liste d'exceptions | entrée expirée ou incomplète | **BLOQUE** | Une exception ne doit jamais devenir permanente |

Le reste (sévérités basses, informations) est compté mais ne déclenche rien.

**pip-audit ne fournit pas de sévérité.** La gate reprend celle que Trivy donne à la même CVE ; sans correspondance, elle la considère `HIGH` (avertissement).

## Exceptions (`security-policy.yml`)

Chaque entrée exige `tool`, `id` (règle, CVE ou empreinte Gitleaks), `reason` et `expires` (AAAA-MM-JJ) ; `path` est optionnel. Les modifications passent par une pull request, donc par une relecture.

Retirer un secret du code **ne le retire pas de l'historique git** : la seule vraie correction est de le **révoquer** (rotation). L'exception documente alors que la clé trouvée dans l'historique n'est plus valable.

## Sorties

- Tableau dans le résumé du run (`gate-summary.md`) et dans les logs ; code retour 1 si bloqué.
- SARIF envoyé à l'onglet *Security* (une catégorie par outil).
- Artefact `security-reports` avec tous les rapports.
- Métriques envoyées au Pushgateway : `makimail_ci_findings{tool,severity}`, `makimail_ci_gate_status` (1 = passe), `makimail_ci_last_run_timestamp_seconds`.
- Email de résultat.

## Limites assumées

- La gate s'exécute **après** le déploiement : le DAST a besoin d'une application en marche. Si la gate bloque, `main` est redéployée. En production, on déploierait d'abord dans un environnement éphémère de test, et la gate précéderait la mise en production.
- Trivy ne sait pas analyser les fichiers `docker-compose.yml` : seul le Dockerfile est contrôlé en configuration.
- Le workflow vient de la branche testée : une personne ayant le droit d'écriture peut le modifier. La parade est la protection de branche et la relecture obligatoire.
