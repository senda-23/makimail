# makiMail — état du projet

## Phase 3 — Conteneurisation et observabilité (terminée le 2026-12-10)
1. App : `/metrics` protégé par Bearer token (fail closed), `gunicorn.conf.py` (1 worker, 8 threads), pas de ProxyFix.
2. Image multi-stage `python:3.12.12-slim`, uid 10001, HEALTHCHECK `/healthz`, `docker/entrypoint.sh` (attente DB, init-db, seed).
3. `docker compose` : 10 services, réseau `makinet`, UIs de supervision sur 127.0.0.1, images épinglées.
4. Secrets : `scripts/bootstrap.sh` génère `.env` et `secrets/` ; adresses email passées en variables (dépôt public).
5. Alertes : règle `AppDown` (1 min) ; Alertmanager envoie par Gmail, mot de passe lu depuis un fichier.
6. Vérifié : 52 tests, 10 services healthy, 6 cibles UP, 401 sans jeton, `login_failed` visible dans Loki.
7. AppDown mesuré : pending +25 s, firing +84 s, email +94 s ; résolu +17 s, email resolved +57 s.
8. Écart : Loki 3.5.5 (les images plus récentes sont distroless, sans healthcheck possible).
9. Écart : fichiers secrets en mode 640 + `group_add` (Prometheus/Alertmanager tournent en nobody).
10. cAdvisor 0.55.1 (ghcr.io) : fournit les noms de conteneurs avec Docker 29.
11. Machine hôte : services grafana-server, prometheus, node_exporter désactivés (conflit de ports).
12. Pour les réactiver : `sudo systemctl enable --now grafana-server prometheus node_exporter`.
13. Travaux futurs : Tempo/OpenTelemetry ; Grafana Alloy (Promtail est déprécié).
14. Captures : `docs/screenshots/p3_*` ; preuves : `docs/evidence/p3_*` ; manuelle : `p3_07_email_alert.png`.
15. Prochaine étape : Phase 4 (CI/CD), seulement après le OK.

## Phase 4 — CI/CD DevSecOps (terminée le 2026-12-10)
1. Workflow `devsecops.yml` : test, sast, sca, secrets, build (GitHub) puis deploy-dast, gate, notify (runner `makimail-local`).
2. Runner : `~/actions-runner`, service systemd ; approbation obligatoire des contributeurs externes ; forks exclus.
3. Gate `scripts/security_gate.py` + `security-policy.yml` (exceptions datées) ; règles dans `docs/security-policy.md`.
4. Email `scripts/notify_email.py` : mot de passe local, aucun secret GitHub. 70 tests verts.
5. Run `main` 48607701402 vert ; PR #1 `demo/vulnerable-pr` rouge (48609296591) ; PR #2 `demo/fix-pr` vert (48609309262).
6. Blocage réel : 6 CVE critiques dans `python:3.12.12-slim`, corrigé avec `3.12.16-slim-trixie`.
7. Trivy 0.69.3 épinglé par digest (version antérieure à la compromission de mars 2026).
8. Écart : Trivy n'analyse pas `docker-compose.yml` (Dockerfile seulement).
9. Écart : `fix-pr` ajoute une exception Gitleaks datée, car la fausse clé reste dans l'historique.
10. Écart : `p4_02` est le `gate-summary.md` réel rendu en image (résumé invisible sans connexion).
11. Écart : le retour arrière redéploie `main` ; chaque PR lance deux runs (push + pull_request), donc deux emails.
12. Un run seul dure environ 5 min ; démo en direct : `scripts/demo_reset.sh vulnerable` (puis `fix`).
13. Phase 5 : `CIGateFailed` devra ignorer les branches `demo/*`, ou rester allumée exprès.
14. Captures `p4_*` ; manuelles : `p4_04`, `p4_09`, `p4_10`, `p4_11`.
15. Prochaine étape : Phase 5 (tableaux de bord, alertes, charge), seulement après le OK.

Correctif (2026-12-10) : open redirect sur `/login?next=` avec tabulation ou saut de ligne (`target.isprintable()`), 75 tests verts.

2026-12-11 (part of Phase 5): k6 load test (load/k6-webmail.js, scripts/load_test.sh) and dashboard makimail-overview. Result: 13214 requests, 0% failed, p95 195 ms. Not built: extra alert rules, traces.
