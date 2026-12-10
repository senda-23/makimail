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
