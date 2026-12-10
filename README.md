# makiMail — Webmail interne sécurisé + plateforme DevSecOps & Observabilité

Projet de fin de semestre (Cybersécurité, École Polytechnique de Sousse).
makiMail est un webmail **interne** (aucun SMTP : les messages ne circulent qu'entre comptes makiMail)
servant d'application cible à une chaîne DevSecOps (SAST, SCA, secrets, DAST, quality gate)
et à une pile d'observabilité (Prometheus, Loki, Grafana, Alertmanager).

## Démarrage rapide (développement)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env          # puis renseigner SECRET_KEY et SEED_PASSWORD
# (/metrics répond 401 sans METRICS_TOKEN)
flask --app wsgi seed         # crée admin, alice, bob, charlie
flask --app wsgi run --debug  # http://127.0.0.1:5000
pytest                        # tests unitaires et de sécurité
```

## Fonctionnalités (phase 1)

- Inscription / connexion (bcrypt, coût 12), rôles `user` / `admin`
- Dossiers : Réception, Suivis, Envoyés, Brouillons, Quarantaine, Corbeille ; badges non-lus
- Rédiger / répondre / répondre à tous / transférer, brouillons, pièces jointes (2 Mo max)
- Recherche plein texte (ORM, jokers `%`/`_` neutralisés)
- Thème sombre rose + thème clair, mémorisé par utilisateur
- Administration : gestion des utilisateurs, journal d'audit

## Anti-phishing (phase 2)

- Détecteur à règles explicables (`app/phishing/detector.py`) : score 0-100, avertissement ≥ 40, quarantaine ≥ 70
- Bouton **Signaler un phishing** (le message passe en quarantaine, liens inertes)
- **Security Center** (admin) : statistiques, règles les plus déclenchées, messages et signalements
- **Campagnes** de sensibilisation : scénarios fixes, lien unique par cible, suivi des clics, aucun identifiant demandé
- Compteurs Prometheus `makimail_phishing_*`, `makimail_campaign_*`, `makimail_quarantine_releases_total`

Base créée en phase 1 : lancer `flask --app wsgi init-db` pour ajouter les nouvelles tables.
Variable optionnelle `SIM_BASE_URL` : adresse publique utilisée dans les liens de simulation.

Limites connues : détection par mots-clés et heuristiques d'URL (contournable par reformulation),
pas d'analyse du contenu des pièces jointes.

## Mesures de sécurité

| Menace (OWASP Top 10 2021) | Contre-mesure |
|---|---|
| A01 Contrôle d'accès (IDOR) | Chaque requête filtre `owner_id = current_user.id` ; 404 sinon |
| A02 Défaillances crypto | bcrypt salé ; `SECRET_KEY` hors du code |
| A03 Injection (SQLi, XSS) | ORM SQLAlchemy uniquement ; échappement Jinja + CSP `script-src 'self'` |
| A05 Mauvaise configuration | En-têtes CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy |
| A07 Authentification | Rate limiting 5/min, message d'erreur générique, anti-timing, fixation de session |
| A09 Journalisation | Journal d'audit en base + logs JSON (Loki) |
| CSRF | Jeton Flask-WTF sur tous les POST (formulaires et `fetch`) |

## Phase 3 — Conteneurisation et observabilité

### Lancer la pile

```bash
# 1. Secrets (une seule fois) : le mot de passe d'application Gmail va dans secrets/smtp_password
SMTP_USER=expediteur@example.com ALERT_EMAIL_TO=destinataire@example.com ./scripts/bootstrap.sh
# 2. Construire et démarrer
docker compose up -d --build
```

Application : <http://localhost:8000> (comptes `admin`, `alice`, `bob`, `charlie`, mot de passe = `SEED_PASSWORD`).

### Services

| Service | Port (hôte) | Rôle |
|---|---|---|
| `app` | 8000 | makiMail (Flask + gunicorn) |
| `postgres` | non publié | Base de données, accessible seulement depuis le réseau `makinet` |
| `prometheus` | 127.0.0.1:9090 | Collecte et stocke les métriques, évalue les règles d'alerte |
| `alertmanager` | 127.0.0.1:9093 | Regroupe les alertes et envoie les emails |
| `pushgateway` | 127.0.0.1:9091 | Reçoit les métriques des jobs CI (phase 4) |
| `node-exporter` | non publié | Métriques de la machine (CPU, RAM, disque) |
| `cadvisor` | non publié | Métriques par conteneur |
| `loki` | 127.0.0.1:3100 | Stockage et recherche des logs (rétention 7 jours) |
| `promtail` | non publié | Lit les logs Docker et les envoie à Loki |
| `grafana` | 127.0.0.1:3000 | Visualisation (utilisateur `admin`) |

### Choix et justifications

**Image Docker**
- *Multi-stage* : `pip` s'exécute dans l'étage de construction ; l'image finale ne reçoit que le virtualenv et le code (ni caches, ni tests, ni dépendances de développement).
- `python:3.12-slim` (Debian) : petite surface d'attaque, tout en restant compatible avec les *wheels* binaires (contrairement à Alpine).
- Utilisateur non root (uid 10001), `cap_drop: ALL`, `no-new-privileges` : une faille d'exécution de code ne donne pas les droits root.
- `HEALTHCHECK` sur `/healthz` avec `urllib` : pas besoin d'installer `curl`. `/healthz` interroge aussi la base.
- Toutes les images sont épinglées à une version : mêmes images aujourd'hui, demain et en CI.

**gunicorn : 1 worker, 8 threads.** Les compteurs Prometheus et le *rate limiter* sont en mémoire du processus. Avec plusieurs workers, chaque scrape tomberait sur un processus différent et la limite de connexion serait multipliée. Pour passer à l'échelle : Redis pour le rate limiter et le mode *multiprocess* de `prometheus_client`.

**Pas de ProxyFix.** Aucun proxy n'est placé devant l'application. Faire confiance à `X-Forwarded-For` permettrait à un attaquant de changer d'« IP » à chaque requête et de contourner la limite de 5 connexions par minute.

**`/metrics` protégé par un jeton.** Les métriques révèlent le trafic, les échecs de connexion et les détections. Prometheus envoie `Authorization: Bearer <METRICS_TOKEN>` ; la comparaison utilise `hmac.compare_digest` (temps constant) ; sans jeton configuré, l'accès est refusé.

**Secrets.** `.env` et `secrets/` sont ignorés par git ; seuls les fichiers `*.example` sont versionnés. Les fichiers lus par Prometheus et Alertmanager sont en mode 640 : ces conteneurs tournent en `nobody` et reçoivent le groupe du propriétaire (`SECRETS_GID`).

**Réseau.** Les interfaces de supervision n'écoutent que sur `127.0.0.1` ; PostgreSQL n'est pas publié.

### Le modèle *pull* de Prometheus

Prometheus interroge lui-même ses cibles toutes les 15 s. Avantages : une cible qui ne répond plus est détectée immédiatement (`up == 0`), l'application n'a pas à connaître le serveur de supervision, et la liste des cibles est centralisée. Exception : un job CI vit trop peu de temps pour être interrogé ; il **pousse** ses résultats vers le Pushgateway (`honor_labels: true` conserve ses labels).

### Logs et labels

Promtail ne lit que les conteneurs portant le label `logging=promtail`. Seuls `level`, `logger` et `event` deviennent des labels Loki : leurs valeurs sont en petit nombre. L'IP, l'utilisateur ou le `request_id` restent dans la ligne JSON et sont extraits à la requête (`| json`), sinon l'index exploserait (cardinalité).

L'accès au socket Docker, même en lecture seule, est sensible : l'API Docker reste puissante. En production on placerait un *socket proxy* devant.

### Notification par email

L'email est le canal unique : aucun service tiers supplémentaire, aucun webhook secret à protéger, une trace archivée, et c'est un canal que toute équipe consulte. Alertmanager envoie via Gmail (`smtp.gmail.com:587`, STARTTLS obligatoire) avec un mot de passe d'application lu depuis un fichier, et envoie aussi un message à la résolution (`send_resolved`). Sa configuration ne sachant pas lire les variables d'environnement, `render.sh` y insère les deux adresses au démarrage.

### Travaux futurs

- **Traces** : Grafana Tempo + OpenTelemetry (non déployé ici).
- **Promtail est déprécié** au profit de **Grafana Alloy** : migration à prévoir.

## Phase 4 — Chaîne CI/CD DevSecOps

Workflow : `.github/workflows/devsecops.yml` (push sur toute branche, pull request vers `main`, lancement manuel).

| Job | Runner | Rôle |
|---|---|---|
| `test` | GitHub | pytest + couverture, rapport JUnit |
| `sast` | GitHub | Semgrep (python, flask, OWASP Top 10, secrets) et Bandit : analyse du code source |
| `sca` | GitHub | pip-audit et Trivy : dépendances vulnérables, configuration du Dockerfile |
| `secrets` | GitHub | Gitleaks sur tout l'historique du commit |
| `build` | GitHub | construction de l'image puis scan Trivy (paquets de l'OS) |
| `deploy-dast` | **auto-hébergé** | déploie l'application sur la pile supervisée, puis ZAP *baseline* |
| `gate` | **auto-hébergé** | décision unique ([politique](docs/security-policy.md)), SARIF, métriques, retour arrière |
| `notify` | **auto-hébergé** | email du résultat |

### Pourquoi deux types de runners

Les tests et scans tournent sur des machines GitHub jetables. Le déploiement, le DAST et la gate tournent sur **un runner auto-hébergé sur la machine du projet** : le pipeline déploie ainsi sur la pile que Grafana surveille, et pousse ses métriques au Pushgateway local.

### Sécuriser un runner auto-hébergé sur un dépôt public

N'importe qui peut ouvrir une pull request ; sans précaution, son code s'exécuterait sur notre machine. Mesures prises :
- chaque job auto-hébergé exclut les pull requests venant d'un *fork* ;
- GitHub exige une approbation pour **tous** les contributeurs externes ;
- `permissions: contents: read` par défaut, `security-events: write` pour la seule gate ;
- actions épinglées par SHA de commit (un tag peut être déplacé), images par empreinte (*digest*), binaire Gitleaks vérifié par SHA-256 ;
- les valeurs contrôlables (nom de branche, message de commit) passent par des variables d'environnement, jamais par `${{ }}` dans un script (injection de commandes).

Limite : le runner s'exécute avec un utilisateur membre du groupe `docker`, équivalent à root. En production : machine dédiée et runner éphémère.

### Notification par email sans secret GitHub

`scripts/notify_email.py` (bibliothèque standard, STARTTLS) s'exécute sur notre machine et lit le mot de passe dans `~/makimail/secrets/smtp_password`. Le mot de passe SMTP **ne quitte jamais cette machine** : aucun secret n'est stocké dans GitHub.

### Gate après déploiement

Le DAST a besoin d'une application en marche : on déploie donc avant de décider. Si la gate bloque une autre branche que `main`, `main` est redéployée automatiquement. En production : déploiement dans un environnement de test éphémère, et gate **avant** la mise en production.

### Un blocage réel

À la première exécution locale, la gate a trouvé 6 CVE critiques corrigeables (openssl, perl) dans l'image de base `python:3.12.12-slim`. Correction : passage à `python:3.12.16-slim-trixie` (0 critique). Aucune exception n'a été ajoutée.

### Démonstration

`scripts/demo_reset.sh` recrée deux branches **à ne jamais fusionner** : `demo/vulnerable-pr` (injection SQL + fausse clé en dur → rouge) et `demo/fix-pr` (changements annulés → vert).
