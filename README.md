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
