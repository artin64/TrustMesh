# Deployment

> The production profile has **not** been deployed by its author. Treat it as a reviewed starting point and complete the checklist below before real use.

## Profiles
| | Development (`docker-compose.yml`) | Production (`+ docker-compose.prod.yml`) |
|---|---|---|
| TLS | none (http://localhost:8080) | nginx terminates TLS 1.2/1.3, HSTS, http→https redirect |
| Secrets | `.env` generated locally | `.env.production` (mode 600) or variables injected from your secret manager |
| Ports | 8080 | 80, 443 only; API and database are not published |
| Containers | defaults | non-root, read-only filesystem, `cap_drop: ALL`, `no-new-privileges` |
| Backups | none | `backup` service: daily `pg_dump` + evidence tarball + SHA-256 manifest, retention (default 30 days) |

```sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml --env-file .env.production up -d --build
```
`.env.production` must set at least: `ENVIRONMENT=production`, `SECRET_KEY` (≥ 32 random chars), `POSTGRES_PASSWORD`, `SESSION_COOKIE_SECURE=true`,
`ALLOWED_ORIGINS=https://your.host`, `PUBLIC_BASE_URL=https://your.host`, `EMAIL_BACKEND=smtp` (+ SMTP settings), `REGISTRATION_OPEN=false`, `TLS_CERT_DIR=/path/with/fullchain.pem+privkey.pem`.
The application **refuses to start** in production with the development secret, an insecure cookie, console e-mail, open public registration, malformed/non-HTTPS origins, or a public URL missing from the allowed-origin list. The production profile remains undeployed.

## Health, logging, monitoring
`/api/health/live` (process) and `/api/health/ready` (database + storage) are wired to container health checks. Logs are JSON on stderr (collect with your log stack);
each response carries `X-Request-ID`, echoed in error bodies. The **Integration** page and `GET /api/integration/status` expose the registry queue (counts, last error).
There is no metrics endpoint: alert on `registry_records` in `failed`/`retry_scheduled`, on `/api/health/ready`, and on `python -m app.cli verify-chains` (run it daily from cron).

## Backups and restore
Backups land in `${BACKUP_DIR:-./backups}`; encrypt that location at rest and copy it off-host. **Rehearse a restore** on a scratch environment:
`infrastructure/backup/restore.sh /backups/<stamp>` (verifies the manifest first), then `python -m app.cli verify-chains`.

## Upgrades
`git pull` → `docker compose … build` → `up -d` (the `migrate` service applies Alembic revisions before the new backend starts). Back up first; migrations are not auto-rolled-back.

## Pre-production checklist
- [ ] First full run of `scripts/verify_all.sh`, backend `pytest`, frontend `typecheck`/`build`, and the Playwright suite — all green on **your** infrastructure
- [ ] `registry-smoke-test --confirm` succeeds against the real Compellio endpoint (round trip verified in the Integration page)
- [ ] Lock and scan dependencies (`pip-compile --generate-hashes`, `npm ci` with a committed lock file, image scanning)
- [ ] Independent security review / penetration test; decide on MFA or SSO in front of the application
- [ ] Disk or volume encryption for the database and evidence volumes; encrypted, off-site, rehearsed backups
- [ ] Antivirus scanning of uploads if recipients open files
- [ ] PostgreSQL role separation: the application role must not be a superuser and must not own the triggers' ability to be dropped
- [ ] Real SMTP, reverse-proxy rate limits reviewed, firewall: only 80/443 exposed
- [ ] Data-protection / retention policy (evidence is append-only by design; deletion requires an operator procedure)
- [ ] Capacity: single instance, no high availability; a second API instance is possible (sessions and lock-out are in the database) but the in-process rate limiter is then per instance
