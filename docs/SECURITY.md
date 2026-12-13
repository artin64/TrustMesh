# Security

> **Status, 2026-12-12.** TrustMesh is **not certified, independently audited or penetration-tested.** The 254-test backend suite, frontend checks, and npm/Python lockfile audits passed. On the local Compose challenge stack, PostgreSQL migration `0008 (head)` and a full synthetic two-organization signed handover were verified; the independent live auditor returned `VERIFIED`. The browser visual review used synthetic API fixtures. PostgreSQL-specific tenant-isolation coverage, the BCBCTI TAXII submission, a current container-image CVE scan, and production deployment remain unverified. See [VERIFICATION-STATUS.md](VERIFICATION-STATUS.md), [TESTING.md](TESTING.md), and [Security Engineering Audit](SECURITY-ENGINEERING-AUDIT.md) for evidence and boundaries.
> Before use by a government or critical-infrastructure organization, commission an independent security review.

## Roles and permissions (enforced on the server for every request)

<!-- BEGIN ROLES -->
| Permission | owner | security_admin | security_analyst | auditor | viewer |
|---|---|---|---|---|---|
| `org:update` | ✔ |  |  |  |  |
| `member:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `member:manage` | ✔ | ✔ |  |  |  |
| `invitation:manage` | ✔ | ✔ |  |  |  |
| `incident:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `incident:write` | ✔ | ✔ | ✔ |  |  |
| `incident:transition` | ✔ | ✔ | ✔ |  |  |
| `evidence:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `evidence:upload` | ✔ | ✔ | ✔ |  |  |
| `evidence:share` | ✔ | ✔ | ✔ |  |  |
| `evidence:download` | ✔ | ✔ | ✔ |  |  |
| `evidence:verify` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `ack:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `ack:create` | ✔ | ✔ | ✔ |  |  |
| `audit:read` | ✔ | ✔ |  | ✔ |  |
| `registry:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `registry:manage` | ✔ | ✔ | ✔ |  |  |
| `integration:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `telemetry:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `telemetry:manage` | ✔ | ✔ |  |  |  |
| `handover:read` | ✔ | ✔ | ✔ | ✔ | ✔ |
| `handover:create` | ✔ | ✔ | ✔ |  |  |
| `handover:receive` | ✔ | ✔ | ✔ |  |  |
<!-- END ROLES -->

Admins cannot assign or modify the Owner role or other Administrators; the last Owner cannot be removed or demoted.
Downloading evidence is deliberately separate from reading metadata: Auditors and Viewers can verify a document they hold, but cannot download.

## Controls implemented

| Area | Control |
|---|---|
| Passwords | Argon2id (argon2-cffi defaults), length-first policy (≥ 12, ≤ 128, common/e-mail-derived rejected), transparent re-hash on login |
| Login abuse | 5 failures lock the account 15 min (stored in the DB, so it holds across workers); identical error and equalised timing for unknown / locked accounts; per-IP rate limits |
| Sessions | Random 256-bit token, only its SHA-256 stored; `HttpOnly`, `SameSite`, `Secure` (enforced in production); 12 h absolute + 60 min idle; fresh token at login (no fixation); list and revoke sessions; password change/reset revokes the rest |
| CSRF | HMAC token bound to the session in `X-CSRF-Token` + `Origin` allow-list on every state-changing request |
| Authorization | RBAC matrix above; membership re-checked per request; every query filtered by organization; foreign objects answer `404` (IDOR) |
| Uploads | Positive configured size cap enforced while streaming (and by middleware + nginx); real type detected from magic bytes with an allow-list; extension must match content; executables/scripts rejected; random storage names without extension; POSIX uses restrictive 0700/0600 modes and Windows uses an owner/SYSTEM/Administrators-only DACL; served only through an authorized endpoint as `attachment` + `nosniff` + `no-store` |
| Integrity | SHA-256 over the original bytes; stored bytes are re-hashed before every download (storage corruption is refused and logged) |
| History | Hash-chained, append-only events (`evidence_events`, `audit_logs`); database triggers reject UPDATE/DELETE/TRUNCATE; chain heads anchored in the registry |
| Input | Strict Pydantic models (unknown fields rejected), text normalisation (control / bidi characters removed), parameterised SQL only (SQLAlchemy), React escapes output, no `dangerouslySetInnerHTML` |
| Transport & headers | TLS terminated at nginx in the production profile (TLS 1.2/1.3, HSTS); CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` |
| Secrets | Environment only; production refuses to start with the development secret, an insecure cookie, console e-mail or non-HTTPS origins; no API key ever reaches the browser; secrets never logged |
| Errors | Generic 500 with a request id; stack traces only in server logs |
| Registry client | No redirects followed, TLS verified, response size capped, strict response validation, identifiers validated before use in a URL |
| Containers | Non-root user, read-only root filesystem, dropped capabilities, `no-new-privileges` (production profile) |

## Cryptography

- **SHA-256** for document integrity and for the event chain (canonical JSON, floats rejected).
- **Organization key proof of possession** binds a five-minute, one-use RFC 8785 challenge to the active organization, requesting administrator, registration operation and SHA-256 public-key fingerprint. Invalid proofs consume their challenge. Existing pre-proof keys cannot sign new handovers until re-proved; they remain available for validating historical signatures.
- **Ed25519 sender signatures** cover exact RFC 8785 bytes of a nonce-bearing Capsule handover commitment. The receiver signs a distinct receipt bound to that
  handover, Capsule version, manifest, sender commitment, receiver key and file-verification summary. Only keys registered to the corresponding organization
  are accepted. Revoked keys cannot be reactivated. `scripts/handover_keys.py` creates encrypted PKCS#8 files and restricts the generated ACL on Windows to the
  current user (or mode 0600 on POSIX); private-key bytes never enter the API/database.
- **Receiver acceptance boundary:** the browser fetches each received file, computes SHA-256 over those bytes, and saves the same byte stream for the recipient.
  The API checks the submitted hash/size against the immutable Capsule and recomputes Merkle inclusion proofs. A mismatching or unavailable file cannot be
  accepted. The signed receipt is registered as a separate TAR; `accepted` or `rejected` is withheld until the receipt, sender commitment and Capsule
  read-backs and their available chain checks match. File access alone never changes the handover outcome.
- **External verification boundary:** the export includes signed payloads, manifest, proofs and the API's live-observed Registry read-back data. The standalone
  verifier checks file bytes/signatures/tree locally. Its `--live` mode queries the configured Registry and RPC itself. An offline export does not prove that
  the embedded Registry or chain claims are authentic; it reports `OFFLINE_PROOF_VALID`, not `VERIFIED`.
- **Trust limitations:** a sender signature binds a key, not a legal identity or the truth/origin of evidence. The receiver receipt proves that the holder of a
  registered key signed a stated result, not that every employee inspected the evidence. Registry and chain anchors prove canonical payload checksum anchoring,
  not delivery, truth, file origin or legal admissibility. Test doubles are used only in automated tests. Operator logs verify a synthetic local TAR v1/v2 exact-version and Registry/Anvil checksum round trip; they do not verify a signed evidence handover.

## Known limitations and residual risks

1. **No MFA / SSO.** Strongly recommended before institutional use (TOTP or OIDC/SAML in front of the application).
2. **No antivirus scanning** of uploads. Files are never executed or rendered by the server and are served as downloads, but a recipient who opens a hostile file is exposed.
3. **No encryption of evidence at rest** inside the application. Use volume/disk encryption (and encrypted backups).
4. **E-mail addresses are not verified at registration.** Invitations need the e-mailed token and the invited address, and a password reset proves mailbox control, which limits the impact. Registration can reveal whether an address exists (rate-limited).
5. **Rate limiting is per process.** nginx `limit_req` is the shared layer; account lock-out is global (database).
6. **Hash chaining detects tampering, it does not prevent it.** A database administrator can edit rows. Rewriting a whole chain consistently is detectable only through the registry anchors (`verify-chain?deep=true`), and only for events that were anchored before the rewrite.
7. **Multi-recipient incidents** are not supported (one reporting and one notified organization).
8. **The platform operator is trusted** for availability and for not withholding data; the design makes silent alteration detectable, not impossible.
9. **Organization identity is not vetted.** Anyone can create an organization when `REGISTRATION_OPEN=true`; production deployments should close registration and create organizations with the CLI.
10. **Dependency locks are hash-pinned and were audited** with pip-audit/npm audit in this workspace. Re-run audits on every dependency update; a clean audit does not establish that packages are free of unknown vulnerabilities.
11. Content-Security-Policy allows inline *styles* (React style attributes); scripts remain restricted to `'self'`.
12. **Signing-key trust is organization-admin asserted.** Binding proves control of the private key by a caller with `member:manage`, not legal identity, hardware-backed custody, or an independent key ceremony. Use an HSM/KMS and verified organization onboarding for production deployments.
