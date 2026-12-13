# TRUSTMESH — Proof of Exchange

TRUSTMESH is a cybersecurity evidence system for organizations to **prepare a sealed Evidence Capsule, commit to its transfer, and independently verify what the receiving organization reports**. The primary workflow binds the sender's Ed25519 signature to a specific receiver and Capsule version, then binds the receiver's signed decision to the exact file measurements and Registry anchors.

The existing evidence, incident, Capsule, Merkle, Compellio, acknowledgment and audit modules remain the foundation. TRUSTMESH does not claim that hashes make evidence true or prove a human's legal identity; the independent verifier checks byte integrity, signatures, proofs and the limits of Registry observations.

* Documents are hashed (SHA-256) on the **original bytes**; only the hash and minimal opaque metadata go to the registry (**Compellio Registry API**) — never the document.
* Every action joins a **hash-chained, append-only history**; incident chain heads are stored as versioned TARs and checked against their contract checksums.
* **Evidence Capsules** seal one incident's evidence versions into immutable, Merkle-committed snapshots, with inclusion proofs and Registry/blockchain/history checks.
* A sender can create a nonce-bound RFC 8785 handover commitment, sign it locally with an organization-bound Ed25519 key, and anchor/read it back through the Registry.
* The receiving organization downloads and locally re-hashes the exact shared Capsule files, then signs an ACCEPTED or REJECTED receipt bound to the same handover. A separate receipt TAR must pass Registry and chain read-back before the final state is recorded.
* The existing incident acknowledgment remains a receipt-only incident workflow and is not treated as the cryptographic Capsule handover receipt.
* Verification returns exactly one of five outcomes. A registry outage is **never** reported as tampering. *Integrity confirmed* requires an exact-version Registry read-back, matching JCS payload checksum, matching on-chain TAR checksum, and an intact local incident chain.

> ## Read this first: verified scope and remaining work
> On 2026-12-12, the full backend suite passed **254 tests and 10 subtests** (two SQLite expression-index reflection warnings). A live two-organization run against the local Compose PostgreSQL, pinned Compellio DCAP.Web v0.0.9, and local Anvil created a nonempty 175-byte synthetic PDF, sealed and verified its Capsule, completed sender and receiver signatures, anchored three separate TARs, and passed `scripts/verify_handover_bundle.py --live` with **VERIFIED**. Artifacts, evidence bytes, exact TAR IDs/checksums, and three negative auditor cases are retained in [docs/reports/live-proof-of-exchange](docs/reports/live-proof-of-exchange/). The local Alembic revision is `0008 (head)`.
>
> | | |
> |---|---|
> | **Verified locally in Compose** | Sender → immutable Capsule → signed commitment → receiver file verification → signed ACCEPTED receipt → distinct receipt TAR → independent `--live` auditor. Exact Registry versions, Registry checksums, Anvil checksums, and original evidence bytes match in the retained run. This is local challenge-stack evidence, not a hosted or production deployment. |
> | **Frontend evidence** | Current Docker-served Overview passed desktop/mobile Playwright review with explicitly synthetic UI API fixtures. This validates layout and navigation, not the real workspace data shown in the screenshots. |
> | **Still pending** | BCBCTI TAXII submission, PostgreSQL-specific cross-tenant isolation tests, built-container CVE scan, production deployment validation, applicant/member/contact/repository details, and the actual demo recording. |
> | **Not certified** | No independent security audit or penetration test. MFA/SSO, malware scanning, and application-level encryption at rest are not implemented. See [docs/SECURITY.md](docs/SECURITY.md) before institutional use. |

## BlockJump Challenge 3 submission files

The editable competition report and its PDF counterpart are in [docs/submission](docs/submission/README.md). Current desktop and mobile visual-review screenshots use synthetic UI fixtures and are included only as design evidence. The PDF was inspected page by page; native Word pagination remains unverified. Applicant names/contact, a reviewer repository URL, BCBCTI submission, production validation and the actual two-minute video remain outstanding.

## Quick start (Docker)

```sh
python3 scripts/generate_secrets.py          # writes .env with random secrets (never commit it)
docker compose --profile compellio-local up -d --build  # includes local Registry and Anvil
# open http://localhost:8080 , register, create an organization
python3 -m pip install requests && python3 scripts/demo_seed.py     # optional: the two-organization scenario
```

Registry: leave `COMPELLIO_BASE_URL` empty to run without one (registrations stay queued and the UI says so), or fill the `COMPELLIO_*` values from the
Compellio Getting Started guide. The local optional profile pins DCAP.Web v0.0.9 by digest. `registry-smoke-test --confirm` creates one synthetic TAR. `registry-update-smoke-test --confirm` creates a new synthetic TAR and appends v2 (two writes); do not run it against an existing record. The guarded `--tar-id` mode is only for its exact supported synthetic v1 record. Do not use either command to repeat the successful Proof-of-Exchange artifacts in the report folder.

## Local Compellio and BCBCTI challenge stack

Set these values in `.env` to connect the TrustMesh containers to the optional official local Registry and Anvil services:

```dotenv
COMPELLIO_BASE_URL=http://registry-api:8080
COMPELLIO_READ_PATH_TEMPLATE=/api/v1/TAR/version/{tar_id}:{version}
COMPELLIO_BLOCKCHAIN_RPC_URL=http://ethereum:8545
COMPELLIO_ALLOW_INSECURE_HTTP=true
```

Start the app and local challenge stack with `docker compose --profile compellio-local up --build`. The host app stays on port `8080`; the local Registry, BCBCTI and chain use `6060`, `8081` and `8545`. Their published ports bind only to loopback because the local BCBCTI API has no authentication. Anvil preserves historical states; the TrustMesh API version 1 maps to contract checksum slot 0. See [docs/COMPELLIO-INTEGRATION.md](docs/COMPELLIO-INTEGRATION.md) before sending a real STIX object.

The synthetic BCBCTI workflow can be validated without sending anything, then submitted with an explicit flag:

```sh
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json --confirm
```

For signed handovers, open **Proof of Exchange** in the application. Create a local encrypted Ed25519 private key with `python scripts/handover_keys.py generate`, then submit only its public key to request a registration challenge. Download the challenge JSON and sign it on the key holder's device with `python scripts/handover_keys.py sign --private-file <key.pem> --payload-file trustmesh-key-registration-challenge.json`; the CLI prompts for the private-key passphrase. Paste the signature back into the application to activate the key. The challenge is bound to the organization, initiating administrator, operation and public-key fingerprint, expires after five minutes, and is consumed even after a failed proof. The sender and receiver then sign each exact handover payload locally with the same command. The receiver flow downloads, hashes and saves each file as `<evidenceVersionId>--<filename>`.

Export the handover auditor bundle from the same page. To independently verify local files, signatures and Merkle proofs run `python scripts/verify_handover_bundle.py <bundle.json> --files-dir <directory>`. The directory must contain only the expected evidence files. Missing files are incomplete, while unlisted files or changed bytes are reported as discrepancies; an accepted handover cannot pass with them. Add `--live` with a Registry-configured `.env` to re-read actual TARs and on-chain checksums. Offline-only output deliberately does not claim Registry or blockchain verification. The existing signed v1 payloads and wire formats are documented in the [Proof-of-Exchange protocol profile](docs/protocol/TRUSTMESH-PROOF-OF-EXCHANGE-v1.md). See [docs/API.md](docs/API.md), [docs/TESTING.md](docs/TESTING.md), [docs/SECURITY.md](docs/SECURITY.md), and the [open-source technology assessment](docs/OPEN-SOURCE-TECHNOLOGY-ASSESSMENT.md).

## Repository layout

```
backend/        FastAPI modular monolith (app/modules/*), SQLAlchemy models, Alembic, registry worker, CLI, tests
  app/core/               framework-free security core (hash chain, SHA-256, file types, RBAC, state machine, verification logic, middleware)
  app/integrations/compellio/   registry client, config, retry policy, payloads
frontend/       React + TypeScript + Vite + Tailwind + TanStack Query + React Router + Zod (15 pages)
infrastructure/ production nginx (TLS), backup/restore
scripts/        verification checks, demo_seed.py, bcbcti_smoke.py, handover_keys.py, verify_handover_bundle.py, compose_sbom.py, package_release.py, secret/doc tools
frontend/e2e/    Playwright specs (login, full two-organization flow, responsive)
docs/           architecture, database, API, security, threat model, install, deploy, testing, demo, Compellio integration, status, report
docker-compose.yml (development) · docker-compose.prod.yml (production profile) · .env.example
```

## Documentation

[ARCHITECTURE](docs/ARCHITECTURE.md) · [DATABASE](docs/DATABASE.md) · [API](docs/API.md) · [SECURITY](docs/SECURITY.md) · [THREAT-MODEL](docs/THREAT-MODEL.md) ·
[INSTALLATION](docs/INSTALLATION.md) · [DEPLOYMENT](docs/DEPLOYMENT.md) · [TESTING](docs/TESTING.md) · [DEMO-GUIDE](docs/DEMO-GUIDE.md) ·
[COMPELLIO-INTEGRATION](docs/COMPELLIO-INTEGRATION.md) · [PROOF-OF-EXCHANGE-PROTOCOL](docs/protocol/TRUSTMESH-PROOF-OF-EXCHANGE-v1.md) · [DEFENSIVE-OPERATIONS](docs/DEFENSIVE-OPERATIONS.md) · [VERIFICATION-STATUS](docs/VERIFICATION-STATUS.md) · [SECURITY-ENGINEERING-AUDIT](docs/SECURITY-ENGINEERING-AUDIT.md) · [UX-QUALITY-REPORT](docs/UX-QUALITY-REPORT.md) · [OPEN-SOURCE-ASSESSMENT](docs/OPEN-SOURCE-TECHNOLOGY-ASSESSMENT.md) · [ADVERSARIAL-REPORT](docs/ADVERSARIAL-VERIFICATION-REPORT.md) · [COMPETITION-REPORT](docs/COMPETITION-REPORT.md) · [SUPPLY-CHAIN-SCAN-REPORT](docs/reports/supply-chain/SCAN-REPORT.md) · [SBOM](docs/reports/supply-chain/trustmesh.cdx.json)

## Latest update

See [RELEASE-NOTES-2026-12-12.md](RELEASE-NOTES-2026-12-12.md) for the current UI, the targeted PostgreSQL audit-log fix, verification results, and remaining release gates.

## Ground rules the code follows

No simulated success · no local record presented as registered · *Verified* only after a real read-back · registry failures never lose evidence ·
no document content, file names or titles leave the platform · no production credentials in the repository or browser · the local-chain key and test values are non-production only · the UI is English; verification outcomes also show the Albanian labels from the specification.
No licence file is included; add the licence your organization requires.
