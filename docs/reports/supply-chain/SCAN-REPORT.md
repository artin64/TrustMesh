# TRUSTMESH Supply-Chain Scan Report

**Run date:** 2026-12-08  
**Lock recomposition:** 2026-12-09, using the retained Syft catalog and the revised runtime lock; this did not perform a new vulnerability scan.  
**Additional dependency checks:** 2026-12-12  
**Target:** current TrustMesh working tree in the Windows development environment  
**Status:** lockfile audits are clean for the checked dependencies; image vulnerability evidence remains unavailable. A blocked scanner is not a clean result.

## Result summary

| Deliverable/check | Status | Observed result |
|---|---|---|
| CycloneDX dependency SBOM | **TESTED** | 51 package components: 35 Python packages matched exactly to the revised `backend/requirements.lock`; 16 npm components came from the frontend lock. CycloneDX 1.7 was parsed successfully by Syft's converter. |
| Trivy secret scan | **TESTED** | 0 reported matches; the retained JSON contains no matched values or source-code snippets. `.env` and generated scanner staging were excluded. |
| Trivy misconfiguration scan | **TESTED** | The first scan found one HIGH `DS-0002` finding in `frontend/Dockerfile` (root image user). The frontend was changed to an official unprivileged, digest-pinned NGINX image and explicitly set to UID 101; the follow-up scan found 0 misconfigurations. The container was not built or run. |
| Trivy license scan | **TESTED, LIMITED** | 15 frontend npm license records were classified as MIT/notice. The scan did not produce a complete Python license inventory or legal compatibility decision for the whole repository. |
| Trivy vulnerability/CVE scan | **BLOCKED** | No vulnerability result was produced. Database initialization failed when Windows denied the sandboxed process's `mklink` operation for the Trivy cache. This is not a zero-vulnerability result. |
| TrustMesh container image scan/SBOM | **NOT RUN** | Docker Engine access was denied from this shell, so no current TrustMesh image was built. The pinned NGINX base image itself was not scanned. |
| npm dependency audit | **PASS on 2026-12-11** | `npm audit --audit-level=high` reported 0 vulnerabilities across the npm lockfile, including dev dependencies. This does not cover container OS packages. |
| Python runtime lock audit | **PASS on 2026-12-12** | `pip-audit` against `backend/requirements.lock` reported zero known findings; machine-readable result: `pip-audit-runtime.json`. |
| Python development lock audit | **PASS on 2026-12-12** | `pip-audit` against `backend/requirements-dev.lock` reported zero known findings; machine-readable result: `pip-audit-development.json`. |
| Latest npm dependency audit | **PASS on 2026-12-12** | `npm audit --audit-level=high` reported 0 vulnerabilities for the frontend lockfile. This does not cover operating-system packages. |
| TrustMesh release signature/provenance | **NOT IMPLEMENTED** | No release workflow or OIDC identity is configured. No TrustMesh ZIP or image signature was created. Cosign was used to verify scanner/SBOM tool release artifacts only. |

## SBOM generation and coverage

Syft 1.57.2 was run against the source tree and the active Python 3.13 virtual environment's `site-packages`. The source scan excluded `.env`, `.git`, `.venv`, `.tools-temp`, `frontend/node_modules`, evidence/storage data, uploads, backups, data and generated reports. The Python scan produced installed package metadata; `scripts/compose_sbom.py` then included only package names and versions that exactly match the committed runtime lock. It aborts if any exact lock pin has no matching Syft component. The dev/test tooling packages in the virtual environment are not included merely because they are installed.

Reproduction from the repository root, after obtaining and verifying Syft 1.57.2 and installing the runtime lock in the active Python environment:

```powershell
New-Item -ItemType Directory -Force .tools-temp | Out-Null
syft scan 'dir:.' --exclude './.env' --exclude './.git/**' --exclude './.venv/**' --exclude './.tools-temp/**' --exclude './frontend/node_modules/**' --exclude './backend/storage/**' --exclude './storage/**' --exclude './uploads/**' --exclude './backups/**' --exclude './data/**' --exclude './docs/reports/**' -o cyclonedx-json=.tools-temp/trustmesh-source.cdx.json
syft scan dir:.venv/Lib/site-packages --exclude './pip/**' --exclude './setuptools/**' --exclude './wheel/**' -o cyclonedx-json=.tools-temp/backend-installed.cdx.json
python scripts/compose_sbom.py --source-sbom .tools-temp/trustmesh-source.cdx.json --python-sbom .tools-temp/backend-installed.cdx.json
syft convert docs/reports/supply-chain/trustmesh.cdx.json -o syft-json=.tools-temp/trustmesh-validated.syft.json
```

The committed SBOM was composed with that script and the scanned Syft artifacts. It lists source dependencies, not an exact Linux production-container filesystem. OS packages, optional challenge images, and dependencies installed only during a different deployment build are outside this inventory. For release, regenerate from the exact built image and bind it to the immutable image digest.

| Output | Bytes | SHA-256 |
|---|---:|---|
| [`trustmesh.cdx.json`](trustmesh.cdx.json) | 218,971 | `5f9a4270f3350bf371ac9f7942f9e6bb5087cb8f0ca36ee7c3fdff5b7c6297ca` |
| [`trivy-misconfig-license.json`](trivy-misconfig-license.json) | 14,482 | `5a5064e7214e442d5598e590fee9cfc57f9a421f9df5008962b6480a93db93a5` |
| [`trivy-secrets-redacted.json`](trivy-secrets-redacted.json) | 423 | `ad5084085af255d72cef00ff87bd6b85873deeb62cf4b0e3922ea2cb83974c45` |

## Trivy execution details

Trivy 0.77.0 ran on the repository filesystem with `.git`, `.venv`, `.tools-temp`, frontend `node_modules`, evidence/storage data, uploads, backups, `data`, `docs/reports`, and `.env` excluded. The final misconfiguration/license report contains five scanner result entries: the Python and npm dependency manifests, two Dockerfiles, and the npm license inventory. The post-fix report has no misconfigurations and has 15 MIT license entries.

The secret scan returned two scanner result entries and zero matches. Its retained report is intentionally redacted to omit match values, matched source lines and code context. The unredacted scanner output was temporary and is not part of the deliverable.

The vulnerability-mode run stopped before producing findings. The actual failure was a denied Windows `mklink` while Trivy was moving the downloaded database into its cache. No database version or CVE count is available. Retrying needs a supported writable cache/runtime configuration; do not infer a clean result from the misconfiguration, license or secret scans.

## Verified scanner release artifacts

Cosign 3.1.6 verified its own executable and signed checksum file. For Syft and Trivy, Cosign verified the official release bundles and signed checksum files, then the downloaded ZIP SHA-256 values matched those signed checksums. The verification commands returned `Verified OK`. These checks establish the acquired tools' release provenance under the upstream identity policies; they do not sign TrustMesh.

| Tool | Verified publisher identity and issuer | Downloaded asset SHA-256 |
|---|---|---|
| Cosign 3.1.6 | `keyless@projectsigstore.iam.gserviceaccount.com`; issuer `https://accounts.google.com` | Binary: `0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf` |
| Syft 1.57.2 | `https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main`; issuer `https://token.actions.githubusercontent.com` | Windows ZIP: `0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a`; executed `syft.exe`: `5c9d2ba5affae29c3c5ba5796ad28fc72780189fafcb893544325902a298b17e` |
| Trivy 0.77.0 | `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0`; issuer `https://token.actions.githubusercontent.com` | Windows ZIP: `a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb`; executed `trivy.exe`: `74620b113b62939febd6c6665a211edec41ad9692d5685ec19c474eef3c161a6` |

The official release pages are [Cosign](https://github.com/sigstore/cosign/releases/tag/v3.1.6), [Syft](https://github.com/anchore/syft/releases/tag/v1.57.2) and [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0). Trivy's release provenance is especially important because upstream published a 2026 supply-chain incident advisory: [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).

## Hardening change and remaining gates

`frontend/Dockerfile` uses `nginx/nginx-unprivileged:1.30.8-alpine3.24-slim@sha256:b0e2380aaf8e6e64528e8e3bd2ca580c358b510388395d65aead739a0eb56b7b` and runs as UID 101. The service still listens on port 8080. The current Docker build and local runtime health were verified in the final sprint, but that does not establish that the image is free of CVEs. The digest was checked against the [official NGINX unprivileged image package](https://github.com/nginx/docker-nginx-unprivileged/pkgs/container/nginx-unprivileged/versions?filters%5Bversion_type%5D=tagged).

Remaining gates before a product release:

1. Run Trivy vulnerability scanning with a writable cache and record the actual database timestamp, findings and report hash.
2. Build and scan the exact backend/frontend images; generate image SBOMs and bind them to immutable digests.
3. Run a PostgreSQL tenant-isolation matrix and the BCBCTI TAXII workflow against the current Docker Compose stack; the local Proof-of-Exchange, migration `0008`, exact-version Registry reads and Anvil checksum checks are already verified.
4. Configure a protected CI identity and Cosign policy; sign the final release ZIP, images and SBOM only after their hashes are fixed and verified.
5. Complete the root-project and full dependency license review. The repository has no root `LICENSE`, and Python license coverage needs an explicit legal/distribution decision.
6. Execute the broader adversarial cases in [the test report](../../ADVERSARIAL-VERIFICATION-REPORT.md); the current four-test focused run is not a penetration test.
