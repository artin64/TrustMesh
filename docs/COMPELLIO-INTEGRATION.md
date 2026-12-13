# Compellio Registry, TAR checksum and BCBCTI

## Current status

- Registry client, sequential outbox, TAR create/update, latest/exact-version reads and EVM checksum verifier: `[IMPLEMENTED]`.
- Registry/Anvil update smoke command (POST v1, PUT v2, preserve/read v1 and compare both JCS/Registry/chain checksums): `[IMPLEMENTED; AUTOMATED TESTED]`.
- BCBCTI TAXII 2.1 submit/status/manifest/read-back smoke flow: `[IMPLEMENTED]` in `scripts/bcbcti_smoke.py`.
- **Full local Proof-of-Exchange:** `[LIVE VERIFIED 2026-12-12]` with local Compose PostgreSQL, pinned DCAP.Web v0.0.9, and Anvil. A two-organization synthetic exchange created a 175-byte PDF, sealed and independently verified a Capsule, signed a sender commitment and receiver `ACCEPTED` receipt, wrote three distinct TARs, read all exact version-1 records back, and matched each JCS payload hash against Registry and contract checksums. The independent live bundle auditor returned `VERIFIED`; final handover state was `accepted`. Evidence is retained in `docs/reports/live-proof-of-exchange/`.
- Existing PostgreSQL database revision: `[0008 (head)]`; migration completed without resetting data or volumes. Migration `0008` widens `audit_logs.object_id` to retain full Ed25519 signing-key ids and preserves append-only guards.
- Python and npm dependency lock audits: `[TESTED; zero known findings in checked lockfiles]`. This is not a container CVE scan.
- BCBCTI TAXII submission/read-back: `[IMPLEMENTED; NOT VERIFIED LIVE]`. No STIX submission was made in this sprint.
- Hosted Gateway credentials and endpoint settings: deployment-specific; no key, header or URL is assumed.

## Official contract used

The supplied BlockJump Getting Started guide documents the standalone Registry at `localhost:8080`, with the local blockchain at `8545`:

1. `POST /api/v1/TAR` accepts JSON and returns HTTP `201` with the TAR `id`, `version`, `checksum` and `data`.
2. `PUT /api/v1/TAR/{id}` appends a version to the existing TAR and returns HTTP `201`.
3. The latest version can be read at `/api/v1/TAR/{id}`. A specific historical version is read at `/api/v1/TAR/version/{id}:{version}`.
4. The TAR id includes the EIP-155 chain id and the contract address.
5. Registry registrations must be processed one at a time.
6. The checksum check is `SHA-256(JCS(payload)) == getChecksum(slot)`; the API's version is one-based, while the contract checksum slot is zero-based (`API v1 → slot 0`, `API v2 → slot 1`).

## Registry image provenance

The local profile pins the official [DCAP.Web v0.0.9 source](https://github.com/compellio/DCAP.Web/tree/v0.0.9) to OCI index digest `sha256:669f9feea1c933cd965dba083539199bd2d40cd6667c8153e91dce1445d3b2fc`. The checked platform manifests were linux/amd64 `sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7` and linux/arm64 `sha256:9fb05deec9a90a55c1f2fc5a802c5cd67d6dad5f22cc49a3580af49c1b678bea`. The official v0.0.9 [TAR controller](https://github.com/compellio/DCAP.Web/blob/v0.0.9/RestApi/Controllers/V1/TARController.cs), [TAR model](https://github.com/compellio/DCAP.Web/blob/v0.0.9/RestApi/Models/V1/TAR.cs) and [contract ABI](https://github.com/compellio/DCAP.Web/blob/v0.0.9/Contracts/ContractDefinition/DCAPv2Definition.cs) were checked for update, read and checksum behavior on 2026-12-02. A manifest check confirms the published digest; it does not prove the image has been pulled or run on this machine. See `VERIFICATION-STATUS.md` for current runtime evidence.

The guide's combined BCBCTI example places the Registry on host port `6060`, BCBCTI on `8080`, and Anvil on `8545`. TrustMesh already uses host port `8080`, so the `compellio-local` profile keeps the published Registry at `6060` and BCBCTI at `8081`. Their container ports and official endpoints remain unchanged. The compose services are based on [Compellio's published BCBCTI/DCAP.Web compose example](https://github.com/compellio/bcbcti/blob/main/docs/examples/docker-compose.dcap.yaml).

## Local challenge stack

The profile publishes unauthenticated Registry and BCBCTI ports only on `127.0.0.1`. The BCBCTI API itself has no authentication; keep it private. The compose file uses the publicly known test key from Compellio's example only with the disposable local Anvil chain. Never fund or use that key on a live network.

Set these values in the untracked `.env` file before starting the profile:

```dotenv
COMPELLIO_BASE_URL=http://registry-api:8080
COMPELLIO_READ_PATH_TEMPLATE=/api/v1/TAR/version/{tar_id}:{version}
COMPELLIO_BLOCKCHAIN_RPC_URL=http://ethereum:8545
COMPELLIO_ALLOW_INSECURE_HTTP=true
```

Then start the full TrustMesh application and local Compellio stack:

```sh
docker compose --profile compellio-local up --build
```

To pull the pinned Registry image, recreate Registry and Anvil with the historical-state option, and inspect Registry logs:

```sh
docker compose --profile compellio-local pull registry-api
docker compose --profile compellio-local up -d --force-recreate registry-api
docker compose logs --tail=150 registry-api
docker compose ps registry-api ethereum
```

These commands retain the named volumes. Check the image digest and healthy running container locally; the version and digest in Compose alone do not establish that the update ran.

The user-facing app is at `http://localhost:8080`; the local BCBCTI TAXII API is `http://localhost:8081/api`; the Registry is `http://localhost:6060`; Anvil JSON-RPC is `http://localhost:8545`; the explorer is `http://localhost:5100`.

For a backend running directly on the host, use `http://localhost:6060` and `http://localhost:8545` instead of Docker service names, and leave `COMPELLIO_ALLOW_INSECURE_HTTP=false` because loopback HTTP is already permitted.

## Verification layers

TrustMesh keeps the original document fingerprint separate from the TAR checksum:

1. **Document integrity:** `SHA-256(original_document_bytes)` is compared with the hash recorded when that evidence version was uploaded.
2. **TAR payload integrity:** `SHA-256(JCS(registry_returned_data))` must match the locally persisted TAR payload and the checksum returned for the same Registry version.
3. **Blockchain anchor:** TrustMesh parses the chain id and contract address from the TAR id, calls `eth_chainId`, then reads `ITAR.getChecksum(version - 1)` with `eth_call` because DCAP.Web TAR API versions start at 1 while contract storage starts at slot 0. That `bytes32` result must match both the JCS checksum and the Registry checksum.
4. **Record consistency:** the TAR id and version, `recordId`, evidence identifier and evidence SHA-256 must agree with TrustMesh's local record.
5. **History integrity:** the local incident chain is checked as a separate check. A broken event chain prevents an integrity-confirmed outcome.

`Registered` means a permanent TAR id was returned. It does not mean `Verified`. Missing RPC configuration, a Registry outage, an invalid version, or a mismatch can never be reported as a successful verification. If the external Registry accepted a write but returned an unusable response, TrustMesh records an ambiguous attempt and does not blindly submit the same record again.

`readback_verified_at` is set only after the exact TAR version has been read and the payload, Registry and contract checks all match. The original document bytes and document name are not sent to Compellio.

## API key and hosted Gateway

The local open-source Registry/BCBCTI example uses no API-key header. Optional API-key settings remain available for deployments that require them. For a hosted Gateway, configure the base URL, TLS trust and any documented authentication settings from that deployment's current instructions; TrustMesh does not invent a header or scheme.

## Prove the direct Registry round trip

The backend image copies application source at build time; `docker compose exec` runs the code inside that image, not the current host checkout. To refresh application code without resetting database state:

```sh
docker compose --profile compellio-local up -d --build migrate backend worker frontend
```

This does not remove named volumes or recreate the PostgreSQL, Registry, Anvil or BCBCTI services. Migrations `0005` through `0008` add proof-of-possession support, telemetry tables, a signing-key revocation guard, and a wider audit object-id field. Migration `0008` was applied to the existing PostgreSQL database, and `alembic current` reported `0008 (head)`. If rebuilding app services later, confirm `migrate` exits 0 and the backend is running:

```sh
docker compose --profile compellio-local ps -a
docker compose --profile compellio-local logs --tail=100 migrate backend
```

Do not use `docker compose down -v` or prune volumes. If migration exits nonzero, stop before Registry writes and share the migration logs.

### Live-verified signed handover, Capsule and receipt

The final release-sprint run used the local runner `scripts/proof_exchange_live_smoke.py` and actual Compose services. It created two temporary organizations/users, a 175-byte synthetic PDF, a sealed Capsule, signed sender commitment, and receiver-signed `ACCEPTED` receipt. The Capsule verification endpoint performed the exact Registry read-back; sender, Capsule and receiver receipt TARs each had a matching JCS payload hash, Registry checksum, and Anvil contract checksum at exact version 1. The independent bundle auditor returned `VERIFIED`. The final handover status is `accepted`.

The exact values are preserved in `docs/reports/live-proof-of-exchange/run-summary.json`, and the bundle and auditor output are retained beside it. Three separate negative checks against copies of the evidence directory detected modified bytes (`FAILED`), missing evidence (`INCOMPLETE`) and an unexpected file (`FAILED`). These tests used synthetic material and local services. They do not establish a hosted Registry or production deployment. Do not rerun the write runner against existing local data without reviewing the script's safeguards; it creates new organizations and three Registry records.

### Historical live-verified TAR v1/v2 history

The local update smoke test created synthetic TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, initially verifying v1. Its first `PUT v2` attempt failed in `TARContract.SetNewChecksum` during Anvil gas estimation while the old `:latest` image was running. The operator then pulled the pinned image `ghcr.io/compellio/dcap-web:v0.0.9@sha256:669f9feea1c933cd965dba083539199bd2d40cd6667c8153e91dce1445d3b2fc` and confirmed its linux/amd64 image ID as `669f9feea1c9`. With that image, guarded resume revalidated v1, appended v2 with HTTP 201, and independently checked version history and the JCS payload hash against Registry and contract checksums for both versions:

| TAR version | JCS SHA-256 | Registry checksum | On-chain checksum |
|---|---|---|---|
| 1 | `0xeb84bddb0c8d537e75dda7e1640ab40d71fd2fa0615a28fafb4c0e7dc69bdcd8` | same | same |
| 2 | `0x44630768488d74b28627756e29b6ebb7a54fb9b907ce4246102941debf242a6b` | same | same |

The v2 CLI output reported `verified: true` and versions `[1, 2]`. The synthetic evidence payload has `sizeBytes: 0`. This is live local Registry/Anvil version-history evidence; it does not prove evidence bytes were transferred, BCBCTI was submitted, or a receiver signed a handover.

Read-only diagnostics:

```sh
docker compose --profile compellio-local logs --since=30m --no-color registry-api ethereum backend
docker compose --profile compellio-local images registry-api
```

The observed `:latest` image produced the failed first update. The pinned digest has now been pulled and used successfully for this run. The following is the repeatable pinned-image refresh procedure for a new local stack; preserve the Registry and Anvil named volumes:

```powershell
docker compose --profile compellio-local pull registry-api
docker compose --profile compellio-local up -d --force-recreate registry-api
docker compose --profile compellio-local images registry-api
docker compose --profile compellio-local logs --tail=100 registry-api
```

Recheck exact v1 and latest read-only before resuming. Do not recreate `ethereum`, remove volumes, or run a fresh POST smoke test.

The command submits one synthetic record, reads its returned version, and independently reads the contract checksum. It may consume Registry writes:

```sh
docker compose --profile compellio-local exec -T backend python -m app.cli registry-smoke-test --confirm
```

The output includes the TAR id, version, JCS payload checksum and blockchain checksum. Exit code `0` requires all of those checks to agree.

For a fresh test TAR only, the command below makes a POST plus a PUT; it is not a resume command. Do not run it for the TAR above.

```sh
docker compose --profile compellio-local exec -T backend python -m app.cli registry-update-smoke-test --confirm
```

To append v2 to the existing, verified synthetic TAR without posting a duplicate, rebuild the application image as shown above and run:

```powershell
docker compose --profile compellio-local exec -T backend python -m app.cli registry-update-smoke-test --confirm --tar-id "urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3"
```

With `--tar-id`, the command performs read-only latest/exact-v1 and chain checks first, refuses if latest is not v1 or the payload is not the expected synthetic smoke record, then makes at most one PUT. It reports the stage if a request fails. Success verifies v1 is unchanged and both versions' JCS checksums match Registry and chain values.

## Prove the BCBCTI flow

The sample file is explicitly synthetic and uses the reserved `example.com` domain. Install the backend's `requests` dependency in the host Python environment, then run:

```sh
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json
python scripts/bcbcti_smoke.py docs/examples/stix-indicator.json --confirm
```

The first command validates the STIX 2.1 objects without making a network request. The second submits them with TAXII 2.1, polls `/api/status/{status-id}`, waits for the collection manifest, obtains `x_bcbcti_registry_tar_id` and `x_bcbcti_registry_version_id`, reads that exact Registry TAR version, checks its contract checksum, fetches the STIX object and compares its canonical SHA-256 with the STIX Artifact Object in the TAR. BCBCTI rejects duplicate or pending object versions; edit the sample's STIX id and timestamps before submitting it again.

## Operational constraints

- The outbox worker submits records sequentially. Do not increase its concurrency for the Compellio Registry.
- A checksum mismatch is an integrity failure; inability to reach the Registry or RPC is incomplete verification, not tampering.
- The local Anvil chain and its volumes are disposable development state, not a public or production ledger.
- BCBCTI has no built-in authentication. The compose profile binds its host port to loopback; a real deployment needs a private network and an authentication layer.
