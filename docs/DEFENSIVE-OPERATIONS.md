# Optional Evidence Connector: Suricata EVE

**Updated:** 2026-12-12  
**Scope:** optional authenticated Suricata EVE intake and operator-led incident investigation. This connector is secondary to the existing Proof-of-Exchange workflow; it is not an IDS engine, a required deployment component, or a replacement for existing evidence and handover modules.

**Final release status:** the core synthetic Proof of Exchange was verified separately against local Compose PostgreSQL, Compellio DCAP.Web v0.0.9, and Anvil; see [VERIFICATION-STATUS](VERIFICATION-STATUS.md). This verification does not represent a live Suricata feed or TAXII submission. The backend suite now passes 254 tests plus 10 subtests.

## Operational flow

```mermaid
flowchart LR
  S[Suricata sensor] -->|append-only eve.json| F[suricata_eve_shipper.py]
  F -->|HTTPS + one-time bearer credential| I[TrustMesh telemetry API]
  I -->|raw bytes + SHA-256 + normalized fields| E[(Tenant-scoped event store)]
  E -->|analyst chooses event and case| C[Incident timeline]
  C -->|preserve original record bytes| V[Immutable Evidence version]
  V -->|operator creates and seals| M[Evidence Capsule + Merkle root]
  M -->|existing outbox / configured integration| R[Compellio Registry]
  M --> A[Existing handover bundle / independent auditor]
```

The TrustMesh API authenticates the sensor credential, scopes the sensor and its events to one organization, records the exact JSON record bytes, and computes SHA-256 over those bytes. The hash establishes byte consistency after receipt; it does not establish that Suricata ran, that the network was captured correctly, or that an alert is true. A sensor's `LIVE`, `REPLAY`, `FILE_INGEST`, or `SYNTHETIC` mode is declared by the registering operator. A recent authenticated heartbeat indicates connectivity only.

An analyst links an observation to a reporting-side incident. An authorized user can preserve the original record through the existing Evidence service; the API checks that the Evidence version digest equals the source-record digest. The analyst then explicitly creates and seals an Evidence Capsule using the existing capsule implementation. Registry status comes from the existing integration and remains pending/unavailable until that integration completes; a local Capsule seal is not a live Registry read-back.

## Shipper setup

`scripts/suricata_eve_shipper.py` uses Python's standard library and reads newline-delimited EVE records from a local file. It does not install or configure Suricata for the operator.

1. Open **Security operations → Telemetry event stream** and register a sensor. Keep its one-time credential in a protected environment or secret store.
2. Configure the following environment variables in the account/service that runs the shipper:

   - `TRUSTMESH_URL`: TrustMesh origin, for example `https://trustmesh.example`.
   - `TRUSTMESH_SENSOR_TOKEN`: the one-time sensor credential.
   - `SURICATA_EVE_PATH`: path to Suricata's `eve.json`.

3. Protect the checkpoint directory with an OS ACL appropriate to the shipper service account. By default the checkpoint is `~/.trustmesh/suricata-eve-state.json`; set `--state` to move it.
4. Start with `python scripts/suricata_eve_shipper.py --once` and inspect the exit code and accepted-batch messages. Then run it as a supervised service without `--once`.
5. Register `LIVE` only when a real Suricata process is writing the configured file and the shipper is continuously supervised. The value remains an operator declaration, not remote attestation.

The sender requires HTTPS except for loopback development, rejects URL redirects so the bearer token is not forwarded to a different origin, and never accepts the token as a command-line argument. It sends complete lines only, up to 100 events and 700 KiB per request. It advances an atomic checkpoint only after a successful HTTP response. If the process stops after TrustMesh accepts a batch but before the checkpoint is written, retry is safe because the server deduplicates identical raw records per sensor. This is at-least-once delivery, not a guarantee of lossless capture.

**File rotation:** if the configured EVE file's identity changes, the shipper stops rather than resetting its offset and skipping data. Preserve and process the rotated file explicitly with its corresponding checkpoint before starting the replacement file with a new checkpoint. Monitor the shipper exit code/logs and disk capacity; this release does not include a platform service unit or automatic multi-file rotation manager.

## API and permissions

| Method | Path | Purpose | Permission |
|---|---|---|---|
| `GET` | `/api/telemetry/sensors` | List sensors in the authenticated organization | `telemetry:read` |
| `POST` | `/api/telemetry/sensors` | Issue a sensor credential (shown once) | `telemetry:manage` |
| `POST` | `/api/telemetry/sensors/{id}/rotate-credential` | Rotate active sensor key | `telemetry:manage` |
| `POST` | `/api/telemetry/sensors/{id}/revoke` | Revoke sensor | `telemetry:manage` |
| `POST` | `/api/telemetry/ingest` | Receive JSON or NDJSON | Bearer sensor credential |
| `POST` | `/api/telemetry/heartbeat` | Authenticated liveness contact | Bearer sensor credential |
| `GET` | `/api/telemetry/events` | Search tenant-scoped events | `telemetry:read` |
| `GET` | `/api/telemetry/events/{id}` | View normalized event and links | `telemetry:read` |
| `GET` | `/api/telemetry/events/{id}/raw` | Retrieve original source bytes | `telemetry:read` |
| `POST` | `/api/telemetry/events/{id}/incidents` | Link to own reporting incident | `telemetry:read` + `incident:write` |
| `POST` | `/api/telemetry/events/{id}/preserve` | Preserve source bytes as evidence | `telemetry:read` + `evidence:upload` |

Sensor credentials are random, displayed once, returned with `Cache-Control: no-store`, and stored as SHA-256 digests. Rotation invalidates the prior credential; revocation is terminal. Event ingestion validates strict UTF-8 JSON, rejects duplicate object keys and excessive nesting, requires timezone-bearing timestamps, validates IP addresses and ports, and bounds event fields. Identical records are idempotent. Raw events and their case/evidence links are append-only in the SQLite and PostgreSQL database paths.

## Defensive boundary

- This feature ingests Suricata output. It is not an IDS engine, rule deployment service, packet capture, endpoint agent, or automated response system.
- TrustMesh does not automatically block traffic, terminate processes, isolate hosts, or disable accounts. Investigation and response decisions remain with an authorized operator.
- Suricata timestamps and event content originate outside the TrustMesh clock and are untrusted input. The UI distinguishes observed time from server receipt time.
- Alert signature and severity are shown as values reported by the engine; TrustMesh does not independently validate a rule firing or assign threat truth.
- The event SHA-256 is a digest of bytes received by TrustMesh. Transport authentication identifies the issued sensor credential, not the physical sensor or its administrator.
- Event bodies and raw record endpoints are restricted to the owning organization. Raw responses are `no-store` and `nosniff`; payloads are rendered as text in the browser.
- Sigma rule ingestion, rule licensing/attribution, and a Sigma evaluation engine are not implemented. No third-party detection rules are bundled.

## Verification and release status

| Capability | Status | Evidence / boundary |
|---|---|---|
| EVE record parser and byte digest | TESTED | Unit tests cover normalization, timezone rejection, invalid input and bounds. |
| Authenticated sensor intake, credential rotation/revocation, tenant filtering, deduplication | TESTED | Integration tests run through the FastAPI routes and database. |
| Event → incident → original Evidence bytes → Capsule seal and Merkle root | TESTED locally | Integration test exercises the real local workflow. Registry target in that test is not live. |
| PostgreSQL migration for telemetry tables/triggers | MIGRATION EXECUTED / TELEMETRY TRIGGER PARTIAL | Existing database is at `0008 (head)` and the core live handover ran on PostgreSQL. Telemetry-specific trigger enforcement and dedicated tenant-isolation tests still need direct PostgreSQL coverage. |
| EVE file shipper checkpoint/retry/rotation guard | TESTED locally | Unit tests mock the HTTP endpoint; no Suricata process or production TrustMesh endpoint was connected. |
| Live Suricata feed and operational uptime | BLOCKED | No running Suricata sensor was available in the local environment. |
| Live Compellio TAR v1 and exact-version verification | VERIFIED | POST v1 returned HTTP 201. Exact-v1 and latest reads matched; JCS, Registry and on-chain checksum all equal `0xeb84bddb0c8d537e75dda7e1640ab40d71fd2fa0615a28fafb4c0e7dc69bdcd8`. |
| Live Compellio TAR v2 update/history | VERIFIED on pinned image | Guarded resume on DCAP.Web v0.0.9 returned HTTP 201 for v2. The CLI confirmed v1/v2 history and matching JCS/Registry/on-chain checksums; v2 checksum is `0x44630768488d74b28627756e29b6ebb7a54fb9b907ce4246102941debf242a6b`. This was synthetic zero-byte evidence metadata, not a transfer. |
| Sigma detections | NOT IMPLEMENTED | No rule catalog or evaluator is included. |
| Automated containment | NOT IMPLEMENTED | No automatic disruptive response is present. |

Focused backend results on 2026-12-09: `pytest backend/tests/core/test_suricata_eve.py backend/tests/core/test_suricata_eve_shipper.py backend/tests/integration/test_telemetry.py backend/tests/integration/test_migrations.py -o addopts='' -q` — **16 passed**, 2 warnings. These are local tests, not live sensor or Registry verification. See [TESTING](TESTING.md), [VERIFICATION-STATUS](VERIFICATION-STATUS.md), and [ADVERSARIAL-VERIFICATION-REPORT](ADVERSARIAL-VERIFICATION-REPORT.md) for the broader status.

The defensive-operations focused suite on 2026-12-09 passed **16 tests and 2 warnings**. The full backend suite passed **254 tests, 10 subtests and 2 known migration-reflection warnings in 310.56 seconds on 2026-12-12** with `WindowsSelectorEventLoopPolicy`. The initial run with Windows' default event loop terminated with fatal exception `0xc0000008` in the asyncio/AnyIO event-loop thread; that attempt produced no pytest summary and is not counted as a pass. These checks use local fixtures and do not prove a live Suricata feed or Registry workflow.

## Upstream references

- Suricata documents EVE as JSON events and uses `flow_id` to correlate related alert, protocol, file and anomaly records: [EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).
- The upstream project is GPL-2.0 and describes Suricata as IDS/IPS/NSM software. TrustMesh does not bundle or copy Suricata source; the shipper is an independent standard-library HTTP client: [OISF Suricata repository](https://github.com/OISF/suricata).
- Sigma's rule repository and Detection Rule License require attribution for redistributed rules. TrustMesh includes no Sigma rules at this stage: [Sigma rule metadata](https://github.com/SigmaHQ/sigmahq.github.io/blob/main/docs/basics/rules.md), [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md).
