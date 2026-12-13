# TRUSTMESH interaction map

## Application navigation

```mermaid
flowchart TD
  A[Sign in or register] --> B[Authenticated shell]
  B --> H[Overview]
  B --> X[Exchange]
  B --> I[Investigation]
  B --> O[Operations]
  B --> G[Trust and governance]
  B --> M[Administration]
  X --> C[Evidence Capsules]
  X --> V[Document verification]
  X --> W[Signed handovers]
  X --> R[Acknowledgments]
  I --> N[Incidents]
  I --> E[Evidence]
  O --> T[Telemetry event stream]
  G --> P[Compellio Registry connection]
  G --> AU[Audit timeline]
  M --> MM[Members]
  M --> S[Settings]
```

The `/` route redirects to `/overview`. A route-level permission gate keeps unauthorized screens from issuing page queries when a user opens a deep link; the backend remains the authority and enforces every API permission.

The header's `Ctrl/Cmd+K` launcher searches available workspaces only. It is not a global evidence or incident search. The overview shows tenant-scoped API counts and recorded Registry state; its process rail is guidance, while the globe/shield graphic is labeled illustrative and carries no live telemetry.

| Workspace | Route | Required permission |
| --- | --- | --- |
| Overview | `/overview` | Authenticated organization member |
| Evidence Capsules | `/capsules` | `evidence:read` |
| Document verification | `/verify` | `evidence:verify` |
| Signed handovers | `/handovers` | `handover:read` |
| Acknowledgments | `/acknowledgments` | `ack:read` |
| Incidents | `/incidents`, `/incidents/:id` | `incident:read` |
| Evidence | `/evidence` | `evidence:read` |
| Telemetry | `/operations` | `telemetry:read` |
| Registry connection | `/integration` | `integration:read` |
| Audit timeline | `/audit` | `audit:read` |
| Members | `/members` | `member:read` |
| Settings | `/settings` | Authenticated organization member; write controls remain permission-gated |

## Evidence exchange

```mermaid
sequenceDiagram
  participant S as Sender
  participant T as TRUSTMESH
  participant C as Compellio Registry
  participant R as Receiver
  participant A as Offline auditor CLI
  S->>T: Select notified incident, sealed Capsule, proven key
  T-->>S: Create commitment draft and exact payload
  S->>T: Submit local Ed25519 signature
  T->>C: Anchor and read back exact TAR version
  C-->>T: Registry payload and checksum
  T-->>R: Expose package after sender anchors pass
  R->>R: Download bytes and compare SHA-256 and size
  R->>T: Prepare decision and sign receipt locally
  T->>C: Anchor receipt and verify Registry/chain read-back
  T-->>S: Persist outcome after required checks
  S->>A: Export bundle and evidence files
  A->>A: Independently reproduce offline checks; optional --live reads
```

The browser's handover detail reflects returned server state. Its “Download auditor bundle” action only exports the bundle; the independent verification report is produced by `scripts/verify_handover_bundle.py` in a separate CLI run. Offline results treat Registry values as exporter-supplied claims; live mode is needed for real Registry/RPC rereads.

## Document verification boundary

The browser may calculate a preview hash. On submission, the file is sent to TRUSTMESH, streamed through SHA-256 with the configured 25 MiB upload ceiling, and compared against the organization-visible record and Registry observation. The API does not copy the streamed bytes into evidence storage. This page uses the TRUSTMESH server; it is not the standalone offline handover auditor.

## Operations boundary

Authenticated telemetry is shown as observed network data. Analysts can link an event to an incident, preserve original EVE bytes through the existing evidence path, and seal a Capsule. An alert is not presented as a confirmed compromise, and a replay/file-ingest sensor is not presented as live production telemetry solely because it is connected.
