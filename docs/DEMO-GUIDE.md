# Demo guide (2 minutes)

## Before recording

1. The current local Compose stack is already running at `http://localhost:8080`. Confirm `docker compose --profile compellio-local ps -a`, migration `0008 (head)`, and `/api/health/ready`. Do not reset or remove volumes.
2. The end-to-end signed exchange and independent auditor have already passed once against real local Compellio and Anvil services. Its evidence is in `docs/reports/live-proof-of-exchange/`. Do not rerun the write-generating smoke script against that state just to produce a screenshot.
3. For a new recorded UI walkthrough, create two synthetic organizations through the supported product flow, enroll separate Ed25519 keys with proof-of-possession, and use synthetic evidence only. The live automation's random users and signing keys are ephemeral and are not reusable login credentials.
4. Keep a clean sample PDF and separate tampered copy ready. Do not place `.env`, API credentials, or private signing keys in the screen capture.

## Script
| Time | Screen | Say / do |
|---|---|---|
| 0:00–0:10 | Two organization windows | "Incident responders need evidence transfer that proves what was committed, what the receiver checked, and whether its signed result is anchored." |
| 0:10–0:27 | A → Incidents/Evidence | Upload synthetic `report.pdf`, share it with B, and report the incident. Point out that sharing alone is not acceptance. |
| 0:27–0:43 | A → Evidence Capsules | Add the exact shared evidence version, seal the Capsule, and show the manifest hash and Merkle root. |
| 0:43–0:58 | A → Signed handovers | Create the transfer to B, download the exact commitment, sign it locally with the CLI, and show the real sender TAR and chain checks only if the service actually returned them. |
| 0:58–1:14 | B → Signed handovers | Fetch each item. Show the locally computed SHA-256 and same-byte download. Sign ACCEPTED after all files match; wait for receipt TAR read-back before showing the terminal status. |
| 1:14–1:30 | Independent auditor | Export the bundle and run `python scripts/verify_handover_bundle.py <bundle.json> --files-dir <evidence-dir> --live`. Show the actual exact-version Registry/chain checks. |
| 1:30–1:48 | Tamper one evidence copy and rerun verifier | Show the file hash mismatch; keep the signed original commitment and original file unchanged. |
| 1:48–2:00 | Close | "Prove what was sent. Verify what was received." |

The two-minute sequence is a prepared script, not evidence that the demo has been recorded. BCBCTI TAXII submission is implemented but remains unverified live; do not include a successful-status screen unless a fresh submission and exact read-back are actually completed. The sample uses reserved `example.com` data and is not an incident indicator.

## Expected results by configuration
| Registry | Original document | Modified document |
|---|---|---|
| Real, reachable, exact TAR version and contract checksum confirmed; local history chain intact | INTEGRITY_CONFIRMED | INTEGRITY_COMPROMISED |
| Configured but unreachable | REGISTRY_UNAVAILABLE | INTEGRITY_COMPROMISED (local hash mismatch is definitive) |
| Not configured / not yet registered | REGISTRY_UNAVAILABLE / VERIFICATION_INCOMPLETE | INTEGRITY_COMPROMISED |

Recording: any screen recorder at 1080p; use two browser profiles side by side. **The video itself has not been produced.**
