# TRUSTMESH — Engineering Directives

## Mission
Build a production-grade cybersecurity evidence handover and independent verification platform.

## Non-negotiable principles
- Preserve the existing application, architecture and working features.
- Inspect the repository before changing anything.
- Never replace real functionality with mock data, fake integrations or decorative UI.
- Never claim blockchain proves that evidence is truthful.
- Distinguish cryptographic integrity, authenticity, provenance and factual truth.
- Compellio integration must use the real API and retain verifiable transaction identifiers and checksums.
- Evidence verification must independently recompute hashes and validate the manifest.
- Receiver acceptance or rejection must be based on actual verification results, never a UI-controlled status.
- Preserve auditability and traceability of every important operation.
- Never expose API keys, credentials, private keys or sensitive evidence.
- Do not delete, overwrite or migrate important data without first assessing the impact.

## Engineering workflow
1. Inspect the repository, architecture, dependencies and current implementation.
2. Identify existing functionality and regression risks.
3. Establish a clear implementation plan before major changes.
4. Implement complete functionality, not superficial placeholders.
5. Run relevant tests, builds, type checks and security checks.
6. Verify API contracts, error handling and edge cases.
7. Review authentication, authorization, input validation and data exposure.
8. Check the UI at desktop and mobile sizes.
9. Report exactly what changed, what was tested and what remains incomplete.

## Quality requirements
- No fabricated test results.
- No fake blockchain confirmations.
- No hardcoded secrets.
- No silent failure paths.
- No unnecessary dependencies.
- No destructive database changes without migration and rollback planning.
- Keep documentation consistent with actual implementation.

## Final reporting
For every major task, provide:
- Implemented changes
- Files affected
- Tests executed and actual results
- Security implications
- Known limitations
- Remaining work
