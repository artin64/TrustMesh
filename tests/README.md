# Tests

Tests live next to the code they exercise:

- `backend/tests/core` - framework-free unit tests (run anywhere: `make test-core`)
- `backend/tests/integration` - API/database tests (`make test-backend`)
- `frontend/e2e` - Playwright end-to-end tests (`make e2e`, stack must be running)

See `docs/TESTING.md` for what each covers and what was actually executed.
