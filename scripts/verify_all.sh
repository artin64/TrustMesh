#!/bin/sh
# Runs every check that is possible on THIS machine and reports PASS / FAIL / SKIPPED honestly.
# A SKIPPED check was NOT run. Exit status is 1 if anything that ran failed.
cd "$(dirname "$0")/.." || exit 1
fail=0
step() { name="$1"; shift; printf '%-62s ' "$name"; if out=$("$@" 2>&1); then echo PASS; else echo FAIL; printf '%s\n' "$out" | tail -20; fail=1; fi; }
skip() { printf '%-62s SKIPPED (%s)\n' "$1" "$2"; }

step "backend core unit tests (stdlib only)" sh -c 'cd backend && python3 -m unittest discover -s tests/core -t .'
step "backend static analysis (imports, names, signatures)" python3 scripts/static_check.py
step "migration history vs models (tables/columns/constraints)" python3 scripts/check_migration_matches_models.py
if python3 -c "import fastapi, sqlalchemy, pydantic, pydantic_settings, alembic, httpx, pytest, argon2, multipart" 2>/dev/null; then
  step "backend integration tests (pytest)" sh -c 'cd backend && python3 -m pytest -q'
else
  skip "backend integration tests (pytest)" "pip install -r backend/requirements-dev.txt"
fi
step "frontend type-check against dependency stubs" sh scripts/check_frontend.sh
if [ -d "$(npm root -g 2>/dev/null)/playwright" ]; then step "e2e specs type-check (real Playwright typings)" sh scripts/check_e2e_specs.sh; else skip "e2e specs type-check" "global playwright package not found"; fi
if [ -d frontend/node_modules/react ]; then
  step "frontend typecheck (real packages)" sh -c 'cd frontend && npm run -s typecheck'
  step "frontend API client timeout/error checks" sh -c 'cd frontend && npm run -s test:api'
  step "frontend production build" sh -c 'cd frontend && npm run -s build'
else
  skip "frontend typecheck + build (real packages)" "cd frontend && npm install"
fi
skip "Playwright end-to-end tests" "needs the running stack: docker compose up, then make e2e"
skip "Compellio live round trip" "needs credentials: python -m app.cli registry-smoke-test --confirm"
echo
if [ "$fail" -eq 0 ]; then echo "Every check that ran passed. SKIPPED items were not run."; else echo "One or more checks FAILED."; fi
exit "$fail"
