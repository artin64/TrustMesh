#!/bin/sh
# Offline frontend check: type-checks frontend/src with the TypeScript compiler against minimal stubs for the
# third-party packages. It verifies TrustMesh's own code only; it is NOT a substitute for `npm run typecheck`
# and `npm run build` with the real dependencies installed (see docs/TESTING.md).
set -eu
cd "$(dirname "$0")/frontend-typecheck"
TSC="${TSC:-$(npm root -g)/typescript/bin/tsc}"
node "$TSC" -p tsconfig.json && echo "OK: frontend/src type-checks against the stubs"
