#!/bin/sh
# Type-checks frontend/e2e against the REAL Playwright typings of a globally installed `playwright` package.
# (With frontend/node_modules installed you can simply run `npx tsc --noEmit -p` on the e2e folder instead.)
set -eu
G="$(npm root -g)"
T="$(mktemp -d)"
cp -r "$(dirname "$0")/../frontend/e2e" "$T/e2e"
cp "$(dirname "$0")/../frontend/playwright.config.ts" "$T/"
printf 'interface Buffer { readonly length: number }\ndeclare const Buffer: { from(s: string): Buffer };\ndeclare const process: { env: Record<string, string | undefined> };\n' > "$T/shim.d.ts"
printf '{"compilerOptions":{"target":"ES2020","lib":["ES2020","DOM"],"module":"ESNext","moduleResolution":"bundler","strict":true,"noEmit":true,"skipLibCheck":true,"types":[],"paths":{"@playwright/test":["%s/playwright/test"]}},"include":["e2e","shim.d.ts","playwright.config.ts"]}' "$G" > "$T/tsconfig.json"
node "$G/typescript/bin/tsc" -p "$T/tsconfig.json" && echo "OK: e2e specs type-check against the real Playwright typings"
