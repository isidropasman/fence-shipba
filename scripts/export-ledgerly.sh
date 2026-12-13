#!/usr/bin/env bash
# Writes the standalone Ledgerly repository (the demo target that receives the fix pull request) into a directory.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:?usage: export-ledgerly.sh <directory>}"
mkdir -p "$out/src"
for f in app.ts data.ts ui.ts immune.ts access-log.ts; do cp "$here/apps/demo-app/src/$f" "$out/src/$f"; done
cp "$here/apps/demo-app/standalone/server.ts" "$out/src/server.ts"
cp "$here/apps/demo-app/standalone/package.json" "$here/apps/demo-app/standalone/README.md" "$here/apps/demo-app/standalone/tsconfig.json" "$out/"
cp "$here/apps/demo-app/standalone/gitignore" "$out/.gitignore"
echo "exported to $out — run: cd $out && npm install"
