#!/usr/bin/env bash
# Rebrand Immune -> Fence: rename completo de código sobre tracked files.
set -euo pipefail
cd "$(dirname "$0")/.."

FILES=$(git ls-files | grep -v '^pnpm-lock.yaml$' | grep -vEi '\.(png|jpg|jpeg|ico|webp|gif|woff|woff2|pdf|tgz)$' || true)
COUNT=$(echo "$FILES" | wc -l)
echo "archivos a procesar: $COUNT"

echo "$FILES" | while IFS= read -r f; do
  [ -f "$f" ] || continue
  sed -i \
    -e 's/@immune\//@fence\//g' \
    -e 's/IMMUNE_/FENCE_/g' \
    -e 's/immune_ak/fence_ak/g' \
    -e 's/immune_ut/fence_ut/g' \
    -e 's/immune_mcp/fence_mcp/g' \
    -e 's/immune_telemetry_/fence_telemetry_/g' \
    -e 's/ImmuneBlockedError/FenceBlockedError/g' \
    -e 's/\bIMMUNE\b/FENCE/g' \
    -e 's/\bImmune\b/Fence/g' \
    -e 's/\bimmune\b/fence/g' \
    "$f"
done
echo "== rename aplicado =="
