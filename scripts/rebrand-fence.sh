#!/usr/bin/env bash
# Rebrand Fence -> Fence: rename completo de código sobre tracked files.
set -euo pipefail
cd "$(dirname "$0")/.."

FILES=$(git ls-files | grep -v '^pnpm-lock.yaml$' | grep -vEi '\.(png|jpg|jpeg|ico|webp|gif|woff|woff2|pdf|tgz)$' || true)
COUNT=$(echo "$FILES" | wc -l)
echo "archivos a procesar: $COUNT"

echo "$FILES" | while IFS= read -r f; do
  [ -f "$f" ] || continue
  sed -i \
    -e 's/@fence\//@fence\//g' \
    -e 's/FENCE_/FENCE_/g' \
    -e 's/fence_ak/fence_ak/g' \
    -e 's/fence_ut/fence_ut/g' \
    -e 's/fence_mcp/fence_mcp/g' \
    -e 's/fence_telemetry_/fence_telemetry_/g' \
    -e 's/FenceBlockedError/FenceBlockedError/g' \
    -e 's/\bIMMUNE\b/FENCE/g' \
    -e 's/\bImmune\b/Fence/g' \
    -e 's/\bimmune\b/fence/g' \
    -e 's/immune/fence/g' -e 's/Immune/Fence/g' -e 's/IMMUNE/FENCE/g' \
    "$f"
done
echo "== rename aplicado =="
