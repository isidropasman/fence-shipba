#!/usr/bin/env bash
# Starts local infrastructure, migrates, seeds and runs control plane + worker in the foreground.
# Flags: --no-worker (control plane only), --no-seed (keep the tokens already in .env.generated).
set -euo pipefail
cd "$(dirname "$0")/.."

WORKER=1
SEED=1
for arg in "$@"; do
  case "$arg" in
    --no-worker) WORKER=0 ;;
    --no-seed) SEED=0 ;;
    *) echo "unknown flag: $arg" >&2; exit 2 ;;
  esac
done

docker compose up -d --wait
pnpm --filter @immune/db migrate
if [ "$SEED" = "1" ] || [ ! -f .env.generated ]; then
  pnpm --filter @immune/db seed
fi

set -a
[ -f .env ] && . ./.env
. ./.env.generated
set +a

pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

pnpm --filter @immune/control-plane start &
pids+=($!)
if [ "$WORKER" = "1" ]; then
  pnpm --filter @immune/worker start &
  pids+=($!)
fi

echo "control plane: ${IMMUNE_CONTROL_PLANE_URL:-http://localhost:4100}  (credentials in .env.generated)"
wait
