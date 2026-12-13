#!/usr/bin/env bash
set -euo pipefail

cli="${IMMUNE_ACTION_PATH:?}/dist/cli.cjs"
workspace="${GITHUB_WORKSPACE:?}"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
event="${GITHUB_EVENT_NAME:-}"
soft_fail="${IMMUNE_SOFT_FAIL:-false}"
subdir="${IMMUNE_WORKING_DIRECTORY:-.}"
empty_manifest='{"schemaVersion":1,"endpoints":[],"unresolved":[],"stats":{"filesScanned":0,"filesSkipped":0,"truncated":false}}'
# GitHub rejects a step summary over 1 MiB.
summary_budget=900000

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/immune-inventory.XXXXXX")"
repo_root=""

cleanup() {
  if [ -n "$repo_root" ] && [ -d "$work/base" ]; then
    git -C "$repo_root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# Workflow commands end at a newline; a value from the event or the repository must not start a new one.
one_line() {
  printf '%s' "$1" | tr '\r\n' '  ' | sed 's/::/: :/g'
}

give_up() {
  if [ "$soft_fail" = "true" ]; then
    echo "::warning title=Immune code inventory::$(one_line "$1") (ignored: soft-fail)"
    exit 0
  fi
  echo "::error title=Immune code inventory::$(one_line "$1")"
  exit 1
}

is_sha() {
  [[ "$1" =~ ^[0-9a-f]{40,64}$ ]] && ! [[ "$1" =~ ^0+$ ]]
}

have_commit() {
  git -C "$repo_root" cat-file -e "$1^{commit}" 2>/dev/null && return 0
  git -C "$repo_root" fetch --no-tags --quiet --depth=1 origin "$1" >/dev/null 2>&1 || return 1
  git -C "$repo_root" cat-file -e "$1^{commit}" 2>/dev/null
}

scan_commit() {
  local sha="$1" out="$2" status=0
  git -C "$repo_root" worktree add --detach --quiet "$work/base" "$sha" >/dev/null 2>&1 || return 1
  if [ -d "$work/base/$prefix" ]; then
    node "$cli" scan "$work/base/$prefix" --out "$out" 2>/dev/null || status=1
  else
    printf '%s\n' "$empty_manifest" >"$out"
  fi
  git -C "$repo_root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
  return "$status"
}

append_summary() {
  head -c "$summary_budget" "$1" >>"$summary"
  printf '\n' >>"$summary"
}

command -v node >/dev/null 2>&1 || give_up "node is not on PATH; the action needs Node.js 20 or newer"
[ -f "$cli" ] || give_up "dist/cli.cjs is missing from the action; build it with: pnpm --filter @immune/repo-inventory build:action"

case "$subdir" in
  /* | .. | ../* | */.. | */../*) give_up "working-directory must be a relative path inside the workspace" ;;
esac
target="$workspace/$subdir"
[ -d "$target" ] || give_up "working-directory does not exist in the workspace"

current="$work/current.json"
if ! node "$cli" scan "$target" --out "$current" 2>"$work/scan.log"; then
  give_up "scan failed: $(cat "$work/scan.log")"
fi
scan_line="$(cat "$work/scan.log")"
echo "$scan_line"

{
  echo "## Immune code inventory"
  echo
  echo "$scan_line"
  echo
} >>"$summary"

repo_root="$(git -C "$target" rev-parse --show-toplevel 2>/dev/null || true)"
prefix=""
if [ -n "$repo_root" ]; then
  prefix="$(git -C "$target" rev-parse --show-prefix)"
fi

base_sha=""
case "$event" in
  pull_request | pull_request_target) base_sha="${IMMUNE_BASE_SHA:-}" ;;
  push) base_sha="${IMMUNE_BEFORE_SHA:-}" ;;
esac

diff_file=""
if [ -n "$repo_root" ] && is_sha "$base_sha" && have_commit "$base_sha"; then
  compare_to="$base_sha"
  if [ "$event" != "push" ]; then
    compare_to="$(git -C "$repo_root" merge-base "$base_sha" HEAD 2>/dev/null || printf '%s' "$base_sha")"
  fi
  if scan_commit "$compare_to" "$work/base.json"; then
    if ! {
      node "$cli" diff "$work/base.json" "$current" --out "$work/diff.json" &&
        node "$cli" diff "$work/base.json" "$current" --format markdown --out "$work/diff.md" &&
        node "$cli" rules "$current" --since "$work/base.json" --format markdown --out "$work/rules.md"
    } 2>"$work/diff.log"; then
      give_up "diff failed: $(cat "$work/diff.log")"
    fi
    diff_file="$work/diff.json"
    echo "Compared against ${compare_to}." >>"$summary"
    echo >>"$summary"
    append_summary "$work/diff.md"
    append_summary "$work/rules.md"
  fi
fi
if [ -z "$diff_file" ] && [ "$event" != "push" ]; then
  {
    echo "No base commit to compare against (use \`fetch-depth: 0\` on checkout to get a diff on pull requests)."
    echo
  } >>"$summary"
fi

if [ "$event" != "push" ] || [ "${GITHUB_REF:-}" != "refs/heads/${IMMUNE_DEFAULT_BRANCH:-}" ]; then
  exit 0
fi

if [ -z "${IMMUNE_API_KEY:-}" ]; then
  echo "::warning title=Immune code inventory::api-key is empty; the inventory was not published"
  echo "Not published: \`api-key\` is empty." >>"$summary"
  exit 0
fi

publish_args=(publish "$current")
if [ -n "$diff_file" ]; then publish_args+=(--diff "$diff_file"); fi
if ! node "$cli" "${publish_args[@]}" 2>"$work/publish.log"; then
  echo "Publish failed." >>"$summary"
  give_up "$(cat "$work/publish.log")"
fi
cat "$work/publish.log"
echo "Published to the control plane." >>"$summary"
