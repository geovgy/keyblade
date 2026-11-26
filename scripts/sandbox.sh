#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

case "${1:-}" in
  ""|--no-open) ;;
  *) echo "Usage: bun run sandbox [--no-open]" >&2; exit 1 ;;
esac
for tool in git node nargo forge anvil; do
  if ! command -v "$tool" >/dev/null; then
    echo "Missing $tool. See the toolchain versions in README.md." >&2
    exit 1
  fi
done

echo "Preparing sandbox dependencies and circuits…"
git submodule update --init --recursive
bun install --frozen-lockfile
bun run --cwd circuits build
exec bun --no-env-file scripts/sandbox.ts "$@"
