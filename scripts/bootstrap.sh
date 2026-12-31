#!/usr/bin/env bash
# One-command, idempotent development environment setup for usp-mcp.
set -euo pipefail

cd "$(dirname "$0")/.."

log() { printf '==> %s\n' "$*"; }
die() { printf 'bootstrap: %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null || die "git is required"
command -v uv >/dev/null || die "uv is required"

log "checking toolchain"
uv python find 3.12 >/dev/null 2>&1 || uv python install 3.12

log "installing dependencies"
if [ -f uv.lock ]; then
  uv sync --locked --quiet
else
  uv sync --quiet
fi

if [ -f .env.example ] && [ ! -f .env ]; then
  log "creating .env from .env.example (fill in real values)"
  cp .env.example .env
fi

log "verifying"
uv run ruff check .
uv run pytest -q

log "bootstrap complete"
