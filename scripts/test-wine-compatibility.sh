#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "$BASH_SOURCE")/.." && pwd)"
exec bash "$ROOT_DIR/scripts/run-wine-compatibility-fixtures.sh"
