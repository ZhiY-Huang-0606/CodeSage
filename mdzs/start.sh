#!/usr/bin/env bash
set -euo pipefail
MDZS_PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$MDZS_PROJECT_DIR"
MDZS_WEB_PYTHON="${MDZS_PYTHON:-python}"
exec "$MDZS_WEB_PYTHON" -m mdzs_web.server "$@"
