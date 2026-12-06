#!/usr/bin/env bash
set -euo pipefail
MDZS_TOOL_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
MDZS_PROJECT="${MDZS_PROJECT:-/data2/hzy/mdzs}"
MDZS_PYTHON="${MDZS_PYTHON:-/data2/hzy/conda_envs/madun/bin/python}"
MDZS_ACTION="${1:-status}"
shift || true
"$MDZS_PYTHON" -c 'import sys; assert sys.version_info[:2] == (3,10), "请使用现有Python 3.10环境"'
if [[ "$MDZS_ACTION" == prepare ]]; then
  exec "$MDZS_PYTHON" "$MDZS_TOOL_DIR/prepare_final.py" --project "$MDZS_PROJECT" "$@"
fi
case "$MDZS_ACTION" in
  plan|night|resume|retry)
    cd "$MDZS_PROJECT"
    source "$MDZS_PROJECT/scripts/use_deepseek_env.sh" "$MDZS_PROJECT/.env"
    ;;
  status|stop|report) ;;
  *) printf '用法：prepare [--fetch-missing]|plan|night|resume|retry|status|stop|report [结果目录]\n' >&2; exit 2 ;;
esac
exec "$MDZS_PYTHON" "$MDZS_TOOL_DIR/final_manager.py" "$MDZS_ACTION" "$@" --project "$MDZS_PROJECT"
