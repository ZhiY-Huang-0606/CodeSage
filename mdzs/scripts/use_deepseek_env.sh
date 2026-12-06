#!/usr/bin/env bash
# Source this file in the active Python 3.10 shell before CLI or service commands.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    printf '%s\n' '请用 source scripts/use_deepseek_env.sh，使当前终端配置生效。' >&2
    exit 1
fi

_mdzs_deepseek_env_file="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/.env}"
if [[ ! -f "$_mdzs_deepseek_env_file" || ! -r "$_mdzs_deepseek_env_file" ]]; then
    printf '%s\n' '新配置文件不存在或不可读；请先运行 create_deepseek_env.py。' >&2
    unset _mdzs_deepseek_env_file
    return 1
fi

# Process variables normally take priority over dotenv; clear only these model overrides.
unset DEFAULT_LLM_BACKEND DEFAULT_LLM_MODEL DEEPSEEK_API_KEY DEEPSEEK_BASE_URL
export MADUN_ENV_FILE="$_mdzs_deepseek_env_file"
unset _mdzs_deepseek_env_file
printf '%s\n' "已选择新配置: $MADUN_ENV_FILE"
