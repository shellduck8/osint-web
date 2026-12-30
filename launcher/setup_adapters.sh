#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <tool_email_adapter_repo_url> <tool_dual_adapter_repo_url>" >&2
    exit 2
fi

ROOT="$HOME/osint-launcher"
UV_DIR="$ROOT/uv"
export UV_PYTHON_INSTALL_DIR="$ROOT/python"
export UV_CACHE_DIR="$ROOT/cache"

mkdir -p "$UV_DIR" "$UV_PYTHON_INSTALL_DIR" "$UV_CACHE_DIR" "$ROOT/src" "$ROOT/venvs"

if [[ ! -x "$UV_DIR/uv" ]]; then
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$UV_DIR" sh
fi

UV="$UV_DIR/uv"
"$UV" python install 3.12

git clone "$1" "$ROOT/src/tool_email_adapter"
git clone "$2" "$ROOT/src/tool_dual_adapter"

"$UV" venv --python 3.12 "$ROOT/venvs/tool-email-adapter"
"$UV" venv --python 3.12 "$ROOT/venvs/tool-dual-adapter"
