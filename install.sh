#!/usr/bin/env bash
set -euo pipefail

# ABLATION v3.12.0 one-command installer (Linux / macOS / WSL)
# Usage:
#   ./install.sh
#   curl -fsSL https://raw.githubusercontent.com/Nicholas-Michael-Kloster/ablation/main/install.sh | bash

REPO_URL="https://github.com/Nicholas-Michael-Kloster/ablation.git"
WHEEL_URL="https://github.com/Nicholas-Michael-Kloster/ablation/releases/latest/download/ablation_tool-3.12.0-py3-none-any.whl"
PYTHON_BIN="${PYTHON:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Error: python3 (>= 3.10) is required." >&2
  exit 1
fi

"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "Error: Python 3.10 or newer is required." >&2
  exit 1
}

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/pyproject.toml" ] && [ -d "$SCRIPT_DIR/ablation" ]; then
  echo "Installing ABLATION from local checkout: $SCRIPT_DIR"
  "$PYTHON_BIN" -m pip install -e "$SCRIPT_DIR"
else
  echo "Installing ABLATION release wheel from GitHub Releases..."
  "$PYTHON_BIN" -m pip install "$WHEEL_URL" || "$PYTHON_BIN" -m pip install "git+${REPO_URL}"
fi

echo ""
echo "ABLATION is installed. Try:"
echo "  ablation --version"
echo "  ablation zoe-re /usr/bin/true --offline --max-functions 1"
echo "  ablation verify-protocol --demo"
echo "  ablation app"
