#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_SCRIPT="$REPO_DIR/src/eml_triage.py"
LINK_PATH="/usr/local/bin/eml-triage"

if [ ! -f "$TARGET_SCRIPT" ]; then
    echo "[!] No se encontró el script en: $TARGET_SCRIPT" >&2
    exit 1
fi

chmod +x "$TARGET_SCRIPT"
sudo ln -sf "$TARGET_SCRIPT" "$LINK_PATH"
echo "[+] Comando 'eml-triage' instalado en $LINK_PATH apuntando a $TARGET_SCRIPT"