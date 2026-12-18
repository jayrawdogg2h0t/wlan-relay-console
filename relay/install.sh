#!/bin/sh
set -eu

ROOT="${WLANCTL_ROOT:-/opt/wlanctl}"

if [ "$(id -u)" -ne 0 ]; then
  exec sudo env WLANCTL_ROOT="$ROOT" sh "$0"
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

install -d -m 0755 "$ROOT" "$ROOT/tools" "$ROOT/captures" "$ROOT/state"
install -m 0755 "$SCRIPT_DIR/agent.py" "$ROOT/agent.py"

if [ ! -f "$ROOT/config.json" ]; then
  install -m 0644 "$SCRIPT_DIR/config.example.json" "$ROOT/config.json"
fi

"$ROOT/agent.py" doctor
