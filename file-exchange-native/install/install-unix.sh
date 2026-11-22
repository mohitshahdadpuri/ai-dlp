#!/usr/bin/env bash
# install-unix.sh — register the native-messaging host on Linux or macOS.
#
#   1) Build:   (cd host && cargo build --release)
#   2) Load the extension unpacked, copy its ID from the extensions page
#   3) Run:     ./install-unix.sh <EXTENSION_ID> [EXE_PATH] [HOST_NAME]
#
# Registers for Chrome, Chromium and (macOS) Edge if their profile dirs exist.

set -euo pipefail

EXT_ID="${1:?usage: install-unix.sh <EXTENSION_ID> [EXE_PATH] [HOST_NAME]}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
EXE_PATH="${2:-$ROOT/../host/target/release/fx-native-host}"
HOST_NAME="${3:-com.example.file_exchange}"

EXE_PATH="$(cd "$(dirname "$EXE_PATH")" && pwd)/$(basename "$EXE_PATH")"
[ -x "$EXE_PATH" ] || { echo "host exe not found or not executable: $EXE_PATH"; echo "run 'cargo build --release' in host/"; exit 1; }

manifest_json() {
  cat <<JSON
{
  "name": "$HOST_NAME",
  "description": "File Exchange native host",
  "path": "$EXE_PATH",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXT_ID/"
  ]
}
JSON
}

case "$(uname -s)" in
  Darwin)
    DIRS=(
      "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
      "$HOME/Library/Application Support/Chromium/NativeMessagingHosts"
      "$HOME/Library/Application Support/Microsoft Edge/NativeMessagingHosts"
    );;
  *)
    DIRS=(
      "$HOME/.config/google-chrome/NativeMessagingHosts"
      "$HOME/.config/chromium/NativeMessagingHosts"
      "$HOME/.config/microsoft-edge/NativeMessagingHosts"
    );;
esac

installed=0
for d in "${DIRS[@]}"; do
  parent="$(dirname "$d")"
  [ -d "$parent" ] || continue          # only where that browser is installed
  mkdir -p "$d"
  manifest_json > "$d/$HOST_NAME.json"
  echo "wrote $d/$HOST_NAME.json"
  installed=1
done

[ "$installed" -eq 1 ] || echo "no Chrome/Chromium/Edge profile dirs found — is a browser installed for this user?"
echo
echo "Done. Fully quit the browser and reopen it, then click the extension."
