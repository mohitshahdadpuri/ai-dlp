#!/usr/bin/env bash
# Registers the AI DLP sanitizer host as a Chrome/Chromium native-messaging host on
# Linux/macOS. The production target is Windows, so this is mainly for dev on a
# non-Windows box. The same exe is CLI + host (it self-detects the Chrome
# launch), so no wrapper is needed.
#
# Two extensions in this repo talk to the host and BOTH must be listed in the
# one manifest — a second run with a different id overwrites the file rather
# than adding to it:
#
#   aidlp-sanitizer/extension   the standalone sanitizer
#   ai-dlp-capture              the DLP gate, when its popup is set to the local
#                               engine ("Copy extension id" is in that popup)
#
# Usage:
#   ./install-unix.sh <EXTENSION_ID>[,<EXTENSION_ID>...] [EXE_PATH]
set -euo pipefail

IDS_ARG="${1:?Usage: install-unix.sh <EXTENSION_ID>[,<EXTENSION_ID>...] [EXE_PATH]}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Named after the Cargo package, not the crate's old name.
EXE_PATH="${2:-$(dirname "$HERE")/target/release/AIDLPAssist}"
HOST_NAME="com.aidlp.regex_ocr"

if [[ ! -x "$EXE_PATH" ]]; then
  echo "WARN: executable not found or not executable at: $EXE_PATH" >&2
  echo "      build it (cargo build --release) or pass the real path." >&2
fi

# Chrome matches the origin exactly, so strip anything pasted along with the id.
origins=""
IFS=',' read -ra RAW <<< "$IDS_ARG"
for raw in "${RAW[@]}"; do
  id="${raw//[[:space:]]/}"
  id="${id#chrome-extension://}"
  id="${id%/}"
  [[ -z "$id" ]] && continue
  [[ "$id" =~ ^[a-p]{32}$ ]] || echo "WARN: '$id' does not look like an extension id." >&2
  [[ -n "$origins" ]] && origins+=",
"
  origins+="    \"chrome-extension://$id/\""
done

case "$(uname -s)" in
  Darwin) DIRS=(
    "$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts"
    "$HOME/Library/Application Support/Chromium/NativeMessagingHosts"
  );;
  *) DIRS=(
    "$HOME/.config/google-chrome/NativeMessagingHosts"
    "$HOME/.config/chromium/NativeMessagingHosts"
  );;
esac

for d in "${DIRS[@]}"; do
  mkdir -p "$d"
  cat > "$d/$HOST_NAME.json" <<JSON
{
  "name": "$HOST_NAME",
  "description": "AI DLP sanitizer native-messaging host",
  "path": "$EXE_PATH",
  "type": "stdio",
  "allowed_origins": [
$origins
  ]
}
JSON
  echo "Wrote $d/$HOST_NAME.json"
done

# Both of these are resolved against the exe's own directory, because Chrome
# launches the host with an unpredictable working directory.
exe_dir="$(dirname "$EXE_PATH")"
repo_root="$(dirname "$HERE")"

# Without patterns.json the host refuses every job, which reaches the
# extension as a generic host error with nothing to explain it.
if [[ ! -f "$exe_dir/patterns.json" ]]; then
  if [[ -f "$repo_root/patterns.json" ]]; then
    cp "$repo_root/patterns.json" "$exe_dir/patterns.json"
    echo "Copied patterns.json next to the executable"
  else
    echo "WARN: patterns.json not found in $exe_dir - the host will fail every job." >&2
  fi
fi

# Optional, but the difference between a diagnosable crash and a silent one.
if [[ ! -f "$exe_dir/aidlp-host.json" && -f "$repo_root/aidlp-host.json" ]]; then
  cp "$repo_root/aidlp-host.json" "$exe_dir/aidlp-host.json"
  echo "Copied aidlp-host.json next to the executable (logging on, level info)"
fi
if [[ -f "$exe_dir/aidlp-host.json" ]]; then
  echo "Host log: $exe_dir/aidlp-host.log  (edit aidlp-host.json to change)"
fi

echo "Done. Fully restart the browser, then open the extension."
