#!/usr/bin/env bash
set -euo pipefail
for port in "$@"; do
  for address in 127.0.0.1 ::1; do
    if (exec 3<> "/dev/tcp/$address/$port") 2>/dev/null; then
      owner=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN -Fpc 2>/dev/null | awk '/^p/ { pid = substr($0, 2) } /^c/ { print substr($0, 2) " (process " pid ")"; exit }' || true)
      echo "port $port already answers: ${owner:-a program of another user} listens there. Set FIRST_PORT to a free range." >&2
      exit 1
    fi
  done
done
