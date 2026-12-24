#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: capture.sh OUTPUT_FOLDER [CLIENT_COMMAND..]}
mkdir -p "$out"
out=$(cd "$out" && pwd)
shift
client=("$@")
next=${FIRST_PORT:-14400}
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; wait; rm -rf "$work"' EXIT
: > "$out/ports"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/authority.key" \
  -out "$work/authority" -days 2 -subj "/CN=capture authority" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key" -out "$work/request" \
  -subj /CN=localhost 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$work/extensions"
openssl x509 -req -in "$work/request" -CA "$work/authority" -CAkey "$work/authority.key" -days 2 \
  -extfile "$work/extensions" -out "$work/certificate" 2>/dev/null
pin=$(openssl x509 -in "$work/certificate" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)

listening() {
  until (exec 3<> "/dev/tcp/127.0.0.1/$1") 2>/dev/null; do kill -0 "$2" || return 1; done
}

browse() {
  if [ ${#client[@]} -gt 0 ]; then
    SSL_CERT_FILE="$work/authority" "${client[@]}" "$@" > /dev/null 2>&1 || true
  else
    exec "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir="$work/profile-$name" \
      --use-mock-keychain --no-first-run --no-default-browser-check --disable-quic --ignore-certificate-errors-spki-list="$pin" \
      --accept-lang=en-US,en "$1" > /dev/null 2>&1
  fi
}

play() {
  local name=$1 other=$2 port=$3 count=$4 path=$5 server beside="" relay browser
  shift 5
  python3 "$here/server.py" $((port + 1)) "$count" "${@/OTHER/https://localhost:$((port + 2))}" "$work/certificate" "$work/key" > "$out/$name.http" &
  server=$!
  if [ -n "$other" ]; then
    python3 "$here/server.py" $((port + 2)) 1 ${1/--redirect/} "$work/certificate" "$work/key" > "$out/$other.http" &
    beside=$!
    listening $((port + 2)) $beside
  fi
  listening $((port + 1)) $server
  python3 "$here/relay.py" "$port" 127.0.0.1 $((port + 1)) 8 > "$out/$name.wire" &
  relay=$!
  listening "$port" $relay
  browse "https://${host:-localhost}:$port$path" &
  browser=$!
  wait $server $beside || true
  [ ${#client[@]} -eq 0 ] || wait $browser
  kill $relay $browser 2>/dev/null || true
  wait $relay $browser 2>/dev/null || true
}

visit() {
  until [[ $next == *[3-9]* && $((next + 2)) == *[3-9]* ]]; do next=$((next + 1)); done
  "$here/../../free_ports.sh" $next $((next + 1)) $((next + 2))
  echo "$1 $next" >> "$out/ports"
  [ -z "$2" ] || echo "$2 $((next + 2))" >> "$out/ports"
  play "$1" "$2" "$next" "${@:3}" &
  next=$((next + 3))
}

ask_again() {
  local name=$1 port=$2 quiet=$3 server relay browser i
  shift 3
  python3 "$here/server.py" $((port + 1)) 3 --pages 3 "$@" "$work/certificate" "$work/key" > "$out/$name.http" 2> "$work/$name.shown" &
  server=$!
  listening $((port + 1)) $server
  python3 "$here/relay.py" "$port" 127.0.0.1 $((port + 1)) 8 > "$out/$name.wire" &
  relay=$!
  listening "$port" $relay
  if [ ${#client[@]} -gt 0 ]; then
    browse "https://localhost:$port/1" --wait "$quiet" "https://localhost:$port/2" "https://localhost:$port/3"
    wait $server || true
    kill $relay 2>/dev/null || true
    wait $relay 2>/dev/null || true
    return
  fi
  browse about:blank &
  browser=$!
  sleep 12
  browse "https://localhost:$port/1" &
  for i in 2 3; do
    until grep -q $((i - 1)) "$work/$name.shown"; do kill -0 $server; sleep 0.1; done
    sleep "$(bc <<< "scale=1; $quiet / 1000")"
    browse "https://localhost:$port/$i" &
  done
  wait $server || true
  kill $relay $browser 2>/dev/null || true
  wait $relay $browser 2>/dev/null || true
}

if [ -n "${KEPT:-}" ]; then
  for scene in "kept 700" "kept1 700 --http1" "quiet 12000" "silent 12000 --silent" "back 700 --close" "back1 700 --close --http1" "old 700 --close --old" "session 700 --close --old --no-tickets"; do
    set -- $scene
    until [[ $next == *[3-9]* ]]; do next=$((next + 1)); done
    "$here/../../free_ports.sh" $next $((next + 1))
    echo "$1 $next" >> "$out/ports"
    ask_again "$1" "$next" "${@:2}" &
    next=$((next + 2))
  done
  wait
  exit
fi
if [ -n "${POSTS:-}" ]; then
  icon='<link rel="icon" href="data:,">'
  cookie="document.cookie = 'first=1'"
  form="$icon<form method=post action='/form?x=1'><input name=first value='a b&c'><input name=second value=two></form><script>$cookie; document.forms[0].submit()</script>"
  ask() { echo "$icon<script>$cookie; fetch('/api?x=1', {method: 'POST'$1})</script>"; }
  json=$(ask ", headers: {'Content-Type': 'application/json'}, body: '{\"a\":1}'")
  empty=$(ask "")
  big=$(ask ", headers: {'Content-Type': 'application/json'}, body: 'x'.repeat(20000)")
  for scene in form json empty big; do
    visit $scene "" 1 /start --page "${!scene}"
    visit ${scene}1 "" 1 /start --http1 --page "${!scene}"
  done
  wait
  exit
fi
visit plain "" 1 "/some/path?q=1"
host=127.0.0.1 visit address "" 1 "/some/path?q=1"
visit retry "" 1 "/some/path?q=1" --curve prime256v1
visit redirect cookies 1 /start --redirect "OTHER/next?x=1"
visit redirect1 cookies1 1 /start --http1 --redirect "OTHER/next?x=1"
visit again "" 1 /start --redirect "/second?x=1" --redirect /third
visit again1 "" 1 /start --http1 --redirect "/second?x=1" --redirect /third
visit resume "" 2 /start --close --redirect "/second?x=1"
visit resume1 "" 2 /start --http1 --close --redirect "/second?x=1"
visit table "" 1 /start --table 65536 --redirect "/second?x=1" --redirect /third
visit empty "" 1 /start --table 0 --redirect "/second?x=1" --redirect /third
visit large "" 1 /large --large 20000000 --frame 8183 --pause 0.0002
wait
