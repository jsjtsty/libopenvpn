#!/bin/bash
# Proxy-mode end-to-end test. Needs the Docker server from tests/e2e/run.sh and
# a built helper; no root is required.
#
#   tests/e2e/proxy-test.sh [path/to/nulopenconnect-helper]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER="${1:-$ROOT/build/$(uname -m)/nulopenconnect-helper}"
WORK="$(mktemp -d /tmp/ovpn-proxy-test.XXXXXX)"
SOCK="$WORK/h.sock"
PORT=18099
failures=0

cleanup() {
  python3 "$ROOT/tests/helperctl.py" "$SOCK" disconnect >/dev/null 2>&1
  kill "$helper_pid" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

check() { # description, expected substring, command...
  local description="$1" expected="$2"
  shift 2
  local output
  output="$("$@" 2>&1)"
  if [[ "$output" == *"$expected"* ]]; then
    echo "ok    $description"
  else
    echo "FAIL  $description (got: ${output:0:80})"
    failures=$((failures + 1))
  fi
}

"$HELPER" serve "$SOCK" "$WORK" "$(id -u)" "$(id -g)" >"$WORK/helper.log" 2>&1 &
helper_pid=$!
for _ in $(seq 1 50); do [[ -S "$SOCK" ]] && break; sleep 0.1; done

python3 "$ROOT/tests/helperctl.py" "$SOCK" connect "$ROOT/build/e2e/client.ovpn" test secret \
  'mode="proxy"' "proxy={\"port\": $PORT, \"pac\": \"routes\", \"extra_domains\": [\"corp.example\"]}" >/dev/null
for _ in $(seq 1 100); do
  state="$(python3 "$ROOT/tests/helperctl.py" "$SOCK" status | python3 -c 'import sys,json; print(json.load(sys.stdin)["data"]["state"])')"
  [[ "$state" == connected ]] && break
  sleep 0.2
done
[[ "$state" == connected ]] || { echo "FAIL  did not connect (state: $state)"; exit 1; }

PROXY=127.0.0.1:$PORT
check "SOCKS5, IP literal" "hello from the tunnel" curl -s --max-time 10 --socks5 "$PROXY" http://10.88.0.1:8080/
check "SOCKS5, name resolved through the tunnel" "hello from the tunnel" curl -s --max-time 10 --socks5-hostname "$PROXY" http://app.e2e.test:8080/
check "SOCKS5, short name via search domain" "hello from the tunnel" curl -s --max-time 10 --socks5-hostname "$PROXY" http://app:8080/
check "HTTP proxy, plain request" "hello from the tunnel" curl -s --max-time 10 -x "http://$PROXY" http://app.e2e.test:8080/
check "HTTP proxy, CONNECT" "hello from the tunnel" curl -s --max-time 10 -x "http://$PROXY" -p http://10.88.0.1:8080/
check "PAC file points at the proxy" "PROXY $PROXY" curl -s --max-time 10 "http://$PROXY/proxy.pac"
check "PAC file includes extra domains and pushed routes" "corp.example" curl -s --max-time 10 "http://$PROXY/proxy.pac"
check "PAC file includes the pushed route" "10.89.0.0" curl -s --max-time 10 "http://$PROXY/proxy.pac"
check "refused port is reported" "exit=97" curl -s -o /dev/null -w "exit=%{exitcode}" --max-time 25 --socks5 "$PROXY" http://10.88.0.1:9/
check "unknown name is reported" "exit=97" curl -s -o /dev/null -w "exit=%{exitcode}" --max-time 25 --socks5-hostname "$PROXY" http://nope.e2e.test:8080/
check "unsupported SOCKS command" "exit=" curl -s -o /dev/null -w "exit=%{exitcode}" --max-time 5 --socks4 "$PROXY" http://10.88.0.1:8080/

fails="$(seq 1 200 | xargs -P 40 -I{} sh -c 'curl -s --max-time 20 --socks5-hostname '"$PROXY"' http://app.e2e.test:8080/ | grep -q "hello from the tunnel" || echo FAIL' | wc -l | tr -d ' ')"
if [[ "$fails" == 0 ]]; then echo "ok    200 requests, 40 in parallel"; else echo "FAIL  $fails of 200 parallel requests failed"; failures=$((failures + 1)); fi

check "upload of 64 MiB arrives complete" "server confirmed 67108864" python3 "$ROOT/tests/e2e/socks_upload.py" "$PORT"
check "download of 256 MiB" "268435456" curl -s -o /dev/null -w "%{size_download}" --max-time 60 --socks5 "$PROXY" http://10.88.0.1:8080/big.bin

echo
[[ $failures == 0 ]] && echo "all passed" || echo "$failures failed"
exit $((failures > 0))
