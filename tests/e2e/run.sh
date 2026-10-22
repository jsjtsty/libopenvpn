#!/bin/bash
# Starts a throwaway OpenVPN 2 server in Docker and writes a matching client
# profile to build/e2e/client.ovpn. Stop it with: docker rm -f libopenvpn-e2e
set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(cd "$E2E_DIR/../.." && pwd)/build/e2e"
PKI="$OUT/pki"
OPENSSL="${OPENSSL:-$(command -v openssl)}"
mkdir -p "$PKI"

if [[ ! -f "$PKI/client.crt" ]]; then
  cd "$PKI"
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes \
    -keyout ca.key -out ca.crt -sha256 -days 3650 -subj "/CN=libopenvpn e2e CA" 2>/dev/null
  for name in server client; do
    usage=$([[ $name == server ]] && echo serverAuth || echo clientAuth)
    "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes \
      -keyout $name.key -out $name.csr -subj "/CN=$name" 2>/dev/null
    "$OPENSSL" x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out $name.crt -sha256 -days 3650 \
      -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=%s\n" $usage) 2>/dev/null
  done
  docker run --rm -v "$PKI:/pki" alpine:3.22 sh -c \
    "apk add --no-cache openvpn >/dev/null && openvpn --genkey secret /pki/tls-crypt.key"
fi

{
  echo "client"
  echo "dev tun"
  echo "proto udp"
  echo "remote 127.0.0.1 ${E2E_PORT:-11194}"
  echo "auth-user-pass"
  echo "remote-cert-tls server"
  echo "verb 3"
  echo "<ca>"; cat "$PKI/ca.crt"; echo "</ca>"
  echo "<cert>"; cat "$PKI/client.crt"; echo "</cert>"
  echo "<key>"; cat "$PKI/client.key"; echo "</key>"
  echo "<tls-crypt>"; cat "$PKI/tls-crypt.key"; echo "</tls-crypt>"
} > "$OUT/client.ovpn"

docker build -q -t libopenvpn-e2e "$E2E_DIR" >/dev/null
docker rm -f libopenvpn-e2e >/dev/null 2>&1 || true
docker run -d --name libopenvpn-e2e --cap-add NET_ADMIN --device /dev/net/tun \
  -p "${E2E_PORT:-11194}:1194/udp" -v "$PKI:/pki:ro" libopenvpn-e2e >/dev/null
echo "Server running; profile: $OUT/client.ovpn (user: test, password: secret)"
