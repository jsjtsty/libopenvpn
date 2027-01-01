# libopenvpn

A small C interface over the [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3) client
API, plus `nulopenconnect-helper`, the privileged component of the NulOpenConnect macOS client.

- `include/libopenvpn.h`: the C API. Structured data crosses it as JSON. It can parse and merge
  profiles without root, and runs sessions that emit events and log lines through callbacks.
- `helper/`: runs one session at a time and serves the app over a Unix socket that only the
  owning user can reach. As a root LaunchDaemon it uses the core's built-in macOS utun, route
  and DNS handling (TUN mode). Started by the user, it runs sessions in proxy mode.
- `src/openvpn3/`: the only code that uses the OpenVPN 3 core, behind the plain interface of
  `src/core.hpp` (see its README for the licensing boundary).
- `src/proxy/` and `src/proxy_backend.*`: the proxy mode, described below.
- Dependencies (OpenSSL 3.5 LTS, lz4, asio with the OpenVPN 3 patches applied, and lwIP 2.2
  with the patches in `patches/lwip`) are built from pinned, checksummed sources and linked
  statically.

## Modes

A session runs in one of two modes, chosen by `"mode"` in its config:

- **`tun`** (default) creates a utun interface and sets routes and DNS, which needs root.
- **`proxy`** needs no root and touches no system setting. The tunnel ends in a user-space IP
  stack ([lwIP](https://savannah.nongnu.org/projects/lwip/)), and a local listener accepts SOCKS5
  and HTTP proxy connections (CONNECT and plain requests, told apart by the first byte) on one
  port. Each proxied connection is opened through the tunnel from the VPN address. Host names
  are resolved with the DNS servers and search domains that the VPN server pushed, falling back
  to the system resolver when it pushed none. The listener also serves `/proxy.pac` when the
  config gives one.

The core's tun backend is selected by `OPENVPN_EXTERNAL_TUN_FACTORY` (`src/openvpn3/tun_backend.hpp`),
so TUN mode builds the core's macOS client itself, and `src/openvpn3/session.cpp` runs the core's
sleep, wake-up and network-change monitor that the switch would otherwise leave out.

lwIP is configured for throughput and patched where its loss recovery was the bottleneck:
`TCP_TMR_INTERVAL` is 50 ms (its retransmission timeout otherwise has a 500 ms granularity),
and `patches/lwip` adds NewReno partial-ACK handling (RFC 6582). Packets towards the tunnel are
paced in bursts of 32 every 0.5 ms, since lwIP otherwise sends a whole window back to back.
Against the Docker test server on one machine, a single connection moves about 80 MB/s down
and over 100 MB/s up. Without those changes upload ran at 1 to 2 MB/s, because every lost
packet cost a retransmission timeout. UDP (SOCKS5 UDP ASSOCIATE) and ICMP are not proxied.

## Build

Requires Xcode command-line tools, CMake and Ninja.

```bash
git submodule update --init
scripts/build.sh            # universal; or --arch arm64
```

This produces a self-contained SDK in `dist/`:

```
dist/include/libopenvpn.h
dist/lib/libopenvpn.a              # OpenSSL and lz4 merged in
dist/bin/nulopenconnect-helper
```

To link `libopenvpn.a`, also link `libc++` and the CoreFoundation, CoreServices, IOKit,
SystemConfiguration and Security frameworks.

For development in CLion, open the directory as a CMake project after running
`scripts/build-deps.sh` once.

## Helper

```
nulopenconnect-helper version                       # plain version string
nulopenconnect-helper info                          # library, core and OpenSSL versions as JSON
nulopenconnect-helper serve <socket> <state-dir> <uid> <gid> [--parent PID]
nulopenconnect-helper eval <profile.ovpn>
nulopenconnect-helper merge-profile <profile.ovpn>  # JSON, for the app
nulopenconnect-helper eval-profile                  # JSON request on stdin, JSON on stdout
sudo nulopenconnect-helper connect <profile.ovpn> [--username NAME]
```

### Socket protocol

Each line is one JSON message. A client sends one request per line:

```json
{"id": "1", "command": "connect", "profile_id": "work", "config": {"content": "...", "username": "...", "password": "..."}}
```

Each request gets one response line, `{"id": "1", "ok": true, "data": {...}}`, or
`{"id": "1", "ok": false, "error": {"code": "...", "message": "..."}}` on failure.

| Command | Fields | Result |
| --- | --- | --- |
| `version` | | helper, library, core and OpenSSL versions |
| `status` | | state, connection info, stats, error, pending authentication |
| `connect` | `profile_id`, `config` (see `libopenvpn.h`) | status; runs in the background and replaces any active session |
| `disconnect` | | waits until routes and DNS are restored |
| `pause` / `resume` / `reconnect` | `reason` / none / `seconds` | |
| `cr_response` | `response` | answers a `CR_TEXT` challenge |
| `logs` | `after` (sequence number) | buffered core log lines |
| `set_logging` | `enabled` | mirrors logs to `<state-dir>/helper.log` |
| `system_proxy` | `host` and `port`, or `pac_url` | root only; see below |
| `subscribe` | | after the response, streams `state`, `event` and `log` messages until the client closes the socket |

`--parent PID` makes `serve` exit, disconnecting first, when that process does. The app uses it for
the helper that it runs itself for the proxy modes.

`system_proxy` points the proxy settings of every enabled network service at a local proxy
(SOCKS, HTTP and HTTPS at `host:port`, or an automatic configuration URL). The settings stay
applied for as long as the connection that asked for them stays open, or until it sends
`{"command": "system_proxy_off"}`, so a crashed app cannot leave them behind. What they replaced
is written to `<state-dir>/system-proxy-restore.plist` first, and a helper that was killed
puts it back the next time it starts. This needs root, and has only been exercised against a
stand-in for the helper, not on a real system.

The `state` field is one of `idle`, `connecting`, `authenticating`, `connected`,
`reconnecting`, `paused`, `disconnecting` or `failed`.

The status also carries the server's authentication requests:

- `pending_auth` describes a request to answer during `authenticating`: a web login
  (`{"kind": "web", "url": ...}`) or a text challenge (`{"kind": "challenge", "text": ..., "echo": ...}`).
- If the error is `DYNAMIC_CHALLENGE`, the error includes the challenge. Answer it by connecting
  again with `dynamic_challenge_cookie` and `dynamic_challenge_response`.

## Testing

`tests/e2e/run.sh` starts a throwaway OpenVPN 2 server in Docker, with tls-crypt and username
and password authentication. It also writes `build/e2e/client.ovpn` (user `test`, password `secret`).

```bash
tests/e2e/run.sh
build/arm64/ovpn-smoke build/e2e/client.ovpn test secret       # C API, no root
sudo build/arm64/nulopenconnect-helper connect build/e2e/client.ovpn --username test
python3 tests/helperctl.py <socket> status                      # drive a running helper
docker rm -f libopenvpn-e2e
```

Without root, a TUN mode session completes the TLS handshake, authentication and server push,
then stops at `TUN_IFACE_CREATE`. A proxy mode session needs no root at all, and
`tests/e2e/proxy-test.sh` exercises it against the same server: SOCKS5 and HTTP proxying, name
resolution through the tunnel, error replies, 200 parallel requests, and large transfers.

```bash
tests/e2e/proxy-test.sh
```

## License

The independently developed portions are proprietary; see [LICENSE](LICENSE). The files in
[`src/openvpn3`](src/openvpn3/README.md) and OpenVPN 3 Core are used under MPL-2.0.
Third-party components retain their own licenses. The proxy mode links lwIP, which is
BSD-3-Clause.

## Proxy performance validation

See [the data-path design, regression checks and comparison](docs/proxy-performance.md)
for the proxy relay and DNS scheduler.
