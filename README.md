# libopenvpn

A small C interface over the [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3) (`3.11.9`)
client API, plus `nulopenconnect-helper`, the backend helper for the NulOpenConnect macOS and
Windows clients.

- `include/libopenvpn.h`: the C API. Structured data crosses it as JSON. It can parse and merge
  profiles without elevated privileges, and runs sessions that emit events and log lines through
  callbacks.
- `helper/`: runs one session at a time and serves the app over a local IPC channel that only
  the owning user can reach:
  - **macOS**: Unix domain socket. As a root LaunchDaemon it uses the core's built-in macOS
    `utun`, route and DNS handling (TUN mode). Started by the user, it runs sessions in proxy
    mode.
  - **Windows**: Named Pipe with a DACL restricted to `SYSTEM` and the owning user SID. As the
    `NulOpenConnectHelper` Windows Service (`LocalSystem`) it uses the core's native Wintun
    backend (TUN mode). Started by the user (unprivileged, monitored via `--parent <PID>`), it
    runs sessions in proxy mode.
- `src/openvpn3/`: the only code that uses the OpenVPN 3 core headers, behind the plain
  interface of `src/core.hpp` (see [src/openvpn3/README.md](src/openvpn3/README.md)).
- `src/proxy/` and `src/proxy_backend.*`: the user-space proxy mode, described below.
- Dependencies (OpenSSL 3.5 LTS, lz4, asio with the OpenVPN 3 patches applied, and lwIP 2.2
  with the patches in `patches/lwip`) are built from pinned, checksummed sources and linked
  statically.

## Modes

A session runs in one of two modes, chosen by `"mode"` in its config:

- **`tun`** (default) creates a virtual tunnel interface (`utun` on macOS, `Wintun` on Windows)
  and configures routes and DNS, which requires elevated privileges (root / Windows Service).
- **`proxy`** needs no elevated privileges and touches no system setting. The tunnel ends in a
  user-space IP stack ([lwIP](https://savannah.nongnu.org/projects/lwip/)), and a local listener
  accepts SOCKS5 and HTTP proxy connections (CONNECT and plain requests, told apart by the first
  byte) on one port. Each proxied connection is opened through the tunnel from the VPN address.
  Host names are resolved with the DNS servers and search domains that the VPN server pushed,
  falling back to the system resolver when it pushed none. The listener also serves `/proxy.pac`
  when the config gives one.

The core's tun backend is selected by `OPENVPN_EXTERNAL_TUN_FACTORY` (`src/openvpn3/tun_backend.hpp`),
so TUN mode builds the core's native platform client itself (`TunMac::ClientConfig` on macOS and
`TunWin::ClientConfig` with `TunWin::Wintun` on Windows), and `src/openvpn3/session.cpp` runs the
core's sleep, wake-up and network-change monitor that the switch would otherwise leave out.

lwIP is configured for throughput and patched where its loss recovery was the bottleneck:
`TCP_TMR_INTERVAL` is 50 ms (its retransmission timeout otherwise has a 500 ms granularity),
and `patches/lwip` adds NewReno partial-ACK handling (RFC 6582). Packets towards the tunnel are
paced in bursts of 32 every 0.5 ms, since lwIP otherwise sends a whole window back to back.
Against the Docker test server on one machine, a single connection moves about 80 MB/s down
and over 100 MB/s up. Without those changes upload ran at 1 to 2 MB/s, because every lost
packet cost a retransmission timeout. UDP (SOCKS5 UDP ASSOCIATE) and ICMP are not proxied.

## Build

### macOS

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

### Windows (x64, static CRT `/MT`)

Requires Visual Studio 2022/2026 (MSVC C++17+), CMake, PowerShell 7 (`pwsh`), Strawberry Perl,
NASM, and a local `vcpkg` checkout (`x64-windows-static` for `lz4`, `nlohmann-json`, and
`tap-windows6`).

`scripts/build-deps.ps1` stages the vcpkg packages, downloads and patches `asio-1-24-0` and
`lwIP 2.2.0`, and builds **OpenSSL 3.5.10 LTS** statically from official source (`/MT` for
Release and `/MTd` for Debug).

```powershell
git submodule update --init
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\build-deps.ps1
cmake -S . -B build\win-x64 -G "Visual Studio 18 2026" -A x64
cmake --build build\win-x64 --config Release --parallel
ctest --test-dir build\win-x64 -C Release --output-on-failure
```

This produces:

```
build\win-x64\Release\openvpn.lib
build\win-x64\Release\nulopenconnect-helper.exe
build\win-x64\Release\ovpn-smoke.exe
build\win-x64\Release\proxy-tests.exe
```

To link `openvpn.lib` on Windows, use static CRT (`/MT` / `/MTd`) and link `ws2_32`, `iphlpapi`,
`crypt32`, `bcrypt`, `rpcrt4`, `fwpuclnt`, `wininet`, `advapi32`, `setupapi`, `cfgmgr32`,
`ole32`, `oleaut32`, and `wtsapi32`.

### Linux

`scripts/build-deps.sh` and CMake also support Linux builds for `libopenvpn`, `ovpn-smoke`, and
`proxy-tests`.

## Helper

### macOS

```
nulopenconnect-helper version                       # plain version string
nulopenconnect-helper info                          # library, core and OpenSSL versions as JSON
nulopenconnect-helper serve <socket> <state-dir> <uid> <gid> [--parent PID]
nulopenconnect-helper eval <profile.ovpn>
nulopenconnect-helper merge-profile <profile.ovpn>  # JSON, for the app
nulopenconnect-helper eval-profile                  # JSON request on stdin, JSON on stdout
sudo nulopenconnect-helper connect <profile.ovpn> [--username NAME]
```

### Windows

```
nulopenconnect-helper.exe version
nulopenconnect-helper.exe info
nulopenconnect-helper.exe merge-profile <profile.ovpn>
nulopenconnect-helper.exe eval-profile
nulopenconnect-helper.exe eval <profile.ovpn>
nulopenconnect-helper.exe serve <pipe-name> <state-dir> [--parent PID]
nulopenconnect-helper.exe service                   # run as Windows Service (LocalSystem)
nulopenconnect-helper.exe install-service           # register & start NulOpenConnectHelper
nulopenconnect-helper.exe uninstall-service         # stop & remove NulOpenConnectHelper
```

### IPC protocol

Each line is one JSON message over Unix domain socket (macOS) or Named Pipe (Windows). A client
sends one request per line:

```json
{"id": "1", "command": "connect", "profile_id": "work", "config": {"content": "...", "username": "...", "password": "..."}}
```

Each request gets one response line, `{"id": "1", "ok": true, "data": {...}}`, or
`{"id": "1", "ok": false, "error": {"code": "...", "message": "..."}}` on failure.

| Command | Fields | Result |
| --- | --- | --- |
| `version` | | helper, library, core and OpenSSL versions |
| `info` | | library, core, platform, copyright and OpenSSL versions |
| `status` | | state, connection info, stats, error, pending authentication |
| `connect` | `profile_id`, `config` (see `libopenvpn.h`) | status; runs in the background and replaces any active session |
| `disconnect` | | waits until routes and DNS are restored |
| `cleanup` | | resets residual session state |
| `pause` / `resume` / `reconnect` | `reason` / none / `seconds` | |
| `cr_response` | `response` | answers a `CR_TEXT` challenge |
| `logs` | `after` (sequence number) | buffered core log lines |
| `set_logging` | `enabled` | mirrors logs to `helper.log` |
| `system_proxy` | `host` and `port`, or `pac_url` | macOS root only; on Windows, system proxy is configured via WinINet in the client app |
| `subscribe` | | after the response, streams `state`, `event` and `log` messages until the client disconnects |

`--parent PID` makes `serve` exit, disconnecting first, when that process does. The app uses it for
the unprivileged helper that it runs itself for proxy modes.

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

On Windows, run the proxy unit/integration suite with:

```powershell
ctest --test-dir build\win-x64 -C Release --output-on-failure
```

## License

Copyright (c) 2014-2027 NulStudio.

`libopenvpn` is licensed under the [Mozilla Public License 2.0](LICENSE).

Third-party components retain their own licenses:

- **OpenVPN 3 Core** (`third_party/openvpn3`): MPL-2.0
- **lwIP**: BSD-3-Clause
- **OpenSSL**: Apache-2.0
- **lz4**: BSD-2-Clause
- **asio**: BSL-1.0
- **nlohmann/json**: MIT

## Proxy performance validation

See [the data-path design, regression checks and comparison](docs/proxy-performance.md)
for the proxy relay and DNS scheduler.
