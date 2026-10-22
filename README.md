# libopenvpn

A small C interface over the [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3) client
API, plus `nulopenconnect-helper`, the privileged component of the NulOpenConnect macOS client.

- `include/libopenvpn.h`: the C API. Structured data crosses it as JSON. It can parse and merge
  profiles without root, and runs sessions that emit events and log lines through callbacks.
- `helper/`: a root LaunchDaemon that runs one session at a time, using the core's built-in
  macOS utun, route and DNS handling. It serves the app over a Unix socket that only the
  owning user can reach.
- Dependencies (OpenSSL 3.5 LTS, lz4, and asio with the OpenVPN 3 patches applied) are built
  from pinned, checksummed sources and linked statically.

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
nulopenconnect-helper serve <socket> <state-dir> <uid> <gid>
nulopenconnect-helper eval <profile.ovpn>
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
| `subscribe` | | after the response, streams `state`, `event` and `log` messages until the client closes the socket |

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

Without root, a session completes the TLS handshake, authentication and server push, then
stops at `TUN_IFACE_CREATE`.

## License

AGPL-3.0, the same as OpenVPN 3 Core. See [LICENSE](LICENSE).
