# src/openvpn3

The only code in libopenvpn that includes the OpenVPN 3 core's headers or derives from its
classes. Every file here is under the [Mozilla Public License 2.0](LICENSE), one of the two
licenses that OpenVPN 3 is offered under (the other is the AGPL-3.0).

| File | What it does |
| --- | --- |
| `session.cpp` | Compiles the core's client API and wraps it as `core::Session`, with the profile functions of `core.hpp`. Chooses the platform TUN backend (macOS `utun` or Windows `Wintun`) or an external one, and runs the sleep / wake-up / network-change monitor. |
| `tun_backend.hpp` | A tun client that hands the tunnel's packets to a `core::TunnelBackend` instead of a native TUN interface, and the factory wrapper the core needs. |

The rest of libopenvpn does not include these headers. It talks to this code through
`../core.hpp`, which has no core types, keeping a clean architectural boundary between the
OpenVPN 3 Core and the JSON C API (`../libopenvpn.cpp`), proxy (`../proxy/`, `../proxy_backend.*`),
and helper (`../../helper/`). Keep it that way: new code that needs a core type belongs here, and
anything that does not should stay out.

`libopenvpn` as a whole is licensed under the Mozilla Public License 2.0 (see the root `LICENSE`
file). Source for the MPL-covered parts of a binary is this repository plus the OpenVPN 3 revision
in `third_party/openvpn3`.
