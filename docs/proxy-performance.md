# Proxy data path performance

Validated on Apple silicon/macOS on 2026-11-04. This changes the Proxy and
System Proxy data paths. The regular VPN mode still uses the macOS utun
backend. Asynchronous helper file logging applies to both modes.

## Design

- Received payloads retain the original lwIP pbuf chain until the local socket
  consumes them. Gather writes include up to roughly 256 KiB or 64 buffer
  descriptors; a posted event-loop continuation coalesces ready packets without
  a batching timer. Acknowledgments return window credit only after the socket
  write completes. The relay retains at most 64 MiB of accepted receive payloads
  across flows; lwIP also retains protocol state, refused data, send buffers and
  out-of-order packets, so this is **not** a total process memory limit.
- Uploads read directly into a reusable 256 KiB socket buffer. lwIP accepts the
  read before one TCP output call, avoiding the intermediate payload string
  copy. The buffer cannot be reused until lwIP has accepted all bytes.
- The maximum receive window is 16 MiB, with a 4 MiB send buffer. Allocation is
  driven by data, not a per-connection preallocation. Out-of-order receive data
  is capped at 1 MiB/1024 pbufs per TCP flow. The send buffer remains smaller to
  limit memory from concurrent uploads.
- Stack wakeups follow lwIP's next timeout. Only writes that actually encounter
  memory pressure enter the retry set; a full send buffer waits for ACKs. There
  is no periodic scan of all TCP flows.
- A session-scoped DNS scheduler admits 16 queries at a time, coalesces equal
  case-insensitive host lookups, and retains at most 1024 jobs/4096 waiters.
  Resource pressure retries the same search candidate instead of treating it
  as an absent host. Queries have an 18-second deadline including queue time.
  Invalid/negative answers still advance through the search domains. Expired
  jobs are removed from the pending queue. Late callbacks cannot reach a
  destroyed resolver or retain a disconnected proxy session.
- A bounded file-log queue feeds a dedicated worker. Disk I/O and stream flushes
  run there, with a 100 ms maximum batching delay, prompt flush on disable,
  and draining on destruction. Overload drops file-log lines with a count,
  leaving the tunnel's in-memory log and subscriber stream intact. An idle
  logger blocks instead of polling.
- SOCKS greeting replies own their asynchronous write buffers. Accept/remove
  callbacks guard the listener lifetime when a tunnel is destroyed.

## Checks

```sh
cmake --build build/arm64 --target proxy-tests nulopenconnect-helper
ctest --test-dir build/arm64 --output-on-failure
```

The `proxy-tests` target exercises:

- 200 distinct queued DNS lookups, duplicate coalescing, temporary admission
  failures, search domains, synchronous cache answers and late replies;
- 200 uncached names using actual lwIP UDP DNS packets and a synthetic DNS peer;
- ordered file logging, drain on disable, and the disabled state;
- repeated engine destruction with pending socket callbacks;
- real local SOCKS5 and HTTP CONNECT sockets, deterministic bidirectional
  payload verification, slow readers, half-closes and an upload-only flow;
- a delayed IP peer with a nominal 50 ms round trip.

AddressSanitizer and UndefinedBehaviorSanitizer also pass these cases. macOS
in this environment does not support LeakSanitizer; leak detection was disabled,
not reported as passing. Both arm64 and x86_64 helpers compile. The Release
NulOpenConnect application builds with the updated embedded helper.

## Comparison

Baseline: `174ce19e22bb4ae2b8af3b84daab2eab55b72987`. Both versions use the same
Release compiler settings, dependencies and deterministic transfer harness.
After builds completed, baseline/current executions were interleaved for
three runs each. Times include handshake and teardown.

| Synthetic tunnel workload | Baseline median | Updated median |
| --- | ---: | ---: |
| SOCKS5, 4 MiB up + 32 MiB down, no added delay | 0.431 s | 0.092 s |
| HTTP CONNECT, 512 KiB up + 4 MiB down, slow reader | 0.093 s | 0.093 s |
| SOCKS5, 1 KiB upload only | 0.011 s | 0.011 s |
| SOCKS5, 16 MiB download, nominal 50 ms RTT | 0.961 s | 0.955 s |

The first workload takes about 79% less time. Other cases show no material
speedup. This harness is a correctness test and a local data-path comparison:
it omits OpenVPN encryption, the UDP transport, a real server and realistic
loss/congestion control. The delayed peer also has substantial scheduling
variance, so its times do not establish WAN performance. No real VPN speedup
percentage is claimed. Docker was unavailable, so the Docker/OpenVPN server
end-to-end suite was not run.

## Protocol boundary

Plain HTTP forwarding still closes each origin connection. Removing that
header alone would allow subsequent absolute-form requests or different
origins to leak into an existing stream. Connection pooling requires a full
HTTP message/framing lifecycle and is not part of this data-path rewrite.
HTTPS CONNECT and SOCKS streams already allow applications to reuse their
connections and receive the new relay improvements.

## 0.1.2: interactive TCP records

A regression added after the 0.1.1 release exposed a delayed-ACK stall for
short records. lwIP normally ACKs every other segment or waits for its fast
TCP timer (50 ms in this build). A remote endpoint that waits for an ACK
before its next small write can consequently incur repeated 50 ms stalls,
even though bulk transfer throughput is good. Disabling Nagle on the proxy's
outgoing TCP flow does not disable the remote endpoint's Nagle policy.

Accepted receive records shorter than the effective MSS now request an
immediate ACK, emitted by lwIP when packet input returns. Effective MSS
accounts for negotiated TCP timestamps. Full-sized bulk records retain the
normal ACK policy; returning receive-window credit still waits for the local
socket to drain, preserving back-pressure.

The new test sends 32 one-byte remote records, each gated on receipt of the
previous record's ACK. Version 0.1.1 took 1.577 s and failed the deterministic
check that short records are acknowledged without the timer. The fix passes
that check for both SOCKS5 and HTTP CONNECT; the Release test takes roughly
0.011 s including handshake/teardown. The suite also checks that bulk records
are not all immediately acknowledged. Existing payload, slow-reader, DNS,
destruction and sanitizer checks continue to pass.

This reproduces an implementation-level latency issue, not the user's actual
SSH session. Verification against that SSH server is still needed to establish
whether it fully explains the reported input lag.
