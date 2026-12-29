# visitor-report

A page that shows its visitor what one page load reveals, and what OpenTIVec concludes from it. The page is in Chinese.

```sh
cd examples/visitor-report
go run .                       # https://127.0.0.1:18443
go run . -addr 0.0.0.0:18443   # reachable from other machines
```

The certificate is self-signed and new on every start, so the browser warns once. Open UDP on the same port as well: the
server answers STUN there (`collect.ServeSTUN`) so that OpenTIVec can compare the web and UDP exits.

| Shown | Source |
|---|---|
| TCP handshake and OS guess, round-trip time | the kernel's saved SYN and `TCP_INFO`, Linux only, no root needed |
| JA4, HTTP/2 fingerprint, header order, JA4H | the TLS and HTTP/2 bytes of the connection |
| 26 device features; engine, input and automation signals | `collect/web/collector.js`; the page notes the text behind each digest to show raw values |
| Repeat visits, also after clearing cookies | device identity and `fingerprint.Similarity` |
| Visitor class, 128-dimension vector | `vec` |
| Trust and risk | `Engine.Evaluate` |

IP locations need a local IP2Location BIN database: `-geo path/to/file.BIN`. Set `OTV_SECRET` to keep device cookies valid
across restarts.

The drawn fingerprint has one ridge per feature, with gaps set by its digest, so equal features give equal ridges.

Visits stay in memory (at most 500) and nothing is sent to third parties. Raw feature values reach this demo server for
display only; OpenTIVec itself receives and stores digests. Key presses are counted and timed, never identified.
Connect clients directly: behind a reverse proxy the handshake data describes the proxy.
