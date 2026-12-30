# visitor-report

A page that shows its visitor what one page load reveals, and what OpenTIVec concludes from it. The page is in Chinese.

```sh
cd examples/visitor-report
go run .                       # https://127.0.0.1:18443
go run . -addr 0.0.0.0:18443   # reachable from other machines
```

The certificate is self-signed and new on every start, so the browser warns once. Open UDP on the same port as well: the
server answers STUN and verified TURN 401 exit challenges there (`collect.STUNVerifier`, no relay) so that OpenTIVec can compare the web and UDP exits safely.

| Shown | Source |
|---|---|
| TCP handshake and OS guess, round-trip time | the kernel's saved SYN and `TCP_INFO`, Linux only, no root needed |
| JA4, HTTP/2 fingerprint, header order, JA4H | the TLS and HTTP/2 bytes of the connection |
| 26 device features; engine, input and automation signals | `collect/web/collector.js`; the page notes the text behind each digest to show raw values |
| The dossier ("你的档案"): which visits are certainly this browser's, which may belong to it, and why | `dossier`, fed by the signed credential, `Engine.LinkMachine`, `fingerprint.Similarity` and markers brought back |
| Visitor class, 128-dimension vector | `vec` |
| Trust and risk | `Engine.Evaluate` |

The dossier comes with a `curl` command that carries a marker issued to this page only. Run it on any machine, and the
page shows that visit within seconds as possibly related. Whoever has the command can run it, so it is never shown as certain.

IP locations need a local IP2Location BIN database: `-geo path/to/file.BIN`. Set `OTV_SECRET` to keep device cookies valid
across restarts.

The drawn fingerprint has one ridge per feature, with gaps set by its digest, so equal features give equal ridges.

Visits stay in memory (at most 500, and 50 per network) and nothing is sent to third parties. Raw feature values reach this demo server for
display only; OpenTIVec itself receives and stores digests. Key presses are counted and timed, never identified. A
visitor who resembles an earlier one—or is linked to another browser on the same machine (`Engine.LinkMachines` or the
same-IP no-STUN fallback)—learns which features match and sees the weighted similarity breakdown (without seeing raw
values or differing digests of the other visit), while unlinked visitors receive no similarity score or feature diff.
`Engine.LinkMachines` requires a one-time UDP 401 challenge proof bound to the visit (`collect.STUNVerifier`), verifying that a browser holding the credential sent UDP packets from that exit. When a visit is linked as the same machine or a recovered identity, the page headline and conclusion show the combined count as a probable total ("可能是第 N 次见到你"), which does disclose the linked identity's page-visit count; marker-only links are excluded from that count. When at least one browser on a non-shared, non-busy public IP cannot complete a UDP STUN check (and neither side showed a proxy mismatch or off-exit STUN), the dossier may link earlier browser identities on that IP that match `fingerprint.Same`, `fingerprint.SameMachineBuild`, or `fingerprint.SameHardware` as `possible` ("可能") matches and include their earlier page visits in the probable total ("可能是第 N 次见到你"), collapsing credential-less visits to at most one match without surfacing later visitors. When JavaScript or `collector.js` is blocked on a non-shared public network, the dossier falls back to server-observed transport and HTTP fingerprints (`common`), and `<noscript>` renders the server-side dossier directly. The engine starts
afresh every 20000 requests, which bounds its memory.

## On a public domain

Connect clients directly, or through a gateway that forwards TCP by server name without ending TLS. A reverse proxy
would show its own handshakes instead of the visitor's.

```sh
OTV_SECRET=... visitor-report -domain demo.example.com -certs /var/lib/visitor-report \
  -addr :18443 -gateway 192.0.2.10 -direct :3478
```

- `-domain` gets a Let's Encrypt certificate over TLS-ALPN-01, so TCP port 443 of the domain has to lead to `-addr`.
- `-gateway` is the only address that may connect to `-addr`. It has to send PROXY protocol v1.
- `-direct` has to be reachable at the same port of the domain without the gateway, over UDP for STUN and over TCP. Each
  page sends one request there, because the gateway hides the visitor's TCP handshake. Without it that part stays empty.
