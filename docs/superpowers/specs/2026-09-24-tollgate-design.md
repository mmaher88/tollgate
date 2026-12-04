# Tollgate: design

Date: 2026-09-24
Status: approved; M0 merged; M1 revisions below (2026-09-25)

Tollgate is a personal, sideloaded iOS ad blocker. It runs as a local packet tunnel (a
Network Extension "VPN" that never leaves the device), blocks ad and tracker domains at the
DNS layer, and intercepts HTTPS through a user-trusted root CA so URL-level filter rules
(EasyList, uBlock Origin and AdGuard syntax) apply to Safari, web views and third-party apps.

It is never published to the App Store. It is built by GitHub Actions on Apple hardware,
signed with the owner's paid Apple Developer account, and installed and debugged from a
Linux workstation.

Background research, with sources: [feasibility brief](../../research/2026-09-23-feasibility-brief.md).
The brief recommends an xtool-first build; that recommendation is superseded by the CI-first
decision below.

## Goals

- Block ads and trackers in Safari, in-app web views, and third-party app ad SDKs.
- Apply full URL rules (path, query, `$third-party`, resource type) to HTTPS traffic, not only
  hostnames.
- Keep every Apple service, and every app that pins certificates, working.
- Develop almost everything on Linux; use macOS only inside CI.

## Non-goals (for now)

- HTML filtering (`##^`, which rewrites a page's HTML before the browser parses it).
  (Cosmetic filtering itself, with scriptlets and procedural rules, was added on
  2026-11-28; see "Cosmetic filtering, stage 1" to "stage 3" at the end.)
- YouTube app ads (served in the same streams as the video; unreliable even with MITM).
- App Store distribution. (TestFlight for the owner's own testers was added on 2026-11-28;
  see the README.)
- Traffic from apps that bypass the system proxy (custom network stacks) beyond DNS-level
  blocking. Experiment E7 measures this gap; a userspace TCP stack is phase 2 only if it
  matters.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Build and sign | GitHub Actions, `xcode-27` Apple silicon runner (fallback `macos-26`), public repo | Free for public repos, real Xcode 27 with the iOS 27.0 SDK, native Network Extension and entitlement support, no SDK license issue |
| Project generation | XcodeGen `project.yml` | No Xcode GUI anywhere; the project file is generated in CI |
| Signing | App Store Connect API key in repo secrets, `xcodebuild -allowProvisioningUpdates -allowProvisioningDeviceRegistration`, export method `development` | Xcode creates App IDs, capabilities, App Group, device registration and profiles automatically |
| Core language | Rust | Testable on Linux, small memory footprint inside the 50 MiB extension limit, Brave's adblock engine is Rust |
| Interception | Proxy-first: `NEProxySettings` points proxy-aware clients at a local MITM proxy inside the extension; the packet path carries DNS only | Least code and memory for the MVP; netstack ingress is added later only if E7 shows a real gap |
| Filter engine | `adblock` crate (brave/adblock-rust) | Production-proven on iOS, parses ABP/uBO/AdGuard network rules |
| Device tooling | `pymobiledevice3` from a `uv` venv on Linux | Installs dev-signed apps and streams extension logs on iOS 27 without a Mac |
| License | MIT | Allows reuse of MIT references (Mudmouth, TunnelVision); avoid copying GPL code (Knot, sing-box) |

## Repository layout

```
tollgate/
  core/                        Rust workspace, developed and tested on Linux
    crates/policy/             config types, passthrough and pin-learning decisions
    crates/filter/             adblock engine wrapper, DNS domain set, list compilation
    crates/dns/                DNS-over-tunnel responder: blocking, type 65 stripping, DoH upstream
    crates/mitm/               local HTTP/HTTPS proxy: CA and leaf minting, TLS, request filtering
    crates/tollgate-ffi/       uniffi facade used by the Swift app and tunnel
    tools/devproxy/            Linux harness running dns and mitm for a desktop browser
  ios/
    project.yml                XcodeGen spec: App target and Tunnel app extension
    App/                       SwiftUI container app
    Tunnel/                    NEPacketTunnelProvider app extension
  .github/workflows/
    core.yml                   cargo fmt, clippy, test on Ubuntu
    ios.yml                    iOS build, sign, export, upload .ipa artifact
  tooling/scripts/             fetch-ipa, install, logs, device helpers
  docs/
```

## Rust core

### `policy`

- `Config` (serde JSON, shared with Swift): DoH upstreams (IP plus TLS name), filter list
  sources, user passthrough patterns, log level, feature flags (`mitm_enabled`).
- `HostPattern`: exact host or `*.suffix` wildcard; case-insensitive; trailing dot ignored.
- `Policy::classify(sni) -> Decision { Passthrough(reason) | Intercept }`. Order: user
  passthrough, bundled passthrough (Apple hosts and AdGuard HttpsExclusions snapshot), learned
  pins, otherwise intercept. `mitm_enabled = false` makes everything passthrough.
- Pin learning: `record_handshake_failure(sni, now)`. Two client-side TLS handshake failures
  for the same host within 10 minutes move it to the learned set. The learned set is
  serialized to the App Group as JSON and entries expire after 30 days.

### `filter`

- Wraps `adblock::Engine`. `FilterEngine::from_lists(lists)` builds from rule text;
  `serialize()` and `deserialize()` produce and load `engine.dat`.
- `check_request(url, source_url, request_type) -> Verdict { Allow | Block { rule } }`, plus
  `$important` and exception handling from the engine itself.
- `DomainSet`: hostname blocklist built from hosts-format and `||domain^` rules in the DNS
  lists. Matches the host and every parent label (`a.b.example.com` checks `b.example.com`
  and `example.com`). Serialized as a sorted, newline-separated file loaded into a
  `HashSet`, or a sorted vector with binary search if memory measurements require it.
- Compilation (download, parse, serialize) happens in the app process, which has far more
  memory than the extension. The extension only deserializes. Bundled snapshot lists ship in
  the app so the first launch works offline.

### `dns`

- Input: raw IPv4 or IPv6 packets from the tunnel. Only UDP port 53 to the tunnel DNS
  address (`198.18.0.1` or `fd00:7467::1`) is handled; anything else is dropped and counted.
- Parse with `etherparse` (IP and UDP) and `hickory-proto` (DNS message).
- A and AAAA for a blocked name: answer `0.0.0.0` or `::` with a 60 second TTL.
- HTTPS and SVCB (type 65 and 64): empty NOERROR answer, so clients do not learn HTTP/3 or
  ECH hints.
- Everything else: forward over DNS-over-HTTPS (RFC 8484, POST `application/dns-message`,
  HTTP/2) to upstreams reached by IP with the TLS name set explicitly, defaults Cloudflare
  `1.1.1.1` (`cloudflare-dns.com`) and Quad9 `9.9.9.9` (`dns.quad9.net`), then the same two
  over IPv6 (`2606:4700:4700::1111`, `2620:fe::fe`) for IPv6-only networks with NAT64 and no
  CLAT, where a direct connect to an IPv4 literal fails. Sockets opened by the extension
  bypass the tunnel, so upstream traffic cannot loop.
- LRU cache of 2,000 answers keyed by (name, type, class), honoring the minimum TTL, clamped
  to 10 s to 1 h.
- On upstream failure: try the next upstream, then answer SERVFAIL.
- Output: response packets with swapped addresses and ports and correct IPv4 and UDP
  checksums.

### `mitm`

- A hyper-based proxy on `127.0.0.1` with an ephemeral port, single-threaded tokio runtime.
  (Built directly on hyper, tokio-rustls, rustls with the `ring` provider, and rcgen. We may
  use `hudsucker` if it fits the memory budget and gives us the hooks we need; the decision is
  made during M1 and recorded in the plan.)
- Plain HTTP requests: filtered, then forwarded. When the upstream cannot be reached, or
  closes or resets the connection before any response, the client connection closes
  without a response, so Safari shows its own error page as without the proxy, not an
  empty `502`.
- `CONNECT host:port`: `Policy::classify` on the host. Passthrough copies bytes both ways
  untouched. Intercept replies `200`, peeks the ClientHello for SNI, terminates TLS with a
  leaf for that name, and serves HTTP/1.1 or HTTP/2 depending on ALPN.
- Upstream: rustls client with `webpki-roots`, ALPN `h2` and `http/1.1`, connection reuse per
  host.
- Filtering: each intercepted request becomes `filter::check_request` with the full URL,
  `Referer` or `Origin` as the source, and a request type derived from `Sec-Fetch-Dest`, then
  `Accept`, then the path extension. Blocked requests get an empty `403` (with
  `access-control-allow-origin: *` so pages do not stall on CORS errors).
- Certificate authority: ECDSA P-256 root, 10 year validity, generated once by the app and
  stored in the App Group (private key protected by file protection
  `completeUntilFirstUserAuthentication`). Leaves: ECDSA P-256, SAN only, `serverAuth` EKU,
  valid from now minus one day for 30 days. LRU cache of 128 leaves.
- Bodies stream in both directions; nothing is buffered whole. A semaphore caps concurrent
  intercepted connections at 64; above the cap new CONNECTs are passed through.
- Client handshake failures are reported to `Policy::record_handshake_failure`.

### `tollgate-ffi`

uniffi 0.32, Swift bindings generated in CI:

- `Engine::new(config_json, data_dir) -> Engine`
- `start() -> u16` (proxy port), `stop()`
- `handle_packets(packets: Vec<Vec<u8>>) -> Vec<Vec<u8>>` (DNS path)
- `reload_lists()`, `stats() -> Stats`
- `generate_ca(data_dir) -> CaInfo`, `ca_mobileconfig(data_dir) -> Vec<u8>` (app only)
- `compile_lists(sources, data_dir) -> CompileReport` (app only)
- `set_logger(callback)`; the callback forwards to `os_log` on the Swift side.

### `devproxy`

A Linux binary that runs `dns` (on a local UDP port) and `mitm` with the same config format,
and writes the CA as PEM. Firefox on the workstation, configured to use the proxy and trust
the CA, exercises the whole filtering path without a phone.

## Swift shell

### Tunnel (`NEPacketTunnelProvider`)

`startTunnel`:

1. Load `config.json` and the CA from the App Group container. The identifier comes from
   the `TollgateAppGroup` Info.plist key, which project generation fills from
   `tooling/config.env`; Swift code never hard-codes it.
2. Create the Rust `Engine`, start the proxy, get its port.
3. Apply `NEPacketTunnelNetworkSettings`:
   - remote address `127.0.0.1` (placeholder), IPv4 `198.18.0.2/32` with included route
     `198.18.0.1/32` only; IPv6 `fd00:7467::2/128` with included route `fd00:7467::1/128`
     only.
   - `NEDNSSettings(servers: ["198.18.0.1", "fd00:7467::1"])` with `matchDomains = [""]`.
   - `NEProxySettings`: HTTP and HTTPS proxy `127.0.0.1:<port>`, `matchDomains = [""]`,
     `excludeSimpleHostnames = true`, exceptions for loopback, the private and link-local
     IPv4 and IPv6 ranges, `*.local`, `*.lan`, `*.home.arpa`, `*.internal`,
     `*.localdomain`, `fritz.box`, `*.fritz.box`, `*.intranet`, `*.corp`, `*.private` and
     `captive.apple.com`, so local network pages never go through the extension. The
     suffix entries cover every local suffix the core's DNS treats as local
     (`LOCAL_SUFFIXES` in the dns crate) plus `*.local`; a test in the dns crate checks
     that the two lists stay in sync.
   - MTU 1500.
4. Loop `packetFlow.readPackets` into `engine.handlePackets` and write the results back.

`handleAppMessage` returns stats and a recent-events tail. Logging uses
`Logger(subsystem: "dev.tollgate.tunnel", category: ...)` at `.info` or above so
`pymobiledevice3 syslog live` shows it.

### App

- Home: VPN toggle through `NETunnelProviderManager` (creates the configuration on first use,
  with an on-demand connect rule), status, counters.
- Setup: generate the CA, serve `tollgate-ca.mobileconfig` from a short-lived local HTTP
  server and open it in Safari (iOS only installs profiles downloaded by Safari), then guide
  the user to Settings, General, About, Certificate Trust Settings. Verify trust by
  evaluating a leaf signed by the CA with `SecTrustEvaluateWithError`.
- Lists: enabled sources, last update, "update now" (download, compile through Rust, write to
  the App Group, message the tunnel to reload).
- Passthrough: bundled, learned and user entries; add and remove.
- Log: recent blocked requests and domains from a ring buffer file in the App Group.

## Data flow

- DNS: app query to `198.18.0.1` goes into the tunnel, Rust answers from cache, blocks, or
  forwards over DoH.
- HTTPS from a proxy-aware client: `CONNECT` to the local proxy, classify, then pass through
  or intercept, filter, and forward.
- HTTP/3: proxied CFNetwork traffic cannot use QUIC, and type 65 records are stripped, so
  HTTP/3 bypass is not expected. E5 checks this.

## Memory budget

The packet tunnel process has a 50 MiB hard limit (jetsam kills it above that). Target: under
35 MiB steady state.

| Component | Budget |
|---|---|
| adblock engine (EasyList, EasyPrivacy, AdGuard Mobile Ads) | 10 to 15 MiB, measured in M1 |
| DNS domain set | 3 MiB |
| proxy runtime, TLS state | 5 MiB |
| connection buffers (64 x 128 KiB worst case) | 8 MiB |
| leaf cache, DNS cache, misc | 2 MiB |

The extension logs `os_proc_available_memory()` every 30 s. Under 8 MiB available it stops
intercepting new connections (passthrough only) until memory recovers.

## Failure handling

- Engine creation fails: `startTunnel` completes with an error that the app shows. The
  tunnel also writes the reason to `core/last-start-error.txt` in the App Group (removed on
  a successful start), since the provider's error may not reach the app intact; the app
  shows "Protection could not start: ..." when the tunnel goes from connecting to off
  without the app asking, from that file or else from `fetchLastDisconnectError`.
- No compiled lists: the app compiles the bundled snapshots on first launch; the tunnel runs
  DNS-only if `engine.dat` is still missing.
- DoH upstream unreachable: next upstream, then SERVFAIL; counted in stats.
- CA missing or untrusted: the tunnel runs with `mitm_enabled = false` and the app shows the
  setup flow.
- Extension crash: the system restarts it through the on-demand rule.

## Testing

- `cargo test` per crate, run in `core.yml` on Ubuntu.
- Linux integration tests: a local TLS test server with its own CA, driven through `mitm` with
  a real HTTP client that trusts our CA (block, allow, passthrough, h2, handshake failure
  learning). `dns` tests with crafted packets and a mock upstream.
- `devproxy` with Firefox for manual end-to-end checks.
- On-device experiments as scripted checklists in `docs/experiments/`.

## Experiments (gates)

| ID | Question | Pass criterion |
|---|---|---|
| E6 | Can we install a CI-signed app from Linux onto the iOS 27.0 phone? | App launches after `pymobiledevice3 apps install`; Developer Mode toggle available |
| E1 | Does a CI-built app with a packet tunnel extension start on the phone? | `startTunnel` log line visible in `syslog live`; VPN icon shows |
| E2 | Does the Rust staticlib (with `ring`) link into the extension and run? | FFI call result logged from `startTunnel` |
| E3 | What is the extension memory limit on this phone? | Jetsam limit recorded (expected 50 MiB) |
| E4 | Do proxy settings apply even though the tunnel only routes the DNS address, and do Safari and URLSession accept our leaves? | Safari and a URLSession app send `CONNECT` to the proxy; `https://example.com` loads through MITM; a pinned app still works via passthrough. If proxy settings turn out to be route-scoped, netstack ingress moves into phase 1 |
| E5 | Does HTTP/3 get bypassed? | No UDP 443 flows observed from proxied apps |
| E7 | How much HTTPS traffic bypasses the proxy? | Measured share; decides whether netstack phase 2 is needed |

## Milestones

- M0: repository, Ubuntu CI, iOS CI producing a signed `.ipa` with an empty tunnel that links
  Rust; E6, E1, E2 pass.
- M1: Rust core complete and tested on Linux (`policy`, `filter`, `dns`, `mitm`, `ffi`,
  `devproxy`), verified with Firefox.
- M2: DNS blocking on the phone; E3.
- M3: CA setup flow and MITM in Safari, passthrough and pin learning; E4, E5.
- M4: lists and log UI, memory tuning, E7, decide on netstack phase 2.

## Revisions after the M1 prototypes (2026-09-25)

Throwaway prototypes were built for every M1 component against the pinned crate versions,
measured on Linux, and re-run by an independent reviewer. Where this section disagrees with
the sections above, this section wins.

### Measured

| Item | Result |
|---|---|
| adblock engine, EasyList + EasyPrivacy + AdGuard Mobile Ads (114k network rules), network rules only, no debug info | `engine.dat` 4.8 MiB; 5.8 to 8 MiB resident after load; build 53 ms in the app |
| Same with debug info (keeps rule text) | 11 MiB file, 12 to 13 MiB resident: too big for the extension |
| DNS blocklist, AdGuard DNS filter + StevenBlack hosts (253k names) | `HashSet` 13 to 17 MiB (rejected); sorted 64-bit hashes 2 MiB |
| DoH: tokio runtime + one HTTP/2 connection | about 0.1 MiB heap; 10 to 25 ms per query on a warm connection |
| HTTPS proxy, 20 concurrent intercepted downloads | 52 MB with hyper defaults, 11 to 12 MB with tuned flow control |
| Leaf certificate minting (ECDSA P-256) | about 50 microseconds |

### Decisions that change the design

**Crates.** A new `tollgate-common` crate holds the continuous clock, the shared rustls
client configuration, statistics counters and the logging facade, so `dns` and `mitm` do not
depend on each other.

**filter.**
- `adblock = "=0.13.3"` with `default-features = false` and features
  `embedded-domain-resolver`, `full-regex-handling`. The default `single-thread` feature makes
  the engine `!Send`, which uniffi objects cannot hold. The version is pinned exactly because
  the app writes `engine.dat` and the extension reads it.
- Lists are compiled with network rules only and without debug info. `Verdict::Block` carries
  `rule: Option<String>`, which is `None` in the extension. The app can find the matching rule
  for its log view by re-checking the URL against a debug engine it builds on demand.
- `engine.dat` is loaded through `mmap` (`memmap2`), avoiding a transient peak of twice the
  file size.
- The regex cache discard policy is set to 10 s cleanup and 30 s unused lifetime.
- Request types come from an explicit `Sec-Fetch-Dest` table (`style` to `stylesheet`,
  `iframe`/`frame` to `sub_frame`, `empty` to `xmlhttprequest`, and so on), then `Accept`,
  then the path extension.
- Source URL: top-level document requests use their own URL; otherwise `Referer`, then
  `Origin`, then empty. An empty source counts as third party, which is adblock's behavior.

**DNS blocklist (`DomainSet`).** Names are stored as a sorted array of FNV-1a 64-bit hashes of
the lowercased name in a binary file: magic `TGDS`, format version, entry counts, the length
of the pattern section, checksum, then block hashes, allow hashes and important hashes, then
the pattern section. The extension mmaps it and binary-searches the host and each parent
label. The parser accepts `||name^`, `||name`, `.name^`, the unanchored `name^` and
`name^|` (the name must start with a letter or digit, so `-pia.example^`, a suffix of other
names, is skipped; all of these block the name and its subdomains), `@@||name^`, the
exact-host forms `|name^|`, `|name^`, `://name^` and `://name^|` and their `@@` forms,
`$important` and `$badfilter` rules and hosts-format lines. The AdGuard DNS filter writes
some blocks in the unanchored form (`dlsdk.appsflyer.com^`) and some with `://`
(`://jhf.ru^`, that host only). Exceptions with a `*` in the name (the AdGuard DNS filter has about ten,
such as `@@||clk*.tradedoubler.com^|` and `@@||bcicl.*.evergage.com^|`) are kept as text in
the pattern section and parsed once at load; `*` matches any run of characters, dots
included, and a `||` pattern may match the host or a parent, a `|` pattern the host only.
Wildcard blocks, regex and prefix rules (such as `|ads.`) are skipped, and redundant children
of blocked parents are dropped. A file without a pattern section (length 0, as written before
it existed) still loads. An exact-host entry
covers the host only and is stored in the block or allow array as the hash of `|` followed by
the name, which no name produces, so the AdGuard DNS filter's `@@|cdn.example^|` unblocks that
host under a blocked `||example^` without unblocking the rest. Order of evaluation: important
block (host and parents), exact allow, allow (host and parents), exact block, block (host and
parents); a block is then lifted when a wildcard exception matches. The false positive rate is
about 5e-14 per lookup.

**dns.**
- Only UDP port 53 addressed to `198.18.0.1` or `fd00:7467::1` is handled. Everything else is
  dropped and counted; undecodable queries of at least 12 bytes get FORMERR.
- The cache stores upstream wire bytes plus the offsets of each TTL (about 0.5 MiB for 2,000
  entries) and patches id, question case and TTLs on a hit.
- The cache clock is a continuous clock that keeps counting while the device sleeps
  (`CLOCK_MONOTONIC` on Apple platforms, `CLOCK_BOOTTIME` on Linux). `Instant` stops during
  sleep on iOS.
- DoH: one shared HTTP/2 connection per upstream; each query runs in its own task on that
  connection. An attempt has a 2 s deadline on a cold connection and 1.5 s on a warm one. A
  closed connection is retried once, then the next upstream is tried, then the answer is
  SERVFAIL. An upstream whose attempt timed out or failed to connect is marked down for 30 s
  and tried only after the others (all in order when every upstream is down); when the time
  is up, one query goes to it in the background, and its answer brings it back. A network
  path change clears the marks; attempts still running on the old path stop, try once more
  on a new connection and never mark an upstream down. At most 128 queries are in flight: 96 for the DNS forwarder
  (further forwarded queries wait in its 256-job queue) and 32 for the proxy's name
  lookups (16 names at once, A and AAAA together; further names wait for a turn, and
  callers asking for a name already being looked up share that lookup).
- Responses are normalized to the requester: OPT is echoed only if the query had one, and
  answers larger than the requester's UDP size are trimmed: authority and additional records
  go first, then answer records from the end, keeping the CNAME chain and as many whole
  records of the final RRset as fit, without TC (RFC 2181 section 9). Nothing answers DNS
  over TCP on the tunnel address, so a TC reply could not be retried; it is sent only when
  not one record of the queried type fits. The cache key includes the requester's DO bit, so
  answers with DNSSEC records never reach requesters that did not ask for them.

**mitm.**
- Built directly on hyper, hyper-util, tokio-rustls, rustls (ring provider only) and rcgen, not
  `hudsucker`. hudsucker always compiles aws-lc-sys, hides client TLS failures, and would need
  its certificate authority replaced anyway.
- After `CONNECT`, the first bytes are peeked through a rewindable reader. Non-TLS traffic is
  tunneled with the peeked bytes replayed. For TLS, the host is classified from the `CONNECT`
  target and again from the SNI; either one saying passthrough tunnels the connection with
  the ClientHello replayed.
- Flow control limits are mandatory: HTTP/2 stream window 128 KiB, connection window 256 KiB,
  server send buffer 128 KiB, HTTP/1 read buffer 128 KiB.
- At most 32 intercepted client connections (about 0.35 MiB each) instead of 64. When all 32
  are taken, a new connection closes the one that has had nothing in flight the longest (at
  least 3 s) and waits up to 100 ms for its slot; without one, or when less than 8 MiB of
  memory is available, new connections pass through. Upstream
  connections are pooled per host and shared across client connections: at most 6 HTTP/1.1
  connections per host and 64 upstream connections in total. An HTTP/2 origin shares one
  connection, except that one whose stalled streams (responses whose clients stopped reading
  for 1 s) could hold half its 256 KiB window gets no new requests: the next request opens
  another connection, and the stalled one closes when its streams end. The 64-connection
  limit still bounds the windows at 16 MiB.
- At most 128 passthrough tunnels at once (two sockets and about 20 KiB each). Over the cap
  a passthrough `CONNECT` host gets `503`, and a connection passed through after its first
  bytes were read is closed. A tunnel that moves no bytes for 5 minutes is closed. The
  engine raises the soft open file limit from iOS's 256 to 2048 before opening any socket.
- Timeouts: 10 s for the first bytes and for the TLS handshake, 30 s to read request headers,
  HTTP/2 keep-alive pings, and idle connections are closed after 60 s without requests.
  Pooled upstream connections are aged with the continuous clock (tokio's clock stops during
  sleep), checked again when taken from the pool, pinged while idle (HTTP/2), and dropped all
  at once when the provider wakes or the default network path changes. A GET, HEAD or
  OPTIONS without a body that fails on a reused connection before its response starts is
  sent once more on a new connection.
- An intercepted connection is answered (`CONNECT` 200 and TLS with our leaf) before the
  upstream is dialed. When the dial for a request then fails (the name does not resolve,
  the connection is refused, reset or times out), or the server closes or resets the
  connection before any response (or resets the HTTP/2 stream or sends GOAWAY), without a
  TLS error, the request gets no response: HTTP/1.1 closes the connection and HTTP/2
  resets the stream, so the browser shows its own error page or falls back from
  `https://` to `http://`, as without the proxy. An HTTPS origin that may speak HTTP/2 is
  dialed by one request at a time; when that dial times out or cannot connect, the requests
  that waited for it fail with it, so a page with many requests to a dead host fails them
  together after one connect timeout rather than one timeout apart. Plain absolute-form
  requests (`http://` through the system proxy) whose upstream cannot be reached, or closes
  or resets the connection before any response, get no response either: the client
  connection closes. An unreachable host is logged at info level, at most once a minute.
  No free upstream connection gets `503`; an upstream TLS failure that teaches a pin gets
  no response (see pin learning); other TLS failures and anything else get `502`.
- WebSockets over intercepted HTTPS are forwarded over a dedicated HTTP/1.1 upstream
  connection.
- Passthrough tunnels and WebSocket relays outlive a wake or a path change unless their
  network is gone: on each reset (`ProxyContext::path_resets`) and 2 s later, a relay whose
  upstream socket's source address is no longer assigned to an interface (`getifaddrs`)
  closes both sockets, so the client reconnects through a new `CONNECT` on the new path.
  Pooled upstream connections that still carry requests (a server-sent events feed, a long
  poll, a download) get the same check: their socket is wrapped so it can be cut, which
  fails every request on it (HTTP/1.1 and HTTP/2 alike) instead of leaving the response
  stalled on the dead path.
- Clients using the proxy send it host names instead of looking them up, so the proxy checks
  the DNS blocklist itself (`ProxyContext::domains`, the same `DomainSet` the DNS responder
  uses, swapped together on reload): the `CONNECT` host before classification (passthrough
  hosts included), a TLS server name that differs from it, and absolute-form hosts. A block
  answers `403` (or closes the tunnel for a server name), never dials, counts in
  `dns_blocked` and is recorded as a DNS block. The allowlist applies.
- Upstream host names are looked up through `ServeOptions::resolver` (the
  `tollgate_common::resolve::Resolve` trait; the tunnel passes `tollgate_dns::HostResolver`,
  A and AAAA over the shared DoH connections with a 256-name cache), so proxied lookups are
  encrypted like the tunnel's. The first two addresses are tried for 2 s each; when the
  lookup fails, finds nothing or no address answers, `getaddrinfo` is the fallback.
- HTTP/2 requests whose authority does not match the connection's SNI get `421 Misdirected
  Request`.
- The CA certificate and key are stored as PEM; leaves are issued from the stored certificate
  (rcgen `x509-parser` feature), never from regenerated parameters.
- Pin learning: only client TLS alerts that reject our certificate (`unknown_ca`,
  `bad_certificate`, `certificate_unknown`, `decrypt_error`) count, two within 10 minutes.
  Connections that finish the handshake and close without a request are counted as a
  statistic only, until E4 shows how iOS clients actually fail. An upstream certificate the
  proxy cannot verify (unknown issuer or missing intermediate: webpki roots, no
  intermediate fetching), a server the proxy's TLS client shares no version or cipher suite
  with, or one that requires a client certificate (it asked for one and then failed the
  TLS 1.2 handshake, or sent a fatal TLS 1.3 alert in place of the first response; any
  other failure after an optional request, such as a reset, teaches nothing), or an HTTP/2
  server that resets a request's stream with HTTP_1_1_REQUIRED (IIS with Windows
  authentication or client certificate renegotiation: the shared pool cannot carry that
  connection-bound state, and there is no HTTP/1.1 fallback inside it) makes the SNI
  name a learned pin at once;
  the request that failed gets no response (HTTP/1.1 closes the connection; HTTP/2 resets
  the stream with REFUSED_STREAM, since the upstream never processed it, or with
  HTTP_1_1_REQUIRED when that was the server's answer, and sends GOAWAY),
  so the browser retries on a new connection or shows its own error page (and may fall back
  from `https://` to `http://`) instead of an empty `502`, and later connections are passed
  through for the client to handle. When such a failure is not learned (the burst guard
  below), the request gets a `502` with a short plain-text body that says the server's
  certificate could not be verified (or no secure connection could be made) and names a
  captive portal or a network filter as a likely cause. A certificate for another name,
  expired, not yet valid, revoked or for another purpose only gets `502`: the client would
  reject it too. The client accepted the proxy's leaf, so it cannot show its own
  certificate warning; the `502` carries a short plain-text body (`Cache-Control:
  no-store`) that names the problem, for example "Tollgate: the server's certificate has
  expired", instead. Such failures can come from the network rather than the server (a captive
  portal before login, a filter that intercepts HTTPS), which makes every host fail. So
  when a third different host would be learned this way within 60 s, it is not, the
  upstream pins from that minute are taken back, and upstream failures teach nothing for
  10 minutes. On a wake or a network path change, upstream pins learned in the last
  5 minutes are dropped as well. Pins from client rejections are never taken back.

**ffi.**
- Foreign traits use `#[uniffi::export(foreign)]`: `CoreLogger` (not `Logger`, which would
  shadow `os.Logger` in Swift) and `PacketSink`.
- `Engine.start(sink: PacketSink) -> UInt16`. `handle_packets` stays synchronous: it returns
  answers it can produce immediately (blocked names, cache hits, type 65 and 64, SERVFAIL when
  stopped) and queues the rest; forwarded answers arrive through `PacketSink.writePackets`.
- Every exported function on the tunnel path returns `Result` and catches panics, so a Rust
  bug becomes a Swift error instead of killing the extension. Poisoned locks are recovered.
- Swift derives each packet's protocol family from the IP version nibble when writing packets.
- `stopTunnel` always calls `engine.stop()`. The Swift `PacketSink` captures only the
  `NEPacketTunnelFlow`, never the provider, so there is no reference cycle.
- uniffi default features are off in the runtime crate; `cargo-metadata` is enabled only in
  the bindgen tool.

**CI.** A job checks the workspace with Rust 1.94, the declared minimum version.

### Revised memory budget (extension)

| Component | Budget |
|---|---|
| adblock engine | 8 MiB |
| DNS blocklist (mmapped, clean pages) | 2 MiB |
| DNS cache and DoH | 1 MiB |
| intercepted connections (32 x 0.35 MiB) | 11 MiB |
| passthrough tunnels (128 x about 20 KiB) | 2.5 MiB |
| runtime, TLS configuration, leaf cache, misc | 3 MiB |
| total for Rust | about 28 MiB, leaving room for the Swift runtime and system frameworks |

## M1 crate contracts

These signatures are the interface between the M1 plans. A plan may add private items and
extra public helpers, but must not change these.

```rust
// ---------- tollgate-common ----------
pub mod clock {
    /// Seconds from a clock that keeps counting while the device sleeps.
    pub fn now_secs() -> u64;
}
pub mod tls {
    /// rustls client configuration with the ring provider and webpki roots.
    pub fn client_config(alpn: &[&[u8]]) -> std::sync::Arc<rustls::ClientConfig>;
}
pub mod stats {
    /// Lock-free counters shared by dns, mitm and ffi.
    #[derive(Default, Debug)]
    pub struct Stats {
        pub dns_queries: AtomicU64, pub dns_blocked: AtomicU64, pub dns_cache_hits: AtomicU64,
        pub dns_forwarded: AtomicU64, pub dns_failed: AtomicU64, pub packets_dropped: AtomicU64,
        pub http_requests: AtomicU64, pub http_blocked: AtomicU64,
        pub connections_intercepted: AtomicU64, pub connections_passthrough: AtomicU64,
        pub tls_client_rejections: AtomicU64, pub tls_abandoned_after_handshake: AtomicU64,
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct StatsSnapshot { /* same fields as u64 */ }
    impl Stats { pub fn snapshot(&self) -> StatsSnapshot; }
}
// Logging goes through the `log` crate facade; ffi installs a `log::Log` that forwards to
// the Swift CoreLogger, devproxy installs env_logger.

// ---------- tollgate-policy ----------
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DohUpstream { pub ip: std::net::IpAddr, pub port: u16, pub tls_name: String, pub path: String }
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub doh_upstreams: Vec<DohUpstream>,     // default: Cloudflare 1.1.1.1, Quad9 9.9.9.9,
                                             // then 2606:4700:4700::1111, 2620:fe::fe
    pub passthrough: Vec<String>,            // user host patterns
    pub mitm_enabled: bool,                  // default true
    pub max_intercepted_connections: u32,    // default 32
}
impl Default for Config;
impl Config { pub fn from_json(s: &str) -> Result<Config, PolicyError>; pub fn to_json(&self) -> String; }
pub struct HostPattern; // "example.com" (exact) or "*.example.com" (the domain and all subdomains)
impl HostPattern { pub fn parse(s: &str) -> Result<HostPattern, PolicyError>; pub fn matches(&self, host: &str) -> bool; }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision { Intercept, Passthrough(PassthroughReason) }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassthroughReason { MitmDisabled, User, Bundled, LearnedPin, NotTls, Capacity, LowMemory }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionKind { UnknownCa, BadCertificate, CertificateUnknown, DecryptError }
pub struct Policy; // Send + Sync, interior mutability
impl Policy {
    pub fn new(config: &Config, learned_pins_json: Option<&str>) -> Result<Policy, PolicyError>;
    pub fn classify(&self, host: &str, now: u64) -> Decision;
    /// Returns true when this rejection made the host a learned pin.
    pub fn record_client_rejection(&self, host: &str, kind: RejectionKind, now: u64) -> bool;
    pub fn learned_pins_json(&self) -> String;
}
pub fn bundled_passthrough() -> &'static [&'static str]; // compiled-in patterns

// ---------- tollgate-filter ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListFormat { Adblock, Hosts }
pub struct ListSource<'a> { pub name: &'a str, pub text: &'a str, pub format: ListFormat }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict { Allow, Block { rule: Option<String> } }
pub struct FilterEngine; // Send + Sync
impl FilterEngine {
    pub fn from_lists(lists: &[ListSource], debug: bool) -> FilterEngine;
    pub fn serialize(&self) -> Vec<u8>;
    pub fn load(path: &std::path::Path) -> Result<FilterEngine, FilterError>; // mmap
    pub fn check(&self, url: &str, source_url: &str, request_type: &str) -> Verdict;
}
/// Maps Sec-Fetch-Dest, then Accept, then path extension to an adblock request type string.
pub fn request_type(sec_fetch_dest: Option<&str>, accept: Option<&str>, path: &str) -> &'static str;
pub struct DomainSet; // Send + Sync, mmapped
impl DomainSet {
    pub fn build(lists: &[ListSource]) -> Vec<u8>;                 // file bytes
    pub fn load(path: &std::path::Path) -> Result<DomainSet, FilterError>;
    pub fn from_bytes(bytes: Vec<u8>) -> Result<DomainSet, FilterError>; // tests, devproxy
    pub fn is_blocked(&self, host: &str) -> bool;
    pub fn len(&self) -> usize;
}
pub const ENGINE_FILE: &str = "engine.dat";
pub const DOMAINS_FILE: &str = "domains.bin";
#[derive(Clone, Debug)]
pub struct CompileReport { pub network_rules: u64, pub domain_entries: u64, pub engine_bytes: u64, pub domains_bytes: u64 }
/// Writes ENGINE_FILE and DOMAINS_FILE atomically into dir.
pub fn compile(lists: &[ListSource], dir: &std::path::Path) -> Result<CompileReport, FilterError>;

// ---------- tollgate-dns ----------
pub const TUNNEL_DNS_V4: std::net::Ipv4Addr; // 198.18.0.1
pub const TUNNEL_DNS_V6: std::net::Ipv6Addr; // fd00:7467::1
pub struct DnsHandler; // Send + Sync
pub enum Outcome { Reply(Vec<u8>), Forward(ForwardJob), Drop }
pub struct ForwardJob; // opaque: query wire bytes plus what is needed to build the reply packet
impl DnsHandler {
    pub fn new(blocklist: Option<std::sync::Arc<tollgate_filter::DomainSet>>, stats: std::sync::Arc<tollgate_common::stats::Stats>) -> DnsHandler;
    pub fn set_blocklist(&self, blocklist: Option<std::sync::Arc<tollgate_filter::DomainSet>>);
    /// Never blocks or awaits.
    pub fn handle_packet(&self, packet: &[u8], now: u64) -> Outcome;
    /// Builds the reply packet for a forwarded query; caches successful answers.
    pub fn complete(&self, job: ForwardJob, answer: Result<Vec<u8>, DohError>, now: u64) -> Vec<u8>;
}
pub struct DohResolver; // Clone, used on one tokio runtime
impl DohResolver {
    pub fn new(upstreams: Vec<tollgate_policy::DohUpstream>) -> DohResolver;
    pub async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, DohError>;
}
impl ForwardJob { pub fn query(&self) -> &[u8]; }

// ---------- tollgate-mitm ----------
pub struct CertAuthority; // Send + Sync
impl CertAuthority {
    pub fn generate(common_name: &str) -> Result<CertAuthority, MitmError>;
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<CertAuthority, MitmError>;
    pub fn cert_pem(&self) -> String;
    pub fn key_pem(&self) -> String;
    pub fn cert_der(&self) -> Vec<u8>;
    /// iOS configuration profile containing only the root certificate.
    pub fn mobileconfig(&self, display_name: &str, identifier: &str) -> Vec<u8>;
}
pub struct ProxyContext {
    pub policy: std::sync::Arc<tollgate_policy::Policy>,
    pub filter: arc_swap::ArcSwapOption<tollgate_filter::FilterEngine>,
    pub ca: std::sync::Arc<CertAuthority>,
    pub stats: std::sync::Arc<tollgate_common::stats::Stats>,
    pub max_intercepted: usize,
    /// Returns available memory in bytes; `None` where unknown (Linux dev runs).
    pub available_memory: fn() -> Option<u64>,
}
/// Serves until `shutdown` resolves. Must be spawned on a current-thread tokio runtime.
pub async fn serve(listener: tokio::net::TcpListener, ctx: std::sync::Arc<ProxyContext>,
                   shutdown: impl std::future::Future<Output = ()>);

// ---------- tollgate-ffi (Swift-facing) ----------
// #[uniffi::export(foreign)] trait CoreLogger: Send + Sync { fn log(&self, level: LogLevel, target: String, message: String); }
// #[uniffi::export(foreign)] trait PacketSink: Send + Sync { fn write_packets(&self, packets: Vec<Vec<u8>>); }
// #[derive(uniffi::Object)] struct Engine;
//   #[uniffi::constructor] fn new(config_json: String, data_dir: String) -> Result<Arc<Engine>, TollgateError>
//   fn start(&self, sink: Arc<dyn PacketSink>) -> Result<u16, TollgateError>
//   fn stop(&self)
//   fn handle_packets(&self, packets: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, TollgateError>
//   fn reload_lists(&self) -> Result<(), TollgateError>
//   fn stats(&self) -> Stats            (uniffi::Record mirroring StatsSnapshot)
//   fn learned_pins_json(&self) -> String
// free functions: set_logger(Arc<dyn CoreLogger>, LogLevel), generate_ca(data_dir) -> Result<CaInfo>,
//   ca_mobileconfig(data_dir) -> Result<Vec<u8>>, compile_lists(sources: Vec<ListInput>, data_dir) -> Result<CompileReport>
```

## M3: user controls (2026-09-25)

Adds the blocked log, the allowlist, the passthrough editor, learned pin management, custom
lists and rules, and automatic list updates. Where this section disagrees with earlier
sections, this section wins.

### Behavior

- **Blocked log.** The tunnel keeps the last 500 block events in memory: DNS blocks (the
  queried name) and request blocks (host, URL truncated to 512 bytes, and the page's host).
  The app polls them while the Activity screen is visible. Nothing is written to disk.
- **Allowlist.** Host patterns (same syntax as passthrough) where Tollgate blocks nothing:
  DNS names matching a pattern are resolved normally, and a request is allowed when either
  its own host or its page's host matches. From the log, "Allow" adds `*.host`.
- **Passthrough editor.** The user edits `Config.passthrough`; entries are validated with the
  core's own pattern parser before they are saved.
- **Learned pins.** The app lists learned pins and can forget them. While the tunnel runs it
  asks the tunnel (the engine owns the pins and saves them periodically); while it is off
  the app edits `learned-pins.json` through the core.
- **Custom lists and rules.** The default lists can be switched off individually; the user
  can add list URLs of three kinds (request rules, DNS rules in adblock syntax, hosts files)
  and type their own rules, which go into both the request engine and the DNS blocklist.
  Settings live in the App Group as `lists.json`, owned by the app.
- **Automatic updates.** A background app refresh task (`dev.tollgate.lists-refresh`) runs
  about daily; the app also updates on launch and on returning to the foreground when the
  lists are more than 24 hours old. After an attempt that could not download every list it
  retries after an hour, and after 15 minutes while nothing is compiled; the background
  task is asked for at that time too (iOS decides when it actually runs), so a failed
  refresh is retried while the app stays closed. After an update the tunnel reloads the
  lists.
- Config changes (allowlist, passthrough) are saved to `config.json` and applied by
  restarting the tunnel.
- **Local network names.** The tunnel is the resolver for every name, and the DoH upstreams
  know nothing about the owner's LAN, so names only the network's own resolver knows are
  never sent there (`tollgate_dns::is_local_name`): single-label names, names under `lan`,
  `home.arpa`, `internal`, `localdomain`, `fritz.box`, `intranet`, `corp` and `private`, and
  the reverse zones of 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7 and fe80::/10.
  They are never blocked. The handler returns `Outcome::Local`; the engine hands the
  question to the Swift `LocalResolver` (one lookup per question, at most 64 waiting, 5 s
  deadline), which runs `DNSServiceQueryRecord` scoped to the current physical interface
  from `NWPathMonitor(prohibitedInterfaceTypes: [.other])`, so the network's DHCP resolver
  answers, never the tunnel's. The records come back through `Engine::complete_local`;
  a failure or 2 s without an answer is SERVFAIL. Answers with records are cached for at
  most 60 s, and the cache is emptied when the interface or its gateways change
  (`Engine::set_network`). The proxy's `HostResolver` leaves these names to
  `getaddrinfo`. Names under other router domains still go to DoH and fail, and a bare
  name is sent to the router as typed, without the network's search domain.

### Contracts

```rust
// ---------- tollgate-common::events ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind { Dns, Request }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEvent { pub unix_secs: u64, pub kind: EventKind, pub host: String,
                        pub url: Option<String>, pub source_host: Option<String> }
pub struct EventLog; // Send + Sync, bounded ring buffer
impl EventLog {
    pub const CAPACITY: usize = 500;
    pub const MAX_URL_BYTES: usize = 512;
    pub fn new() -> EventLog;
    pub fn record(&self, event: BlockEvent);           // truncates url, drops oldest
    pub fn recent(&self, limit: usize) -> Vec<BlockEvent>; // newest first
    pub fn clear(&self);
}

// ---------- tollgate-policy ----------
// Config gains `pub allowlist: Vec<String>` (serde default: empty).
impl Policy {
    pub fn is_allowlisted(&self, host: &str) -> bool;
    /// Forgets learned pins (and pending rejections) for these hosts; returns how many pins.
    pub fn forget_pins(&self, hosts: &[String]) -> usize;
    /// (host, learned_at unix seconds), sorted by host.
    pub fn learned_pins(&self) -> Vec<(String, u64)>;
}

// ---------- tollgate-dns ----------
impl DnsHandler {
    pub fn set_allowlist(&self, patterns: Vec<tollgate_policy::HostPattern>);
    pub fn set_events(&self, events: Option<std::sync::Arc<tollgate_common::events::EventLog>>);
}

// ---------- tollgate-mitm ----------
// ProxyContext gains `pub events: Option<Arc<EventLog>>`. Requests are allowed when
// ctx.policy.is_allowlisted(request host) or is_allowlisted(page host); blocks are recorded.

// ---------- tollgate-ffi (Swift-facing) ----------
// #[derive(uniffi::Enum)] enum EventKind { Dns, Request }
// #[derive(uniffi::Record)] struct BlockEvent { unix_secs: u64, kind: EventKind, host: String,
//                                               url: Option<String>, source_host: Option<String> }
// #[derive(uniffi::Record)] struct LearnedPin { host: String, learned_at: u64 }
// impl Engine {
//   fn recent_events(&self, limit: u32) -> Vec<BlockEvent>
//   fn clear_events(&self)
//   fn learned_pins(&self) -> Vec<LearnedPin>
//   fn forget_pins(&self, hosts: Vec<String>) -> u32
// }
// free: validate_host_pattern(pattern: String) -> Result<(), TollgateError>
//       stored_learned_pins(data_dir: String) -> Result<Vec<LearnedPin>, TollgateError>
//       forget_stored_pins(data_dir: String, hosts: Vec<String>) -> Result<u32, TollgateError>
```

## Alpha 2: blocks under iOS 27 Connectivity Assist (2026-09-29)

Changes how the proxy blocks a host and adds a notice to the app. Where this section
disagrees with earlier sections, this section wins.

- **The race.** With Connectivity Assist on (Settings, Wi-Fi: a main switch and one on each
  network's page) and cellular data available, iOS 27 races each connection: it starts the
  attempt over Wi-Fi, which goes through the proxy, and when that attempt fails, or is not
  ready after about 350 ms, starts a second attempt over cellular that uses the carrier's
  DNS and no proxy. An attempt through the proxy is ready only after the `CONNECT` answer
  and the TLS handshake, the client's certificate trust check included. A device log
  (iOS 27.0.1) showed a blocked host's `CONNECT` answered `403`, the Wi-Fi attempt marked
  failed, the cellular attempt started in the same millisecond and the host loaded over
  cellular: every refusal was a bypass. An attempt through the proxy that succeeded won
  every time, so speed is not the problem.
- **Blocks complete the connection.** A `CONNECT` to a host the DNS blocklist blocks is
  answered `200`, and the TLS handshake completes with a leaf minted for the host, as for
  an intercepted connection. The upstream is never dialed, and every request on the
  connection fails without a response: HTTP/2 resets the stream and keeps the connection,
  HTTP/1.1 closes the connection. To the page each blocked request is a network error, as
  the refused `CONNECT` was, so pages that treat a failed request as blocked (ad-block test
  pages among them) see no difference; to iOS the attempt is ready, so it has no reason to
  try cellular. A TLS server name the blocklist blocks, behind a `CONNECT` host it does
  not block, is served the same way instead of being closed. A client that rejects the
  leaf on such a connection (an app that pins its certificates) teaches no pin. A client
  whose ClientHello offers ALPN protocols but no HTTP one gets no ALPN, so its handshake
  completes, and is closed right after the handshake. When the DNS lists are reloaded
  (a My rules save, a list turned on or off, the daily update), the next request on an
  open blocked connection is refused with `REFUSED_STREAM` and the connection closes, so
  the client retries on a new `CONNECT`, which is classified with the new lists.
- **Blocked connections are capped and reclaimed.** At most 64 are open at once. When all
  are taken, the one idle longest is closed to make room, however briefly it has been
  idle: its client's attempt was ready already, and its next request opens a new
  `CONNECT`. A new blocked host waits up to 150 ms for a slot, looking again every 10 ms
  for one to close while none is idle (in a burst the others are still in their
  handshakes). A blocked connection with nothing in flight for 10 s is closed.
- **Cases that keep the `403`.** A blocked host that the policy passes through (the user's
  never filtered list, the bundled list, a learned pin) still gets `403`: intercepting it
  is against the policy or known to fail in the client. So does a blocked host while the
  proxy is low on memory, or while the cap on open blocked connections is full of blocked
  connections none of which becomes idle within the wait (a blocked server name is then
  closed). These refusals can still be retried over cellular. The low-memory and full-cap
  refusals are logged at info level, at most once a minute for each, as
  `blocked <host>: refused with 403, ...` (or `refused by closing the connection` for a
  server name); the passthrough refusal is logged at debug level only.
- **Connectivity Assist notice.** Blocks made by DNS alone (HTTPS filtering off, or an app
  that does not use the proxy) answer `0.0.0.0` or `::`, the connection fails, and iOS can
  retry it over cellular with the carrier's DNS. The app can neither read nor change the
  setting. On iOS 27 and later, Home shows a notice after the protection section asking
  the owner to turn Connectivity Assist off (the main switch and the one on each network's
  page); "I turned it off" hides it (`notice.connectivityAssistDismissed` in the app's
  `UserDefaults`), and a Connectivity Assist section in Settings keeps the same advice and
  can show the notice again. The text never claims to know whether the setting is on.
- On-device checks: `docs/experiments/alpha2.md` (E18 to E22).

## Alpha 2: filtering fixes (2026-09-30)

Makes more of the lists block, makes blocked requests look blocked to pages, and learns
pins from apps that hang up without an alert. Where this section disagrees with earlier
sections, this section wins.

- **Wildcard rules in the DNS lists.** A rule whose host part has a `*` becomes a block or
  exception pattern with the meaning adblock gives it for a request to `https://host/`:
  `||` starts the match at the host or one of its labels, `|` and `://` at the host
  itself, no anchor anywhere in it; `^` (or `^|`) ends it at the end of the host, and
  without a caret it may end anywhere; `*` matches any run of characters, dots included,
  and none. The AdGuard DNS filter's 407 wildcard blocks (`||log*.example.com^`), skipped
  until now, block what they are meant to. Where adblock-rust's matcher departs from that
  meaning (it finds the text after a `*` only at a token start, searches the scheme for
  the text before it, and tries only its first occurrence in the host), the regex
  meaning the list authors use wins, and a single-pipe pattern keeps meaning "this host
  only". Order: an `$important` block; then any exception (exact, host or parent,
  wildcard); then any block (exact, host or parent, wildcard). `$important` on a pattern
  is skipped (no DNS list has one). An unanchored wildcard exception (`@@name*^`) now
  matches the host only, as `*name*`. Patterns are filed under their literal head or
  tail, whichever is longer, in tries built at load, so a lookup fully matches only the
  patterns whose head starts one of the host's labels or whose tail ends the host; a
  lookup that no hash decides costs about 100 ns more (about 300 ns in all, release
  build on the workstation). A pattern with a `*` at both ends has neither and is tried
  on every lookup, so an unanchored `*.name` (with or without `^`, and no other `*`) is
  read as `name` and its subdomains instead, hashed like `||name^`, which blocks `name`
  too: DNS lists in the wildcard domains format write one per line with that meaning, and
  as patterns (`*.name*`) a list of 75,000 would cost about 1 ms per lookup and 5 MiB of
  the tunnel's heap. `*.zip`, whose name has no dot, is skipped like `||zip^`. A compile
  keeps at most 4,096 patterns, 64 of them with a `*` at both ends (the AdGuard DNS
  filter has 417 and 1): exceptions first, since leaving one out would block what a list
  unblocks, then blocks, in list order; the rest count as skipped lines and are logged.
- **`domains.bin` version 2.** The header grows from 32 to 40 bytes: bytes 32 to 36 hold
  the length of a wildcard block section that follows the wildcard exception section,
  and bytes 36 to 40 are zero, keeping the hashes 8-byte aligned; bytes 0 to 32, the
  checksum included, keep their meaning. Version 1 files still load (exceptions only), so
  the tunnel keeps working with an older build's file until the lists are compiled again.
  An older build rejects a version 2 file and blocks nothing by DNS until it compiles its
  own.
- **Lists are compiled again after an app update.** At launch the app compares its build
  number (CFBundleVersion, the CI run number) and the ids of its built-in lists with
  those of the build that ran before. When either differs it records a pending settings
  change, which compiles the lists from the cached copies at the next opportunity
  (downloading only lists never downloaded, such as a new built-in list) and has the
  tunnel reload them. A change to how lists are read, such as the wildcard section, so
  reaches existing installs at once instead of with the next daily update, for one
  compile after each update. Local builds all have build number 1 and rely on the list
  ids and the daily update.
- **Blocked requests are answered by `Sec-Fetch-Dest`.** For a request the filter engine
  blocks, and an absolute-form request to a host the DNS blocklist blocks: `document` (a
  top-level navigation) gets a short plain-text `403` (`no-store`) saying that Tollgate
  blocked the page and that Activity can allow it; any other value, empty or unknown
  included, gets no response (HTTP/2 resets the stream with INTERNAL_ERROR and keeps the
  connection, HTTP/1.1 closes it), as on a blocked host's connection; no header, which is
  how apps' own HTTP clients send requests, keeps the empty `403` with
  `access-control-allow-origin: *`, since an SDK may retry a failed request without end
  while an HTTP error ends it. Pages that treat a failed request as blocked, ad-block
  test pages among them, counted the `403` as loaded. Browsers send the header only to
  `https://` URLs, so a blocked plain `http://` request keeps the `403`. Rules without a
  type do not apply to documents in adblock-rust (`||host^` and `$document` rules do), so
  the page appears only for those. A blocked host's connection (the sink) still fails
  every request, navigations included.
- **Pass-through answered first.** A `CONNECT` to a passthrough host is answered `200` at
  once; the dial (a lookup over DoH and a TCP connection, about 40 ms on the device) runs
  while the client starts its TLS handshake, whose ClientHello waits in the socket. When
  the dial fails the client connection is closed, which the client sees as a failed
  handshake, as without the proxy, instead of a `502`. The passthrough slot is still
  taken before answering (`503` over the cap), and `connections_passthrough` counts only
  successful dials. The handshake still waits for the upstream, so the time until the
  connection is usable barely changes; only the answer to the `CONNECT` no longer waits.
- **DoH connections are reused while the device is awake.** A connection is used again
  after up to 120 s without a request (was 30 s), unless the device slept for more than
  1 s since its last request; nothing is sent to keep it open.
  `tollgate_common::clock::Reading` reads, in milliseconds, a clock that counts sleep and
  one that does not (`CLOCK_MONOTONIC_RAW` and `CLOCK_UPTIME_RAW` on Apple platforms,
  `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC` on Linux); between two readings their difference
  is the sleep. Reuse saves a TCP and a TLS handshake on the first lookup after an idle
  time, about 40 ms to Cloudflare and 60 ms to Quad9 from a home connection. A connection
  the server closed is seen closed and costs nothing, and a query on one the server
  dropped fails at once and is retried on a new one; a connection lost silently while the
  device is awake (a NAT that drops it in under two minutes) costs the 1.5 s warm
  deadline and marks the upstream down for 30 s. A wake or a path change still drops
  every connection. TLS sessions were already resumed; 0-RTT is not used (it saves one
  round trip on reconnects only, can be replayed, and servers often refuse a POST in
  early data).
- **Silent certificate refusals.** Some apps that pin certificates reject ours without a
  TLS alert: they close the connection inside their certificate check (the X app for iOS
  did for its pinned hosts, within 60 ms of starting the check), so learning from alerts
  never saw them. The proxy follows the records it writes to the client and
  counts a silent refusal when the handshake ends by end of stream, a reset, close_notify
  or a fatal user_canceled after our certificate reached the client: in TLS 1.3 the first
  encrypted record after a full ServerHello (not a HelloRetryRequest, not a resumption),
  in TLS 1.2 the Certificate message, and only when a read of the client after that
  write found nothing waiting (a client that closed before our answer does not count).
  Refusals are counted (`tls_silent_refusals`, Diagnostics "Silent certificate
  refusals") and taught to the policy, which learns a pin from refusals of the same host
  in 3 different wall-clock seconds within 10 minutes, the window of the alert rule: a
  client that loses a race or is suspended hangs up all its connections of that moment
  together, while a pinning app keeps retrying, and may reach a second host only once or
  twice each time it is used (the X app hung up on its second pinned host in two seconds
  only), so the count must span uses. No pin is learned while any client has completed a
  handshake with our certificate for that host in the last 10 minutes (a browser may use
  one connection for minutes without a new handshake), and such a success clears the
  host's pending refusals. Refusals on 4 or more hosts within 10 s are a burst with a
  common cause (a network change, sleep, a lost race, an untrusted certificate): the
  pending refusals are cleared, pins learned from silent refusals in that window are
  taken back, and silent refusals teach nothing for 60 s, counted again from each burst.
  A wake or a path change drops silent pins learned in the last 60 s and clears the
  pending refusals. Pins learned from alerts or from upstream failures are never taken
  back by these rules. Silent pins are saved and listed with the others; pending
  refusals are not saved. Known limits: an app that pins 4 or more hosts and hits them
  within 10 s is never learned this way, and a race the proxy keeps losing for a host
  with no successful handshake in 10 minutes could be.
- **A fifth built-in list.** StevenBlack hosts (id `stevenblack`, hosts format, DNS) adds
  host names the AdGuard DNS filter lacks: about 34,000 more hashes, about 270 KB of
  `domains.bin`. Built-in lists are on unless switched off, so it is on for existing
  installs, and the compile after the update picks it up. A custom list with the address
  of an enabled built-in list (scheme and host in any case, port, path and query) that
  feeds the same file is skipped and its row says so; one that feeds the other file (a
  copy of EasyPrivacy typed Domain rules, whose hosts the built-in list does not put in
  `domains.bin`) is used, and so is any with the built-in list switched off. A built-in
  list never downloaded starts from the cached copy of a custom list with its address, so
  the compile after the update keeps the hosts of a StevenBlack list added by hand even
  when the download fails, and needs no download when it compiles from the cached copies.
- **Hosts files are recognized by their content.** A custom list added with the wrong
  type compiles into nothing useful: a hosts file added as Request rules became about
  75,000 request rules that blocked nothing and grew `engine.dat`, which the tunnel
  loads, from 4.8 to 8.8 MB. After each download the app asks
  `tollgate_filter::detect_format` (FFI `detect_list_format`) how a custom list is
  written: blank lines, `!` and `#` comments and `[` headers are left out; a line that is
  an IP address followed by a name, or a single host name with an optional `# comment`,
  is a hosts line, and anything else adblock syntax; the majority decides, and a tie or no
  rule lines gives no verdict. A hosts file typed Request rules or Domain rules is
  compiled as a Hosts file, and adblock rules typed Hosts file as Domain rules, which
  keeps them in the DNS blocklist the user chose and out of the tunnel's engine. The
  corrected type is saved to `lists.json` after a successful compile, unless the user
  changed that list meanwhile, and a warning under the Filter lists status says what was
  changed. A list that is half names and half URL rules goes to DNS and loses its URL
  rules.
- **When learned pins are cleared.** Turning HTTPS filtering on used to clear every
  learned pin. Now it does only after the app itself turned filtering off because iOS did
  not trust the certificate (recorded as `tunnel.pinsLearnedWhileUntrusted` in the app's
  `UserDefaults`, and cleared once `learned-pins.json` is gone): while the certificate is
  untrusted every app rejects the intercepted connections, so pins learned then may be
  wrong. Pins learned with a trusted certificate name hosts that cannot be filtered, and
  learning them again costs failed connections, so turning filtering off and on keeps
  them. Turning filtering off by hand while the certificate is untrusted, before the app
  notices, does not set the record; Forget all and the 30-day expiry cover that.
- On-device checks: `docs/experiments/alpha2.md` (E23 to E30).

## Alpha 2: floods, bad certificates and more lists (2026-09-30)

Learns pins from apps that refuse our certificate for a host other clients trust, fails
browser requests to servers with bad certificates, blocks more hosts by DNS without
blocking those of banks, answers apps' requests to blocked hosts and names servers with
bad certificates in the log. Where this section disagrees with earlier sections, this
section wins.

- **Pins from a flood of silent refusals.** A device log showed Messenger cancel 286
  connections to one host in its certificate check, in 39 different seconds within a
  minute (a second process cancelled 465 more), with no pin learned: the Facebook app,
  Messenger's notification extension and a browser had completed handshakes for Meta
  hosts in the same minutes, so the success guard held. While the guard holds, silent
  refusals of a host now still make it a pin when they fall in `SILENT_FLOOD_SECONDS` = 10
  different seconds within the last `SILENT_FLOOD_SECS` = 60 s and number at least
  `SILENT_FLOOD_RATIO` = 5 times the handshakes clients completed for that host in the
  same 60 s, both counted in connections. A browser's hang-ups of a moment fall in 1 or 2
  seconds, and the worst seen (7 on two hosts that completed 18 and 2 handshakes) is
  below 4 to 1 even against the quieter host; Messenger reached 10 seconds 19 s into its
  refusals, 133 against 1. The policy keeps each host's refusals and handshakes per
  second for the last minute (`silent_flood`, `trusted`), within the 1024-host bound of
  the other maps. A handshake no longer clears the flood counts; a burst, a wake or path
  change, `forget_pins` and learning the host do. A flood pin is a silent pin (a burst or
  a network change within 60 s takes it back), and a flood on one host is not a burst.
  Limit: a trusting client that completes more than about 57 handshakes a minute for
  the same host keeps an app refused as often as Messenger from being learned.
- **Held-back refusals are logged.** Once the refusals the guard holds back fall in 3
  different seconds within 60 s (what would make a pin without the guard), an info line
  `not learning a certificate pin for <host> yet: ...` names the host, the refusals and
  their seconds, how long ago a client trusted us for it and the handshakes of the
  minute, at most once per host in `SILENT_HELD_BACK_LOG_SECS` = 5 minutes. It gives the
  host name that Network.framework's log hashes. A flood pin logs `learned certificate
  pin for <host> after a flood of <n> silent refusals ...`. A host refused in only 1 or 2
  seconds per use while trusted is never named.
- **Browser requests fail on bad upstream certificates.** An ad-block test page counted 4
  ad and telemetry hosts as loaded: their servers' certificates were bad or untrusted (an
  untrusted one fails this way only when it teaches no pin, as in an upstream burst), and
  `failure()` answered the text `502` of `bad_gateway()`, a response to the page. A request
  whose `Sec-Fetch-Dest` is present and not `document` now gets no response wherever it got
  a `502` (the certificate and passthrough texts, and the empty `502` of a TLS alert, a
  garbled response or response headers over the limit): HTTP/2 resets the stream with
  INTERNAL_ERROR, HTTP/1.1 closes the connection, as without the proxy, where the browser
  would refuse the certificate itself. Navigations keep the text `502`, and apps (no
  header) keep the `502`, as they keep the `403` of a block. A failure that learns a pin
  still answers `REFUSED_STREAM` and closes the connection. The absolute-form path,
  WebSocket dial failures and the `503` of an exhausted pool are unchanged.
- **Two more default DNS lists.** HaGeZi Multi LIGHT (id `hagezi-light`) and OISD small
  (id `oisd-small`), both adblock syntax with plain `||name^` rules, built by their
  maintainers to avoid breakage. They block 22 hosts the test page reached (analytics
  and attribution SDKs, ad networks, fingerprinting, pixels) and add 21,781 hashes
  (231,985 in all, extras included) and 174 KB to `domains.bin`; a compile in the app
  peaks at 70 MiB instead of 65 and takes 244 ms instead of 205 (release build, on the
  workstation). Existing installs compile them after the update, since the built-in
  list ids change. `FilterLists.sameAddress` now counts an empty path as `/`, so a custom
  copy of OISD small typed with a trailing slash is still skipped as a duplicate.
- **DNS lists that leave sensitive hosts alone.** Both lists also block hosts under the
  bundled passthrough patterns (43 in the sensitive and bank groups, telemetry hosts of
  banking apps among them), which could break those apps. `bundled.rs` is split into
  `BundledGroup`s (Apple, Sensitive, Banks, SilentRefusers; `bundled_passthrough()`
  returns the same patterns in the same order), and `ListInput.exempt_sensitive_hosts`
  (Swift `exemptSensitiveHosts`, default false; set by `FilterList.exemptSensitiveHosts`
  for the two lists only) makes the compile (`compile_split_exempting`, `DnsList`,
  `Exemption`) leave out each of that list's block rules that covers a host of the
  Sensitive or Banks group: a `||name^`, hosts line or `$important` block whose name is
  exempt, under an exempt `*.name` or a parent of an exempt name; a `|name^` block of an
  exempt host; a wildcard block that matches an exempt host, could match a name under
  an exempt `*.name` (every pattern open at the end could) or, for `||`, matches a parent
  of one. Exceptions are kept, and the other lists and My rules still block what they
  list. The flag on a URL list is a configuration error. The counts are logged per list
  (`<list>: left out <n> blocks of exempt hosts`, 115 for HaGeZi and 22 for OISD) and in
  the filter crate's `CompileReport::domain_exempted`. The Apple and X groups are not
  exempt, so the lists block 8 Apple names (ad and attribution hosts, and two of the
  feedback service) and 3 of X.
- **Built-in extras.** `TOLLGATE_EXTRAS` (`tollgate-ffi` `lists.rs`) holds hosts no default
  list blocks and that are safe to block, each with its reason: `||ads.huawei.com^` and
  `|rudderstack.com^` (the name only, which just redirects; its subdomains run the
  service and its site). They are compiled into every DNS blocklist, after the lists
  given, as the list "Tollgate extras"; any exception, My rules included, still wins,
  and an empty compile now has 2 entries. Left out on purpose: Google Tag Manager's
  host, since several apps embed Tag Manager for Firebase, which may fetch containers
  from it, and an LG webOS file-transfer host used for updates, which is not a tracker.
- **More built-in passthrough hosts.** `bundled.rs` gains four groups after
  SilentRefusers, none of them exempt from the DNS lists (`SENSITIVE_HOSTS` is still
  Sensitive and Banks): DeviceManagement (6: the Intune, Entra ID and Enterprise SSO
  plug-in hosts that Microsoft says must not be TLS-inspected, most of them since they
  take a client certificate; Intune check-ins were observed failing through the proxy,
  redirected to Intune's certificate fallback page after a handshake with Tollgate's
  certificate, so pin learning never saw them), DeclaredPins (6: hosts that an app pins
  in its Info.plist), ReportedPins (3: apps that proxy and security vendors list as
  pinning, narrowed to their media, tenant and API domains) and LearnedPins (1: Meta's
  OHTTP relay, learned in a device log). Banks gains the banks.txt entries of two payment
  services that are not second-level `.com`, `.org` or `.net` domains, Google Pay and
  Braintree, and Braintree's client API host, which its iOS SDK pins: 649
  patterns in all. Every added host costs no request filtering with the default lists:
  no URL rule for it, no request of the services' public pages and scripts that the
  filter engine blocks, and every host under it that a URL list blocks by name is still
  blocked by a DNS list; the exempting lists still leave out the same 137 blocks. Under
  the new groups the default DNS lists block `dit.whatsapp.net` and
  `privatestats.whatsapp.net`, whose `CONNECT` gets `403` like that of any blocked host
  that is passed through, so a browser can reach them over cellular with Connectivity
  Assist on (a WhatsApp Web script reports to the first); the app, reported to pin,
  would fail a blocked connection's handshake the same way, and narrowing
  `*.whatsapp.net` would intercept its other hosts. Left out for what they would cost:
  `*.zoom.us` (EasyPrivacy blocks the telemetry of Zoom's join page), Google Home's pins
  on all of google.com and googleapis.com, Meta's domains (the Pixel and Audience Network
  rules), and the rest of banks.txt (in the exemption it would unblock 46 tracker
  hosts). The source of every entry is in the comment at the head of its group.
- **Apps' requests to blocked hosts get `403`.** A device log showed Claude's telemetry
  SDKs send 239 requests in 5 minutes to two hosts the DNS lists block, each reset with
  INTERNAL_ERROR on the blocked connection within 13 ms and failed by CFNetwork with
  `-1005`, over 28 `CONNECT`s and handshakes: CFNetwork dropped 19 connections after 11
  failures in a row each, and the sink closed most of the others after 10 s idle. The
  same app sent nothing again after the `403` of two requests the filter engine blocked.
  A blocked host's connection now answers each request by `answer_on_blocked_connection`:
  no `Sec-Fetch-Dest` (an app) gets the empty `403` with `access-control-allow-origin: *`
  that `answer_blocked` gives an app, and the connection stays open, HTTP/1.1 included,
  but for an HTTP/1.1 request whose body has not all arrived when the answer is sent
  (from 16 KiB in tests): the body is not read, and hyper, which drains once what has
  arrived of it, sends that `403` with `connection: close` and closes the connection,
  and the client still reads the `403`; any value, `document` included, still gets no
  response, so a navigation to a DNS-blocked host still shows the browser's own error
  page, as with HTTPS filtering off (the blocked page stays for filter-engine blocks and
  absolute-form requests). After a list reload the next request is still refused with
  `REFUSED_STREAM` and the connection closes. Nothing is dialed, the block is still
  counted and recorded once, at the `CONNECT`, and the attempt is ready for Connectivity
  Assist once TLS completes, as before. A blocked host that is passed through still gets
  a `CONNECT` answered `403`, which an app sees as a network error.
- **Certificates a browser would refuse are logged.** Three device logs showed SwiftKey
  get the 85-byte text `502` ("is for another name") 21 times from one of its hosts,
  whose server presents a certificate for another name (with Tollgate off iOS refuses it
  too: `Trust evaluate failure: [leaf SSLHostname]`, then `-1200`), and no line named the
  host: `State::log_upstream_failure` logged only unreachable hosts at info level, and
  the tunnel passes nothing below info to the device's log. A failure with a
  `certificate_problem` is now logged at info too, as `upstream <host>: certificate
  rejected (<error>)`, with the throttle of unreachable hosts (one line per host a minute,
  `upstream_log`, was `unreachable_log`); the `unreachable` line keeps its wording. Such a
  failure is never learned, so the line never repeats `learn_from_failure`'s. The host is
  not passed through: iOS refuses its certificate either way, and learning a certificate
  for another name would undo the rule that keeps captive portals and wrong device clocks
  from making pins.
- On-device checks: `docs/experiments/alpha2.md` (E31 to E38).

## Real network changes, and Meta's media hosts (2026-11-28)

From the first problem report sent from the app (build 52, on cellular data): the
previews of reels shared in Messenger stayed empty. Where this section disagrees with
earlier sections, this section wins.

- **Only a real change of network is one.** The report's log had `network path changed`
  every 2 to 14 seconds for seven minutes, with the same interface (`pdp_ip0`)
  throughout: iOS kept handing out new paths that `NWPath.isEqual(to:)` calls different
  (why is not known; a path also carries iOS's estimate of the link). Each one dropped
  the pooled upstream and DoH connections and ran `Policy::on_network_change`, which
  takes back the pins learned from silent refusals in the last 60 s and forgets the
  refusals pending and those counted for a flood. So no silent pin lasted (the log shows
  `gateway.facebook.com` learned and dropped 2 s later) and no flood could ever be
  counted, while clients hung up 409 times. The tunnel no longer watches `defaultPath`.
  `LocalNameResolver`, which already follows the physical interface with
  `NWPathMonitor`, keeps that interface's name and its addresses, and calls
  `Engine.resetConnections` only when the interface is another one, when it is back
  after there was none, or when it lost an address: what loses the connections made
  before. The first path and the loss of the path are not changes, as before. It logs
  `network changed (<from> to <to>, <n> addresses gone)`, and the interface line only
  when the interface or its addresses changed, not for every path. Addresses are not
  logged: a report is public.
- **Meta's media hosts are passed through.** `*.xx.fbcdn.net` and `*.fna.fbcdn.net` join
  the `LearnedPins` group: the report's log learned `scontent.xx.fbcdn.net` after
  `BadCertificate`, the apps use one such host for each of Meta's sites and each cache
  in a provider's network, and each failed until it was learned. Meta's API hosts stay
  with pin learning, since other apps report to `graph.facebook.com`.
- **A burst names its hosts.** The `silent refusals on <n> hosts within 10 s` line lists
  them, so that a log shows whether they are one app's.

## Cosmetic filtering, stage 1: hiding (2026-11-28)

Blocking a request leaves what was around it on the page: the frame an ad was in, a
"disable your ad blocker" box, a cookie notice. The lists name those with cosmetic rules
(`##selector`, `site.example##selector`, exceptions with `#@#`), which the engine used
to skip. Stage 1 applies the ones that hide; scriptlets (`##+js(...)`, stage 2) and
procedural rules and `:style()` (stage 3) are still skipped. Where this section disagrees
with earlier sections, this section wins.

- **The engine keeps cosmetic rules.** Lists are parsed with `RuleTypes::All`, and
  adblock's `css-validation` feature checks every selector when the lists are compiled,
  so a page is never handed one that could break out of its rule.
  `FilterEngine::page_cosmetics(url)` gives a page's selectors (the rules for its site,
  and the generic rules that are not keyed by one class or id), its exceptions and
  whether a `$generichide` exception takes it out of generic hiding;
  `FilterEngine::generic_selectors(classes, ids, exceptions)` gives the generic rules
  keyed by a class or an id, of which a list has tens of thousands. `CompileReport` counts
  the cosmetic rules. Measured with EasyList, EasyPrivacy, AdGuard Mobile Ads and the
  cookie list below: 112,154 request rules and 54,657 cosmetic rules; `engine.dat` grows
  from 4.8 MiB to 7.4 MiB (for what it takes in memory, see stage 2); a page's rules
  take about 0.2 ms to look up and are about 900 selectors, 26 KB of CSS.
- **A built-in cookie list.** EasyList Cookie List (`fanboy-cookiemonster.txt`) joins the
  built-in request lists: mostly cosmetic rules for cookie and consent notices. Notices
  that only a click dismisses, or that lock scrolling, need stages 2 and 3.
- **The proxy adds two elements to a page** (`crate::cosmetic`, `crate::inject`): a
  stylesheet and a script, both served by the proxy itself under `/.tollgate/1/` on the
  page's own origin. Requests under `/.tollgate/` are answered by the proxy and never
  forwarded, whatever the settings, and are not counted or filtered as the page's
  traffic.
  - A page is the response to a request whose `Sec-Fetch-Dest` is `document`, `iframe` or
    `frame` (so a browser's or a web view's navigation, never an app's API call), with
    `GET` or `POST` and without `Range`, that turns out to be `text/html` with a body and
    is not a download. Not when its host, or for a frame the host of the page around it,
    is on the allowlist; not while less than 8 MiB of memory is available; not XHTML or
    UTF-16.
  - For such a request the proxy asks the server for `gzip` (or `identity` when the
    client takes no gzip), since it can decode nothing else, decodes the body as it
    streams (`crate::gunzip`, on miniz_oxide, 16 KiB of output at a time so that a small
    body cannot unfold into a large allocation) and sends it on uncompressed: the client
    is on the same device. A response in another encoding passes unchanged.
    `Content-Length`, `Content-Encoding`, `Accept-Ranges` and digests of the body are
    removed.
  - The elements go right after the `<head>` tag, or, in a page without one, before its
    first tag or text, where the HTML parser makes a head for them. Only the start of
    the page is held back to find the place, at most 64 KiB; a page that does not show
    it by then, or does not start with markup, passes unchanged. The addition is under
    300 bytes (450 with the element of stage 2) and holds no URL, so a `<meta charset>`
    after it stays within the first
    1024 bytes, where browsers look for it.
  - `hide.css` holds the page's selectors, one rule each
    (`selector{display:none!important}`), so one the browser does not know costs only
    itself. A stylesheet in the head holds rendering back until it has loaded, so what
    it hides never shows. The page is named by the request's `Referer`, which the link
    asks for in full (`referrerpolicy="unsafe-url"`); without one, the rules of the
    site's front page apply, which differ only by exceptions for single pages.
  - `page.js` collects the classes and ids the page uses, as it loads and as it changes
    (a `MutationObserver`), and posts the new ones to `selectors`, at most 2,000 of each
    at a time; the answer is the generic rules they bring, which the script adds to a
    constructed stylesheet (`adoptedStyleSheets`). It stops when the answer is not the
    proxy's (the site is no longer filtered), after three failed requests, when the page
    is exempt from generic rules, and after 40,000 names. What it posts stays on the
    device.
  - All three answers are `no-store`: the next page load gets the lists as they are
    then.
- **Content-Security-Policy.** A policy (`Content-Security-Policy` and `-Report-Only`,
  each policy of each header) that would refuse the elements or the script's requests is
  widened by exactly that (`crate::csp`): only `style-src-elem`, `script-src-elem` and
  `connect-src` are touched, and where a wider directive decides (`style-src`,
  `script-src`, `default-src`) the narrow one is added with its sources, so nothing else
  it covers changes. The elements get in by a nonce, random for every page, which admits
  nothing else; a directive that allows inline code with `'unsafe-inline'` gets `'self'`
  instead, since a nonce would switch that off and break the page, and `'self'` gives
  away nothing where inline code may already do anything. The script's requests get
  `'self'` in `connect-src`. A `304` gets the same treatment, because a browser may take
  its headers for the page it has cached. A policy in a `<meta>` element is not changed;
  the elements come before it in the page, so they load, but it can refuse the script's
  requests, and then only `hide.css` applies.
- **Body errors.** A body the proxy changes can fail in the proxy (damaged gzip), so
  bodies now carry `Box<dyn Error + Send + Sync>` instead of `hyper::Error`. A forwarded
  body's hyper error is boxed as it is, so a stream reset still reaches the client with
  the server's reason.
- **Settings.** `cosmetic_filtering` in the config (default true; "Hide page elements"
  under Settings, Blocking) switches the additions off; a change restarts the tunnel like
  any other. An allowed site gets nothing hidden. Home shows "Pages filtered"
  (`Stats.cosmetic_pages`: pages that got the elements), and a problem report has the
  setting and the counter.
- **Not covered.** Pages over plain `http://` (browsers send no `Sec-Fetch-Dest` there);
  pages a service worker builds from files it fetched itself; hosts that are passed
  through. A page a browser cached with the elements keeps asking for them: with
  filtering off the requests reach the site, which answers `404`, and the script stops at
  the first such answer.
- **Checked in a browser.** `tooling/scripts/browser-check.sh` loads a fixture page
  through the proxy in Chromium (`core/crates/mitm/tests/browser.rs` serves it), without a
  policy and with five kinds of policy as a header and two as `<meta>`, and checks which
  elements end up hidden, that the page's own script still runs and that the policy
  refused nothing. Safari is checked on the device.

## Cosmetic filtering, stage 2: scriptlets (2026-11-28)

Hiding does not get rid of a notice that locks the page until it is answered, and it
does nothing about a script that refuses to show the page to an ad blocker. Lists handle
both with scriptlet rules, `site.example##+js(name, arguments)`: a named piece of
JavaScript that runs on the page before the page's own scripts. Stage 2 runs them.
Where this section disagrees with earlier sections, this section wins.

- **The scriptlets are Tollgate's own** (`core/crates/filter/src/scriptlets/`, MIT like
  the rest). The names, aliases and arguments are uBlock Origin's, since those are what
  the lists are written for; its code is GPLv3 and is not used, and nobody publishes a
  bundle of it that could be downloaded like a list. 32 scriptlets, each one function in
  a `.js` file, with the functions they share in `.fn` files:
  - answering a notice: `set-cookie`, `set-cookie-reload`, `trusted-set-cookie`,
    `trusted-set-cookie-reload`, `remove-cookie`, `set-local-storage-item`,
    `set-session-storage-item`, their `trusted-` forms, `trusted-click-element`;
  - properties: `set-constant`, `trusted-set-constant`, `abort-on-property-read`,
    `abort-on-property-write`, `abort-current-script`, `abort-on-stack-trace`;
  - timers, windows, listeners, eval: `no-setTimeout-if`, `no-setInterval-if`,
    `nano-setTimeout-booster`, `nano-setInterval-booster`, `no-window-open-if`,
    `addEventListener-defuser`, `noeval-if`, `noeval`, `nowebrtc`;
  - requests: `no-fetch-if`, `no-xhr-if`, `json-prune`;
  - the page's elements and text: `remove-attr`, `remove-class`, `remove-node-text`,
    `replace-node-text`.

  Of the scriptlet rules in the lists of 2026-11-28 these cover 2,164 of 2,165 in uBlock
  filters – Cookie Notices, 9,149 of 9,656 in uBlock filters and 94 of 95 in AdGuard
  Mobile Ads. A rule for a scriptlet Tollgate does not have does nothing.
- **Trust.** The `trusted-` scriptlets act for the visitor with values the list chooses:
  any cookie, any stored item, a click on any element. As in uBlock Origin, only a
  trusted list can use them: `EngineList::trusted` in the filter crate, `ListInput.trusted`
  over FFI. The built-in uBlock list and My rules are trusted; a list added by address
  never is, and its `trusted-` rules do nothing. Trust is a permission bit that the engine
  keeps with each rule, so it survives `engine.dat`.
- **The engine.** The scriptlets are given to adblock as resources each time an engine
  is made or loaded (they are not part of `engine.dat`). `PageCosmetics::script` is what
  a page runs: each function its rules need once, then one call for each rule inside
  `try`, all wrapped in a function in strict mode so that no name is left on the page.
  `#@#+js(name)` takes a scriptlet off a site, `#@#+js()` all of them.
- **Directives.** A list's `!#if`, `!#else` and `!#endif` are now read
  (`crate::preprocess`), where the engine used to take the rules of every branch, those
  written for another browser included. Tollgate answers as uBlock Origin on a mobile
  browser: `ext_ublock` and `env_mobile` hold and nothing else does, so of
  `!#if cap_html_filtering` ... `!#else` ... it takes the scriptlet in the second
  branch.
- **The proxy.** A page whose rules give it a script gets one more element, first in
  the head: `<script src="/.tollgate/1/scriptlets.js">`, with the nonce and without
  `async`, so that it runs before anything after it in the page. The proxy serves the
  script for the page named by the referrer, `no-store`. A page without scriptlet rules
  gets no such element, since it would hold the page's scripts back for nothing. The
  Content-Security-Policy is widened as in stage 1; the element is one more script
  element.
- **Memory.** With every built-in list `engine.dat` is 7.7 MiB. Loaded in a fresh
  process on Linux it takes 8.1 MiB of resident memory, and 8.8 MiB after 2,000 request
  checks and a few page lookups. That is just over the 8 MiB the revised budget gives
  the engine, a figure that was the top of what the network rules alone took when it was
  set (5.8 to 8 MiB), so the Rust total is about 29 MiB instead of 28, against the
  35 MiB target and the 50 MiB at which iOS ends the tunnel. With uBlock filters as
  well (built in since the section after stage 3): 9.4 MiB, 10.2 MiB and 10.8 MiB.
- **A second cookie list.** uBlock filters – Cookie Notices joins the built-in lists,
  trusted: 0.3 MiB more in `engine.dat`. It is what
  answers the notices that hiding cannot remove. Its rules choose the answer: a consent
  cookie that says no where the site takes one, a click on "reject" where there is such
  a button, and "accept" where a site offers nothing else (the Guardian's notice is one
  of those).
- **Settings.** "Hide page elements" switches scriptlets off together with hiding.
- **Checked in a browser.** `tooling/scripts/browser-check.sh` also loads a page whose
  own scripts do what each scriptlet is there to stop or change (31 checks, among them
  that an inline script emptied by `remove-node-text` does not run and that
  `trusted-click-element` clicks in the order of its rule) and reads the results.

## Cosmetic filtering, stage 3: procedural rules (2026-11-28)

The last kind of cosmetic rule: those that pick elements by more than a CSS selector, and
those that do something other than hide. Where this section disagrees with earlier
sections, this section wins.

- **What is applied.** For a page's site (the engine takes no such rule for every site):
  - picking: `:has-text()`, `:matches-attr()`, `:matches-css()`, `:matches-css-before()`,
    `:matches-css-after()`, `:matches-path()`, `:min-text-length()`, `:upward()` and
    `:xpath()`, chained, with plain selectors before, between and after them;
  - doing: nothing (hide), `:style()`, `:remove()`, `:remove-attr()`, `:remove-class()`.
- **Styles for a plain selector are a stylesheet's work.** `selector:style(declarations)`
  goes into `hide.css` as `selector{declarations}`, with the page's other rules and as
  early. The engine refuses declarations that could load something (`url()`); Tollgate
  also leaves out those with a brace, which would end the rule they are put in.
  `PageCosmetics::styles`.
- **The rest is the page script's.** `PageCosmetics::procedural` holds the page's other
  rules as the engine writes them, one JSON object each
  (`{"selector": [{"type", "arg"}, ...], "action": {"type", "arg"}}`), and the proxy
  puts them into `page.js` when it serves it for that page, so they are there when the
  script starts and need no request of their own (and work under a
  Content-Security-Policy in a `<meta>` element, which can refuse the script's
  requests). The script applies them at once, when the page has loaded and whenever the
  page changes, at most ten times a second and for at most a tenth of the time: a pass
  that took long makes the next one wait ten times as long.
- **Hiding and styling leave the page's own styles alone.** An element a rule picks gets
  an attribute whose name is made up for each page load, and the script's stylesheet has
  the rules for it (`display:none!important`, or the rule's declarations). An element
  that no longer matches gets the attribute taken off again.
- **Not applied.** A procedural operator inside `:has()` or `:not()`, and `:others()`,
  `:watch-attr()`, `:matches-media()` and `:matches-prop()`: the engine passes such a
  rule on as a plain selector, which a browser does not know and drops. A rule with a
  step the script does not know is left out as a whole, never applied in part.
- **Checked in a browser.** The fixture page of `tooling/scripts/browser-check.sh` has an
  element for each operator and each action, one of them added after the page loaded,
  and the check runs under every Content-Security-Policy of the fixture.

## Threads, and uBlock filters built in (2026-11-28)

From the second problem report sent from the app (build 58): the Threads app did not
work. Where this section disagrees with earlier sections, this section wins.

- **An app that pins several hosts at once is never learned.** The report's log has, eleven
  times in eight and a half hours, `silent refusals on 4 hosts within 10 s` naming
  Instagram's API hosts (`gateway.`, `graph.`, `i.` and `test-gateway.instagram.com`,
  once `i-fallback.`), which the Threads app uses too, and 4,580 silent refusals in all.
  The apps open these hosts together and hang up on Tollgate's certificate for each, so
  every refusal was part of a burst, which the policy takes for a common cause and
  learns nothing from: once two of the hosts were learned and taken back at once.
  The five hosts join the `SilentRefusers` group, as the X app's did, and
  `*.cdninstagram.com`, the apps' media hosts, joins `LearnedPins` (the log learned
  `scontent.cdninstagram.com` after `BadCertificate`). `www.instagram.com`, the site in
  a browser, stays filtered. With the five passed through, another host the apps pin is
  refused by itself and learned by the ordinary rules. The burst rule was left as it
  was, on a wrong reading of the same log: it shows the rule taking back a pin for a
  host of the ChatGPT app, which was taken for an app that does not pin. It does (see
  the next section, which changes the rule).
- **uBlock filters is a built-in list**, trusted, from `filters.min.txt`: `filters.txt`
  pulls its parts in with `!#include`, which the app does not follow, and would bring a
  quarter of the rules. It is the list with most of the scriptlet rules (9,657, of which
  the scriptlets cover 95%). `engine.dat` is 9.4 MiB with it.
- **What the engine costs on the phone.** The report gives the first figures from the
  device with cosmetic rules: right after the tunnel started, 41.1 MB were available
  with the 7.7 MiB `engine.dat` of build 58, against 44.3 to 44.4 MB with the 4.6 MiB
  one of the builds before, so the engine costs about the size of its file there, and
  uBlock filters about 1.8 MB more. After five and a half hours of use 34.2 MB were
  available. The tunnel stops intercepting new connections under 8 MiB.
- **Checked against the lists.** For every site that a scriptlet rule, a procedural rule
  or a rule with an action names in the six request lists (27,812 sites), the script and
  the rules a page would get parse as JavaScript; 495 of those pages, the best known sites
  among them, were run in Chromium with their scripts and threw nothing.

## ChatGPT, and bursts counted by site (2026-11-29)

From the third problem report sent from the app (build 59): the ChatGPT app did not work.
Where this section disagrees with earlier sections, this section wins.

- **What the log shows.** `learned certificate pin for ios.chat.openai.com after 3 silent
  refusals`, and eight seconds later `silent refusals on 4 hosts within 10 s
  (ab.chatgpt.com, auth.openai.com, ios.chat.openai.com, persistent.oaistatic.com) have a
  common cause`, which took the pin back. Two minutes later the app's API host was refused
  14 more times within 3 seconds and not learned, since one client had completed a
  handshake for it a second before, and the app gave up long before the 10 different
  seconds of a flood. The log of the day before shows the same: the pin learned and
  taken back eight seconds later, then refusals held back. So the app refuses Tollgate's
  certificate on all four hosts and opens them together, and the burst rule discarded
  what would have fixed it. The section before this one read those lines as a common
  cause, which was wrong.
- **Every burst in the device logs was a pinning app.** The three reports have 16 burst
  lines that name their hosts, each with 4 hosts: 13 of Facebook's or Instagram's API
  hosts (once with a Google host in the place of one), 3 of the ChatGPT app's (once with
  a Facebook host). None was a network change, a sleep or a lost race, and what they
  cost was every host in them: none could be learned. Counted by registrable domain, 12
  of them are on 1 site, 1 on 2 and 3 on 3.
- **A burst is counted in sites.** Refusals are a burst when the hosts refused within
  `SILENT_BURST_SECS` = 10 s belong to `SILENT_BURST_SITES` = 4 or more different sites
  (the constant was `SILENT_BURST_HOSTS`). A site is the host's registrable domain by the
  Public Suffix List (the `psl` crate, already linked through adblock, so the list is
  compiled in once): `instagram.com` for `gateway.instagram.com`, and each name under
  `co.uk` or `github.io` its own. An IP address is a site of its own. An app that pins
  opens several of its hosts at once, most of them under one or two domains of its
  maker, while a network change or the certificate losing its trust hits whatever was
  connecting. What a burst does is unchanged, and so are the other guards: no pin while
  a client has completed a handshake for the host in the last 10 minutes, and a wake or
  a path change takes back the silent pins of the last minute. The log line is now
  `silent refusals on <n> hosts of <m> sites within 10 s (...) have a common cause`.
  Limit: an app that pins hosts of 4 or more sites and hits them within 10 s is still
  not learned, nor is one in use while another pinning app is refused in the background
  when their hosts are on 4 sites together; a common cause that hits hosts of fewer than
  4 sites is no longer seen as one, and those hosts are learned if each is refused in 3
  different seconds while no client trusts us for it.
- **The ChatGPT app's hosts are passed through.** The four hosts of the log join the
  `SilentRefusers` group, so that the app works at once and does not fail again each
  time learned pins expire. `chatgpt.com` and `www.chatgpt.com`, the site in a browser,
  stay filtered, and another host the app pins is learned by the rules above.

## Pin learning without the vetoes (2026-11-29)

The owner asked why pin learning fails so often, at what rate, and whether it can be
better. This section answers from the device logs and changes the rules. Where it
disagrees with earlier sections, this one included, it wins: the rule about bursts, the
site counting of the section before, and the forgetting on a wake or a path change are
gone.

- **What the logs show.** The three problem reports hold one day of the tunnel's log
  (2026-11-28 12:14 to 2026-11-29 12:14, builds 52 to 59).
  - The rules decided 14 times to learn a host from silent refusals: 13 times after
    refusals in three different seconds, once after a flood. Every one was a host an app
    pins (Facebook's, Instagram's, ChatGPT's and a smart-home app's API hosts). 8 of the
    14 were taken back within 8 seconds: 7 by the rule about bursts, 1 by a path change.
  - The rule about bursts fired 19 times. The 16 lines that name their hosts name hosts
    of those apps only (one has a Google host among Instagram's); the 3 older lines fall
    in a session in which Messenger made 409 refusals in 7 minutes. None was a network
    change, a sleep or a lost race.
  - The success guard held refusals back 3 times: `web.facebook.com`, learned 21 seconds
    and 30 refusals later by the flood rule, and `ios.chat.openai.com` twice, with 9 and
    14 refusals against 1 handshake, never learned.
  - Of the 17 hosts the logs show apps refusing silently, the rules had learned 6 by the
    end: 3 of Facebook's, after one or two take-backs each, and the smart-home app's 3,
    refused at the same instant and one host short of a burst. 11 were never learned.
  - The alert rule learned 4 of 4 hosts at their second alert and kept them.
  - No host was learned that is not an app's: the vetoes never kept a wrong pin out.
  - In the three tunnel runs the reports give totals for, 5,044 of 9,532 intercepted
    connections (53%) ended in a silent refusal, apps retrying hosts that were never
    learned; in the run of build 58, 4,580 of 6,172, with no host learned and kept.
  - The tunnel woke or saw a path change 854 times, a median of 35 seconds apart, and
    each time forgot the refusals still pending.
- **Why.** The rule that learns was right every time it was allowed to decide. What
  failed were the rules around it, written against hang-ups that have other causes than
  a pin: they judged a host by what happened to other hosts or to the device at the same
  time, and they forgot or took back what its own clients had done. An app opens its
  hosts together, so refusals on several at once is what pinning looks like, and an app
  talks when the phone wakes, so a wake is when its refusals come. A missed pin breaks an
  app; a wrong one costs one host its filtering until it runs out, shows in Settings and
  can be forgotten there. The rules weighed these the other way round. And learning each
  host only after refusals in three different seconds costs an app that many failures
  for every host on its way in: the ChatGPT app meets four hosts one after another.
- **What judges a host now is what its own clients do.** Nothing is taken back, and
  nothing is forgotten, for what happened elsewhere. `Policy::on_network_change` still
  drops the pins learned from upstream failures, which a captive portal can cause, and
  nothing else. The alert rule is unchanged.
- **How soon a client hangs up.** The proxy notes when a client's `CONNECT` reached it,
  on a clock that keeps counting while the device sleeps. A silent refusal less than
  `SILENT_PROMPT_MS` = 300 ms after that is prompt: the client looked at the certificate
  and gave up at once, as a certificate check does (Messenger about 9 ms after our leaf
  reached it, the X app within 60 ms of starting its check). It cannot be a race lost
  to cellular under Connectivity Assist, which iOS starts only when the attempt through
  the proxy is not ready after about 350 ms, nor a client that was suspended in its
  handshake and hangs up when the device wakes. A later hang-up may be either, or a slow
  check.
- **The rules**, for a silent refusal of a host that is not passed through:
  - A client completed a handshake for the host in the last 10 minutes: only a flood
    counts, as before, within 60 seconds and with at least 5 times as many refusals as
    handshakes. Besides refusals in 10 different seconds, 10 prompt refusals in 3
    different seconds are a flood now (`SILENT_PROMPT_FLOOD_REFUSALS`,
    `SILENT_PROMPT_FLOOD_SECONDS`): more than the 7 hang-ups within 2 seconds that are
    the most a browser was seen to make, and what the ChatGPT app reached before it
    gave up.
  - Otherwise refusals in 3 different seconds within 10 minutes count, as before, a
    client's handshake forgetting the ones pending.
  - And a single prompt refusal counts when no client has completed a handshake for the
    host in the last 7 days (`TRUST_MEMORY_SECS`; kept in the tunnel's memory only,
    since the names are those of the sites visited). That is how an app's own hosts
    look, so the app is refused once and its retry gets through.
- **Steps.** What counts passes the host through for a time that grows: 60 seconds
  (`GRACE_SECS`), 24 hours (`SHORT_PIN_SECS`), 30 days (`PIN_LIFETIME_SECS`). A single
  prompt refusal, the weakest evidence, moves a host up one step; a flood or three
  different seconds move it two, so they start at a day. A host refused again after its
  passthrough ran out, and within 30 days of that (`REFUSAL_MEMORY_SECS`), moves up from
  where it was; left alone longer, it starts over. So an app is refused once on each of
  its hosts when it is first used, once more a minute later, once the day after, and
  then once every 30 days. Alerts and upstream failures make a 30-day pin at once, as
  before. A client that completes a handshake for a host whose passthrough ran out
  takes back what single refusals alone had taught about it; what a flood, three
  seconds, an alert or an upstream failure taught is kept, since another client's trust
  does not contradict it. A single refusal leaves what is pending for the host as it
  is, so its second still counts toward three, and a first alert still pairs with the
  next. An upstream pin that a burst or a network change takes back gives the host back
  what its clients had taught before. A step that lies ahead of the clock counts for no
  longer than it lasts, and for an hour at most, so a clock set back does not stretch a
  minute into an hour.
- **Saved.** `learned-pins.json` keeps its format for the 30-day pins in force, and gets a
  `records` list for the rest: hosts on a lower step, and hosts remembered after their
  passthrough ran out. A build from before does not read the list, so it never takes a
  minute's passthrough for a pin. Settings lists the hosts passed through for a day or
  for 30; one in its minute is not listed. At most 1,024 hosts are held that are not
  passed through for a day or more; when there are more, one whose passthrough ran out
  goes first, the lowest step and then the oldest, and one passed through for a day or
  more never does.
- **In the log.** Each step is one info line with the evidence: `<host> hung up on our
  certificate <n> ms after connecting, and no client has trusted it for that host:
  passing it through for 60 s`, `learned certificate pin for <host> ...: passing it
  through for 24 hours` (or `30 days`). The held-back line gives the prompt refusals
  beside all of them. The `silent refusals on <n> hosts` and `network changed: dropped
  <n> certificate pins learned from silent refusals` lines are gone.
- **Replayed on the logs.** Each of the 17 hosts is passed through at its first refusal
  if that came within 300 ms of the connection, which the logs do not tell; if it came
  later, in its third different second, where the rules learned it before, and is kept.
  Unit tests replay the timelines of the X app, Messenger, the ChatGPT app and the
  browser from the device logs, with prompt and with late refusals.
- **Limits.** How many of an app's refusals are prompt on the device is not known yet;
  the new lines give the age of each. A check that takes 300 ms or longer is learned in
  three different seconds, not at once. An app that tries a host a client trusted in the
  last 10 minutes once or twice and gives up is not learned, as before. A browser that
  hangs up within 300 ms on a host no client has trusted costs that host a minute of
  filtering, and two more such hang-ups, each after the last passthrough ran out and
  with no handshake completed in between, make it a pin. After the tunnel restarts it
  remembers no handshakes, so until a site is visited again a single hang-up on it
  counts. A page that hung up its own connections on purpose could get a host it has not
  loaded from passed through, as three such hang-ups could before. Nothing was measured
  on the phone: the rules are checked by tests only.
- **The public suffix list** is no longer used by the policy: it was added the same day
  for counting a burst in sites, and went with that rule.

## What the tunnel costs, measured (2026-11-29)

The owner sent the system's Battery screen: Tollgate at 29% of the day's use, flagged
"Background activity for 4h 5m longer", on a day with more use than average and more
video. The screen cannot tell how much of that is work the tunnel does and how much is
the other apps' traffic, which iOS puts down to the process that carries it. Nothing in
the app measured either. Where this section disagrees with earlier sections, it wins.

- **What is known.** Every connection of every app goes through the proxy, video too,
  and an intercepted one is decrypted and encrypted twice. The device woke the tunnel
  about 28 times an hour through the night in the report's log (285 times in ten hours,
  a median of 72 seconds apart), and at each wake the tunnel drops its DNS and idle
  upstream connections and makes them anew when next needed.
- **Three figures are counted from now on**, shown under Diagnostics and in a problem
  report's "Tunnel work" row:
  - the processor time of the tunnel process since it started (`getrusage`, user and
    system time of all threads; the FFI call `process_cpu_ms`, which the tunnel makes
    when it reports its statistics);
  - the bytes carried between clients and the proxy, both ways, on intercepted
    connections (`bytes_intercepted`) and on connections passed through
    (`bytes_passthrough`), counted on the client's side of each connection;
  - the times the connections were reset (`connection_resets`): each wake and each
    change of network.
- **What they are for.** Processor time against the time the tunnel has run says whether
  the tunnel itself is busy; against the bytes, what filtering a gigabyte costs; the
  two byte counts, how much of the traffic is filtered at all. With them a change can be
  judged before it is made: passing video hosts through (the lists have rules for
  `googlevideo.com` on YouTube's site in a browser, which would be lost, and none that
  apply inside the YouTube apps), or dropping connections at a wake only after a long
  sleep.

## The interface, rebuilt (2026-11-30)

The owner asked for an interface that is impressive to look at, that uses what iOS 27 and
SwiftUI offer, and that works on an iPad too. The interface until now was three lists.
What the screens do is unchanged; this section is about how they look, where things
live, and how a change to them is checked without a Mac. Where it disagrees with the
App section above, it wins.

- **One idea.** The app is its icon, alive. Home stands on an aurora in the icon's
  colours, drawn as a mesh gradient whose points wander. On it is the icon's shield:
  three shields, the outer one of Liquid Glass over the aurora, around a core that is lit
  while protection is on. The state of the app is told by light: with protection on the
  aurora is teal and the core glows; with it off the aurora is slate and the core is
  dark; while protection starts or stops a light runs round the core. Every block the
  app sees while it is open sends a ring out from the shield.
- **Home** has the shield, a sentence about the state, and one button that turns
  protection on and off. Under them, on glass tiles: everything blocked since the tunnel
  started, with a meter of the last two minutes; domains and requests blocked, each with
  its share of all lookups or requests; pages cleaned; connections filtered against
  passed through, as a ring; the same for the bytes carried; the three steps filtering
  stands on (filter lists, certificate, HTTPS filtering), each with a check mark when
  done and with what to do when not, which is everything the Setup section did; and the
  tunnel's memory and processor time, which leads to Diagnostics. The counters are
  hidden while the tunnel is off. Home always shows light text on the aurora, in the
  light appearance too, where the aurora is the icon's daytime field.
- **The numbers are the tunnel's.** A total counts from when counting began, and says
  so ("since Nov 27"; at first it counted from when the tunnel process started, see
  "Counters that outlast the tunnel" below). The only figure the app makes itself is the
  meter: the difference between one reading of the counters and the next, two seconds
  apart, kept for two minutes while the app is open (`BlockPulse`). It starts empty at
  every launch, and a reading after a gap, or from another tunnel process, is not
  counted. The app stores nothing of its own and no history is invented.
- **Activity** has a chart of when the listed blocks happened, domains under requests,
  and under it the four hosts blocked most often, each with a bar; a tap on one searches
  the list for it. A block opens as a sheet with all of it and the actions the dialog had
  (never block the host, allow everything on the page, copy); the same actions are on a
  long press, and allow and copy on a swipe.
- **Settings** has the rows of the Settings app and a Support section. Diagnostics is a
  screen of its own, reached from Home and from Settings, and "Report a problem" is at
  its bottom and in Settings.
- **iPad.** The app is for both device families. The tabs are a `TabView` in the
  sidebar-adaptable style: a bar at the bottom of an iPhone, a bar at the top of an iPad
  that turns into a sidebar. The sidebar also lists the places inside Settings (filter
  lists, my rules, allowed sites, never filtered, learned pins, diagnostics, report), in
  three sections. The sections are hidden from the bar at the top, which a tab view only
  honours when it is customizable; so it is, and the owner can drag a place from the
  sidebar into the bar and reorder the sections (kept in the app's defaults under
  `tabs.customization`). The three tabs themselves cannot be moved or removed. The
  sidebar fills the row of the place that is showing with the tint and writes on it in
  white, which the app's pale aqua does not carry in the dark appearance; where there
  is a sidebar the frame has a deeper teal of its own (`Palette.chrome`) and the
  screens keep theirs. All of this is asked of an iPad in a wide window, not of a wide
  window alone: a large iPhone on its side is as wide as a small iPad, has no sidebar,
  and keeps its tab bar at the bottom. A list
  or a form keeps its rows in a column of 720 points in the middle of a wide window,
  under a small title; the list itself stays as wide as the window. A place opened
  from the sidebar is the first screen of a tab, and the bar at the top shows no title
  for one: the tab says it. For these places the tab does not. With the sidebar away
  the bar names the section, which two or three places share. So each has its name at
  the head of its column, in a bar of its own (`safeAreaBar`) under which the rows
  fade out as they do under the system's bars (`sidebarPlace`). Activity in a
  window of 900 points or more has two panes: the chart and the most blocked hosts stay
  in sight on the left while the blocks scroll on the right. The blocks are one list in
  either arrangement, so the list keeps its place when a sidebar is shown or the iPad
  is turned. Home arranges itself by the
  width it gets: under 700
  points one column; from 700 the shield beside its words; from 1,000 the shield in a
  column of its own that stays put while the tiles scroll. The tiles stand four to a row
  where a row has 760 points, and two to a row otherwise. The width is measured on a
  clear view behind the arrangement, never on the arrangement: measured on itself, the
  two columns came out a fraction of a point wider than the screen, which made the
  shield's column wider, and an iPad laid Home out again and again without ever drawing
  it.
- **The iPhone that folds** needed nothing of its own. Open, it puts the clock, the
  toolbar's buttons and the tab bar in a strip at the side of its screen, and gives the
  app the rest, which is narrower than 700 points: Home is the iPhone's column there.
  `ArrangementView`, which iOS 27.1 has for laying two views out around the fold, was
  looked at and left alone: the fold cannot be bent in CI, so nothing built on it could
  have been seen.
- **Above the tab bar** an accessory shows the state of
  protection and the count, or what the app is busy with (an update of the lists, a
  restart after a change in Settings), and while protection is off the button that turns
  it on. It cannot turn protection off: a stray touch near the tab bar should not.
  At first Home went without it, since the shield says the same. But a tab bar at the
  bottom is as wide as the accessory above it and a short capsule without one, so the
  bar changed its width at every change of tab to or from Home, in the middle of its
  own animation, which the owner saw as a hiccup. With the bar at the bottom the
  accessory is now on every tab: a frame that keeps its shape is worth a word said
  twice. On Home it has the aurora behind its glass and light words in either
  appearance. An iPad, whose tab bar is at the top and depends on nothing, still shows
  it on every tab but Home.
- **Where the logic went.** Turning HTTPS filtering off when iOS does not trust the
  certificate was code of the Home screen; it is `FilteringModel`, owned by `AppModel`.
  Loading the tunnel's configuration, preparing the certificate and applying list
  changes left over from Settings are still Home's, and run whenever Home comes into
  sight, as they did. Reading the counters, and what has to happen when the app comes
  to the front or the tunnel's status changes, stopped when another tab was selected;
  they belong to the frame of the app now (`KeepsCurrent`) and run on every tab, since
  the accessory above the tab bar shows the same numbers. The counters are read every
  two seconds only while the app is in front, not while it finishes work in the
  background. The frame itself (`RootView`) watches none of this: its body makes every
  tab's screen anew, and with a sidebar that includes screens which read files when
  they appear, so those read when they come into sight and not when they are made.
- **System versions.** The app's deployment target is iOS 26, where Liquid Glass came
  from; the tunnel's stays iOS 17, and nothing about how the tunnel is built changes.
  Taking the accessory away on Home needs 26.1 and is behind an availability check.
  iPadOS 27 does not run on the iPads with an A12 chip, which iPadOS 26 does, so 26
  keeps those. One thing iOS 27 added was tried and taken out: a navigation bar that
  steps back while a list scrolls lets the rows run into the clock.
- **Drawn by hand.** The ring of the Connections tile was a Swift Charts sector chart
  at first, and brought the app down at launch on iOS 27.2 (Charts trapped on a number
  that was not finite); it is two trimmed circles. The shield's three outlines are not
  computed in the app either: `tooling/scripts/draw-icon.py`, which draws the icon,
  writes them into `ShieldOutlines.swift` from the same numbers, the inner ones as even
  insets of the outer one.
- **Motion.** Everything that moves on its own (the aurora, the breathing light, the
  glint, the running light) stands still with Reduce Motion, in Low Power Mode and in a
  demo run that asks for it. Changes of state animate either way. The aurora is drawn
  thirty times a second while Home is in sight and not otherwise; the glint is started
  every seven seconds and costs nothing in between.
- **Seeing it without a Mac.** Swift is compiled only in CI and the simulator has no
  packet tunnel. `Demo`, in debug builds for the simulator only, puts a `DemoTunnel` in
  the tunnel's place: launched with `-demo protected`, `off` or `setup`, the status
  changes the way the real one does and the app's commands are answered in the tunnel's
  own formats, so the code that reads the answers is the code that runs on a phone. The
  `screens` workflow builds the core for the simulator and runs a UI test
  (`ios/Screens`) that walks through every screen, light and dark, and keeps a picture
  of each: on an iPhone and a 13-inch iPad at every push, and when asked on an 11-inch
  iPad and the iPhone that folds, which get arrangements of Home the other two do not.
  Before the walk the app is started once on its own, and a main thread that does not
  come to rest is reported with a sample of what it is doing; that is how a launch
  that hangs is told from a walk that finds nothing. Every hook is inside `#if DEBUG`;
  a build for a device contains none of it.
- **Limits.** The pictures show still screens: what moves (the aurora, the transitions,
  the rings) was written from the documentation and has been seen by nobody before the
  owner's phone. The iOS 26 paths behind the availability checks are not run by CI,
  whose simulators are iOS 27. The demo's numbers are invented and say nothing about
  the tunnel.

## Counters that outlast the tunnel (2026-11-30)

The counters lived in the memory of the tunnel process, and that process ends often:
protection is turned off, the app is updated, iOS takes the extension's memory back. Each
time Home began again at zero, and the owner asked for totals that stay.

- **The core keeps them.** `counters.json` in the core's directory holds every counter
  and the time counting began (`core/crates/tollgate-ffi/src/counters.rs`). An engine
  reads it when it is created and sets its counters to what it holds, before anything
  counts; it writes it when it stops, and every 60 seconds while it runs if a counter
  changed, on the blocking pool as the learned pins are written. A tunnel that iOS ends
  without a stop loses what it counted since the last write, so a minute at most. The
  file holds numbers and one time, and nothing about what was blocked. A file that is
  not a counters file is logged and replaced. A file that is there and cannot be opened
  is left as it is, and that engine counts in memory only: before the first unlock after
  a restart of the phone the file's data is locked, and replacing it then would end the
  totals it holds. (The tunnel does not create an engine before that unlock, so this is
  a second guard.) A counter the file does not name is zero and a name the core does not
  know is skipped, so a core with other counters keeps what both know.
- **In the core and not in Swift**, because there it is tested (`cargo test`): the
  tunnel does not run in the simulator, and nothing in CI would have seen it work.
- **Two sets of figures.** The tunnel answers `stats` with the totals and with what its
  own process counted (`TunnelStatsReply`). Home, the accessory and the meter use the
  totals. Diagnostics and a problem report keep the figures of the running process, next
  to "Tunnel started": a count of DNS failures or connection resets says something only
  against how long that tunnel has run. The report also has a row with the totals. An app
  that finds the tunnel of an earlier build still running right after an update reads
  its old answer and takes it for both.
- **Reset.** Diagnostics shows when counting began and has "Reset counters", which asks
  first. With the tunnel running the engine sets its counters to zero and writes the
  file at once; with the tunnel off the app removes the file. While the tunnel is
  starting or stopping the button is off: an engine that may be alive would write its
  counts over a file removed in that moment.
- **Not kept: the blocks in Activity.** The list of what was blocked names the hosts and
  addresses the phone contacted. It stays in the tunnel's memory and begins empty with
  every tunnel; putting it on disk is a decision about the owner's own traces, and was
  not asked for.
- **What is still unseen.** The counters across a real restart of the tunnel on a
  phone: the tests cover the engine, and the simulator's stand-in tunnel acts the
  restart out.

## An estimate of what blocking saved (2026-12-01)

The owner asked for a figure of the data saved by blocking, next to the data carried.

- **It cannot be measured.** A blocked request is never made, so there is no response
  whose size could be counted, and asking the blocked host for the size would be the
  request that was blocked. Every blocker that shows such a figure estimates it.
- **The estimate.** The core has a counter, `bytes_saved`, and adds to it at every
  block what a response of that kind typically weighs
  (`tollgate_common::stats::saved`). A request that a rule blocks, and a request to a
  blocked host that arrives at the proxy, count by their type, which the proxy already
  works out for the filter engine: a script 25 KB, a font 37 KB, a stylesheet 9 KB, a
  document or frame 9 KB, an image 5 KB, a video or sound 100 KB, anything else (a
  fetch, a beacon, an app's call) 1 KB. A lookup of a blocked name by a client that
  looks names up itself counts 2 KB. The sizes for scripts, fonts, stylesheets and
  documents are those of the median mobile page in the HTTP Archive's Web Almanac of
  2024, its bytes of a kind divided by its requests of that kind.
- **Low rather than high.** What a blocked script would have gone on to load is not
  counted, though for an advertisement that is most of it: nothing ever asks for it. A
  blocked image counts far less than the median image (22 KB and more), since the images
  lists block are mostly tracking pixels. A blocked host's connection counts nothing by
  itself, only the requests that arrive on it, and a lookup counts about half a TLS
  handshake, as most names are looked up twice. An app that repeats a blocked request
  adds 1 KB each time, which is the one thing that can make the figure too high.
- **Kept with the other counters** in `counters.json`, and set to zero by the same
  reset. A file written before the estimate existed names blocks and no estimate: its
  estimate is made up from them when the file is read, each request as one of unknown
  kind (5 KB), so that the figure and the count next to it go back equally far.
- **Shown as an estimate.** Home's Data tile says "An estimated 46 MB saved by
  blocking" under the bytes carried, and Diagnostics says what the figure is. It is not
  shown from a tunnel that made no estimate.

## Videos that do not start by themselves (2026-12-02)

The owner asked whether video playback can be paused by default.

- **Where it can be done.** On pages loaded through HTTPS filtering, by a script the
  proxy adds to them. Not inside apps: an app's player is the app's own code, and all
  the proxy could do to it is withhold the video, which is not a pause. Apps have their
  own switch for it.
- **The setting.** `pause_videos` in `config.json`, "Keep videos paused" in Settings,
  off until it is turned on: it changes how pages behave. With it, `scriptlets.js`,
  which a page loads before its own scripts, begins with `videos.js`, and every page gets
  the element for it, with or without cosmetic filtering and whether or not the page has
  scriptlet rules. A page on the allowlist gets nothing.
- **The rule** is the one iOS had for every video until iOS 10 and still has in Low
  Power Mode, so pages are written for it. A video starts when the visitor asks: within
  five seconds of a tap, a click or a key (players fetch before they play). A finger
  that moves to scroll is not asking, and neither is a click the page makes up. A video
  the visitor has started may be started again by the page: after buffering, after an
  advertisement, with the next part of a list. A refused `play()` fails with
  `NotAllowedError`, as the browser's own refusal does, and a video that the browser
  starts for its `autoplay` attribute is paused as it starts.
- **What still plays.** A muted loop without a sound track is a picture that moves,
  what GIFs became, and paused it would be a still picture with nothing to start it. A
  camera or a call (a `MediaStream`) is not a video that plays by itself. Sound alone
  (`<audio>`) is left alone.
- **Frames.** A player is often in a frame of another site, and the tap that starts
  it is on the page around it. Each frame has the script; a frame asks the page around
  it whether its visitor has just asked, and is told of every later tap. These messages
  are kept from the pages' own listeners.
- **Checked in a browser.** `tooling/scripts/browser-check.sh` loads a page of videos
  in Chromium through two proxies, one with the setting: with it the videos that start
  by themselves are paused, in the page and in a frame of another site, a scroll and a
  made-up click start nothing, a tap does, and without it everything plays as the page
  says. Chromium is told to allow every start, so what stops a video is the script.
- **Not checked.** Safari itself: the check runs in Chromium, and the script uses
  nothing that Safari lacks, but no run has shown it there. Real sites' players, each
  of which has ways of its own.

## Learned pins that stay learned (2026-12-03)

The owner reported "Learned pins not working again" from build 83, 28 seconds after the
ChatGPT app had failed. Where this section disagrees with "Pin learning without the
vetoes", it wins: the day between the minute and the thirty days is gone for single
refusals, and a pin that is used no longer runs out.

- **What the log shows.** The report holds the tunnel's log from 2026-12-02 20:51 to
  2026-12-03 15:15.
  - The rules passed a host through 12 times: 5 times for a first prompt refusal, 7 times
    for a further one after the passthrough had run out. Every one is a host that an
    app talks to (ChatGPT's, Facebook's, a carrier's, a payment app's, a robot vacuum's,
    an SDK's and one more). No site in a browser was learned, and nothing was held back.
  - Each of the 12 lines is a connection that failed in an app. The ChatGPT app failed
    four times in one afternoon: 13:00:58 on `ws.chatgpt.com` (its second refusal, a
    day), 13:06:46 on `chatgpt.com` (its first, a minute), 13:40:55 on `chatgpt.com`
    again (a day), 15:14:59 on `codex-cloud-backend.chatgpt.com` (its third, thirty
    days). Each host had been learned before in the app's sense: refused, and then
    passed through.
- **Why.** The steps of 2026-11-29 were made to keep a wrong guess short, and counted
  what a wrong guess costs in filtering. What a right guess costs they did not count: a
  host goes up a step only by failing its app once more, so an app with n pinned hosts
  failed 3n times on its way in, spread over days by the day's step, and n times more
  every 30 days, when each pin ran out in order to find out whether the app still pins
  the host, which is found out by failing it. For the owner that is an app that keeps
  breaking although its hosts are in the list.
- **A host refused again is a learned pin.** A host whose passthrough ran out and that
  is refused again within 30 days of that, in any of the ways that count, is passed
  through for 30 days: it was refused, worked while it was passed through, and was
  refused as soon as it was filtered again. So a single prompt refusal gives a minute
  and the next one 30 days; the day is left for the first time refusals are dense
  enough to learn from (three different seconds, or a flood), since those can be a
  client that trusts us and keeps losing a race to cellular, and the next refusal after
  that day makes the pin. An app fails twice for each of its hosts, a minute or more
  apart, and not again.
- **A pin that is used is kept.** `Policy::classify_connection`, which the proxy asks
  for each `CONNECT` and for the name in each client hello, notes a connection that a
  learned pin passes through as the pin's last use, and its 30 days count from there.
  A use is noted when the last one noted, or the learning, is a day ago
  (`PIN_RENEW_SECS`), so a host in constant use changes `learned-pins.json` once a day.
  A pin nobody uses for 30 days runs out as before, is remembered for 30 more, and is a
  pin again at its next refusal. `Policy::classify`, for everything that only asks,
  notes nothing. The minute and the day are not kept by use: those are the times in
  which a wrong guess is found out.
- **Only what a host's own clients taught.** A pin learned from an upstream failure
  runs out 30 days after it was learned, used or not. A network that intercepts HTTPS
  can teach a wrong one for a site in a browser, the rules against that (a burst, a
  network change) do not catch a single host, and such a pin must not last for as long
  as the site is visited.
- **Saved.** A pin or a record gets `"used_at"` once a use was noted, and
  `"upstream":true` when an upstream failure taught it. A build from before reads
  neither, and lets a pin run out 30 days after it was learned.
- **What the phone holds already.** A record on the day's step without strong evidence
  can only be a host that two single refusals put there, which is a learned pin by the
  new rule. It is read as one, also when its day had run out and been noted: by the log
  that is `chatgpt.com` and three hosts of other apps on the phone, each of which would
  have failed once more. A host whose minute had run out becomes a pin at its next
  refusal.
- **Bundled.** `ws.chatgpt.com` and `codex-cloud-backend.chatgpt.com` join the ChatGPT
  app's hosts under the apps that refuse silently: by their names a WebSocket and the
  calls of the app's coding agent, neither the address of a page. `chatgpt.com`, the
  site in a browser, is still left to pin learning, which now keeps it while the app is
  used.
- **Settings.** Learned pins lists what the core lists, which is what is in force. The
  app no longer leaves out a pin learned more than 30 days ago, since its date says when
  it was learned and not how long it lasts. The text under the list says that a host
  stays while it is in use and for 30 days after.
- **In the log.** `the learned certificate pin for <host> is still in use: keeping it
  for 30 days from now`, at most once a day for each pin. The line for a second single
  refusal ends in `30 days`.
- **Replayed on the log.** Of the ChatGPT app's four failures of that afternoon, the two
  on the hosts that are bundled now would not have happened. The two on `chatgpt.com`
  would: the first is how a host is found, the second is the proof. The third, due the
  day after, and the one every 30 days are gone, for every app.
- **Limits.** A wrong pin on a host in constant use no longer runs out by itself. It
  takes two prompt hang-ups on a host, each with no handshake completed for it as far as
  the tunnel remembers and none between them, which the log has not shown for any site;
  it shows in Settings and can be forgotten there. A host that shares its name with
  pages a browser loads, as `chatgpt.com` does, is harder to learn after a browser has
  been there, as before: a handshake takes back a minute that ran out, and for 7 days
  (or until the tunnel restarts) only dense refusals count. Once it is a pin, use keeps
  it. Each new host still fails twice. Nothing was measured on the phone: the rules are
  checked by tests only.

## An app that fails and leaves no line (2026-12-04)

The owner reported "Instapay not working" from build 84: Egypt's instant payment app,
which has worked with no build so far.

- **What the log shows.** Nothing about the app. In the two hours of that tunnel the
  policy wrote no line, and the only upstream failure is a keyboard's. The counters say
  more than the log: 1 silent refusal, 6 connections closed after the handshake without a
  request, no alert, no failed DNS query. The names blocked in the two minutes before the
  report are Google's app measurement hosts, which apps do without.
- **What that leaves open.** Which hosts the app talks to, whether its connections reach
  the proxy at all, and how it fails. Every way of failing that the log could not show
  fits:
  - a certificate check that hangs up later than 300 ms after connecting, once each time
    the app is opened: never three different seconds in ten minutes, so never learned,
    and logged at debug level only;
  - a connection closed right after the handshake, which counts as trust;
  - a server that drops the proxy's request or answers it differently from the app's own
    (the one silent failure upstream: a closed connection was logged at debug level, a
    `403` is a response like any other);
  - an app that will not run while a VPN or a proxy is configured, or that does not use
    the proxy and fails on something else.
- **What can be found out from outside.** The app (`com.egyptianbanks.instapay`) is the
  Egyptian Banks Company's, which runs the network for the banks. The public certificate
  logs hold three domains of its: `ipn.eg` (the payment links, with a certificate for
  every name under it, issued to the company), `instapay.eg` (the site the App Store
  names) and `egyptianbanks.com` (payment gateways, a 3-D Secure server and the like).
  `ipn.eg` speaks TLS 1.2 and HTTP/1.1 only and sits behind a web application firewall,
  which answered a plain request with "Request Rejected". No public source names the host
  the app calls, and AdGuard's lists have none of the three.
- **Never filtered.** The three domains, with every name under them, join Banks. A
  payment network's own hosts belong there whichever of them the app uses: nothing on
  them is worth filtering, and being in Banks also keeps the DNS lists from blocking
  them. If the app fails because its connections are intercepted (a check that was never
  learned, a firewall that tells the proxy from the app), this is the fix, provided its
  host is under one of the three.
- **The log names the host.** What ends a connection in a way its app notices now has a
  line at info level with the host, also when nothing is learned from it:
  - `<host> hung up on our certificate <n> ms after connecting; not passed through for
    that alone, since ...` with the reason (not prompt, or a client has trusted us for it
    before) and how many of the three different seconds there are; and `... not learned
    from, since a client completed a handshake ... <n> s ago`. From the policy, at most
    once in ten minutes for each host (`SILENT_NOT_LEARNED_LOG_SECS`).
  - `<host> completed the handshake with our certificate and closed <n> ms later without
    a request`.
  - `<host> rejected our certificate with an alert (...), which alone does not pass it
    through`, `TLS handshake for <host> failed: ...`, `... timed out after ...`, and
    `<host> hung up during the handshake before our certificate reached it`.
  - `upstream <host>: closed without a response (...)`, `not sent (...)` and `failed
    (...)`, next to `unreachable` and `certificate rejected`, which were there.
  - `passthrough <host>: unreachable (...)`, for a host that is never filtered and could
    not be dialed.
  The proxy's lines are limited to one in ten minutes for each host and kind where a
  client did it, and one a minute where the upstream did. A browser that trusts us does
  some of these now and then (a connection opened ahead and not used, a race lost), so
  such a line alone does not say an app failed; it says where to look.
- **More sites in the log.** A site whose connection a browser opened ahead and dropped
  now has a line, where the log named only hosts that failed upstream, were learned or
  were held back. The log stays on the phone until a report is sent with "Logs of the app
  and the tunnel" on, and the report screen says that the logs name sites the device
  contacted. Hosts that are never filtered still have no line unless they cannot be
  reached.
- **No rule changed.** A late hang-up still needs three different seconds, and a
  connection closed after the handshake still counts as trust. The first is what keeps a
  race lost to cellular from passing a site through, and nothing in a device log yet
  says that either is what fails this app. The lines are there to say so.
- **Limits.** Whether the app works with this build is not known: its host may be under
  none of the three domains, and it may not be the interception that stops it. If the app
  refuses to run while a VPN or a proxy is configured, Tollgate cannot hide either: the
  proxy is in the system's proxy settings and the tunnel is a network interface, both of
  which an app may read. Two checks on the phone tell: with HTTPS filtering off the proxy
  is gone and DNS filtering stays; with protection off everything is. A host that is
  never filtered leaves no line unless it cannot be reached, so the next report says
  nothing about the three domains.
