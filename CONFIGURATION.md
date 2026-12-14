# Configuration reference

Details of what the core supports and the Clyntis additions to the Clash/mihomo
format. For building and running, see the [README](README.md).

## Features and limits

- **Inbound:** HTTP/CONNECT, SOCKS5 and mixed proxy listeners; optional DNS
  listener and desktop TUN. HTTP/SOCKS authentication is supported.
- **Outbound:** DIRECT, REJECT, VLESS, Hysteria2 and Tailscale. VLESS runs over TCP,
  WebSocket or gRPC, including TLS, REALITY, XTLS Vision and UDP/XUDP.
  BoringSSL is the TLS backend. Hysteria2 and Tailscale are described
  [below](#hysteria2-outbound).
- **Routing:** rule/global/direct modes, select and url-test groups (a url-test
  group leaves a member as soon as it fails a round and re-tests right after a
  network change), domain/IP rules, GeoIP/GeoSite and rule providers. Custom rules can be prepended to any
  profile (see `clyntis_config::custom`); a rule whose target or rule provider the
  profile lacks is skipped with a reason instead of failing the profile.
  A route test shows which rule a domain, IP address or URL matches and the
  node it would leave through (each group's selection along the way), without
  connecting: `POST /rules/test` with `{"target": "example.com", "port": 443,
  "network": "tcp"}` (only `target` is required), `meta_test_route_v1` over the
  C ABI, and the apps' rules page. It also says when a rule resolved a proxied
  name locally (a DNS leak).
- **DNS leak detection:** a configuration review lists what leaks or exposes
  names: redir-host mode, IP rules without `no-resolve` ahead of a proxy (each
  rule listed), plaintext upstreams and system DNS that bypasses the TUN
  (`GET /dns/leak`). An online test (`POST /dns/leak/test`, about 30 s) asks
  bash.ws which resolvers looked up random names, along two paths: connecting
  like an app (through the rules) and through the core's own upstreams, beside
  the exit address. Proxied names leak when the first path's resolvers
  include the second's (same address, or same network and country); bash.ws's
  own verdict, which compares resolvers with the exit, is not used. C ABI: `meta_dns_leak_v1`; the apps show both on the rules
  page. The online test sends random names to bash.ws and reveals the exit
  and resolver addresses to it.
- **Ad blocking** (`adblock` section, written by the apps' settings): domain
  lists in Clash rule-provider, hosts or AdGuard (`||domain^`, with `@@`
  exceptions) format are downloaded and refreshed like rule providers. Listed
  domains get NXDOMAIN from DNS and their connections are refused, ahead of
  every rule; an allowlist (plain domains cover subdomains) wins and can change
  while running (`PATCH /configs` with `adblock-allow`). Counters cover DNS and
  connection blocks, the most blocked domains and the latest blocks
  (`GET /adblock`; the FFI snapshot's `adblock`). Clash lists may also carry `IP-CIDR` /
  `IP-CIDR6` lines or bare networks, refused on connection. `quic-fallback`
  (default on)
  rejects UDP 443 whose destination has no name, so the app retries over
  TCP where TLS sniffing names it. In TUN mode every rejected UDP flow gets
  an ICMP port-unreachable at once (and for 10 s of retries), so clients fail
  over immediately instead of waiting out their handshake timeout. `dns-answer: null` answers listed names
  with 0.0.0.0 / :: instead of NXDOMAIN. See
  [docs/domain-filtering.md](docs/domain-filtering.md) for supported list
  formats, community subscription examples and optional DoH/HTTPDNS rules.
- **Request log and HTTPS decryption** (for finding ads and trackers): the
  core keeps recent connections, refused ones included, with their rule,
  proxy, source, bytes, duration and why they ended (`GET /requests?after=<id>`,
  oldest first; `DELETE /requests` clears it; 5000 entries on desktops, 500 in
  the iOS tunnel; memory only; C ABI: `meta_requests_v1`,
  `meta_request_detail_v1`). With the `mitm` section (written by the apps'
  capture pages; the iOS app installs its CA as a configuration profile,
  which the user then fully trusts in Settings) it also decrypts HTTPS to the listed hosts and
  records each HTTP/1.x request: method, URL, status, headers and the start
  of both bodies (`GET /requests/<id>`, decompressed when gzip, deflate, br
  or zstd). Plain HTTP to those hosts is recorded without decryption.

  ```yaml
  mitm:
    enable: true
    hostname: ["*.biliapi.net", "api.example.com", "-*.apple.com"]
    ca-cert: |   # PEM; the desktop app makes it and keeps it outside the profile
      -----BEGIN CERTIFICATE-----
    ca-key: |    # PEM; never returned by the controller
      -----BEGIN PRIVATE KEY-----
  ```

  `*` matches any characters (dots too) and `?` one; a leading `-` excludes.
  The server is verified against the bundled web PKI roots (not the system
  store, so servers with private CAs fail) before the client is shown a
  certificate for it; only HTTP/1.1 is offered to the client. When a client
  explicitly refuses the certificate with a TLS alert (certificate pinning, or
  the CA not trusted), that connection fails once and its host is recorded in
  a timed bypass cache scoped to `directory/.mitm-bypass.json` and the active
  CA (for 7 days, or until `DELETE /mitm/bypass` / changing CA), so restarts do
  not repeat first-handshake failures. Plain client disconnects and transient
  upstream timeouts/I/O failures do not write long-term bypass entries; while
  nothing has been sent to the client yet, eligible upstream handshake failures
  (including timeouts and early EOFs) perform a time-bounded raw TLS passthrough
  fallback. Only certificate/protocol incompatibilities join the bypass list
  (`GET /mitm` shows it). Incomplete or non-HTTP/1.1 ClientHellos are passed
  through without decryption.
  `mitm.lenient-upstream: true` decrypts those servers too when their
  certificate chain verifies and a name loosely covers the host: equal to
  it, or a wildcard `*.domain` with the host anywhere below `domain`. A chain
  that does not verify is still passed through.
  `mitm.quic-fallback: false` (the default) lets UDP 443 pass through so apps
  without TCP fallback keep working; set `mitm.quic-fallback: true` to refuse
  UDP 443 to decrypted hosts (unless already rejected by routing, bypassed, or
  identified as HTTP/2-only) so browsers fall back to TCP. Existing `REJECT`
  decisions from rules, adblock, or rewrite modules keep their original rule.
  The iOS tunnel inspects up to 32 connections at a time, holding each slot
  until the connection closes (including upgraded WebSocket, `CONNECT`, and
  non-HTTP connections), while idle HTTP/1.1 keep-alive connections close
  after 60 seconds with no response in flight to free their slot. Extra
  connections and connections opened while inspection is paused for memory
  pressure use the usual route without inspection, while already-open
  connections reuse already-compiled rewrite rules and skip uncached rules
  without recompiling them. Image, audio, and video bodies are forwarded as
  usual but omitted from the iOS request log, and kept headers/URLs in the iOS
  request log are bounded to 2 MiB total (with decompressed detail bodies
  capped at 512 KiB). Only body-buffering rewrites and scripts
  (`requires-body=1`) share the single hosted body-rewrite slot (up to 512 KiB
  per body, released as soon as a buffered body is sent or an oversized body
  starts streaming); when it is busy, those actions are skipped without
  delaying other requests, while `requires-body=0` scripts still run through
  the script queue (4 MiB JS heap, 1 MiB source and `$httpClient` response
  limits on iOS) unless paused under memory pressure. Local rewrite and script
  response bodies share the 2 MiB hosted body budget and release it once sent;
  if the budget cannot hold a local response, the original request is forwarded
  instead. iOS HAR and CSV exports cap serialized output at 2 MiB. HAR export
  omits bodies that do not fit and, if metadata alone exceeds the limit,
  prioritizes recent entries and notes that records were omitted.
  `PATCH /configs` with `mitm` applies new settings without a restart. The
  CA can intercept any site the device visits while it is trusted: keep the
  key private and turn decryption off when not analyzing.
- **Resource loading:** Connecting uses local caches only. Missing GeoIP/GeoSite,
  rule-provider files, ad blocking lists, rewrite modules and their scripts do
  not block startup. Conditions whose resources are unavailable are disabled
  as a whole (including `NOT`/compound rules); remaining rules and the fallback
  route continue to apply. After startup, missing resources are fetched through
  the selected proxy, with direct fallback and retries (5 seconds initially,
  doubling to 10 minutes). Successful resources update routing, DNS, ad blocking
  and HTTPS rewrites without reconnecting. Each failed resource retains its
  usable cached data and does not prevent other resources from being applied.
- **Rewrite modules** (`rewrite` section, written by the apps' settings):
  Surge modules (`.sgmodule`), Loon plugins (`.plugin`) and Quantumult X
  rewrite snippets, subscribed by URL or written by hand (`custom`, applied
  first), act on decrypted HTTP to remove ads:

  ```yaml
  rewrite:
    enable: true
    modules:
      - {name: app-ads, url: https://example.com/app-ads.sgmodule}
    custom: |
      [URL Rewrite]
      ^https?:\/\/api\.example\.com\/ad - reject-dict
    interval: 86400        # seconds between module and script updates
  ```

  Supported: URL rewrites (`reject`, `reject-200`, `reject-img`,
  `reject-dict`, `reject-array`, `reject-drop`, 301/302/307/308 redirects),
  Map Local / `mock-response-body`, request and response header rewrites,
  body regex replacement, JSON deletion and replacement (Loon
  `response-body-json-*`), jq filters (Surge `http-response-jq` /
  `http-request-jq`, Loon `response-body-json-jq`; full jq via jaq, without
  `env` and `input`, 5 s and one million expression steps per body; a filter in a separate `jq-path` file is
  not supported), scripts
  (`http-request` / `http-response`, `requires-body`, `binary-body-mode`,
  `max-size`, `timeout`, `argument`), `[MITM] hostname` (added to the hosts
  decrypted while decryption is on) and `[Rule]` domain rules whose policy
  rejects. Other lines are skipped and listed in the status. Scripts run in
  QuickJS with `$request`, `$response`, `$argument`, `$done`,
  `$persistentStore` / `$prefs`, `$notification` / `$notify`, `$httpClient`
  (routed by the rules), timers, `console`, `TextEncoder` / `TextDecoder`
  and `atob` / `btoa`; each run has a time and memory limit (one run at a
  time in the iOS tunnel), and Android builds have no script engine. Bodies
  over 8 MiB (2 MiB on iOS) pass through unchanged. Modules and scripts are
  cached under the configuration directory (`rewrite/`). Subscribed modules are limited to
  2 MiB and scripts to 4 MiB. Remote mock responses stream from disk. After an
  upgrade from name-only module caches, each subscription is fetched once to
  associate its cache with its URL. Script storage is
  `rewrite/store.json`. `GET /rewrite` (the FFI snapshot's `rewrite`) shows
  each module's rules, scripts, skipped lines and download failures, and
  counts hits; a rewritten request's log entry names the rules in
  `http.rewrite`.
- **DNS:** UDP, TCP, DNS-over-TLS and DNS-over-HTTPS upstreams; fake-IP and
  redir-host modes. Real lookups also resolve Tailscale MagicDNS names; fake-IP
  answers keep the domain so domain rules still apply. Upstreams are asked at
  once and the first answer wins, and a UDP query is resent after 1 s and 2 s,
  so a silent or lossy server no longer stalls a lookup for its timeout.
  When the servers of a `nameserver-policy` entry do not answer (a home LAN
  resolver away from home), `nameserver` answers instead; once they are known
  to be silent on the current network both are asked at once.
- **Status:** per-proxy status for the apps and the controller (`/proxies`
  carries a `status` object): VLESS server, transport and security; the last
  delay test with its error and time; open connections; and, for Tailscale, the
  login state, this node's name and addresses, the home DERP region, UDP
  candidates and each peer's online state and path (direct with RTT, or DERP).
- **Desktop and host integration:** Windows Wintun, macOS utun and Linux TUN;
  route recovery after an interrupted session; a reduced local controller with
  configuration, proxy selection, connections, traffic and logs; and a C ABI for
  embedding in mobile or other hosts.

Trojan entries can be parsed for configuration compatibility, but the outbound
protocol is **not implemented**: selecting one fails instead of silently using
another proxy. Unknown or unsupported configuration fields fail validation.
`--vless-only` keeps the implemented outbounds (VLESS, Hysteria2 and Tailscale),
removes the others and replaces dangling references with REJECT, not DIRECT.

## Hysteria2 outbound

A `type: hysteria2` (or `hy2`) proxy speaks Hysteria 2 over QUIC: TCP on QUIC
streams, UDP in QUIC datagrams (fragmented and reassembled when a packet does
not fit), after authenticating with `password` (or `auth-str`) in an HTTP/3
request. QUIC runs on quinn with its crypto on BoringSSL (`clyntis_protocol::quic`):
the handshake goes through BoringSSL's QUIC API with the same browser profiles
as TCP TLS, limited to TLS 1.3 (`client-fingerprint`, else
`global-client-fingerprint`), the same roots and the NTP-corrected clock; `sni`,
`alpn` and `skip-cert-verify` apply. Each proxy keeps one connection for all its
traffic and reconnects when it closes.

- `obfs: salamander` with `obfs-password` scrambles every packet.
- `ports: "443,20000-30000"` hops to a random port, with a new local socket,
  every `hop-interval` (default 30s, at least 5s), as the official client does.
- `up`/`down` (e.g. `50 mbps`) state our bandwidth: with `up` set and a server
  that does not ask for BBR, the connection uses Hysteria's Brutal congestion
  control at the lower of `up` and the server's limit; otherwise BBR.

`crates/protocol/tests/hysteria2_interop.rs` checks all of this against the
official server; it is ignored by default and runs with `HYSTERIA_BIN` set to
Hysteria v2.13.0.

## Tailscale outbound

A `type: tailscale` proxy runs a userspace Tailscale node written in Rust (no Go
`tsnet`): it joins a tailnet through the control server and carries TCP
connections to peers over WireGuard. Rules route to it like any proxy:

```yaml
proxies:
  - name: Tailscale
    type: tailscale
    auth-key: tskey-auth-...      # required for the first login
    hostname: '{device}-clyntis'  # optional; default clyntis-{os}
    ephemeral: false              # optional
    accept-routes: true           # optional (default true): use peers' advertised subnet routes
    exit-node: us-exit            # optional: node name or 100.x address
    control-url: https://...      # optional: Headscale or another control server
    state-dir: tailscale/home     # optional: relative to the configuration directory
    dialer-proxy: Proxy           # optional: carry control and DERP through this proxy/group
    serve:                        # optional: accept tailnet connections, see below
      - port: 47821
        to: 127.0.0.1:47821
        allow: [iphone, 100.101.102.103]
rules:
  - IP-CIDR,100.64.0.0/10,Tailscale,no-resolve
  - DOMAIN-SUFFIX,ts.net,Tailscale
```

- On/off: the top-level `tailscale-enable: false` (a Clyntis addition; the
  app's Tailscale setting writes it) keeps every Tailscale proxy stopped: no
  control or DERP connections, no MagicDNS names, no `serve`. Connections
  routed to it fail with "Tailscale is turned off", and its status shows Off.
- Fields follow mihomo's; `exit-node-allow-lan-access` is accepted for
  compatibility and has no effect in a proxy. `dialer-proxy` is an addition.
- `hostname` may contain `{os}` (`macos`, `ios`, `windows`, `linux`) and
  `{device}` (the device's host name, lowercased; the OS when the system
  reports none or `localhost`). A profile shared by several devices needs one of them: with a
  fixed name the control server numbers the copies (`name-1`, `name-2`). A
  node already numbered may need renaming once in the admin console.
- Control: the ts2021 Noise transport (HTTP upgrade, then HTTP/2) registers the
  node with the auth key and streams the network map. Machine and node keys
  persist in `state-dir` (default `tailscale/<proxy name>/state.json`, mode
  0600), so later starts do not log in again. `state-dir` must stay inside the
  configuration directory.
- Paths: disco pings and STUN (with Tailscale's required attributes) find direct
  UDP paths using LAN and public candidates and call-me-maybe hole punching; a
  path is trusted for 6.5 s after a pong and kept alive by 3 s heartbeats while
  in use. Without one, WireGuard is relayed through each peer's home DERP region.
  The home region is the fastest by TLS handshake. On the desktop the UDP socket
  is bound to the physical egress, outside the TUN.
- Destinations: peers' tailnet addresses, MagicDNS names (full or short), subnet
  routes with `accept-routes`, and anything else through `exit-node`.
- At home, reach a subnet directly; away, through the tailnet: put `DIRECT` and
  the Tailscale proxy in a `url-test` group whose `url` answers only on that LAN
  (pick a service unique to it; common subnets such as `192.168.2.0/24` exist on
  other networks too). DIRECT wins while the check answers; once it fails the
  group switches to Tailscale, and a network change re-tests within seconds.

  ```yaml
  proxy-groups:
    - {name: Home LAN, type: url-test, proxies: [DIRECT, Tailscale], url: 'http://192.168.2.50:9090/', interval: 30, tolerance: 20}
  rules:
    - IP-CIDR,192.168.2.0/24,Home LAN,no-resolve
  ```
- A network change rebinds the node's UDP socket, reconnects its DERP relays and
  rediscovers direct paths at once; WireGuard sessions continue.
- `serve` (a Clyntis addition) accepts TCP connections from peers on `port` of
  this node's tailnet address and relays them, unchanged (TLS included), to
  `to` on this device. `to` must be a loopback or local address, so the node
  never relays into the LAN; `port` cannot be 49152–65000, the node's own
  outbound ports, or repeat. `allow` lists the peers that may connect, by
  MagicDNS name or tailnet address, resolved again on each network map update;
  without it every peer in the map may. Other peers' SYNs are dropped without
  a reset, so the port does not look open. The local service sees connections
  from 127.0.0.1; the log names the peer.
- While a node serves ports, the desktop TUN interface also carries its IPv4
  tailnet address (`ifconfig utun7` shows `inet 100.a.b.c --> 100.a.b.c`), so
  programs that list addresses with `getifaddrs` can announce it. It goes away
  with the TUN. The kernel sends this device's own connections to that address
  into the TUN rather than delivering them; Clyntis hands them to the same port
  on 127.0.0.1, so they work but do not test `serve`. Test from another
  tailnet device. The proxy
  status shows the rules, open/accepted/denied connections and the interface.
- Limits: TCP only (UDP through Tailscale is not supported yet); login with an
  auth key only (an interactive login URL is logged but not awaited); node-key
  expiry is not renewed automatically; tailnet ACLs are not applied to `serve`
  (use `allow`); no peer relays, port mapping or Tailscale SSH/Funnel.

## Per-network hosts, DNS and rules

The same name can need different answers on different networks: a NAS's LAN
address at home and its public one elsewhere, or a home DNS server that only
answers on the home LAN. Three additions handle this; they are not part of the
mihomo format, and profiles without them behave as before.

| Key | Where | Purpose |
| --- | --- | --- |
| `networks` | top level | Names networks by what the device sees |
| `network-overrides` | top level | Hosts and `nameserver-policy` for a network, over the global ones |
| `NETWORK-NAME,<name>` | rule condition | Holds while the device is on that network |

### `networks`

Each entry names a network and lists conditions. Every condition given must
hold; a condition with several values (a list) holds when any of them matches.
A condition on a fact the platform does not report is skipped, as long as at
least one other condition is checked (see the table below).

| Condition | Value | Matches when |
| --- | --- | --- |
| `type` | `wifi`, `cellular` or `wired` | the device's preferred interface is of that type |
| `ssid` | Wi-Fi name, exact and case-sensitive | the device is on that Wi-Fi |
| `subnet` | CIDR (`192.168.2.0/24`) or one address | one of the device's addresses on that network is inside it |
| `gateway` | address | the network's gateway is that address |

```yaml
networks:
  home:
    ssid: [Home, Home-5G]       # either Wi-Fi name (where it is known)...
    subnet: 192.168.2.0/24      # ...and an address in the home subnet
  office:
    gateway: 10.0.12.1
  phone:
    type: cellular
```

Which facts each platform reports. A condition on a fact that is not reported
(the Wi-Fi name on desktops, on a wired link or on cellular) is skipped, so
`ssid` plus `subnet` matches by subnet alone there; a network whose every
condition is skipped does not match:

| Platform | `type` | `ssid` | `subnet` | `gateway` |
| --- | --- | --- | --- | --- |
| iOS | yes | yes (needs the Access WiFi Information capability on the tunnel's App ID) | yes | yes |
| macOS, Windows | yes | no (the system gives it only to apps with location access) | yes | yes |

On desktops, a network is told apart by `subnet` and `gateway`. Common subnets
such as `192.168.1.0/24` exist on many networks; add the gateway or prefer an
uncommon subnet at home. The `[NETWORK] current network` log line shows the
facts reported and the networks they matched. Names may not start with `!`; at least one condition
is required, and unknown types, malformed subnets or gateways and unknown keys
are rejected when the profile loads.

### `network-overrides`

Desktop and iOS also accept a reusable YAML fragment under **Custom rules →
Global network conditions**. Paste the top-level `networks` and
`network-overrides` there once. The app stores it separately from subscriptions
and applies it to every profile, including auto-routed profiles. Network names
already defined in the profile keep their entire definition. Profile overrides
stay first; global entries are appended only for selectors the profile omits
(`home` and `!home` are separate selectors). Clearing the fragment removes
these defaults. A profile may reference a globally defined name in its own
overrides or `NETWORK-NAME` rules without declaring it again. These references
are checked on import and update; the global definitions are not written into
the subscription. Reconnect an active iOS tunnel after saving.

A list of entries, each with a `network` and any of `hosts` and
`nameserver-policy` (same syntax as the global `hosts` and
`dns.nameserver-policy`). `network: '!home'` applies on any network except
`home`, including one whose facts are unknown. Before the host has reported
any network (the first moments after start), no entry applies.

- The **first** entry whose `network` applies is used; later ones are ignored.
  With none applying, only the global settings are used.
- The entry's `hosts` are added to the global `hosts`; for the same name the
  entry wins.
- The entry's `nameserver-policy` is consulted before the global
  `dns.nameserver-policy`, whatever the patterns' specificity.
- An entry must name a network defined in `networks`.

```yaml
network-overrides:
  - network: home
    nameserver-policy:
      '*.example.home': 192.168.2.50      # the LAN resolver, at home only
    hosts:
      nas.example.home: 192.168.2.10
  - network: '!home'
    hosts:
      nas.example.home: 203.0.113.7       # the public address elsewhere
```

When the servers of a `nameserver-policy` entry do not answer (a LAN resolver
away from home, or a network that is not matched as expected), `nameserver`
answers instead. While the core does not yet know whether they answer on the
current network they get 500 ms before `nameserver` is asked too; once they
are known to be silent both are asked at once and the first answer wins. A
reply from them, even NXDOMAIN, is final.

### `NETWORK-NAME` rules

`NETWORK-NAME,<name>` is a rule condition that holds while the device is on
that network. Combine it with `AND`, `OR` and `NOT`. A home subnet can then go
direct at home and through Tailscale elsewhere, without a `url-test` group
probing the LAN all day:

```yaml
rules:
  - AND,((NETWORK-NAME,home),(IP-CIDR,192.168.2.0/24)),DIRECT
  - IP-CIDR,192.168.2.0/24,Tailscale,no-resolve
```

The name must be defined in `networks`. Until the host first reports the
network, the condition does not hold. Write it in the profile's `rules` or the
apps' custom rules; inside a rule provider it never holds.

### When it applies

- iOS reports the network when the tunnel starts and after each network change;
  desktops check the physical exit (the default interface without TUN) every
  3 s. Each report re-evaluates `networks`, applies the override and rules,
  and clears the DNS cache when the override changes.
- The log records `[NETWORK] current network` with the matching networks and
  the override in effect. The apps show **当前网络** on the home page while the
  profile defines `networks`, and the controller has `GET /network`.
- Names in `fake-ip-filter` reach apps as real addresses, which apps may cache
  for the answer's TTL after a network change. Names answered with fake IPs
  are resolved when connecting, so they switch at once.
- Embedding hosts report the network with `meta_set_network_v1` (JSON:
  `{"type": "wifi", "ssid": "Home", "addresses": ["192.168.2.7"],
  "gateways": ["192.168.2.1"]}`, every field optional) before each
  `meta_network_changed_v1`.

### Example: a home server reached by name everywhere

```yaml
networks:
  home:
    ssid: Home
    subnet: 192.168.2.0/24
dns:
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5, 119.29.29.29]
network-overrides:
  - network: home
    nameserver-policy:
      '*.example.home': 192.168.2.50     # answers with LAN addresses
  - network: '!home'
    hosts:
      nas.example.home: 203.0.113.7      # or omit: public DNS answers
rules:
  - AND,((NETWORK-NAME,home),(IP-CIDR,192.168.2.0/24)),DIRECT
  - IP-CIDR,192.168.2.0/24,Tailscale,no-resolve
  - MATCH,DIRECT
```

## Runtime behaviour

`log-level: debug` enables diagnostic events. If `log.log-path` is set, logs
go to that file relative to `-d`; the startup message prints the effective
level and full destination. Remove `log.log-path` to write logs to the terminal.
The top-level `log-level` takes precedence when both locations specify a level.

TCP relays, including TUN sessions, allow long periods without application data
(for example while waiting for the next SSE event). They do not impose a fixed
five-minute application-idle cutoff. TCP keepalive and transport errors detect
dead peers; explicit connection closure, shutdown and network changes still end
sessions. Upstream servers and intermediate proxies may impose their own limits.

Outbound TCP keepalive starts probing after `keep-alive-interval` seconds of
silence (30 on desktops, 300 on iOS; desktops cap a larger value at 300),
then gives a peer that stops answering
three probes at most 15 s apart before the connection fails. On iOS, where the
tunnel runs under a memory limit, a relay also ends after 30 minutes with no
data either way, or 30 s after one side closed if the other then stays silent.
A network change also drops pooled gRPC and Hysteria2 connections, so new
connections do not wait on a link bound to the old network. gRPC
`ping-interval` connections that leave a ping unanswered (5–20 s) are closed.

With `ntp.enable`, each synchronization sends up to three requests, 2 s
apart, cycling through every address of `ntp.server`. A failed round keeps
the current clock offset and is logged at debug level; a warning follows
from the second consecutive failure.

A TCP relay that ends other than by a normal close, or that lived five
minutes or more, logs `[CLOSE] <target> using <node> after <seconds>s up=<bytes>
down=<bytes> reason=<reason>` at info level; `reason` is `closed`, `cancelled`
(network change, controller or stop), `idle`, `half-closed` or the I/O error.
Short connections that close normally log the same line at debug level.

On desktops, waking from sleep counts as a network change, as does a new
IPv4 address or gateway on the default interface when TUN is off. Log lines
are written by a background thread; if the destination (a file, or the desktop
app reading the core's output) falls behind by 8192 lines, further lines are
dropped and a `log lines dropped` warning reports how many. A desktop TUN
tracks up to 2048 TCP flows; connection attempts beyond that are reset and
counted as `tcp_refused` in the periodic TUN failure log. A local listener
that fails to accept a connection (for example when no file descriptors are
left) logs a warning and keeps listening.

## TUN and recovery

TUN is disabled unless `tun.enable: true` is set in the configuration. `tun.stack`
defaults to `mixed`. On Linux, macOS, Windows, and iOS, `mixed` and `system`
use native TCP loopback/NAT bound to the TUN interface when the listener binds
successfully, falling back automatically to userspace smoltcp if binding fails
or no native `SYN-ACK` returns; `gvisor` and `mips` always use userspace
smoltcp. UDP runs in userspace for every stack value. TUN changes system routes,
so run it only on a machine where you have administrator
or root access. On macOS the capture routes use the nonzero subranges used by
sing-tun's Darwin `BuildAutoRouteRanges` (IPv4 starts at `1.0.0.0/8`, IPv6 at
`100::/8`). Zero-address `/1` routes are avoided because XNU treats their
destination as a default-route key, which can break interface-bound egress.
Use `--no-tun` to run the proxy listeners without TUN even when
the configuration enables it. On macOS, `tun.auto-detect-interface` probes
physical exits against `example.com:443` and configured proxy endpoints before
and after installing routes, including when there is only one candidate,
and reopens the TUN on a different exit when
needed. Use `--test-egress` to run only the probe without TUN, or set
`tun.auto-detect-interface` to keep probing exits every 15 seconds while running;
that periodic probe is skipped while the current exit is the only candidate.
Exits are ranked by internet reachability, then proxies reached, then a wired
link over Wi-Fi; the current exit is kept unless another ranks higher, so one
lost probe does not switch interfaces. An exit change updates routes and socket
bindings, closes old sessions, and rebinds automatic DNS when the local IPv4
address changes; a brief loss of the IPv4 exit (sleep, Wi-Fi roaming) keeps the
TUN running and retries DNS until the network returns. Use `tun.interface` to
select an interface explicitly. With `ipv6: true`, IPv6 is captured only while a
physical interface has an IPv6 exit, so apps do not dial IPv6 the core cannot
reach. `tun.auto-dns` defaults to `false` in the core, preserving the system's
existing DNS services; the desktop app turns it on in TUN mode unless disabled
in its settings. Literal public DNS upstreams
receive physical host routes so the proxy's own DNS queries avoid the TUN.
Setting `tun.auto-dns: true` when TUN, auto-route and the DNS listener are
enabled, or passing `--auto-dns` on macOS for a single run, listens on port 53
of the selected physical interface's own IPv4 address and temporarily sets that
network service's DNS to the same address. Enabled physical services with IPv4
addresses are also covered because macOS's default DNS service can differ from
the proxy's selected egress. Each service's original DNS is journaled and restored
independently. Only local host requests are answered on this additional listener.
VPN services, including Tailscale's scoped DNS, are not changed. This does not edit
`/etc/resolv.conf` directly. A VPN or Network Extension with its own default
resolver can still take precedence over the physical service's DNS. If a TUN
session is interrupted, restore its routes and macOS DNS with the same
configuration directory and privileges:

```sh
./target/release/clyntis -d /path/to/config-directory --recover-tun
```

On Windows, run the corresponding `.exe` in an elevated shell. Before upgrading
from an older binary after an interrupted session, recover with that binary
first because the journal filename changed with the project name.

### Fake-IP ranges and Chrome

Chrome treats some address ranges as the local network (Local Network Access):
a public page that fetches a name whose fake IP falls in them is blocked with
`Permission was denied for this request to access the 'local' address space`,
and pages such as the App Store Connect login hang. The local ranges are
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`,
`100.64.0.0/10`, `0.0.0.0/8`, `fc00::/7` (including the default
`fake-ip-range6`, `fdfe:dcba:9876::/64`), `fe80::/10`, `fec0::/10`,
`2001:db8::/32` and `3fff::/20`. With IPv6 enabled, move the IPv6 range out of
them; Clyntis logs a warning at start while a fake-IP range in use overlaps one:

```yaml
dns:
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.1/8         # or the default 198.18.0.0/16
  fake-ip-range6: 2001:2::/48       # benchmarking prefix, never routed publicly
```

After changing a range, reconnect and clear Chrome's host cache
(`chrome://net-internals/#dns`) or restart Chrome.

## Configuration encryption

Profiles can be shared as a single Base64 text file protected by a password:

```sh
clyntis -f config.yaml --action encrypt
clyntis -f config-encrypt.yaml --action decrypt
clyntis -f config-encrypt.yaml -p PASSWORD      # run an encrypted file directly
```

The password is prompted when omitted; `-p` supplies it non-interactively.
Outputs are written to `config-encrypt.yaml` or `config-decrypt.yaml` by default
and never overwrite existing files. The desktop and iOS apps (encrypted export,
publishing, encrypted subscriptions) and the C ABI (`meta_encrypt_config_v1`,
`meta_decrypt_config_v1`) use the same code (`clyntis_config::crypto`).

**v2 format (written by versions after 1.2.8).** Argon2id (64 MiB, 3 passes, 1 lane)
derives a 256-bit key from the password and a random 16-byte salt;
XChaCha20-Poly1305 encrypts under a random 24-byte nonce. The header,
including the KDF cost, is authenticated, so a wrong password or a modified
file is an error rather than garbage:

```text
base64( "CLYNTISE" | version 1 | m_cost KiB u32 LE | t_cost u32 LE | lanes u8
        | salt[16] | nonce[24] | ciphertext | tag[16] )
```

Readers accept a cost of 8–256 MiB, 1–16 passes and 1–8 lanes, so a crafted
header cannot exhaust memory.

**Legacy format.** Files from earlier versions (Alpha AES-CFB128 with a fixed
IV and the zero-padded password as the key) are still read, recognised by the
missing `CLYNTISE` header. This format is **not authenticated**; the plaintext
must pass strict configuration validation before it is used. Clients up to
1.2.8 cannot read v2 files: for them, write the legacy format with
`--action encrypt --legacy-encryption`, and re-export once every device is
updated. Ciphertext is limited to 24 MiB and plaintext to 16 MiB.

## Publishing encrypted profiles to Tencent COS

Besides saving an encrypted export to a file, the desktop app and the iOS app
can publish it to Tencent Cloud COS, replacing the object there, so devices
subscribed to that URL get the new profile at their next update.

1. Create API keys for a sub-user allowed only `cos:PutObject` on the bucket,
   and enter the SecretId and SecretKey once: desktop **设置 → 远程发布**, iOS
   **配置 → 远程发布**. They are kept in the system keychain (macOS Keychain,
   Windows Credential Manager, iOS Keychain on this device only), never in the
   app's files; the SecretKey is not shown again.
2. Choose **发布** on a profile, give the bucket (with its APPID, e.g.
   `examplebucket-1250000000`), region (e.g. `ap-shanghai`) and file path, and
   the encryption password. When the profile's subscription URL is a COS
   object (`https://<bucket>.cos.<region>.myqcloud.com/<path>`), these are
   filled in from it; afterwards the profile remembers where it was published.

Published files use the v2 encryption format, so subscribed devices running
1.2.8 or earlier must update before the next publish.

The upload is a single PUT Object request signed with COS's
`q-sign-algorithm=sha1` scheme (`crates/core/src/cos.rs`), valid for ten
minutes, so the device clock must be roughly right. Errors name the cause:
wrong keys, missing PutObject permission, unknown bucket or a skewed clock.
Embedding hosts can use `meta_cos_target_v1` and `meta_cos_put_v1`.
