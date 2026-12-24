# AGENTS.md — ResProxy

Notes for coding agents working in this repository. **Keep this file current.** If a change affects the
architecture, layout, build, test workflow, invariants or gotchas described here, update this file in the
same commit (a commit hook checks for this, see the end of this file).

## What this is

ResProxy sends traffic through residential, static ISP and mobile proxies (IPRoyal, Geonode, mobileproxy.space, custom),
optionally reaching the proxy through
a WireGuard VPN first (imported `.conf` profiles or a Mullvad account). It checks the exit IP's reputation
(Clean / Suspicious / Bad) and can rotate the IP until the result is acceptable. On Android and iOS it can also join the user's
tailnet itself (Tailscale's tsnet), switched on per chain, so the Tailscale app isn't needed next to it. One repo, several platforms:

| Folder | Platform |
|---|---|
| `android/` | Sideloaded Android VPN app. Package `dev.resproxy`, minSdk 26, target/compileSdk 36 |
| `chrome/` | Chrome MV3 extension (TypeScript + Preact, esbuild). Works in Edge/Brave/Chromium too |
| `native/wgbridge/` | Go: Android WireGuard + tailnet JNI lib (root package, `internal/tailnet`), `cmd/resproxy-helper` (native-messaging helper for the extension, and the iOS tunnel's data plane as a C archive), `cmd/wgtestserver` / `cmd/testproxy` / `cmd/tailnettest` (test peers) |
| `shared/` | `FORMAT.md` (backup, settings schema, presets, verdict rules) + `test-vectors/` that every platform's tests read |
| `ios/` | iOS app + packet tunnel extension + widget extension (Swift/SwiftUI). Bundle `dev.resproxy` (+ `.tunnel`, `.widget`), iOS 17+, team DK366LFCDT |

**Cross-platform rule:** anything in `shared/FORMAT.md` (backup format, settings fields and defaults, preset
syntax, verdict rules) changes on every platform in the same commit, with the vectors regenerated. New settings
fields get defaults and are added to Android's `Models.kt` even when only one platform uses them, so backups
round-trip (e.g. `connection.sites` is Chrome-only, `connection.apps` Android-only).

## Chains (since schema 4, in progress)

- DNS: saved servers in `dnsServers` (DoH / DoT / plain, Settings → DNS), the default in `dns` (AUTO, TAILNET or CUSTOM)
  and each chain's `dns` (DEFAULT = the default, AUTO, TAILNET, or CUSTOM with server ids in order, literal addresses
  also accepted). TAILNET = the engine address `tailnet`: `internal/chain/tailnetdns.go` asks the tailnet's split-DNS /
  global nameservers (`Node.TailnetDNSConfig`, read with the status poll from `lc.DNSConfig`, also `dnsServers` /
  `dnsDomains` in the tailnet status), tailnet-addressed servers through the tailnet (`Node.DialTailnet`: tailnet ranges
  and accepted subnet routes only, never via an exit node's /0), the rest through the chain; none set = AUTO.
  The node reaches the engine as `nodeExit` (it implements `chain.TailnetDNS` too; `Env.Tailnet` defaults to `Env.Exit`).
  `AppSettings.dnsAddresses(chain)` turns that into the addresses the engine gets; deleting a server removes it from
  the default and every chain (`removeDnsServer`, empty → Automatic / Default). iOS UI: `App/DnsViews.swift`; Android:
  `ui/DnsSection.kt` (Settings → DNS, `DnsPickerDialog`), helpers in `data/Chains.kt`.
- Each chain has its own `badIpAction` (settings-wide `badIpAction` only fills chains saved before it existed). Removing a
  VPN profile or the Mullvad account removes its hops from every chain; the confirmation lists what each chain becomes
  (`vpnRemovalEffects`). A hop whose VPN is gone anyway (e.g. a backup import) shows in red and the tunnel refuses it.
- Chain order = the order of `chains` (chips, widget, backups); both apps reorder them from the chain chips' menu
  (iOS `ChainOrderView`, Android `orderChains` + the Reorder dialog in `ui/ChainSection.kt`).
- Settings hold saved `chains` (up to three hops: tailnet `EXIT` node, `VPN`, `PROXY`; each kind once, a proxy only
  last; none = direct), `activeChain`, site `rules` and `badIpAction` (`shared/FORMAT.md` → Chains, Rules). Models:
  iOS `ResProxyCore/Chains.swift`, Android `data/Chains.kt`, Chrome `core/models.ts` (Chrome stores them but runs
  only [PROXY] and [VPN, PROXY], see Chrome traffic path).
- The legacy fields (`provider`, `proxyType`, `proxyId`, `location`, `chainEnabled`, `vpnExit`) mirror the active chain.
  Every save reconciles (`reconcile(before)`: iOS `SharedStore.updateSettings`, Android `SettingsRepository.update`,
  Chrome `store.updateSettings`): if the chains or the active chain changed they win, otherwise legacy edits (code that
  still sets provider / location / VPN) are pushed into the active chain; then the legacy fields are mirrored. So
  existing screens and the tunnels keep working while the chain UI and engine land. Setting legacy fields without a
  save (straight on a decoded struct) is undone by the next decode.
- iOS tunnel (slice 1): starts the active chain with the bridge's `chain` command; `profile` exists only when the chain
  ends in a proxy (`running` = a chain is up); no rotation for other exits.
  Status has `chainId`, `hops`, `ipWarning`.
- EXIT hops (iOS, Dec 2026): `tailnet.Node.SetExitNode` / `ExitNodes` / `DialExit` (`internal/tailnet/exitnode.go`);
  `DialExit(node, …)` takes IPs only, refuses unless the pref is that hop's node (`Hop.ExitNode`; another chain may have
  moved it) and the exit route is up, then
  `NetstackDialTCP` (never `srv.Dial` / the OS). Exit readiness (`exitRouted`: `ExitReady`, `exitReady`, `DialExit`)
  asks tsnet's `UseNetstackForIP` (see the iOS gotcha on `Bridge.call`) and also requires that the exit node itself routes the address (`exitPeerRoutes`: by the last netmap's AllowedIPs it has a
  /0 for it and no other peer a more specific route); otherwise an approved public subnet route looked like a ready exit node. The chain resolves names behind an exit node (proxy hostname too) with
  1.1.1.1 through it (`exitDial`). The helper's `state.exit` is `nodeExit{}` (whichever node runs now); commands
  `tailnetExitNodes`, `tailnetSetExit`, `tailnetStart{exitNode}`. tsnet's netstack gets the same TCP buffer caps as the
  WireGuard one (`netstackCapped`, tested). The pref is owned by `TunnelController`: `startUpstream` sets it for an EXIT
  hop (`TailnetNode.waitExit`) and clears it for a chain without one, teardown (not a reconnect) and tailnet-only clear
  it; `desiredExit` is re-applied when the node restarts. `startUpstream` waits up to 25 s (`waitExit`) for the route, else the usual retry. The app lists exit
  nodes via `TunnelCommand.exitNodes` (cached in `exit-nodes.json`); Mullvad ones are those with a `Location`. Only this
  node's own pref changes, nothing in the tailnet. Not on a device yet; UDP and a big upload through it untested. Data usage counts toward the current proxy hop's provider (none without a
  proxy); changing `badIpAction` while connected re-checks the current IP.
- Android (Dec 2026): the service runs the active chain through the Go engine (`ChainEngine`): `connectionProfile()` gives
  a `Profile.chainOnly` (`proxy = false`, routing settings only) when the chain has no PROXY hop; `reloadChain()` reads the
  chain's EXIT hop, DNS (`AppSettings.dnsAddresses`) and warn-only, and owns the node's exit-node pref through
  `TailnetController.useExit` / `waitExit` (25 s; re-applied when the node restarts; cleared by chains without one,
  tailnet-only and stop). An EXIT hop with the tailnet off or not reachable is a broken chain (`chainBroken`, never
  direct). Warn only opens the gate with `ipWarning`; changing it re-checks (`Keys.check`). No proxy: New IP explains,
  usage isn't counted for a provider. UI: `ui/ChainSection.kt` (chips + ⋮ menu, route card with hop rows / Add a hop /
  Block or Warn only, `ExitNodePickerDialog`); proxy, location and IP cards show only when the chain has a proxy.
- Site rules (iOS): `AppSettings.rulePlan()` (ResProxyCore `Chains.swift`, tested) decides the table and which other
  chains to build (one WireGuard tunnel and one exit node at a time: share the active chain's or bring the only one;
  others are refused, never rerouted). `Tunnel/RuleRunner.swift` sends `rules`, builds each chain with `ruleChain`
  (`shareVpn` = the active chain's WG, `chain.Env.SharedWG`; rebuilt after every active-chain rebuild then), checks its
  IP through `fetch{chain}` and opens its own gate (`ruleGate`); no rotation. Relay (`cmd/resproxy-helper/rules.go`,
  `rules_test.go`): after tailnet and before the default gate; BLOCK = reply 2, DIRECT = OS dial, a chain that isn't
  built or whose gate is closed = refused. Rule traffic is counted in `rulesUp/Down`, subtracted from usage like tailnet
  bytes (rule-chain proxy traffic isn't attributed to a provider), kept out of `conns`/`connFails` and the default
  chain's `closeConns`, but counted in `socksAccepted` (engine-stall check). Rule edits don't rebuild the active chain.
  Entries are normalized (`normalizeMatch`: iOS `Rule.normalizeMatch`, Android `data/Rules.kt`, Chrome `core/rules.ts`
  on load; shared vector `rules.json` → normalize) in the editor (Android shows dropped ones in red) and again in
  `rulePlan()` (bad entries and empty rules skipped); the relay's skipped entries show as `TunnelStatus.rulesSkipped`
  on the iOS Rules page.
- Site rules (Android): `data/Rules.kt` (`rulePlan()`, `RuleMatcher`; shared vector `shared/test-vectors/rules.json`,
  also run by Swift and by Go's matcher test) and `vpn/RuleRunner.kt` (the relays' `RuleRoute`; one gate and one
  check proxy per rule chain, no rotation). Both relays (`LocalSocksServer`, proxy-only `LocalHttpProxy`) ask it after
  tailnet / fake-IP / LAN and before the gate: BLOCK = reply 2 (HTTP 403), DIRECT = the app's own socket, a chain =
  the engine's front with login `<user>/<id>` (`internal/front` named dialers, `ChainEngine.ruleChain` / `ruleStop`;
  never the active chain). Rule bytes are counted apart (`rules.up/down`, out of usage, kept across rotations). While
  any rule applies, UDP ASSOCIATE is refused (no target to match). Rule chains sharing the active VPN are rebuilt after
  every active rebuild (`apply(activeRebuilt)`); the exit-node pref is the rule chains' while the active chain has none.
  `RuleRunner.prime` sets the matcher synchronously at connect, before the relays accept.
- Import / share (Android): `data/Imports.kt` (`Importer.classify`, `ChainShare`, `shareChain` / `importChain`, as iOS;
  shared vector `chain-links.json`), `ui/ImportSection.kt` (Settings → Import, `ShareChainDialog` with a zxing QR, the
  chain chips' ⋮ → Share…). `resproxy://chain` links open MainActivity (intent filter) → `IncomingImport` → Import page.
  No in-app QR scanner (the camera app opens the link); no `.conf` file association (Choose a file).
  Both apps: a chain link's WireGuard profile replaces only a hop that names an imported profile (iOS
  `ChainShare.usedProfile`), never a Mullvad hop; the iOS preview shows the profile's endpoint and the chain's tailnet setting.
- Pause (Android, Dec 2026): Home → Pause (5 / 15 / 60 min) or the notification's Resume; `vpn/Pause.kt` keeps the end
  in `files/paused_until` (not settings, not backups). `connectLocked` re-enters it while it lasts (keep-alive, Always-on,
  restarts), as iOS: phase `PAUSED` (not `isActive`), `status.pausedUntil`, tailnet-only VPN when the tailnet is on, else
  no TUN at all (`connect` doesn't keep the old TUN for the kill switch then: direct on purpose; with "Block connections
  without VPN" nothing has internet). It ends by a worker (a coroutine timer, which stands still in deep sleep) or an
  exact alarm (`ACTION_PAUSE_OVER`, set by `Pause.start`, cancelled by `Pause.clear`); `Pause.finish` lets only the
  first of them reconnect. Connect / Resume / Disconnect clear it.
- Sending chains over the tailnet (Dec 2026, `shared/FORMAT.md` → Chain links): `internal/tailnet/share.go`
  (`Config.ShareInbox` listener on `SharePort` 47331, a tsnet listener so it wins over the inbound handler; WhoIs:
  own user only; `TakeShares`, `SendShare` over `dialPeer`; `share_test.go`). Android receives (`ShareInbox` always on;
  status `inbox` → `TailnetController.received` → notification `CHANNEL_SHARES` opening MainActivity with the link →
  Import preview) and sends (`ShareChainDialog` → `Tailnet.sendShare`); iOS sends only (`TunnelCommand.sendChain` →
  `TailnetNode.sendChain` → bridge `tailnetSendShare`; `ShareChainView`). The link may carry a WireGuard key: never log
  it. `cmd/tailnettest` puts all nodes under one user and has `share <ip> <link>` on stdin plus a :47331 receiver.
  Only peers whose OS is `android` are offered (iOS can't receive, computers have only the extension).
  Connections from the node's own addresses are never an own device (`fromSelf`; WhoIs `StableID == Self.ID`; push too).
- **Config push** (Dec 2026, `shared/FORMAT.md` → Config push): Settings → Backup & transfer → Push to other devices
  sends everything (applied as a backup import: replaces, disconnects; the receiver keeps its tailnet name / switch) or
  chosen parts (`PushPart`: providers, VPN, reputation, tailnet auth key + server, chains, rules, DNS, protection,
  connection; merged by id, never disconnects) to devices whose **Accept configs** window is open (10 min, end time in
  `files/accept_until` / App Group `accept-configs.json`, not settings; also on the first-run screen). Every push shows
  a preview first. Tailnet: `internal/tailnet/push.go` (port 47332, listener only while the window is open, hello line
  = discovery by probing peers, WhoIs `own` flag, no extra crypto; `push_test.go`), JNI `nativeAcceptPushes /
  TakePushes / PushTargets / SendPush`, iOS bridge `tailnetAcceptPushes / …`. LAN and Bluetooth: in the app process,
  X25519 with the sender's key committed first, a 6-digit code typed on the sender before anything secret is sent,
  then a confirm code shown on the sender (Android `PushKeys.confirm`, iOS `PushCrypto.confirm`, vector `confirm`) that
  the receiver's user types before it replies `ok` or shows the preview (3 tries, ~3 min; wrong / cancel / timeout =
  error frame, payload discarded, a failed session; iOS `LanCodeSheet` confirm stage, `LanPushSend.Phase.confirming`),
  AES-GCM (vector `push-lan.json`), or **QR pairing** (Dec 2026, `push-qr.json`): the receiver shows a
  `resproxy://push?…` QR code with a per-window X25519 key + 16-byte secret (memory only), its Wi-Fi `host:port`s and
  whether it advertises over Bluetooth; the sender sends one `qr` frame sealed to that key, no code. Android has no
  scanner (camera app → intent filter `push` → `IncomingPushLink` → Push page); iOS scans on the Push page and in
  Import (→ `model.pushLink` / `showPushPage`). Sessions run over any byte stream: Android `push/PushSession.kt`
  (`Frames`, `PushLink`, `PushReceiver`: one session at a time across transports, the guess count; `PushClient`
  incl. `sendQr`), `push/PushLan.kt` (`SocketLink`, `PushLanListener`, NSD `_resproxy._tcp`), `push/PushBle.kt`; iOS
  `App/PushLan.swift` (`PushChannel`: `NWChannel`, `LineConnection`, `LanPushReceiver` for both transports,
  `LanPushBrowser`, `LanPushSend` for LAN / Bluetooth / QR), `App/PushBle.swift`. **Bluetooth** (shared/FORMAT.md →
  Bluetooth transport): BLE service `5c2a7f30-…-9c01`, one readable characteristic (`…9c02`, JSON name / platform /
  L2CAP PSM / window id), the session over an insecure L2CAP CoC (the frames encrypt). Android 10+ (permissions
  asked when Accept configs is turned on / the Push page opens: Nearby devices on 12+, location for scanning on
  10–11; `BleLink` has a watchdog since Bluetooth sockets have no read timeout); iOS only while the app is on screen
  (`StreamChannel` runs the L2CAP streams on their own thread's run loop). **Why Wi-Fi rarely found devices** (Dec 2026,
  not confirmed on devices): Android browsed and advertised without a Wi-Fi multicast lock (power saving drops mDNS),
  gave up on a device after one failed resolve and connected only to the first address (could be IPv6 link-local
  without scope); iOS connections could go into its own tunnel without LAN bypass. Now: `PushNsd` holds a counted
  `MulticastLock`, retries resolves, tries every address (IPv4 first), logs discovery to diag.log; iOS `PushNet`
  prohibits utun / ipsec interfaces and cellular and allows peer-to-peer Wi-Fi (AWDL, iPhone ↔ iPhone).
  Android: `data/Push.kt` (payload, `PushMerge`, `PushKeys`, `PushQr`), `push/PushHub.kt` (window, QR window, LAN
  listener, Bluetooth receiver, incoming queue, `container.push`), `ui/PushSection.kt` (`AcceptConfigsRow` with Show
  QR code, `PushPage`, app-wide `PushDialogs`), `AppContainer.buildPush / applyPush`; `TailnetController` opens the
  node's listener from the window and takes pushes with the status poll. iOS: `ResProxyCore/Push.swift` (payload,
  merge, crypto, sessions incl. QR, `PushQrLink`, `PushQrWindow`, the window in `accept-configs.json`; `PushTests`),
  `App/PushModel.swift`, `App/PushViews.swift` (`PushQrSheet`); LAN and Bluetooth receiving only while the app is in
  front; tailnet pushes wait in the node until the app takes them (`TunnelCommand.takePushes`, the tunnel
  posts one notification; `Notify.acceptChanged` re-applies the window); `RP_SCREEN=push`, `RP_PUSH=1` (demo preview).
  A full push keeps the receiver's tailnet on / off in the pushed active chain (unless it has an exit node). The
  tailnet auth key travels only in a push with the Tailnet part (never in a backup). LAN and Bluetooth stop a window
  after 5 sessions that got the receiver's key without a payload (`PushReceiver.MAX_FAILED`, `Push.maxFailedSessions`;
  a QR frame that doesn't decrypt isn't counted).
  The preview shows the transport, the peer address, "(name not verified)" for LAN / Bluetooth senders, and warnings
  (Android `PushMerge.warnings(payload, current)`, iOS `Push.warnings`): gateway overrides, active-chain hop changes,
  DIRECT rules, DNS addresses / default DNS, the tailnet control server, VPN. The LAN listener accepts only on Wi-Fi /
  Ethernet (iOS also AWDL; `NWChannel.startIncoming` prohibits cellular / loopback). `resproxy://push` links keep only
  private / link-local IPv4 addresses (iOS `PushQrLink.lanAddress`); a link opened from outside the app (iOS
  `AppModel.pushLinkExternal`) preselects nothing, asks before sending (naming parts, name and addresses) and is used
  once (cleared after one send or on leaving the page). A QR window accepts each sender key once (replay; iOS
  `PushQrWindow.accept`). Android's `Frames.read` has a total deadline. Tailnet side: the listener takes at most 4
  connections at a time (`pushMaxConns`); a full queue drops the oldest non-own push, never an own one for another
  device's; the window is judged by the wall clock when a sender connects (`windowOpen`), since the Go timer stands
  still in sleep.
  Discovery probes dial with `netstackDial` directly (not `dialPeer`), so refused probes don't count as node dial
  failures (the watchdog).
  Tested: Go two-node, Android LAN receive on the emulator and iOS LAN receive in the simulator against an independent
  sender, unit tests (Android: code and QR sessions over TCP loopback and in-memory streams). Not yet on devices:
  Android ↔ iOS sessions, Bonjour on real Wi-Fi, tailnet push end to end, anything Bluetooth (neither the emulator nor
  the simulator has it), QR pairing. LAN can't reach other Android users of the same phone (Android 17); whether the
  tailnet does between them is untested.
- Rule runners (both), reliability review of 9881a9d (`docs/reliability-review-9881a9d.md`): a chain's state is in
  `states` before its check starts, and a check's result counts only while it is that chain's latest check (`attempt`;
  Android opens the gate inside `finish`); `rotateThreshold`, `recheckOnConnect` and each chain's Block / Warn only
  are a separate key (`builtDecision`): a change closes the rule gates and checks again without rebuilding. Rule
  chains' sticky sessions are made per place in one save (iOS `placeSessions`, Android `withPlaceSessions`, never
  `withSession`, which sets the active `sessionId` and replaced the others' entries).
- Rule runners (both): `stop` / `stopNow` bump a generation; an `apply` that was suspended across a teardown stops
  (and undoes what it just built) instead of leaving rule chains running. Android's rebuild key is made of the
  unresolved hops (round-robin proxy DNS mustn't rebuild them). Both set the exit-node pref to the plan's exit node
  (or none) whenever the active chain has no EXIT hop, also when the last rule goes.
- **Tailnet per chain** (Dec 2026, shared/FORMAT.md → Chains): each chain has `tailnet` (missing = the old global
  `tailnet.enabled`; always on with an EXIT hop, `usesTailnet`). `tailnet.enabled` is now a mirror like the legacy
  fields: `tailnetNeeded` = the active chain's, or an enabled rule's target chain's (so rule chains with an exit node
  keep working); setting it and saving edits the active chain (`reconcile`), which is what the Home / Tailnet page
  switches and the route card's Tailnet row do. The node still follows `tailnet.enabled` (both apps), so switching
  chains starts / stops it. ResProxy off = everything off: there is no tailnet-only mode any more (iOS: Disconnect
  stops the tunnel, `proxyOff` from old builds too, the provider always `connect()`s; Android: `ACTION_DISCONNECT` →
  `stopEverything`, `wanted()` = `wasConnected`, keep-alive / Always-on only for it). "Add this phone" turns ResProxy on
  (the node runs inside it). UI checks of "is the tailnet set up" use `tailnetJoined` / `joined`, not `enabled`.
  Exit nodes can be listed only while the node runs (else the cached list).
- Direct (Dec 2026, `AppSettings.directLight`, shared/FORMAT.md → Chains): a hop-less active chain with
  automatic or tailnet DNS and no site rule runs as the light tunnel (with the tailnet off it routes nothing and sets no
  DNS: it only checks the IP; a tailnet toggle re-applies the routes, Android reconnects): the tailnet-only routes (`tailnetOnly` is true
  too) but status phase CONNECTED with `light`, wasConnected on, no gate / health loop / stats; the device's own IP is
  checked outside the tunnel (warn only, `launchLightCheck`: connect, network switch, every 30 min, Re-check). A
  settings change that ends or starts it reconnects (`applySettings` / `watchSettings`). iOS: `includeAllNetworks` is
  off for it (`VpnSwitch.save`), and with the kill switch on `VpnSwitch.lightChanged` restarts the tunnel when the mode
  flips (the tunnel itself won't go light while the configuration still has includeAllNetworks; `reconcileLight` fixes
  a configuration saved before, when the app opens). Android: not with
  "Block connections without VPN" (`lockdown()`, known only once our VPN is up: `connectLight` reconnects full if it
  turns out on): full tunnel then. Tailnet DNS in it: `chain.DNSForwarder` + `tailnet.AnswerDNS` (tailnet names from
  the node, raw queries passed to the tailnet's nameservers, direct; DoH hostnames bootstrapped by the system, else
  1.1.1.1). iOS: DNS server 100.100.100.100 (`lightDns()`, all names when the tailnet has global nameservers), hev's
  UDP ASSOCIATE answered for port 53 only by the relay (`localdns.go`, bridge `localDns {on}`); Android: `TailnetDns`
  forwards to `Tailnet.dnsQuery` (JNI, base64) before the network's resolver. Home shows "Direct · tailnet on" and "Your IP".
- Light DNS on iOS: `matchDomains = [""]` makes 100.100.100.100 the resolver for every name (nil does that only for a
  tunnel with the default route; names went to the network's DNS). The forwarder there resolves DoH hostnames with
  1.1.1.1 first (`NewDNSForwarder(…, bootFirst)`: the system resolver is the forwarder itself); the relay counts its
  answers (`dnsQueries` / `dnsPublic` / `dnsFailed` / `dnsError` in the status, logged as `light DNS:` every minute
  when changed). Light Direct never loses DNS: a name the tailnet's DNS can't answer (no netmap yet, node stopped or
  restarting, its nameservers failing within 4 s: `ErrNoDNSServer` / `tailnet.ErrDNSFailed`) goes to 1.1.1.1 / 8.8.8.8
  over TCP, directly (`chain.PublicDNS`; iOS) or to the network's resolver (Android, `nativeDnsQuery` returns "").
  The node's `onChange` also fires when the tailnet's nameservers change. A hop-less chain resolves its DoH / DoT
  servers' names with the system, then 1.1.1.1 / 8.8.8.8 (`bootstrapDialer`: the extension's lookups failed after
  network switches). A failed A query never leaves the AAAA answer alone (it was cached and dialled on 5G without IPv6).
  **DNS bursts killed the iOS extension** (Dec 2026): after a network switch the tailnet's DoH (NextDNS) hung, apps
  and iOS kept resending, every datagram got a goroutine living up to 8 s, and the DoH transport (own `DialContext` =
  HTTP/1.1 unless forced) opened a TLS connection per query in flight: 540 goroutines, 46 MB, killed (no jetsam report,
  just "ended without a stop" in diag.log). Now: DoH is HTTP/2 (`ForceAttemptHTTP2`, ping timeouts, ≤ 4 connections
  per host, `resolver.doh` in `internal/chain/dns.go`), the relay's DNS handler coalesces identical questions and
  answers SERVFAIL beyond 32 in flight (`limitDNS`, `localdns.go`), and a network switch drops the forwarder's idle DoH
  connections (`DNSForwarder.CloseIdle`).
  **Every lookup is its own UDP association** (iOS asks from a new port each time) and hev keeps one for 60 s: with a
  64 KB buffer and two goroutines each, 170 lookups cost 16 MB and 400 took the process to 60 MB; six kills in a day on the
  iPhone (22 Dec 2026). `serveDNSUDP` now holds ~2 KB, ends an association 2 s after its last answer (`dnsIdle`; hev ends
  its side when the control connection closes) and takes at most 256 (`dnsmem_test.go`). Anything kept per
  association or per connection in the relay counts on iOS: no big buffers, no `io.Copy` just to notice a close.
- Custom DNS / exit-node DNS: a lookup the DNS server answered (NXDOMAIN, an error code) is a target failure
  (`RefusedError`, reply 4); a server the chain can't reach is a hop failure (`lookupError`, reply 0x80), so a dead
  hop gets repaired instead of looking like dead sites.
- Plan (Dec 2026): iOS first in device-tested slices (one active chain + home redesign + warn-only; then exit nodes incl.
  Mullvad ones, DNS, per-hop latency; then rules, imports, widgets / Shortcuts / pause, copying chains over the tailnet;
  VPN → tailnet last, it needs a patched tailscale), then Android. Exit nodes: `internal/tailnet/exitnode_test.go`
  shows TCP through an exit node and fail-closed when it goes away (dial with `NetstackDialTCP`, never the OS); a tsnet
  node can't act as an exit node itself (its fallback handlers reject forwarded flows), and UDP through an exit node
  is untested there. One tailnet node has one exit-node pref: chains in use at once share it.
- Engine (Go, `internal/chain`): `Spec{hops, dns}` → `Build(spec, Env{OS, Exit})` → `Chain.Dial`. Hops are set up
  in order and never skipped: a hop that can't be built is an error, a hop that goes away makes dials fail (the OS
  dialer is only for the first hop's own connections; `TestExitChainFailsClosed`). Names: custom DNS (IP / ip:port over
  TCP, https:// DoH, tls://host[:port] DoT, certificate checked for host) resolved through the chain, cached by TTL (the smallest of the answer's A / AAAA / CNAME
  TTLs, 5 s … 300 s; a coalesced lookup runs on its own 30 s context, not the first caller's, each waiter leaves with
  its own context and a lookup nobody waits for is cancelled: `dns_flight_test.go`); else the last hop resolves (proxy, the VPN's DNS inside
  its netstack, 1.1.1.1 over TCP through an exit node, the OS when direct). Not yet: VPN after an exit node, exit node
  after a VPN (`unsupported`). The helper's `chain` command starts any chain (iOS); `start` stays [VPN?, proxy] (Chrome).
  Target failures: when the last hop isn't a proxy (VPN, exit node, direct), `chain.Dial` turns refused, reset, no
  route to host and an answered NXDOMAIN into `RefusedError` (`asTarget` in `targeterr.go`); a DNS server the chain
  can't reach stays a hop failure (`hopError`). Target hosts are checked (`ValidTargetHost`: non-empty, ≤ 255 bytes, no
  control characters or spaces) before anything is dialled. Chain DNS lookups are coalesced per name and capped at 8
  in flight; once any server answered "no such host" the result is NXDOMAIN. `SetProxy` drops the resolver's idle DoH /
  DoT connections. Specs from the apps go through `chain.ParseSpec`: a request without `"hops"` is an error,
  `"hops": []` = direct (`chain`, `ruleChain`, Android `nativeStart` / `nativeRuleChain`).

## Health checks and Restart (stability review d5d9c49, `docs/stability-review-d5d9c49.md`)

- **Restart** (Home's small button at the power button on Android / iOS, ↻ next to it in the Chrome popup; shown while
  on, not while paused): a full reconnect (Android `ACTION_RESTART` → `connect()`, iOS `TunnelCommand.restart` →
  `TunnelController.restart()` in its own task, Chrome `restart` message → `Tunnel.restart` under the lock), logged
  `restart: user`. It never unblocks traffic: same TUN / utun / PAC (dead target while rebuilding), gate closed until
  the new IP passes, and until then failures block as with the kill switch on even when it is off (Android / iOS
  `restartHold`, Chrome `restarting`: cleared by the gate opening for a checked IP, Disconnect, or the restart landing
  in light Direct / a pause, which block nothing). The iOS tailnet node keeps running, except for a chain with an exit
  node: then it is restarted too.
- Engine readiness is apart from upstream readiness: a probe doesn't go through hev, so it proves nothing about it.
  Full mode is CONNECTED / "reachable again" only with a working engine (Android `engineReady()`: TUN, relay, live
  hev; proxy-only: the system proxy. iOS `engineReady`: utun found, hev alive, `hev.socksPort == relayPort`). A hev
  that didn't start is retried on its own short backoff (Android 5 s … 60 s, reconnect after 4 failures; iOS
  `ensureEngine` ~5 s) while the status says PROXY_DOWN, blocked. Android `connGen` / iOS `connGen` keep an old health
  loop or repair from reporting for a newer connection.
- A dial isn't a working connection. The Go helper's `status` keeps `conns` / `connFails` (dial outcomes) and adds
  `answered` (first downstream byte) / `unanswered` (sent data, no reply within 20 s or closed without one; all four
  start at zero with each upstream start, consumers take differences and count a counter that went back from zero;
  its host goes into `failedHosts`) over default-chain flows (`cmd/resproxy-helper/flows.go`, one outcome per flow;
  idle, refused, tailnet, rule, LAN-direct flows and flows the relay drops itself count in neither). iOS and Chrome
  helper mode clear failure streaks only when `answered` grows (Chrome `helperDelta` falls back to `conns` for an old
  helper). Android's relay does the same in Kotlin: the 20 s no-reply timer starts at a flow's first upload byte
  (`relayCounted`), and the proxy-only system proxy counts outcomes too (`LocalHttpProxy(health = …)`; check proxies
  don't).
- Failure streaks consume each event once, whatever the tick timing: Android `RelayHealth.streak(afterSeq)` (one
  sequence, monotonic times), Chrome `RequestQueue` + `FailureStreak` (`core/health.ts`). Repair still needs ≥ 3
  failures on ≥ 2 hosts over 20 s with no success.
- Engine stall = apps' upload with no new relay connection and no relay bytes for 30 s (> 8 KB of demand, summed
  across ticks; Android `EngineStall`, iOS ResProxyCore `EngineWatch`); an idle open connection no longer hides it;
  not with the gate closed (Android: nor with a UDP association); at most one verdict per 2 min on both, since each
  restarts hev (fake-IP table) and apps' UDP that never reaches the relay can look like demand. An engine that keeps old flows moving but drops new
  ones is still not detected (that would need a new-flow counter inside hev).
- One failed periodic probe shows "checking again" and is confirmed after ~8–10 s instead of a full interval; PROXY_DOWN,
  repairs and rotation still need two.
- Rule chains that fail to start retry per chain with backoff (5 s … 2 min; Android `RuleRunner.retryDelayMs`, iOS
  `Backoff`, not for `RuleConfigError`), cancelled by rule changes and teardown; their sites stay refused meanwhile.
  Android runs retries under the runner's lock; iOS `apply` cancels and awaits retries in flight before rebuilding.
- iOS app status polling: one poll at a time, 3 s timeout, late replies ignored (`StatusPoll`,
  `VpnSwitch.send(timeout:)`); after 5 s without a valid reply (not while iOS still reports connecting) Home says "Tunnel status unavailable" instead of the
  last status. Light Direct with the tailnet off says just "Direct" (both apps; "tailnet connecting" / "on" otherwise).
- Chrome `log.ts` `flushLog()`: tests call it before removing their fake `chrome`.

Bug hunt of 22 Dec 2026 (`docs/bughunt-2026-12-22.md`), rules that follow from it:

- **A chain change is never a session swap.** What was built is remembered in parts (Android `TunnelKeys(tun, chain,
  upstream, check)`, iOS `Keys`, Chrome `builtWith` routing / chain / upstream / check); only what was really built may be
  recorded, with the keys read before building. `switchSession` / `swapUpstream` build the whole chain when the chain part
  differs, and automatic switches pass the gate generation they were decided at. Android refuses a build whose hops
  aren't the chain's (`sameHops`). iOS drops the old chain with the bridge command `stopChain`.
- Repairs, and a failed exit-IP lookup (not with warn only / no proxy), close the gate. After every outage the IP is
  checked again. While all is well the exit IP is looked at quietly every 5 min (Android `startIpLook`, iOS
  `exitWatchLoop` / `ExitWatch`, Chrome `ipCheckedAt`); two answers that agree on another IP start a real check. Reports
  with verdict UNKNOWN are never cached (all platforms).
- Android "blocked" means a TUN is held: `holdTraffic` builds one after a connect that failed without any;
  `TunnelStatus.direct` = none is held. With the kill switch off `onProxyFailure` tears down in its own job (callers may hold
  `lock`). `interruptWaits()` before taking the lock for anything that shouldn't wait for an exit node. Timers use
  elapsed time.
- VPN handshake lost: after two repairs without a fresh one the next takes another Mullvad server (Android `LostVpn`, iOS
  the same; active chain only).
- Rule chains are watched for as long as they run (every 2 min, sooner after a network switch), rebuilt with backoff, and
  get a new session when their exit is dead (never for a kept IP or the active chain's place).
- Android secrets that can't be read throw `SecretsUnreadableException` (`SecretStore`), never "none": use `accounts.all()`
  where a missing account matters (exports, pushes; the `accounts` flow is for the UI), `accounts.applyFetched` for API
  results; `overwrite = true` only in the backup import.
- Android UI: start jobs with `rememberSafeScope()` (`ui/SafeScope.kt`), never `rememberCoroutineScope()`: an exception in
  that one ends the process and the VPN with it. Effects that read secrets use `orNull`.
- Android proxy-only mode sets a DNS server that nothing answers on purpose (without one apps ask the network's).
- Android process start (`App.onCreate`, `AppContainer`) must stay light: Android kills a process whose service hasn't
  started in 20 s, VPN included, and right after an app update the code runs uncompiled on a busy phone (seen on a Pixel 2
  XL: megabytes of cached location JSON parsed on the main thread; the dead man's alarm brought it back ~50 s later).
  Read big files when they are needed, off the main thread (`ProviderLocations.load`, `LocationCacheTest`).
- Light DNS (Android `DnsLimiter`): 32 lookups in flight, SERVFAIL beyond; idle associations are closed.
- Go: `chain.AcceptLoop` for every listener; `WG.Stop` waits for running dials; proxy dials are bounded (20 s); split-DNS
  servers on tailnet addresses only through the tailnet (`dialSplit`); `rules` drops connections whose route changed
  (`dropRerouted`); `copyPooled` for relays; exit-node and device dials are counted apart (`worstDials`); strings from
  Java go through `jniutf.Standard`; error texts the apps log have the site replaced by `‹site›`.

## Providers and proxy types

- `Provider.types` (Android `Models.kt`, Chrome `PROVIDER_INFO`, iOS `Provider.types`) is the one capability table:
  IPRoyal residential / ISP / mobile, Geonode residential / ISP, mobileproxy.space mobile. UIs list `Provider.shown`
  instead of hard-coding providers. Adding a provider = a table entry, an `Account` intro / API fields, balance parsing.
- One `Account` per provider: residential login + `proxies` (ISP / mobile `StaticProxy` entries, encrypted with the
  account; added by paste, "Load from file" (text or CSV export, same parser) or the provider's API) + API tokens.
  All of it travels in backups; each device keeps its own `proxyId` on import. Settings only hold the selection (`provider`, `proxyType`, `proxyId`).
  Pasted proxy lines accept bracketed IPv6, `@` in passwords and `user:pass:host:port` (shared vector `providers.json` → paste).
- Static proxies are used verbatim (no targeting, no sessions). New IP: ISP → next proxy of the account; mobile → GET its
  `rotateUrl` and re-check after ~15 s. `keepIp` (default ISP) disables every automatic change (auto-rotate, the dead
  exit-node switch); every UI asks twice before New IP and picking another IP, Android also before switching product or
  (residential) location. Android's notification "New IP…" opens the app when the IP is kept. IPRoyal's API rotation
  link (`apid…/4g/rotate-ip/{key}`) is sent as a POST with `apiToken2` (Android, Chrome; iOS still a plain GET).
  Change-IP links are judged by the parsed URL, never by substrings: the IPRoyal API token goes only with an IPRoyal
  proxy and only to `https://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/…` (Android `Providers.isIproyalRotateUrl`);
  iOS parses the host (`URLComponents`) and adds `format=json` only for `changeip.mobileproxy.space`.
- Chrome balances belong to the account they were fetched with (`apiIdentity` in `core/providers.ts`: everything but the
  proxy list, compared in memory only, never stored or logged): `refreshBalances` shares a fetch only for the same
  account and drops an answer whose account changed meanwhile, proxy expiry / `importProxies` re-check inside the
  save, and every account save goes through `saveSecrets` (`main.ts`) → `accountsChanged`, which removes a changed
  provider's saved figures (`test/balances.test.ts`).
- Balances (`provider/Providers.kt`, Chrome `core/providers.ts` + `background/balances.ts`, iOS `Providers.swift`):
  IPRoyal residential traffic (`resi-api /v1/me`), IPRoyal ISP order expiry (`apid` orders, product 9, `apiToken2`),
  Geonode traffic left (`totalBandwidthInGB` × 1e9 − `default`, which is bytes *used*: confirmed with a live reply on 24 Dec 2026, it was once
  shown as left; low-traffic alert as IPRoyal), mobileproxy.space proxies + expiry + money (also imports its proxies). Fetched about every
  30 min (after a failure again from 2 min on); Home shows it on the route card's Proxy row
  (Android: `KeepAliveJob`; Chrome: `balances` alarm; iOS: app + tunnel); low-balance alerts (`lowTrafficMb`; also 5% of the
  traffic bought, Geonode only: `trafficTotalBytes`; only the lowest limit crossed is due) once per crossing (notified
  keys stored, re-armed when the condition clears). Not in backups. Endpoints and quirks: `shared/FORMAT.md` → Balances.
- Confirmed with live replies (24 Dec 2026): Geonode's usage, IPRoyal's `/me` and ISP orders (`proxies` = objects with `ip`;
  the docs are wrong about optional parameters). The other provider APIs are not (no credentials when written): parsers follow the docs and
  `shared/test-vectors/providers.json`. ISP proxies are
  pasted (`host:port:user:pass` lines) and the API only supplies expiry, matched by host.
  It needs `apiToken2` (Main API token); without it Home says so (`expiryHint`, all platforms). Expiry warnings: `lowDays`,
  default 5 (schema 5 upgraded the old 3).

## Android traffic path

```
apps → TUN (VpnService) → hev-socks5-tunnel (native, JNI) → LocalSocksServer relay (127.0.0.1)
     → ChainEngine front (Go SOCKS5 127.0.0.1, random login) → chain: [WireGuard netstack →] proxy (SOCKS5 / HTTP CONNECT)
                                                  └ tailnet targets → tailnet SOCKS5 front 127.0.0.1 → tsnet → peer
tailnet peer → tsnet (fallback TCP handler) → TUN address 198.18.0.1:port (all-interfaces listeners) | 127.0.0.1:port (opt-in)

light Direct / pause with the tailnet (tailnet-only VPN): TUN routes 100.64/10 + fd7a:115c:a1e0::/48 only, DNS 100.100.100.100
apps → TUN → hev → LocalSocksServer (no upstream) → tailnet SOCKS5 front → tsnet → peer;  UDP :53 → TailnetDns (relay)
```

- hev **always** talks to our Kotlin relay (`net/LoopbackServers.kt`), never directly to the proxy, so `RelayHealth`
  sees whether apps' connections actually get answers. The relay reaches the internet only through the Go chain
  engine (`net/ChainEngine.kt`, `native/wgbridge/engine.go`, `internal/front`): a SOCKS5 front on 127.0.0.1 whose port
  stays across rebuilds and which dials every CONNECT through `internal/chain` (the same engine as iOS). Its replies:
  1–8 = the last hop couldn't reach the target (`SocksRefusedException`, a target failure), 0x81 = proxy login refused
  (`ProxyAuthException`), 0x80 = a hop failed (`ChainException`, text from the engine's status): only 0x80/0x81 count
  against the chain's health. The front refuses an empty login, and a SOCKS domain with control characters gets reply
  4. It closes the upstream side with the client: a replaced chain closes both, and once one direction ends the other
  gets 30 s to drain. The relay itself wants a random SOCKS5 login per start (`LocalLogin`, written into hev's config;
  only method 2, 15 s handshake timeout), so other apps on the phone can't use it; the app's own check proxies
  (`httpProxy`, rule-chain check proxies) want a random token (`LocalProxyAuth`, sent preemptively by OkHttp, 407
  without it). Proxy-only's system proxy can't (apps send no credentials). Hostnames the first hop needs (VPN endpoint, or the proxy without a VPN) are resolved in
  Kotlin (`Resolver`, DoH fallback) on every build and repair; behind the VPN its DNS resolves the proxy's. The proxy
  handshake time (`proxyPingMs`), VPN handshakes and ping come from the engine. UDP ASSOCIATE is passed through only to
  a SOCKS5 proxy that is the whole chain (`Upstream.udpEndpoint`; the engine is TCP only).
- hev keeps running across repairs, network switches, rotations and upstream settings changes: the relay
  (`LocalSocksServer`) keeps its port and only its `upstream` is swapped (null = refuse while rebuilding). Only
  `tunnel engine …` repairs and full reconnects restart hev. See the fake-IP gotcha below.
- The app excludes itself from the VPN (`addDisallowedApplication(packageName)`), so relay, WireGuard,
  reputation and Mullvad API sockets go direct. With `ONLY_SELECTED` split mode the app simply isn't in the
  allowed list.
- Proxy-only mode: a system HTTP proxy points at `LocalHttpProxy`; apps that ignore it hit an unread TUN and
  are blocked. The system proxy and the TUN are set up before any upstream I/O (the proxy starts with no upstream and
  refuses); upstream rebuilds swap its `upstream` and keep its port and the TUN.
- `LocalHttpProxy` is also how the app does its own exit-IP checks and probes through the proxy.
- **Tailnet** (`vpn/TailnetController.kt`, `net/Tailnet.kt`, Go `internal/tailnet`): ResProxy's own Tailscale node,
  tsnet in `libwgbridge.so` (userspace netstack, no TUN). The service runs while ResProxy is on (`wasConnected`), and
  the node runs while the service runs and `tailnet.enabled` (per chain, see Chains). It
  has its own lifecycle and lock: repairs, reconnects, rotations and `fail()` never touch it. The light Direct tunnel
  and a pause use the **tailnet-only VPN** (`connectTailnetOnly`; once also the proxy-off mode, phase `TAILNET_ONLY`,
  no longer produced): TUN routes `Routes.TAILNET`
  only, DNS server `Tailnet.DNS` (100.100.100.100, inside 100.64/10), hev + relay with no upstream, gate or health loop,
  everything else direct. The relay answers its UDP associations itself (`localDns`): DNS only, via `net/TailnetDns.kt`
  (tailnet names from Go's `Node.Lookup`, the rest from the network's resolver, `DnsResolver.rawQuery` on API 29+). No
  split tunnelling there (all apps but ours). `ACTION_CONNECT` turns ResProxy on (also "Add this phone"); Always-on turns it on, sticky
  restarts and `ACTION_RESUME` (keep-alive) bring it back only if it was on and nothing runs; the tailnet toggle only
  edits the active chain (the node follows, light Direct / a pause reconnect for the routes). Connecting without a proxy
  account turns it back off (no retry loop; the Tailnet page shows why). "Remove this phone" turns the tailnet off in
  every chain (`tailnetOffEverywhere`; an exit-node chain keeps it and stays broken until the phone joins again). Both relays (`LocalSocksServer`, the proxy-only
  `LocalHttpProxy`) ask `TailnetController.route()` first, before the gate, the fake-IP / LAN checks and relay health:
  matching targets (100.64/10, fd7a:115c:a1e0::/48, names under the MagicDNS suffix, bare peer names) go to the Go
  SOCKS5 front, which dials **only known peers** (never tsnet's `Server.Loopback`/`UserDial`: those send non-tailnet
  addresses straight out of the app, past the proxy). While enabled but not running, tailnet IPs, names under the last
  MagicDNS suffix and the last peers' bare names get reply 4 (`Tailnet.Down(suffix, names)`). Tailnet
  sockets are exempt from `closeConnections()` (rotations don't drop SSH sessions) and counted apart from proxy usage
  (`counters()` subtracts them from hev's totals). Inbound: TCP to the node's IPs goes to the TUN address (only
  services bound to all interfaces accept, like with the Tailscale app) or, for `loopbackPorts`, 127.0.0.1. The
  node's underlay (control, DERP, peer UDP) goes direct, the app being outside its VPN. TCP only.
  Subnet routes (`tailnet.acceptRoutes`, default on; Go side as on iOS: `RouteAll`, routed addresses match
  `nativeIsTailnetHost`, dialled only via a peer): the controller remembers the accepted routes in
  `files/tailnet_routes` (`routes` flow, `tunRoutes()`), and the TUN adds them (`Routes.subnets`) on top of the
  LAN-bypass complement or the tailnet-only ranges; with LAN bypass off or lockdown the whole space is routed anyway.
  Android can't change a TUN's routes in place, so when the routes grow beyond what the TUN carries the service
  rebuilds it (`reconnectAsync`, debounced 3 s; in proxy mode that restarts hev, see the fake-IP gotcha). Routes that
  went away stay until the next rebuild (proxy mode: the relay connects their addresses directly as LAN, as LAN bypass would; tailnet-only: refused).

## Chrome traffic path

```
tabs → Chrome proxy (PAC, chrome.proxy) → residential proxy (HTTP, auth via webRequest.onAuthRequired)          direct mode
tabs → Chrome proxy (PAC) → resproxy-helper 127.0.0.1 (token auth) → [WireGuard netstack →] proxy (SOCKS5/HTTP)  helper mode
```

- `background/tunnel.ts` is the `ProxyVpnService` counterpart (connect, gate, check + auto-rotate, health + repair,
  live settings). Runtime state lives in `chrome.storage.session` so it survives service-worker restarts; the UI reads
  the status from there.
- `Tunnel.resume(trigger)`: `startup` (onStartup), `installed` (onInstalled: install, update, reload), `wake` (script
  evaluation). A browser start and an extension reload both clear `chrome.storage.session`. With an empty session,
  `wake` does nothing and the event decides from `wasConnected`: after a reload or update, reconnect; after a browser
  start, reconnect only with auto-connect. Decision and cleanup run under the lock. `connect(user)`: only the popup's
  Connect passes `true`; then a setup problem (no account, unsupported chain, helper missing, unreadable secrets,
  another extension holding the proxy) turns ResProxy off with the reason. Every other connect (resume, repair,
  reconnect) goes to PROXY_DOWN with the dead PAC and the gate closed, and retries (Android's `proxyJustTurnedOn`);
  with the kill switch off it disconnects. Prefs apply live: `useHelper` rebuilds the upstream, `webRtcProtection`
  is applied at once. A fourth trigger, `late`: an empty session with no event within 10 s (extension switched off and
  on) decides by itself; `onEnabled` counts as `installed`, `onInstalled` with `chrome_update` is ignored.
- An unanswered lifecycle command drops the helper process; repeated exits back off to 60 s. `restarting` lives in `rt`
  (survives a worker restart). `goesDirect` in `core/pac.ts` must mirror the PAC (a test compares them).
- `loadSecrets` throws `SecretsUnreadableError` when the encrypted blob can't be decrypted (never "no accounts");
  `updateSecrets` won't overwrite it, except for a backup import or Settings → Backup → Clear saved accounts.
- Pages never get secrets. The `state` message masks passwords, API tokens / keys, change-IP links and WireGuard
  Private/PresharedKey lines (`core/mask.ts`: `••••••••` + a 4-hex fingerprint); the save messages swap an unchanged
  placeholder back to the stored value. New secret fields must be added to the mask lists.
- Chains: Chrome builds only [PROXY] and [VPN, PROXY] (`chromeChainProblem` in `core/models.ts`). Any other active
  chain (exit node, direct, VPN only) is refused at connect and on rebuilds, never flattened. The popup has a Chain
  select (2+ chains, or an unsupported active one) that marks the others "(phone only)". Rules are only stored.
- The PAC is set before any upstream I/O (first a dead `127.0.0.1:9` target) and only cleared on disconnect / kill
  switch off. It only does string matching (no `dnsResolve`), so evaluating it can't leak DNS. It always sends the
  extension's own check hosts (`CHECK_HOSTS` in `core/reputation.ts`: probe, IP echo, reputation APIs, DoH; subdomains
  included) to the proxy, before the LAN and split checks, so split tunnelling never makes the check see the real IP.
- Another extension taking the proxy settings (`chrome.proxy.settings.onChange` + every health tick): PROXY_DOWN with
  a message, gate closed with the kill switch, and a repair re-applies the PAC once control returns.
- Incognito: the worker checks `chrome.extension.isAllowedIncognitoAccess()` at connect. Without it, incognito windows
  go direct: `status.incognitoDirect`, a popup warning and a link to the extension's page.
- The traffic gate is declarativeNetRequest **session** rules (`gateRules()` in `background/browser.ts`, ids 1–20):
  tab page loads redirect to `blocked.html`, and every other request is blocked, with or without a tab (a site's
  service worker, prefetch). Only this extension's own requests pass (priority-3 allow `{initiatorDomains: [extension
  id], tabIds: [-1]}`). LAN (with LAN bypass) and split-excluded sites get allow rules for all resource types, page
  loads included. LAN regexes match whole hosts only (`…(:port)?([/?#]|$)`), and only the bare `fritz.box`. A site's
  service worker can still answer navigations from its cache (no network); extensions can't stop that.
- `blocked.html` is web-accessible with `use_dynamic_url` (web pages can't fetch or open it; the DNR redirect still
  works). It keeps the hash byte for byte (`location.hash.slice(1)`, never decoded) and goes on by itself only after it
  has seen the gate closed. Opened any other way, it offers a link.
- Helper mode is used when the helper is installed (and `prefs.useHelper`), and is required for VPN chaining and
  SOCKS5 with a password. Without it IPRoyal/Geonode silently use their HTTP gateway. The helper also does the
  extension's direct API calls (`fetch`, like Android's sockets outside the VPN), system-resolver DNSBL lookups,
  ICMP pings and byte counting; it exits when Chrome closes the native port. Its `fetch` answers at most `max` bytes
  (default 256 KiB, never above 900 KiB, beyond that code `tooLarge`); the native-messaging writer replaces any reply
  over 1 MiB with a `tooLarge` error for that id, because Chrome drops a host whose message is bigger. The local proxy
  refuses an empty token.
- Reputation and IP-echo requests from the worker go through Chrome's proxy (so through the exit IP); with the
  helper, reputation APIs go direct first.

## iOS traffic path

```
apps → utun (NEPacketTunnelProvider) → hev-socks5-tunnel → Go relay SOCKS5 127.0.0.1 (gate) → [WireGuard netstack →] proxy
                                                                   └ tailnet targets (before the gate) → tsnet Node.Dial → peer

light Direct / pause with the tailnet (tailnet-only tunnel): utun routes 100.64/10 + 198.18/15 + fd7a:115c:a1e0::/48 only,
DNS hev mapdns 198.18.0.2 for matchDomains [MagicDNS suffix, device short names]; apps → utun → hev → relay (no upstream) → tsnet
```

- The tunnel extension links `cmd/resproxy-helper` built with `GOOS=ios -buildmode=c-archive` (`bridge_ios.go`
  exports `ResProxyCall(json)`): the same commands the Chrome extension sends over native messaging, plus `socks`
  (SOCKS5 front for hev, random user/pass) and `gate`. The iOS build's gate starts closed and closes again whenever
  the upstream stops and at the start of every `start` / `chain`, so a new chain carries traffic only after the tunnel
  opens the gate for it; the Chrome helper's gate is always open. Lifecycle commands (`start chain upstream stop socks
  gate closeConns rules ruleChain ruleChainStop ruleGate`) run one at a time in arrival order (`lifecycleCmds` in
  `main.go`, plus `state.life`); other commands run concurrently. The SOCKS front and the local proxy refuse empty
  credentials or token. `fetch` with `proxy: true` goes through the exit IP, ungated (the tunnel's own checks).
- `Tunnel/TunnelController.swift` is the `ProxyVpnService` port (connect, gate, check + auto-rotate, health + repair,
  live settings via a Darwin notification, path monitor for network switches). hev reads/writes the utun fd directly
  (`TunFd.c` finds it). The extension's own sockets (Go, Mullvad API, reputation, DNSBL) never go through its tunnel.
  Teardown closes the relay's gate (`gate {open:false}`) before `stop`; `Bridge.call` sends `gate` / `ruleGate` on a
  serial queue. A failed exit-IP lookup blocks traffic unless warn only.
- Network settings are applied (traffic captured) before any upstream I/O; reapplying them keeps the same utun, so
  reconnects/repairs don't leak. Kill switch on also sets `includeAllNetworks` on the VPN configuration; LAN bypass
  sets `excludeLocalNetworks` plus excluded routes, and the relay connects private IPs / local names directly.
- No UDP: the relay refuses UDP ASSOCIATE (apps fall back to TCP); DNS is hev's fake-IP mapdns (198.19/16, one /18
  slice per hev start, see the gotcha).
- hev keeps running across repairs, network switches, rotations and upstream settings changes, as on Android: the
  bridge's `start` replaces only the upstream (and WireGuard); the SOCKS front keeps its port, and `socks` with the
  same user/pass returns it (`startUpstream` reuses them while hev runs). While the upstream is down the front refuses
  connections (`route()` in `proxy.go`, never an old or unchained upstream) and refuses fake IPs with reply 4. Only
  `tunnel engine …` repairs, hev's thread ending by itself (`Hev.died`) and full reconnects restart hev.
- App ↔ tunnel: settings JSON in the App Group (`group.dev.resproxy`), secrets in the Keychain (access group
  `$(AppIdentifierPrefix)dev.resproxy.shared`), commands and status via `sendProviderMessage` (`TunnelMessage`),
  last status / usage as files in the App Group. `SharedStore.updateSettings` holds a `flock` on `settings.lock` in
  the App Group across processes and never overwrites a `settings.json` it can't read.
- ISP / mobile: as on Android (New IP per type, mobile change-IP link with a 15 s wait inside the check task, kept IPs).
  The tunnel refreshes balances about every 30 min and posts low-balance notifications; balance calls and the change-IP GET
  go direct (not through the VPN chain). No dead exit-node session switch on iOS.
- The ISP / mobile / balances code (Dec 2026) was written on Windows without a Swift compiler: build it on the Mac and
  regenerate `backup-ios.txt` (`WRITE_VECTORS=1 swift test`) before relying on it.
- Not on iOS: per-app split (needs MDM), proxy-only mode, site split, tailnet inbound (`acceptInbound`,
  `loopbackPorts`: iOS apps rarely listen and are suspended in the background; peers' connections are refused, ping
  answers). Their fields stay in settings for round trips.
- **Pause** (Home → Pause, widget, Control Center, Shortcuts): proxy off for 5 / 15 / 60 min (1 min … 24 h), traffic
  direct with the real IP, the tailnet keeps its routes (tailnet-only settings; without the tailnet `capture: false`),
  phase `PAUSED` (not `isActive`, so repairs / path monitor / settings rebuilds do nothing), `status.pausedUntil`. The
  end time is stored in the App Group (`pause.json`, `SharedStore.pausedUntil`), not in settings; every `connect()`
  (retries, extension restarts, on-demand) re-enters the pause until then, and the tunnel's `pauseTask` connects when
  it ends. Resume / Connect / `proxyOn` end it; Disconnect, `proxyOff` and a user stop clear it. Kill switch on:
  `includeAllNetworks` would block the direct traffic and can't be changed from inside the tunnel, so `VpnSwitch.pause`
  restarts the tunnel with it off; it is set again only at the next connect from the app or a widget / intent (a pause
  that ends by itself keeps it off until then; the tunnel's own routes still capture everything).
- **Tailnet** (`Tunnel/TailnetNode.swift`, `ResProxyCore/Tailnet.swift`, Go `cmd/resproxy-helper/tailnet_ios.go` +
  `tailnet.go`, `internal/tailnet` with `NoSocks`): tsnet runs inside the packet tunnel (only the iOS build links
  tailscale; the Chrome helper doesn't). The relay asks the tailnet router first (`tailnetRoute` in `serveSocks`),
  before the fake-IP check, the gate, LAN and the upstream: 100.64/10, fd7a:115c:a1e0::/48, MagicDNS and bare peer
  names go to `Node.Dial` (known peers only). Those connections live in `tailnetConns`: never closed by `closeConns`,
  rotations, gate changes or `setUpstream`, counted apart (`tailnetUp/Down` in `status`, subtracted from usage).
  Starting / enabled but not running: `tailnetDown` answers reply 4 (never the proxy), also for names:
  `*.<MagicDNS suffix>` and the devices' bare names, from the bridge command `tailnetNames {suffix, names}` (the tunnel
  sends `Tailnet.downNames` from the saved `tailnet.json` at start and on tailnet changes) and from what the node last
  had in this process (`Node.Names()`, kept across start / stop / status). Bare names are only for this tailnet's own
  devices (under its MagicDNS suffix, not shared in: `ShareeNode`); on a clash the first by sorted DNS name wins (both
  apps). `TailnetNode` has its own lock,
  debounced restarts on settings (1.5 s), the crash marker `tailnet_starting` in the App Group (cleared after 60 s or by
  a node that ran; present at the next start = wait 2 / 4 / 8 min and try again, the count kept in the marker, off
  with a message after 3 crashes in a row), retries a start that failed (5 s doubling to 2 min, at once after a network
  switch; before, "Couldn't start" stayed until the tailnet was turned off and on), and publishes `tailnet.json`.
  Dial watchdog: the node reports dials to known devices that failed since the last one that worked (`dialFails`,
  `dialError`, `dialFailingAt` in its status; a peer that refuses or resets counts as a working dial; dials to an
  unknown target refresh the peer table at most once a second, one at a time, an IP literal only when the table is
  older than 3 s); `TailnetNode.watchDials` logs them and, after ≥3 failures to ≥2 different addresses over ≥45 s,
  dumps the node's log tail into diag.log and restarts the node once per run of failures (at most every 10 min; seen:
  tailnet hung after several Wi-Fi ↔ cellular switches until turned off and on). Within 3 min of a network switch it
  restarts after ≥3 failures over 15 s, even to one address (a camera behind a subnet router). Android: the same
  rules in `DialWatch` (`TailnetController`), start retries in `StartBackoff`; the last names are in `files/tailnet_names`.
  The node runs while the tunnel runs and `tailnet.enabled` (per chain, see Chains); Disconnect stops it with
  everything else (the old tailnet-only mode, `connectTailnetOnly` / `startTailnetOnly` / `mode: tailnet`, is gone;
  `tailnetOnly` now means the light Direct tunnel or a pause). With the kill switch on, `includeAllNetworks` is off for
  a pause and light Direct (`saveManager(proxy:)`, `VpnSwitch.lightChanged`). Secrets: auth key and node-state key (hex AES-256) in the shared Keychain
  (`tailnetStateKey()` throws while the Keychain is unreadable and creates a key only when none exists),
  node state encrypted in the App Group's `tailnet/`; `tailnet_joined` holds the name once it ran logged in (setup UI
  until then); `clearTailnet()` on "Remove this phone". None of it in backups. App: `TailnetView.swift` (setup with auth
  key or browser, joined view, Advanced) and the Home card; status comes with every `TunnelReply` (`tailnet`).
- **Subnet routes** (`tailnet.acceptRoutes`, default on; Android too, see its tailnet bullet): the node sets tsnet's `RouteAll` pref on
  every start (both ways; tsnet's default is per OS). Peers' primary routes are in the status (`routes`, per peer too)
  if they are private unicast prefixes (`subnetRoute`): inside 10/8, 172.16/12, 192.168/16 or fc00::/7, not /0, not
  overlapping 100.64/10, fd7a:115c:a1e0::/48 or 198.18/15; public, loopback, link-local and multicast routes are refused
  (`acceptPublicRoutes`, off, no setting yet). `IsTailnetHost` / `resolve` accept addresses in
  them, so the relay sends e.g. 192.168.1.2 to the node before the LAN check. Peers (tailnet IPs and routed addresses
  alike) are dialled only through `netstackDial`: it requires tsnet's `UseNetstackForIP`, then calls `NetstackDialTCP`,
  never `srv.Dial`, which falls back to an OS socket for an address no peer routes, out past the proxy.
  The tunnel routes them in: tailnet-only adds them to `includedRoutes`; proxy mode with LAN bypass carves them out of
  the excluded private ranges (`Tailnet.excluding`, `Cidr.subtracting`) and includes them. Route changes reapply the
  network settings (same utun, hev keeps running). A route that covers the network the iPhone is on (its en*
  interfaces' subnets, `localNetworks()`, `Tailnet.routesOffLocal`, re-checked on every path update and 3 s later) is
  left out of the tunnel (only the local network's part of it; a local network wider than a route keeps the route): at home, a subnet router sharing the home LAN pulled the LAN into the tunnel and broke the
  Apple Watch (its link through the iPhone, `terminusd` on utunN, failed with "No route to host": no weather, no Watch
  apps' internet) plus AirPlay and other local UDP. Android doesn't do this yet (there the LAN still goes through the
  subnet router at home).

## Control RPC (Android, merged Dec 2026 from Vahe's `feature/tailnet-control-rpc`)

- `native/wgbridge/internal/control` is the bounded HTTP command/receipt bridge. `internal/tailnet/control.go`
  serves it directly on tsnet TCP 8443 with TLS 1.3 and exact pinned-client mTLS, never on a local/Wi-Fi socket.
  While the RPC is on (`Node.controlWanted`), 8443 is kept from inbound forwarding even if the listener failed;
  off, 8443 forwards like any port. Tailnet startup failures in RPC do not fail the VPN.
- **Off by default**: the setting `tailnet.controlRpc` (`shared/FORMAT.md` → settings; on every platform's model for
  round trips, used only by Android), Settings → Remote control → Enable RPC. It travels in backups; a config push
  never changes it on the receiver (kept like `acceptInbound`); "Remove this phone" turns it off (the pairings go with
  the node's directory). `ControlRpc` (launched by `TailnetController.bind`) applies it through JNI while the node
  runs; toggling closes/recreates only the RPC listener (and its volatile commands/receipts), never the tailnet or
  VPN. Pairing alone cannot enable RPC; no policy file means no listener.
- Pair via `scripts/pair-control.py` using authorized ADB/debug run-as, only for the foreground Android user.
  Public pin/role policy: `files/tailnet/control-clients.json`; exported public server certificate:
  `files/tailnet/control-server.pem`. Private TLS identity: `files/tailnet/control/state.enc`, encrypted under
  the tailnet state key. None of these travels in backups or pushes.
  `adb exec-out` exits 0 whatever the device command does, mixes stderr into stdout and never closes stdin: the
  script passes the policy as base64 in the command line, checks end markers and reads the policy back.
  Removing the last pin deletes the file (an empty client list is an invalid policy).
- `vpn/ControlRpc.kt` follows the setting (off = no polling, no JNI); while on it polls every 250 ms: publishes an allowlisted snapshot and dispatches commands via JNI. Commands
  still drive the legacy fields (location, `chainEnabled` / `vpnExit`), which `reconcile` pushes into the active
  chain: `location` needs a PROXY hop (`no_proxy`), `vpn` refuses a VPN behind an EXIT hop (`unsupported_chain`),
  `connect` wants an account only when the chain has a proxy (as Home). `disconnect` = ResProxy off, which stops the
  node and so the RPC itself: the phone is unreachable until turned on locally. It also publishes the active
  provider's location catalog (`Tailnet.controlLocations`, only when it changes or a new node runs), served read-only
  as `GET /v1/locations` and `/v1/locations/CC`. Never serialize whole settings, profiles, accounts or raw errors.
- Roles are read/control. Pins are checked on TLS, every request and queued dispatch with one rule (`Policy.roleOf`):
  the first entry with the pin decides, and an unknown role pairs nothing. Receipts are capped at 64 per client and
  1024 in all. `pair-control.py` writes only after it read the policy completely; only a missing file counts as "no
  policy". tsnet's login URL is redacted from the node's log (`redactAuthURL`). Receipts are volatile:
  ten-minute deduplication, 30-second queued expiry, new instanceId on listener restart. `dispatched` means
  submitted to Android, never a checked connection. Phone behaviour a poller sees: docs/CONTROL-API.md.
- Protocol/provisioning: `docs/CONTROL-API.md`; control-center prompt: `docs/CONTROL-CENTER-HANDOFF.md`. Go tests
  include mTLS/role/revocation/queue and an HTTPS exchange between two tsnet nodes. Race checks:
  `CGO_ENABLED=1 go test -race ./internal/... ./cmd/resproxy-helper/...` (passes). Tested on the emulator against
  `cmd/tailnettest` (pair, switch on, status / locations / recheck over mTLS, switch off = refused). Not on iOS (the Go code is linked there but
  never enabled).

## Invariants (don't break these)

1. **No leaks.** In full-tunnel mode the TUN is established before any upstream I/O, and it stays up across
   rotations, location and settings changes, repairs and outages. A reconnect keeps the old TUN fd open until
   the new one is established.
2. **Background jobs never crash the process.** The service scope has a `CoroutineExceptionHandler` that
   logs and reconnects; an uncaught exception would drop the VPN with nothing left to restore it.
3. **Apps only get internet through a checked IP.** `TrafficGate` (`net/TrafficGate.kt`) stays closed from
   connect, each new session and settings rebuilds until the exit IP's verdict is below the rotate threshold.
   While closed, the relay (and in proxy-only mode the system proxy) holds new connections for up to 8 s,
   then refuses them, and drops open ones when an IP turns out bad. The app's own checks use a separate,
   ungated `httpProxy`. Auto-rotate has **no limit** (10 quick tries, then one every 20 s; `maxRotations` is
   unused, kept for backups): once on, the tunnel keeps trying until an IP passes. Only a bad IP with auto-rotate
   off leaves traffic blocked until "New IP". Failed or UNKNOWN checks are retried by the health loop. Turning
   checks off opens the gate. Tailnet traffic is the deliberate exception: it never uses the exit IP, so it skips the
   gate (and works while the proxy is down, as long as the relay runs). So is the light Direct tunnel (Chains → Direct
   with the tailnet): apps go out directly with the device's own IP, which is only checked (warn only).
   Warn only (`badIpAction = WARN`, and always when the chain doesn't end in a proxy: nothing can change a VPN's
   or exit node's IP from here): the gate still waits for the check, then opens whatever the verdict, with
   `ipWarning` in the status. A chain without a proxy doesn't wait at all: the gate opens once the probe went
   through the chain and the IP is checked in the background (iOS and Android).
   Every platform's gate ignores a check that began before the last block (gate generation: Android / iOS / Chrome
   `gateGen`; every `blockTraffic()` bumps it, `allowTraffic(ip, gen)` / iOS `allowTraffic(_:gen:)` opens only if no
   block happened since). Android: `repair()` closes the gate before rebuilding, the check after it reopens it; the
   check uses what was built (`profile.proxy`, `warnOnly`), not live settings, and changing Block / Warn only,
   `recheckOnConnect` or `rotateThreshold` re-checks (`Keys.check`). Chrome direct mode can't drop open connections
   (open tunnels and WebSockets survive a gate close or rotation; extensions can't close Chrome's sockets, only new
   requests are blocked); helper mode closes them (`closeConns`).
4. **Kill switch** on (default): failures put the tunnel into `PROXY_DOWN` with traffic blocked, and it keeps
   retrying. Off: traffic goes direct while it keeps retrying. It doesn't apply to the light Direct tunnel (nothing
   there is meant to go through a proxy).
5. **On stays on.** Once the user turns the tunnel on (`wasConnected`), only Disconnect (app, notification, tile) or
   losing the VPN permission (another VPN app, system settings) turns it off, the tailnet included (it runs only inside
   the tunnel, per chain). Every other failure retries forever: `fail()` keeps the service in the foreground (`PROXY_DOWN` "… — retrying") instead of stopping it, the service's
   `supervise()` loop reconnects with backoff (`KeepAlive.backoffMs`: 5 s … 2 min) whenever nothing is running, and
   `DeadManAlarm` (an exact alarm the service keeps re-arming 60 s ahead; `KeepAliveReceiver` restarts the tunnel when
   it fires, i.e. when the process died), `KeepAliveJob` (JobScheduler, every 15 min, persisted, plus a one-shot after
   `onDestroy`), boot / update, opening the app and unlocking the phone (`USER_PRESENT` → `kick`) restart or hurry it. A failed reconnect keeps the old TUN
   open with the kill switch (traffic blocked, not direct). `onRevoke` with the permission still granted reconnects.
   A killed tunnel is restarted whenever `wasConnected` (alarm, job, app opened), whatever "Reconnect automatically"
   says; that setting only gates boot / app update (`KeepAlive.shouldStart`). Disconnect from the notification needs
   the phone unlocked (`setAuthenticationRequired`), the QS tile uses `unlockAndRun`.
   Everything is written to the diagnostics log (`data/DiagLog.kt`, `files/diag.log`, Settings → Diagnostics),
   including why the previous process ended (`ApplicationExitInfo`).
   iOS: once the tunnel is up, `fail()` no longer stops it: PROXY_DOWN "… — retrying" and `scheduleRetry()` reconnects
   with backoff (5 s … 2 min) in its own task. With the kill switch off, `onProxyFailure` stops the plumbing and
   reapplies the network settings without routes or DNS (`capture: false`, traffic direct) until the reconnect; it
   releases traffic in a task under the lock, only for the same `connGen`.
   Only a failure before the tunnel is up (no account, interface setup) goes back to iOS as a start error.
6. **Never fall back to an unchained connection** when the selected VPN can't be set up (`chainBroken`).
   That would show the real IP to the proxy.
7. Mullvad device keys are **per install** unless the user explicitly shares one: `MullvadAccount.device` goes into a
   backup only when "Share Mullvad device" is ticked at export (`BackupPayload.mullvadDevice`); importing it removes
   the importer's own different device from the account. Otherwise only the account number travels. Never share it
   implicitly. Both apps list the account's devices (Settings → VPN) and can remove stale ones.
   "Sign out here" forgets the local device only (it stays on the account for installs sharing it). A device removed
   on mullvad.net / by another install is detected when Settings → VPN opens and on VPN-handshake repairs; the install
   is then `signedOut` and never re-registers by itself (that would silently take a slot): connect fails with "Signed
   out of Mullvad" until the user taps Log in.
8. Secrets (accounts, VPN profiles, Mullvad, API keys, tailnet auth key) are stored encrypted with Keystore AES-GCM
   (`data/SecretStore.kt`). The tailnet node state (node key) is an AES-GCM file (`files/tailnet/state.enc`) whose key
   is in `TailnetRepository`; like Mullvad devices it is per install and never in a backup. It is written atomically
   (tmp file synced, renamed, folder synced), then copied to `state.enc.bak`; a damaged file is restored from the copy,
   an empty one with no copy starts fresh, one that doesn't decrypt is an error. The tailnet auth key is
   never in a backup either; only a config push with the Tailnet part sends it (to a device the user accepts it on). Backups are PBKDF2 + AES-GCM (`data/Backup.kt`, prefix `resproxy-backup-v1:`);
   a backup with PBKDF2 `iter` outside 1…1,000,000 is refused before deriving (Android, iOS: "This backup uses settings
   this app doesn't support").
9. Never show the proxy password, the API keys or the backup passphrase in UI or logs (including the extension's
   Diagnostics log in `chrome.storage.session`).
10. Chrome: secrets are AES-GCM encrypted with a non-extractable key in IndexedDB (`background/store.ts`); only the
   service worker writes storage (pages go through the message API in `shared/protocol.ts`).

## Layout (Android, under `android/`)

| Path | What |
|---|---|
| `app/src/main/java/dev/resproxy/App.kt` | `AppContainer` (manual DI): repos, `resolveVpn`, Mullvad login, backup export/import, migrations |
| `data/` | `Models.kt` (Account, AppSettings, ConnectionSettings, VpnProfile, MullvadAccount, `VpnExit`), `Repositories.kt` (DataStore repos incl. `VpnRepository`), `SecretStore.kt`, `Backup.kt` |
| `vpn/ProxyVpnService.kt` | TUN lifecycle, `watchSettings` (live apply), `healthLoop` (stall/handshake/engine detection), `repair`, network-change callback, reputation check + auto-rotate |
| `vpn/TailnetController.kt` | Tailnet node lifecycle (bound by the service while it runs, debounced restarts on settings, crash guard, own network callback), `route()` for the relays, `logout()`, status for the UI, `joined` (name once the node ran logged in, `files/tailnet_joined`, cleared by `logout()`; not a setting, not in backups) |
| `vpn/` other | `HevConfig` (YAML), `Routes` (LAN-bypass route complement), `TunnelState` (status + controller), `SystemHooks` (boot receiver, QS tile), `KeepAlive` (reconnect policy, `KeepAliveJob` watchdog), `TunnelNative` (JNI) |
| `net/Tailnet.kt` | JNI to the Go node, `TailnetRoute` (what the relays call), `lookup` (DNS), interface list for Go, `inRange` |
| `net/TailnetDns.kt` | DNS of the tailnet-only VPN: tailnet names answered from the node, the rest forwarded to the network's resolver (`SystemDns`); minimal DNS wire format (`DnsMessage`) |
| `net/` | `Upstream` (SOCKS5/HTTP clients, RTT samples), `LoopbackServers` (relay, HTTP proxy, `RelayHealth`), `Resolver` (system DNS + DoH), `WireGuard` (config parser + JNI), `Mullvad` (API, relay list, wg-quick builder), `X25519`, `ProxyProbe`, `LatencyProbe` (parallel ICMP ping to every Mullvad relay / profile endpoint; results sort the Settings → VPN list and the home VPN picker) |
| `provider/` | Credential presets per provider (`Presets.kt`, `StaticPreset` for ISP / mobile), location catalogs (`ProviderLocations.kt`), `Providers.kt` (pasted proxy lists, provider APIs, balances, change-IP link, low-balance alerts) |
| `reputation/` | Sources, parsers, `ReputationAggregator` verdict rules |
| `ui/` | Compose screens. Settings = hub (`SettingsScreen`) + pages (`SettingsPageScreen`, `SettingsPage` enum: VPN, Split tunnelling, Protection, …); building blocks `SettingsGroup` / `SettingRow` / `SwitchRow` / `Hint` in `Components.kt`; VPN page and home VPN picker in `VpnSection.kt`; Tailnet page and the home Tailnet card in `TailnetSection.kt` (until the phone has joined: setup with auth key first or browser sign-in, then "Add this phone"; after: state, routes, inbound, Advanced = name / server / 127.0.0.1 ports, remove, devices last with Mullvad nodes in `MullvadPeersDialog`); provider page (`AccountScreen`: login, ISP / mobile lists, API, balance) and home proxy / IP pickers + `ConfirmTwice` in `ProviderUi.kt` |
| `app/src/main/jni/` | ndk-build for vendored hev-socks5-tunnel 2.19.3 (symlinks replaced by file copies) |
| `app/src/test/` | JVM unit tests (no device needed). `SharedVectorsTest` reads `../shared/test-vectors` |

## Layout (Chrome, under `chrome/`)

| Path | What |
|---|---|
| `src/core/` | Platform-neutral ports of the Kotlin logic: `models` (settings, normalization, sessions, `PROVIDER_INFO`), `backup`, `presets`, `providers` (proxy lists, provider API parsing, alerts), `locations`, `reputation` (parsers, DNSBL, verdict), `vpn` (wg-quick parser, Mullvad API/relays), `pac`, `net` (IPv4 / IPv6 / host name checks), `rules` (`normalizeMatch`), `mask` (page-facing secret placeholders) |
| `src/background/` | `main.ts` (listeners, message API, catalogs, backup), `tunnel.ts` (controller), `browser.ts` (PAC, DNR gate, WebRTC, badge), `helper.ts` (native messaging client), `balances.ts` (balances every 30 min, alerts; `chrome.storage.local` keys `balances` / `balanceAlerted`), `store.ts`, `log.ts` |
| `src/ui/` | `popup.tsx` (home), `options.tsx` (settings pages), `pickers.tsx` (location, VPN), `components.tsx`, `blocked.ts` |
| `src/shared/protocol.ts` | Status type and the page ↔ worker message API |
| `static/` | manifest (version and `key` stamped by `build.mjs`), HTML, `styles.css` |
| `test/` | vitest unit tests (`core.test.ts`, shared vectors) and `e2e.mjs` (real Chromium + `cmd/testproxy`) |
| `extension-key.pub`, `extension-id.txt` | Public key fixing the extension ID `hncfepeimcljgcafphgmcjhigjcfdemc` (the helper's `allowed_origins`); unpacked installs need no private key |

## Layout (native, under `native/wgbridge/`)

| Path | What |
|---|---|
| `main.go`, `engine.go` | Android c-shared lib: the chain engine behind a SOCKS5 front (`ChainEngine.nativeStart/Stop/Status/Ping`; exit hops dial through the tailnet node, `nodeExit`) |
| `internal/front/` | cgo-free SOCKS5 front over a chain (login, coded replies, last hop error, closes a replaced chain's connections); host-tested with `internal/testproxy` |
| `tailnet.go` | JNI for `dev.resproxy.net.Tailnet` (own lock, independent of the WireGuard chain) |
| `internal/tailnet/` | cgo-free tailnet node: tsnet setup (logs off), SOCKS5 front that dials peers (and accepted subnet routes) only, inbound handler, encrypted state store, interface list from the app. `tailnet_test.go` runs two nodes against tailscale's in-process control server |
| `cmd/tailnettest/` | Throwaway tailnet for manual tests (control server, DERP/STUN, peer `hostpeer` with HTTP on :8080; stdin `dial ip:port`) |
| `internal/chain/` | Chain engine (`chain.go`: Spec / Build / Dial / Probe, `dns.go`: resolver through the chain) and its pieces: SOCKS5/HTTP CONNECT client (`upstream.go`), WireGuard over netstack + wg-quick parser (`wg.go`), gVisor buffer caps (`netstack_tune.go`), coded errors (`errors.go`) |
| `cmd/resproxy-helper/` | Extension helper: native messaging (`main.go`), local proxy (`proxy.go`), short aliases for `internal/chain` (`chain_compat.go`), fetch/DNS/ping (`misc.go`), self-registration (`install_*.go`) |
| `cmd/wgtestserver/` | WireGuard test peer (also used by `wg_chain_test.go`) |
| `cmd/testproxy/`, `internal/testproxy/` | HTTP-CONNECT + SOCKS5 test proxy with auth that logs each login |

## Layout (iOS, under `ios/`)

| Path | What |
|---|---|
| `ResProxyCore/` | Swift package shared by app and tunnel: ports of `chrome/src/core` (Models, Presets, Backup, Reputation, Vpn = wg-quick + Mullvad, Locations) plus `Store` (App Group + Keychain; `balances.json` / `balance-alerts.json`, not in backups), `Providers` (capabilities, pasted lists, provider API parsing, balances, alerts, `ProviderClient`), `Status` (TunnelStatus, app ↔ tunnel messages) and `Tailnet` (status model, ranges, hostname, MagicDNS match domains, storage, `FakeIp` slices). `swift test` runs on macOS against `shared/test-vectors` |
| `App/` | SwiftUI app: `AppModel` (NETunnelProviderManager, polling, actions, backup import, balances), Home, Settings pages, pickers (`ProxyPicker`, `IpPicker`, `ConfirmTwice` in `Pickers.swift`), `ProvidersView` (Providers page, per-provider page, proxy editor, paste sheet), `Pinger` (ICMP for the VPN list while disconnected). Screens follow Android's arrangement (power button home, location/VPN cards, settings hub with icon rows) in iOS style; `Theme.swift` has the shared colours (Android's status/verdict colours, brand green `#1E6B45`) and building blocks (`Card`, `PickerRow`, `SettingLabel`, `SwitchRow`, `NumberField`) |
| `App/Assets.xcassets` | App icon (Android's launcher shield, rendered by `scripts/make-icon.swift`) and `AccentColor` |
| `Tunnel/` | Packet tunnel: `PacketTunnelProvider`, `TunnelController`, `TailnetNode` (tailnet node lifecycle, status poll, crash guard), `Native.swift` (Go bridge + hev wrappers), `TunFd.c` |
| `App/ChainViews.swift` | Home's chain strip (saved chains as pills: switch, rename, duplicate, delete) and route card (Phone → hops → Internet, tap a hop for its picker, × removes, Add a hop, If the IP fails Block / Warn only, DNS row opening `DnsPicker`). Hops still edited through the legacy pickers reach the active chain via `reconcile` |
| `App/ExitNodeViews.swift` | `ExitNodePicker`: a "Mullvad" row at the top (→ `MullvadCountriesView` → `MullvadCountryView`: best in the country, cities picking their best node; grouping in ResProxyCore `ExitGroup`, as in Tailscale's app), then own exit nodes; a search lists both. Choosing one puts an EXIT hop first (and drops a VPN hop: VPN + exit node isn't supported yet). Android: `ExitNodePickerDialog` pages the same way (`net/Tailnet.kt` `ExitGroup`) |
| `App/SpeedViews.swift` | `SpeedTestView` (home → Exit IP card → Speed test): the bridge's `speedTest` (`cmd/resproxy-helper/speedtest.go`, Cloudflare `__down` / `__up`, ≤ 25 MB down + 10 MB up, 8 s each, through the chain outside the gate; light Direct: `direct`, the extension's own sockets) and per-hop latency (`exitPingMs` from `tailnetPingExit`: disco, ICMP for Mullvad nodes; `vpnPingMs`; `proxyPingMs`), also shown on the route card's hop rows |
| `App/RulesViews.swift` | Settings → Site rules: list (toggle, reorder, delete), the rule chains' status from the tunnel, `RuleEditor` (sites one per line, target Direct / Blocked / a chain) |
| `App/DnsViews.swift` | Settings → DNS (default DNS, saved servers: presets or custom, swipe to delete with the chains that use it), `DnsServerEditor`, `DnsPicker` (default or a chain: Default / Automatic / ordered saved servers) |
| `App/ImportViews.swift` | Settings → Import (QR scanner, paste, file; preview then save a VPN profile / add proxies / add a chain / open the backup import), `ShareChainView` (chain strip → Share…: link + QR, VPN profile only when ticked), `onOpenURL` for `resproxy://` links and `.conf` files (`AppModel.incoming`). Core: `ResProxyCore/Imports.swift` (`Importer.classify`, `ChainShare`, `shareChain` / `importChain`) |
| `App/TailnetView.swift` | Tailnet page (setup: auth key or browser sign-in, then "Add this iPhone"; joined: on/off, finish sign-in, expiry, subnet routes, Advanced = name / coordination server, remove, then devices last: own devices, and the Mullvad add-on's nodes (`TailnetPeer.mullvad`, Go `Peer.Mullvad` = has a location) on their own searchable page) and `TailnetHomeCard` |
| `Shared/` | Compiled into the app and the widget: `VpnSwitch` (connect / disconnect / pause / chain switch, the one copy of the on-demand, includeAllNetworks and tailnet-only rules; only the app creates the VPN configuration) and `Intents.swift` (App Intents, `LiveActivityIntent` so iOS runs them in the app's process; `ChainEntity`). Disconnect, the on / off toggle (`SetProxyIntent`, so also turning on from Control Center while locked), Pause and Use a chain require an unlocked phone (`authenticationPolicy = .requiresAuthentication`); Turn on doesn't |
| `Widget/` | Widget extension: home / lock screen widget (status, on / off, pause, up to three chains) and iOS 18 Control Center controls (on / off toggle, Pause 15 min). Reads `status.json` / `settings.json` only (no Keychain); the tunnel reloads timelines and controls when phase, chain, IP or pause change (`reloadWidgets`). `App/Shortcuts.swift`: `AppShortcutsProvider` and `NewIpIntent` (asks twice, app only) |
| `scripts/gen-project.py` | Writes `ResProxy.xcodeproj` (no XcodeGen). Re-run after adding/removing files; don't hand-edit the pbxproj. On Windows it writes CRLF (convert to LF) and stamps the version with the commit count |
| `scripts/build-native.sh` | Builds `build/native/<sdk>/libhev.a` + `libresproxy.a` (Go) and headers; the tunnel target runs it as a build phase |

## Build and test (iOS, macOS host)

- The Mac is Apple Silicon (arm64; moved from an Intel MacBook in Dec 2026), Xcode 27. Toolchains live in the user's
  folders, no Homebrew: Go `~/sdk/go` (`build-native.sh` finds it there), JDK 21 `~/sdk/jdk/Contents/Home`, Node
  `~/sdk/node`, Android SDK + NDK `~/Library/Android/sdk`; `~/.zprofile` puts them on PATH (`JAVA_HOME`,
  `ANDROID_HOME`). `~/.gradle/gradle.properties` overrides the Windows `org.gradle.java.home`, so no `-D` is needed.
  The Android debug key is `~/.android/debug.keystore` (the same key as the builds on the phone; a copy in `~/work/`).
  Simulator slice arm64. Signed device builds need an Apple ID in Xcode → Settings → Accounts; until then
  `CODE_SIGNING_ALLOWED=NO` checks that everything (native libs included) builds.
- `cd ios/ResProxyCore && swift test` (WRITE_VECTORS=1 rewrites `backup-ios.txt`).
- `cd ios && xcodebuild -project ResProxy.xcodeproj -scheme ResProxy -destination 'generic/platform=iOS'
  -derivedDataPath build/dd -allowProvisioningUpdates build`. `RP_SKIP_NATIVE=1` skips the native libs (type-check
  only; the tunnel won't link).
- Install/launch on the phone: `xcrun devicectl device install app --device <udid> build/dd/Build/Products/Debug-iphoneos/ResProxy.app`.
  Logs: `xcrun devicectl device …` or Console.app, subsystem `dev.resproxy.tunnel`.
- Signing the widget (`dev.resproxy.widget`, with the App Group and Network Extension capabilities) needs an Apple ID in
  Xcode → Settings → Accounts once, for `-allowProvisioningUpdates` to create its profile. Without one,
  `RP_NO_WIDGET=1 python3 scripts/gen-project.py` writes the project without the widget target (re-run without it after).
- TestFlight: `cd ios && xcodebuild … -configuration Release -destination 'generic/platform=iOS' -archivePath
  build/ResProxy.xcarchive -allowProvisioningUpdates archive`, then `xcodebuild -exportArchive -archivePath …
  -exportPath … -exportOptionsPlist scripts/ExportOptions.plist -allowProvisioningUpdates` makes the signed ipa (add
  `destination` = `upload` to a copy of the plist to upload it). Each upload needs a new build number (the commit
  count). Uploaded so far: 0.1.79, 0.1.91 and 0.1.101 (22 Dec 2026); external testers are in the group "Friends
  Family". `PrivacyInfo.xcprivacy` in `App/` and `Tunnel/` declares what Apple asks for (file timestamps and boot
  time: the Go runtime and tailscale); a new use of such an API needs its reason there.
- Packet tunnels don't run in the Simulator; test the VPN on a device. The UI does: Debug builds take launch env
  `RP_DEMO=1` (sample account + connected status in memory, nothing saved), `RP_SCREEN=settings|import|share|push|vpn|protection|reputation|advanced|backup|account|vpnpicker|exitpicker|dns|rules|providers|proxypicker|tailnet|tailnetsetup`
  (`import` shows the text in `RP_IMPORT`) and `RP_SCROLL=1` (Home scrolled to the bottom), e.g. `SIMCTL_CHILD_RP_DEMO=1 xcrun simctl launch <sim> dev.resproxy`,
  then `xcrun simctl io <sim> screenshot x.png`. Demo edits (chain switches etc.) stay in memory.
- Tunnel log: Settings → Diagnostics (`diag.log` in the App Group, written by `TunnelController`'s `log`, also to the
  unified log at notice level). `RunRecord` (end of `TunnelController.swift`) says at each start how the previous run
  ended: a Go panic (`go-crash.txt`, the bridge's `crashOutput` → `debug.SetCrashOutput`; a Go panic exits with
  status 2 and iOS keeps no crash report) or no stop at all (`run.json`, a heartbeat every 10 s). Stop reasons are
  logged with their names (9 / 11 = another VPN configuration took over or ours was turned off). Crash and jetsam
  reports: `xcrun devicectl device info files --device <udid> --domain-type systemCrashLogs`. devicectl can't read the App Group, so Debug builds copy `diag.log`, `status.json` and
  `settings.json` to the app's `Library/Caches/diag/` while the app is open:
  `xcrun devicectl device copy from --device <udid> --domain-type appDataContainer --domain-identifier dev.resproxy --source Library/Caches/diag/diag.log --destination diag.log`.

## Build and test (Linux host)

- Same as Windows with Unix paths: `android/local.properties` (git-ignored) with `sdk.dir=$HOME/Android/Sdk` and `go.dir`
  (a Go install root), and `bash gradlew -Dorg.gradle.java.home=<JDK 21> …` (gradle.properties pins a Windows JDK path).
  Go: `CGO_ENABLED=0 go test ./cmd/... ./internal/...`. No Swift: iOS changes can't be checked here.
- Emulator smoke test (old Intel Mac: AVD `Pixel_3a_API_29`, x86; the arm64 Mac has no emulator yet and needs an
  arm64-v8a system image): run `cmd/testproxy` on the host (`-socks 127.0.0.1:11080`),
  then in the app an IPRoyal login `u` / `p…` and Settings → Advanced → Gateway `10.0.2.2:11080`; Connect, then
  `adb shell "(printf 'GET / HTTP/1.0\r\nHost: example.com\r\n\r\n'; sleep 4) | nc example.com 80"` goes through the tunnel.
- Tailnet by hand: `go run ./cmd/tailnettest -ip <LAN IP>`, then on the device Settings → Tailnet → Coordination server
  `http://<LAN IP>:9911`. A phone on mobile data: `-ip 127.0.0.1` and `adb reverse tcp:9911 tcp:9911` plus the printed DERP
  port (peers then talk over DERP). Never change the coordination server of a device that is in the user's real tailnet
  (Settings → Tailnet lists its devices); test against a machine of that tailnet instead. The emulator reaches the host's LAN IP; `nc` from `adb shell` goes through the tunnel (keep its
  stdin open: `(printf …; sleep 3) | nc host port`, the proxy drops a connection whose client half-closes at once).

## Build and test (Windows host)

- Android: JDK 21 is pinned in `android/gradle.properties`. `android/local.properties` (git-ignored) needs
  `sdk.dir=D:/android/AndroidSDK` and `go.dir=D:/android/go`. Use forward slashes in both.
  `cd android && ./gradlew.bat testDebugUnitTest assembleDebug`. The `buildWgBridge` task cross-compiles
  `../native/wgbridge` for 4 ABIs with the NDK clang (before `preBuild`). Without Go, the APK builds without WireGuard.
- Go tooling: `PATH=/d/android/go/bin:$PATH GOPATH=/d/android/gopath GOMODCACHE=/d/android/gopath/pkg/mod`.
  The root package needs cgo + jni.h (no host C compiler), so vet/test only `./cmd/... ./internal/...` with
  `CGO_ENABLED=0`. `wg_chain_test.go` is manual (needs a running `cmd/wgtestserver`, see the file).
- Chrome: `cd chrome && npm ci && npx tsc --noEmit && npm test && node build.mjs` (→ `dist/extension`;
  `--zip` adds the release zip, `--watch` rebuilds). End-to-end: build, then
  `CHROMIUM=$LOCALAPPDATA/ms-playwright/chromium-1228/chrome-win64/chrome.exe node test/e2e.mjs` (Playwright's
  open-source Chromium; branded Chrome ignores `--load-extension`). For `--helper`, build the helper and run
  `resproxy-helper install` first, `uninstall` afterwards. Real-browser gate test without Go or internet:
  `node build.mjs && BROWSER=<Chromium or Brave executable> node test/browser-gate.mjs` (fake local proxy, temp
  profile, headless): the gate (service workers, LAN, anchored regexes), blocked.html (dynamic URL, exact continue
  URL), masked `state`, reconnecting after an extension reload. On the Mac:
  `BROWSER="/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"`.
- Regenerate backup vectors after a format change: `WRITE_VECTORS=1` for both `npm test` and
  `./gradlew testDebugUnitTest --tests '*writeAndroidVector'`.
- iOS opens all three backup vectors and writes `backup-ios.txt`; Android and Chrome open it.
- Add or extend unit tests for pure logic (parsers, presets, routes, crypto, relay behaviour) on every platform
  that has it. All suites must stay green.

## Git, push and releases

- Remote: `git@github.com:alexamiryan/res_proxy.git`. Always commit and push to `main`, no branches for now.
- Remote git operations (push, fetch) run in WSL, where the SSH key is unlocked; local git and builds stay on
  Windows. The Windows `gh` CLI is logged in and handles the GitHub API.
- **Every push is a release:** run `scripts/release.sh` instead of a bare push, on Windows (Git Bash) or the Mac.
  It needs `main` with no uncommitted changes to tracked files and a logged-in `gh`, runs the Android, Chrome and
  helper tests, builds the debug APK, the extension zip and the helper for windows/amd64, linux/amd64, darwin/arm64
  and darwin/amd64, pushes (Windows: via WSL, where the SSH key is; elsewhere plain `git push`) and creates release
  `v0.1.<commit count>` with all of them attached and the commit subjects since the last tag as notes. It skips the
  push when there is nothing new and creates a missing release. It doesn't run `swift test` or the Go suites beyond
  the helper: run those first after iOS / engine work. On the Mac `gh` is `~/sdk/gh` (on PATH via `~/.zprofile`) and
  `android/local.properties` (git-ignored) has `sdk.dir` = `~/Library/Android/sdk`, `go.dir` = `~/sdk/go`.
- `versionCode` is the commit count (`android/app/build.gradle.kts`), so each release installs over the previous
  one. The extension version is `0.1.<commit count>` too (stamped by `chrome/build.mjs`).
  The release ships the debug-signed APK (same key as the builds already on the phone; R8 release builds are
  untested).

## Device testing (Android)

- adb: `D:/android/AndroidSDK/platform-tools/adb.exe`. In Git Bash, prefix `adb shell` commands with
  `MSYS_NO_PATHCONV=1`, otherwise `/sdcard/...` paths get rewritten.
- Wait on the device (`adb shell sleep N`), not with a host-side `sleep`.
- The phone has several Android users (main user 0 plus secondary users). Installing the APK updates every
  user, and each user's VPN reconnects on its own (`MY_PACKAGE_REPLACED`). Logcat mixes all users; tell them
  apart with `ps -A -o USER,PID,NAME | grep resproxy`. Only drive the UI of the current foreground user; don't
  switch users or touch other users' data without being asked.
- Useful checks:
  - `uiautomator dump` + grep for reading screen text.
  - `dumpsys connectivity` for TUN routes.
  - The browser to `https://ipinfo.io/ip` for real traffic through the tunnel.
  - `svc wifi disable/enable` for network-change repair.
- `run-as dev.resproxy [--user N]` works on debug builds. `cat files/diag.log` is the tunnel's event log;
  `dumpsys activity exit-info dev.resproxy` says why each user's process ended.

## Gotchas learned the hard way

- Dec 2026 audit: `docs/audit-2026-12/REPORT.md` lists the findings; each fixed one is guarded by a test (Go
  `*hardening_test.go`, `dns_fix_test.go`, `target_test.go`, `front_fix_test.go`; Swift `SecurityTests.swift`; Chrome
  `test/hardening.test.ts`, `test/tunnel.test.ts`, `test/browser-gate.mjs`; Android `AuditFixesTest.kt`). The 22 Dec
  hunt: Go `hunt_fix_test.go`, `redact_test.go`, `exitdial_test.go`, `slowbody_test.go`, `standard_test.go`; Swift
  `HealthTests.swift`; Chrome `test/hunt-fixes.test.ts`; Android `NetFixesTest`, `ServiceFixesTest`, `SafeScopeTest`.
- **Android 17 blocks app traffic between Android users** (loopback and the device's own IP both time out).
  Cross-profile sync over local sockets is impossible. Moving data between profiles is manual (encrypted
  backup file).
- Some networks sinkhole provider and reputation domains (e.g. `iproyal.com`). Every host lookup goes through
  `Resolver` (DoH fallback to 1.1.1.1 / 8.8.8.8 by IP).
- **Sticky exit nodes die.** The proxy still logs us in but answers every CONNECT with SOCKS "host unreachable"
  (or HTTP 502/503/504). Repairs and reconnects reuse the remembered session, so the tunnel sat in `PROXY_DOWN`
  forever (seen with Geonode on one Android user while others were fine). Android: two such health probes in a
  row (`exitNodeDead` in `net/Upstream.kt`) switch to a new session. Chrome does the same (`deadExitProbes` in
  `background/tunnel.ts`): direct mode sees the gateway's 502–504 on the probe, helper mode a reply with code
  `refused` (the helper tags its `refusedError` that way, `errorCode` in `main.go`). iOS does the same in
  `healthLoop` (`deadExitProbes`, code `refused`).
  `cmd/testproxy` simulates it: a stdin line `kill <text>` kills sessions whose password contains it (used by e2e).
- IPRoyal SOCKS5 has no UDP, so apps fall back to TCP. The default session lifetime is the maximum
  (`MAX_LIFETIME_MINUTES`, 7 days, IPRoyal's limit). The Geonode preset caps it at 1440 min. Schema 3
  migrated the old 1440 default to 7 days.
- Android's `/system/bin/ping` (iputils) has no `-4`/`-6` flags; IPv6 uses `ping6`. It works from the app
  sandbox, and because the app is excluded from its own VPN, it measures the real path even while connected.
- `reconcile` (iOS, Android) restores the place's session whenever a save changes the residential `sessionKey` (a
  chain switch, an edited hop, a pushed chain): none remembered = "" and the tunnel makes one (Android `rebuild()`
  too). Before, a chain switch took the old place's id along and saved it under the new place. The upstream rebuild
  keys (`keys().upstream` on both) include that key, so a place changed by a partial push rebuilds. iOS re-checks the
  active IP when the threshold or `recheckOnConnect` changes (`builtCheck`), as Android's `Keys.check`. Duplicate
  copies the chain's own `tailnet` (iOS `chainCopy`, Android `addChain`).
- Sticky sessions are remembered per provider + location (`AppSettings.sessions`, `withSession` /
  `restoreSession`), so switching provider or location and back keeps the same exit IP until the session's
  lifetime ends (Geonode: 24 h). Only "New IP" and auto-rotate make a new session. Changing the VPN keeps the
  session too.
- Geonode's location API (`monitor.geonode.com/.../targeting-options`) takes Basic auth with the dashboard
  login or, if none is set, the base proxy username + password (`ProviderLocations.geonodeAuth`).
- LAN bypass: normally the LAN ranges are left out of the TUN routes. With Always-on + "Block connections
  without VPN" (`isLockdownEnabled`) Android drops anything routed outside the VPN, LAN included, so then the LAN
  stays in the TUN and the relay connects private IPs directly (`LanTargets`). In both modes, local names
  (single label, `.local`, `.lan`, `.internal`, …) arrive as hostnames via fake-IP DNS; the relay resolves only
  those with the network's DNS and goes direct if they're private. Public names are never resolved locally.
- A city can be targeted without a state (both providers); with "Any state" the picker lists every city in
  the country.
- **Android doesn't restart a killed VPN service.** After `kill -9` (what a low-memory kill looks like) neither
  `START_STICKY` nor Always-on brought it back within 6 minutes, and the 15-min job is too slow, so with lockdown the
  profile was offline (without lockdown, unprotected). The dead man's alarm restarts it within ~60 s. Exact alarms
  (`USE_EXACT_ALARM`, granted at install for a sideloaded app) are allowed to start a foreground service from the
  background; plain jobs may not be unless the app ignores battery optimizations (Protection → Run in the background).
- **Never call `connect()` from a worker** (health loop, stats loop, check job): its `teardown()` cancels the worker,
  which aborts the connect at its next suspend point and leaves the tunnel DISCONNECTED with nothing to restart it.
  That was the "Disconnected in the morning" bug: after an outage of a few minutes the health loop's third failed
  repair called `connect()` inline. Use `reconnectAsync()`. iOS: the same rule for `TunnelController` (its repair
  reconnects in a separate `Task`, retries run in `retryTask`).
- `LoopbackServer.stop` iterates the concurrent socket set directly: Kotlin `toList()` on it threw
  `NoSuchElementException` when a connection closed mid-copy, which crashed the app during a repair.
- Users paste whole proxy lines or usernames with targeting params. Presets strip existing params, and the UI
  shows the base username.
- SOCKS reply codes 1–8 (`SocksRefusedException`) mean the target failed, not the proxy; they don't count as
  relay failures. Auto-repair needs failures across ≥2 distinct hosts with no successes for 20 s. A relay connection
  where the app sent data and got nothing back counts as failed after 20 s (`NO_RESPONSE_MS`), not only when the app
  finally closes it (apps keep dead connections open for minutes).
- **Restarting hev breaks apps while showing all green.** hev's fake-IP DNS table (198.19/16 on both, TTL 1 s) lives inside
  hev and starts over on every restart, handing out the same addresses again in a new order. Browsers cache answers
  for about a minute, so after a restart their cached addresses point nowhere or at a different site, while our probe
  and IP check (which don't use the TUN) pass. Repairs used to restart hev every time (network switches, VPN handshake,
  a false "engine stalled"), which looked like "connected, clean IP, 0 B/s, nothing loads" until a manual reconnect.
  Don't restart hev unless hev itself is broken. The relay refuses fake IPs it is still handed (reply 4) and logs them.
- **Android's fake-IP range is 198.19.0.0/16, not 100.64/10**: 100.64/10 is Tailscale's address range, and the relay
  used to refuse all of it as stale fake IPs. `HevConfig.FAKE_NET` and `LocalSocksServer.isFakeDnsIp` must agree.
  With LAN bypass, `Routes.v6` adds Tailscale's fd7a:115c:a1e0::/48 back (it sits inside the excluded fd00::/8).
  iOS moved too (`fakeIPRange` in `socks.go`, `FakeIp` in `Tailnet.swift`; LAN bypass includes the fd7a route), and
  goes further: hev only answers within its own net/mask, so each hev start takes the next /18 slice of 198.19/16
  (`SharedStore.nextFakeIpSlice`, remembered across extension restarts). Addresses browsers cached before a restart
  then fall outside the new slice and fail fast (reply 4) instead of hitting a different site: with one shared pool,
  Safari showed TLS warnings on every site after reconnecting.
- **tsnet in an app process**: tailscale's log setup panics without HOME/TMPDIR/`/var/lib` ("no safe place found to store
  log state"), so `tailnet.Start` sets `TS_LOGS_DIR` (and `TMPDIR` if unset) into the node's directory. Log upload is
  off (`envknob.SetNoLogsNoSupport`, `logtail.Disable`). Go's `net.Interfaces` fails for apps on Android 11+, so the app
  reports interfaces from Java (`Tailnet.reportInterfaces`, `netmon.RegisterInterfaceGetter`) on start and network
  changes. A Go panic kills the whole process, VPN included, and can't be caught: `TailnetController` writes
  `files/tailnet_starting` while a node starts (first minute) and, if the previous process crashed (Java or native,
  `ApplicationExitInfo`) with it present, leaves the tailnet off with a message instead of crash-looping. Only a node
  that ran clears the marker in `stopLocked()`; clearing it unconditionally made the guard never fire. Panics after
  the first minute still take the process down (`DeadManAlarm` restarts it). The status JSON must not contain `null` lists (Kotlin decodes
  lists).
- **JNI strings are modified UTF-8.** `jStr` (`main.go`) passes every Go string through `internal/jniutf`: standard
  UTF-8 with 4-byte characters (a tailnet peer named with an emoji) or NUL makes `NewStringUTF` abort the process under
  CheckJNI, which is on in the debug APK we ship.
- tsnet calls fallback TCP handlers (`inboundHandler`) with its own lock held: never block there (the local dial runs in
  the returned handler). The Go `tsMu` only guards the node pointer (`tsLife` serialises start / stop / logout), so the
  relay's per-connection `nativeIsTailnetHost` never waits for a node restart or logout.
- A connect with no usable account / static proxy only turns the proxy back off when it is the user turning it on
  (`proxyJustTurnedOn`). When the proxy was already on (restart, keep-alive), it stays `PROXY_DOWN`, traffic blocked
  and retrying, as before: turning it off there would send traffic direct.
- **Tailnet-only VPN** (light Direct, pause): switching between it and the full tunnel rebuilds the TUN and hev
  (different routes and DNS), so open tailnet connections drop at the switch (the node itself keeps running). hev's config is the same in both modes; its mapdns
  (198.18.0.2) is simply unused there because the TUN's DNS server is 100.100.100.100. With Always-on + "Block connections
  without VPN", Android drops everything not routed into the TUN, so light Direct runs the full tunnel then (the
  Tailscale app has the same limit): logged, shown on the Tailnet page and in the notification. The tailnet makes `libwgbridge.so` ~22 MB per ABI (was ~7 MB); the debug APK is ~110 MB.
- Relay byte counters update after socket writes; a peer may echo before the writer resumes to increment them.
  Tests asserting asynchronous counters must await the update with a bounded timeout instead of assuming echo
  receipt implies accounting has finished (`TailnetTest.proxyOnlyModeSendsTailnetConnectsAroundTheGate`).
- hev's stats are from its own side: tx = read from the TUN (apps' upload), rx = written to it (download). The Android
  meter had them swapped, which also made the old "engine stalled" check watch downloads and fire during streaming.
  The check now needs: no relay connection open or opened for 30 s while apps sent > 8 KB, or hev's thread gone
  (`TProxyIsRunning`). The diagnostics log gets a `health:` relay summary every 15 min.
- **One WireGuard key on one server works for one tunnel only.** Two installs sharing a Mullvad device (several
  Android users on one phone, each with its own tunnel, all running at once) that land on the same relay keep taking
  the session from each other: the server answers one endpoint per key. It looks like "connected, clean IP, hangs
  every minute, Connection reset", worse right after switching Android user (both sides busy). The tell is the
  handshake count in the `health:` log line: one per 2 minutes is normal, 3–4 is a clash. Android: the relay for a
  location is chosen by a per-install slot (`AppContainer.vpnSlot`: ANDROID_ID hash + a shift kept in
  `files/vpn_slot`, `MullvadClient.pick(code, relays, slot)`), and 3 renewals within 130 s move the install to another
  relay of the location (`nextVpnServer`, repair "VPN server was shared with another profile"). With a fixed
  hostname (the VPN picker lists each city's servers, so installs can be pinned to different ones), a one-relay
  location or an imported profile it can only warn. The `VPN:` log line names relay and device.
  iOS does the same: `Mullvad.pickRelay(code, relays, slot:)` with `SharedStore.vpnSlot()` (a random seed + shift in
  the App Group's `vpn_slot.json`), handshake renewals counted from the helper status's `handshakeAt`, and
  `nextVpnServer()` + repair "VPN server was shared with another phone". Chrome still picks by weight and doesn't
  detect this.
- Network changes: `registerDefaultNetworkCallback` didn't fire usefully for the excluded VPN app; use a
  `NOT_VPN` + `INTERNET` `NetworkRequest` and treat "new network after a loss" as a switch.
- Reputation reports are cached per IP for 1 h, and a sticky session keeps the same IP. When API keys change
  (saved as you type), the service clears the cache and re-checks, otherwise new sources never show up.
- Verdicts (Android, iOS): CLEAN needs a risk source that answered (IPAPI_IS, PROXYCHECK, ABUSEIPDB, IPQS,
  SCAMALYTICS), else UNKNOWN (unless something found the IP worse). Each DNSBL also gets its zone's test entry
  `2.0.0.127.<zone>` (iOS `Dnsbl.controlName`): answers outside 127/8, a missing control answer or a refused query =
  failed source. The IP echo must be exactly one IP (`parseEcho`: Android `ReputationRepository`, iOS `Reputation`).
  Android: ip-api.com is http-only for free, so it is asked through the exit proxy, never directly with the real IP
  while a proxy exists; the relay's failure text in diag.log has the target replaced by `‹site›` (`RelayHealth.redact`).
- IP literals (Android): never `InetAddress.getByName` on a string that might be a name (it does DNS, and
  `x:y.example.com` passed the old `contains(':')` checks). Use `net/IpLiteral.kt` (`parse` / `isLiteral` / `address`).
- Compose settings text fields keep local state (`TextSetting` / `NumberField`), because DataStore writes are
  async and binding straight to them drops typed characters.
- Backup import must run in `appScope` and write accounts last: saving accounts swaps the first-run UI out
  and cancels composition-scoped coroutines.
- `kotlinx.serialization` with `encodeDefaults = true`, `ignoreUnknownKeys = true`. Add new settings fields
  with defaults; bump `AppSettings.SCHEMA` only when old values must be overridden (and mirror the upgrade in
  `chrome/src/core/models.ts` `normSettings`).

### iOS

- Network extensions are killed above ~50 MB. `bridge_ios.go` caps the Go heap (`SetMemoryLimit` 24 MB); WireGuard
  chaining runs a gVisor netstack in that budget. With the tailnet too (proxy + Mullvad chain + tsnet, Dec 2026, iPhone
  17 Pro Max) the extension sat at 16–17 MB idle, peak 26 MB under load. `TunnelController.memoryLoop` samples
  `phys_footprint` every second and logs the peak with Go's `mem` stats every minute. From 40 MB it also logs what
  the goroutines are (`memory high: …`, bridge command `memTop`, at most every 5 min). A multi-GB upload through the
  Mullvad chain got it killed at 48 MB (Go heap 33 MB, past the soft limit): gVisor's per-connection TCP buffers grow
  to 4 MB each. The iOS bridge caps them (`chain.NetstackLimits` in `internal/chain/netstack_tune.go`, send 256 KB / receive 512 KB, set
  through the unexported stack field, guarded by `TestTuneNetstack`), and the relay's copy buffers are pooled.
- **tsnet can't see network switches from inside a tunnel.** The default route is our utun and the extension's
  delegate interface stays the one it started on, so Wi-Fi ↔ 5G wasn't a major change: magicsock kept its old socket
  and endpoints for minutes and dials to peers / subnet routes timed out (late SYN-ACKs: "packet was not handled").
  The path monitor sends its interface with every update (`tailnetNetworkChanged {iface, inject}` →
  `netmon.UpdateLastKnownDefaultRouteInterface`, as Tailscale's own app does); Android does the same from its network
  callback (`Tailnet.setDefaultInterface`, the underlying network's interface).
- **A restarted tsnet node is "Running" at once** (saved state), before control has sent a single peer. `Node.poll`
  refreshed every 15 s once Running, so peers, subnet routes, tailnet DNS and the exit node's readiness (cached in the
  status) came 5–15 s after every connect. Now `watchBus` (IPN bus, `NotifyPeerPatches` so online / last-seen patches
  stay small and don't wake it) refreshes on state, self and peer changes, the poll is 2 s until the first peers (at
  most 30 s), `Status()` computes `exitReady` live, and both apps poll the status every 0.7 s until the first peers
  (at most 30 s after a start or network switch; each poll serialises every peer, hundreds with Mullvad). "Has a
  netmap" means peers: the self node's name and DNS config are there from the saved state before any peer. iOS logs
  `tailnet: devices N s after start` and tailscale's own lines when > 3 s. Light Direct has no health loop: its
  `lightLoop` restarts hev when its thread ended by itself (every 5 s).
- `Hev` keeps a per-start generation and semaphore: a hev thread that outlives `stop()` can't mark the next one dead.
- tsnet in the extension: `netns.SetDisableBindConnToInterface(true)` (`tailnet_ios.go`). Otherwise tailscale binds its
  sockets to the "default route" interface, which is our own utun while the proxy runs, and loops into the tunnel.
- **`Bridge.call` arguments must not be named `id` or `cmd`**: they are the request envelope's, and `Bridge.call` set
  `id` to 0 over the argument (Go then failed to decode it and went on with ""). Every exit node chosen was cleared at
  once ("isn't reachable" for all of them) and site-rule chains never started. The commands take `node` / `chain`;
  Go handlers check `json.Unmarshal`'s error; `Bridge.call` asserts. Exit-node readiness (`ExitReady`, `DialExit`) asks
  tsnet's `UseNetstackForIP` (its peer route table), not `UserDialPlan`: where the dialer keeps its own route table an
  exit node that's selected but not known yet blackholes 0.0.0.0/0 into the tailnet and looked ready. When a chain's
  exit node doesn't come up, `waitExit` logs `ExitDebug` (prefs, the peer as this node sees it, routing) and
  tailscale's own lines about it to diag.log.
- `sys/kern_control.h` isn't in the iOS SDK: `TunFd.c` declares `ctl_info` / `sockaddr_ctl` / `CTLIOCGINFO` itself.
- Turning on-demand off before `stopVPNTunnel()`, otherwise iOS reconnects right away (Connect automatically).
- The tunnel and the app share no memory: every settings change goes through `SharedStore` + `Notify.post`.
- Reinstalling a development build while connected: iOS re-validates the signing profile online before it launches
  the app or the tunnel ("Profile Needs Network Validation", launch refused with `Security`). With the kill switch
  (`includeAllNetworks`) on and on-demand retrying, the phone has no network until the tunnel runs, and the tunnel
  can't run until validated. Sometimes it recovers in a minute; otherwise turn the VPN off in iOS Settings, open the
  app, reconnect. Easiest: disconnect before installing a new build.
- Swift's synthesized `Decodable` requires every non-optional key, defaults or not: a reply decoded from Go JSON that
  lacks a field fails as a whole (`SpeedResult` had `at` / `chainName`, which Go doesn't send: every speed test said
  "didn't run"). Give such types an `init(from:)` with `decodeIfPresent`, as `TailnetExitNode` does.
- SwiftUI formats numbers interpolated into `Text("…")` literals by locale (`12,000`): use `Text(verbatim:)` for ports,
  IPs and credentials.

### Chrome extension

- **Chrome caches proxy credentials per proxy host** and keeps sending them preemptively: a new session's
  password/username would never be used, and a wrong password goes unnoticed while the cached one works. Clearing the
  proxy origin's cookies (`browsingData.remove({origins}, {cookies})`) also clears its HTTP auth cache and makes
  Chrome open new connections. Direct mode remembers the last proxy credentials per host (`proxyAuthKey` in
  `chrome.storage.local`) and clears the cache whenever they differ, also across disconnects. Side effect: cookies of the
  provider's site (e.g. an iproyal.com dashboard login) go too. Helper mode avoids all of this (constant token).
- declarativeNetRequest rejects a `regexFilter` whose *compiled* RE2 program exceeds 2 KB (connect then throws). Three
  strict 0–255 octet groups already exceed it: keep IP patterns loose (`[0-9]{1,3}`) and anchored, split over several
  small rules. Write them with `String.raw` (in a plain string `'\.'` is just `.`).
- `chrome.runtime.reload()` leaves an extension loaded with `--load-extension` disabled in headless Brave. Tests reload
  through `chrome.developerPrivate.reload` on chrome://extensions (developer mode on), as the extensions page does.
- Native messaging replies carry `ok` (success flag); never use `ok` as a field name in a reply payload (the helper's
  status uses `conns` / `connFails`).
- Count relay bytes as they flow (`countWriter`), not when a tunnel closes: Chrome keeps tunnels open for minutes.
- MV3 workers are suspended after ~30 s idle. Direct mode resumes from `chrome.storage.session` on the next alarm /
  auth event; a helper connection dies with the worker, so the worker reconnects. The open native port keeps the
  worker alive while connected through the helper.
- When testing, page loads can come from the HTTP cache (no proxy login at all): cache-bust URLs. In the agent
  sandbox the test proxy can only reach allow-listed sites (example.com works, api.ipify.org doesn't).
- `go run` leaves its child process running when killed: tests build `cmd/testproxy` and run the binary.
- Unpacked installs (`installType: development`) reload themselves when `build.json` (written by `build.mjs`) changes
  on disk; the worker checks on every `health` alarm (30 s). Reload closes open extension pages. Alex's Brave loads
  `C:\Users\Alex\ResProxy\extension`: copy `chrome/dist/extension` there to update it. The settings sidebar shows
  the loaded build.
- The helper page shows the browser's exact native-messaging error ("host not found" = not registered for this
  browser, "forbidden" = extension ID not in `allowed_origins`, "failed to start" = binary missing/blocked).
  A Brave that was already running when the helper got registered kept answering "host not found" (a fresh Brave
  found it): restart the browser after `resproxy-helper install`. The helper logs every start to
  `%LOCALAPPDATA%/ResProxy/helper.log` (`os.UserCacheDir()/ResProxy`, mode 0600, no CONNECT hosts), which tells
  whether the browser launches it.
- An unpacked extension's pages load fresh from disk but its service worker keeps running the old code until the
  extension is reloaded: the sidebar's version (from the manifest the worker loaded) shows which one runs.

## Conventions

- Kotlin, Compose Material3, coroutines/Flow, manual DI. No Hilt, no new heavy dependencies without reason.
- User-facing text is plain, short and specific. Error messages say what to do next.
- Line endings LF (`.gitattributes`), except `*.bat`.
- Chrome: Preact function components, no state library. Core logic stays in `src/core` (no `chrome.*` there) so it
  is unit-testable and mirrors the Kotlin. TypeScript strict; `npx tsc --noEmit` must be clean.

## Keeping this file updated

`.claude/settings.json` registers a `PreToolUse` hook (`.claude/hooks/agents-md-check.sh`) on `git commit`.
When staged changes touch `android/`, `chrome/` sources, `ios/`, `native/`, `shared/` or `scripts/` but not `AGENTS.md`, the commit is blocked with a
reminder to review this file. If nothing here needs to change, the commit can go through with
`AGENTS_MD_OK=1 git commit …`.

