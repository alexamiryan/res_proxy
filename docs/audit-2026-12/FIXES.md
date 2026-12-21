# Audit fixes — per-finding results (Dec 2026)

Shared decisions: see the spec below, then each area's results.


---

## Audit fix pass — shared decisions (written by the coordinating fix session)

Report: /Users/alex/work/res_proxy/docs/audit-2026-12/REPORT.md. Repo: /Users/alex/work/res_proxy (branch main, no commits).
Already done by the coordinator (do NOT edit these files; ask the coordinator if they need changes):
- `shared/FORMAT.md` (Rules normalizeMatch, QR pairing address filter / external links / replay, LAN confirm code +
  receiver step + Wi-Fi only, push preview warnings, reputation verdict + DNSBL control query + echo validation).
  Read the diff: `git diff shared/FORMAT.md`.
- Vectors: `rules.json` → `normalize` cases; `push-lan.json` → `confirm` ("862725"); `push-qr.json` → `filteredLink`
  + `filteredLinkAddrs`; new `reputation.json` (`verdict`, `dnsbl`, `echo`); `providers.json` → a new `paste` case
  (L7 edge cases). Every platform that has the logic must read these vectors in its tests.

## Ownership (one agent per area; never edit another area's files)
- Go agent: `native/wgbridge/**`, `scripts/pair-control.py`, `docs/CONTROL-API.md`.
- Chrome agent: `chrome/**`.
- Android agent: `android/**`.
- iOS agent: `ios/**`.
- AGENTS.md: nobody edits it. Write the changes AGENTS.md needs (bullet text, which section) to
  `<notes>/agents-md-<area>.md`; the coordinator merges them.
- Report each finding's outcome in `<notes>/result-<area>.md`: ID, fixed / not changed (why), tests added,
  untested-on-device notes, open questions for the user.

## Cross-boundary interfaces (fixed here so the areas agree)
1. **A2 (iOS gate)**: Go: in the iOS build, `stopAll` and the start of `startChain`/`start` close the gate
   (`gateOpen=false`) — the Chrome helper's gate stays always open. Swift: `teardown()` sends `gate {open:false}`;
   `runCheck`'s exitIp failure calls `blockTraffic()` (unless warn-only / no-proxy chain).
2. **A10 (tailnet names while down)**: Go adds bridge command `tailnetNames` with args `{"suffix": "tail1234.ts.net",
   "names": ["nas","laptop"]}` (iOS); Go also remembers the names/suffix the node had in this process. `tailnetDown`
   refuses (reply 4): IPs in the tailnet ranges, `*.suffix`, and bare names in the set (case-insensitive, trailing
   dot ignored). Swift sends it at tunnel start from `tailnet.json` and whenever the tailnet status changes.
   Android does the same in Kotlin (`Tailnet.Down` gets the last known suffix + peer names kept by the controller).
3. **B2 (fetch size)**: Go `fetch` gets an optional `max` (bytes): default 256 KiB, never above 900 KiB; over → error
   reply with code `tooLarge`. The native-messaging writer refuses to send a message > 1 MiB (sends a short error
   reply for that id instead). Chrome: make sure the Mullvad relay list (≈830 KB and growing) is not fetched through
   the helper's `fetch` (use the worker's own fetch) or handle `tooLarge` by falling back to it.
4. **B4 (rules)**: Go skips entries it can't parse and reports `rulesSkipped` (int) in the status; never rejects the
   whole table. Apps normalise with `normalizeMatch` (vector) in the editor and in `rulePlan()`.
5. **H8 (missing hops)**: Go's `chain` / `ruleChain` / `nativeStart` decode `hops` as a pointer: a missing `hops` key
   is an error, `"hops": []` is a direct chain. Swift and Kotlin agents: make sure your encoders always send the
   `hops` key (Swift Codable and kotlinx with encodeDefaults do; verify, and add a test if cheap).
6. **D2 (verdict)**: FORMAT.md → Reputation verdict + `reputation.json`. Risk sources = IPAPI_IS, PROXYCHECK,
   ABUSEIPDB, IPQS, SCAMALYTICS. DNSBL: query + control `2.0.0.127.<zone>` (see FORMAT.md). Echo must be one IP.
7. **A8 (LAN/Bluetooth push)**: FORMAT.md → LAN transport steps 6–7. Sender shows the confirm code
   (SHA-256("resproxy-push-confirm" ‖ Rpub ‖ Spub), 4 bytes BE mod 1e6, 6 digits) before sending data; receiver
   decrypts, then asks its user to type it (3 tries, within 3 min) before replying ok and showing the preview; wrong
   ×3 / cancel / timeout → error reply, payload discarded, counts as a failed guess. Preview: transport + peer
   address, `from` labelled unverified, warnings for gateway overrides, active-chain replacement / hop changes,
   DIRECT rules, DNS addresses / mode, tailnet control server. LAN listener accepts only on Wi-Fi/Ethernet addresses.
8. **A1 (QR link)**: keep only private/link-local IPv4 `a=` entries (vector `filteredLink`). External links (intent,
   onOpenURL, Android camera) → no part preselected, confirmation naming parts + name + addresses before sending,
   pending link cleared after one send or leaving the page. iOS in-app scanner counts as internal. K5: receiver
   remembers accepted Spubs per QR window, rejects repeats.
9. **K9 (backup iterations)**: refuse a backup whose PBKDF2 `iter` is > 1,000,000 (or < 1) before deriving, with
   "This backup uses settings this app doesn't support". Android, iOS, Chrome.
10. **G1**: send the IPRoyal token only to `https://apid.iproyal.com/` with path prefix
    `/v1/reseller/orders/4g/rotate-ip/` (parsed URL, exact host). Android + Chrome; iOS has no token but check host
    anyway if it decides how to call.

## Rules for every agent
- Read `/Users/alex/work/res_proxy/AGENTS.md` first (invariants, build/test commands for this Mac). Toolchains are not
  on PATH: `export PATH=$HOME/sdk/go/bin:$HOME/sdk/node/bin:$PATH JAVA_HOME=$HOME/sdk/jdk/Contents/Home`.
- Fix every finding in your area in the report; where the suggested fix is wrong or the finding is impossible, say
  why in your result file instead of changing code. Don't re-audit the "Checked and found sound" list.
- Repros in `docs/audit-2026-12/repros/<area>`: move each into the real suite with assertions inverted (rename
  `TestAudit…` to a descriptive name). Add unit tests for READ findings where the logic is testable.
- No commits, no pushes, no git stash/reset/checkout. Other agents edit other folders at the same time.
- Your own suite must be green when you finish.

---

## Go audit fixes: results

Scope: `native/wgbridge/**`, `scripts/pair-control.py`, `docs/CONTROL-API.md`. Nothing committed.

## Verification (all green)

- `CGO_ENABLED=0 go vet ./cmd/... ./internal/...`: clean. `gofmt -l .`: clean.
- `CGO_ENABLED=0 go test ./cmd/... ./internal/...`: ok.
- `CGO_ENABLED=1 go test -race ./internal/... ./cmd/resproxy-helper/...`: ok (T1's race is gone).
- Root cgo package (engine.go changed): `gradlew buildWgBridge` said UP-TO-DATE (it had already been run after my
  edits, presumably by another session), so I also cross-compiled it directly: `GOOS=android GOARCH=arm64
  -buildmode=c-shared` with the NDK clang. It built, output in the scratchpad, `android/` not touched.
- iOS c-archive: built `./cmd/resproxy-helper` with `GOOS=ios GOARCH=arm64 -buildmode=c-archive` and the iphoneos
  SDK clang (the same flags as `ios/scripts/build-native.sh`), output in the scratchpad. `ios/build/` not touched.
- Repro tests moved, inverted, with descriptive names: `cmd/resproxy-helper/hardening_test.go`,
  `internal/tailnet/hardening_test.go`, `internal/chain/dns_fix_test.go`, `internal/chain/target_test.go`,
  `internal/front/front_fix_test.go`. No `audit_*` files or `TestAudit…` names left in `native/`. The repro folder
  is untouched.

## Per finding

- **T1** fixed: `TestNativeMessaging` uses `io.Pipe` for in and out and reads exactly two replies.
- **A2 (Go half)** fixed: the gate remembers whether it started closed (`gate.holds`, iOS). `stopUpstreamLocked`
  closes a holding gate, and it runs on every stop, `stopAll` and the start of every `start` / `chain`. The Chrome
  helper's gate stays open. Test: `TestGateClosesAcrossStopAndNewChain`.
- **A9** fixed: tailnet dials go only through `netstackDial`: `UseNetstackForIP` is required, then `NetstackDialTCP`.
  `srv.Dial` is no longer used for peers, and that covers the push discovery probe too. An unrouted address gets
  `errNotRouted` and is never dialled from an OS socket. Test: `TestStaleCgnatNeverGoesToOS`.
- **A10 (Go half)** fixed: new bridge command `tailnetNames {"suffix","names"}`. The helper also remembers the
  suffix and names the node had in this process (start, stop, every status). While the node is down, `tailnetDown`
  refuses with reply 4: tailnet IPs, `*.suffix` and the bare names in the set. Matching is case-insensitive and ignores
  a trailing dot. An empty update (no suffix and no names) keeps what is known. `Node.Names()` is new. Test:
  `TestTailnetNamesHeldBackWhileNodeIsDown`.
- **B1** fixed in `chain.Dial`: when the last hop isn't a proxy, these become `RefusedError` and so are target
  failures: refused, reset, no route to host (syscall errors and the gVisor strings) and `DNSError.IsNotFound`.
  A DNS server the chain can't reach stays a hop failure (`hopError`). Tests: `TestTargetFailuresWithoutProxyAreRefused`,
  `TestClosedPortIsATargetFailureWithoutAProxy` (front, 0x80 → reply 5),
  `TestTargetFailuresDontCountAsChainFailuresWithoutAProxy` (helper: connFails 0).
- **B2 (Go half)** fixed: `fetch` takes an optional `max`: the default is 256 KiB and it is never above 900 KiB.
  A body over it is an error with code `tooLarge`, and the code now passes through (it was rewrapped as `net`). The
  native-messaging writer replaces any reply over 1 MiB with `{"id","ok":false,"error":"reply too large","code":"tooLarge"}`.
  Test: `TestFetchReplyStaysUnderNativeMessagingLimit`. Chrome already sends the Mullvad relay list through
  Chrome's own fetch (`BIG_ANSWERS`).
- **B3** fixed: `state.life` serialises `startChain`, `stopUpstream`, `stopAll` and rule-chain starts. Lifecycle
  commands (`start chain upstream stop socks gate closeConns rules ruleChain ruleChainStop ruleGate`) run one at a
  time, in arrival order, on one worker; the other commands still run concurrently. Test:
  `TestConcurrentStartsLeaveNothingBehind`.
- **B4 (Go half)** fixed: `compileRules` skips entries it can't use. The reply is `{"skipped": n}` and the status has
  `rulesSkipped`; the table is never rejected as a whole. It normalizes as `shared/FORMAT.md` says (`normalizeMatch`:
  scheme, user@, path/query/fragment, port, `*.` and dots dropped; IP/CIDR or a valid ASCII name). Tests:
  `TestBadMatchEntryIsSkippedNotTheWholeTable`, and `TestRulesNormalizeVector`, which runs the `normalize` cases of
  `rules.json` when present.
- **C1** fixed: bare names only for non-sharee peers under the node's own MagicDNS suffix (any non-sharee peer while
  the suffix is unknown). Peers are iterated in sorted order (DNS name, then ID). Test: `TestShortNamesOnlyForOwnTailnet`.
- **C2** fixed: `subnetRoute` accepts only valid, masked, non-/0, global-unicast and non-4in6 prefixes that don't
  overlap 100.64/10, fd7a:115c:a1e0::/48 or 198.18/15. On top of that it accepts **private ranges only** (10/8,
  172.16/12, 192.168/16, fc00::/7) while `acceptPublicRoutes` (a package var, not a setting) is false, which is the
  default. Exit readiness (`exitRouted`, used by `ExitReady`, `Status.exitReady` and `DialExit`) now also requires
  `exitPeerRoutes(ip)`. That check uses the last netmap's AllowedIPs: the exit node has a /0 covering ip and no other
  peer has a more specific prefix covering it (other peers' subnet routes are ignored when RouteAll is known to be
  off). Tests: `TestPublicRoutesRefused`, `TestExitReadyNeedsTheExitNodeToRoute`. The existing exit-node two-node
  tests still pass.
- **C3** fixed: a dial whose target is unknown refreshes only when it could help. That is always for names, and for
  addresses only when the peer table is empty or more than 3 s old. One refresh runs at a time, at most once a second,
  and dials waiting meanwhile share it. Test: `TestRefreshStormIsThrottled` (300 dials → ≤ seconds + 3 refreshes).
- **H1** fixed: as soon as any server answered "no such host / no records", the result is `errNoSuchHost` (a target
  failure), even if an earlier server was dead. Test: `TestNodataAfterDeadServerIsATargetFailure`.
- **H2** fixed: `SetProxy` closes the resolver's idle DoH/DoT connections (`closeIdle`, tailnet resolver too). Test:
  `TestDoHConnectionMovesWithSetProxy`.
- **H3** fixed: lookups are coalesced per name (singleflight) and limited to 8 at a time. Test:
  `TestParallelLookupsAreCoalesced`.
- **H4** fixed: the front tracks client → upstream pairs, and `SetNamed` / replacing a chain closes both sides.
  Once one direction ends, the other gets a 30 s drain deadline. Tests:
  `TestUpstreamClosedWhenClientLeavesAndChainIsReplaced`, `TestHalfOpenPairIsDrainedThenClosed`.
- **H5** fixed: `chain.ValidTargetHost` (non-empty, ≤ 255, no bytes ≤ 0x20 or 0x7f) is checked in the front and the
  iOS/helper SOCKS (reply 4), in `chain.Dial` and in `DialUpstream`. Tests: `TestControlCharactersInDomainRefused`,
  `TestBadTargetHostsAreRefused`, `TestDomainWithCRLFNeverReachesHttpProxy`.
- **H6** fixed: speed test base URLs are validated (http/https with a host) and every `NewRequest` error is checked.
  Test: `TestSpeedTestBadBaseIsAnError`.
- **H7** fixed: 64 KB `LimitedReader` on the HTTP CONNECT reply, the chain probe's response and the helper's
  `ReadRequest` before auth. Tests: `TestHttpConnectHeaderIsBounded`, `TestHttp10ConnectReplyIsFine`.
- **H8** fixed (as the SPEC says, not the report's `"direct": true`): `chain.ParseSpec` decodes `hops` as a pointer, so
  a missing key is an error and `"hops": []` means direct. It is used by `chain`, `ruleChain`, Android `nativeStart`
  (`spec`) and `nativeRuleChain`. `front.Start` and the iOS SOCKS front refuse empty credentials, and the SOCKS
  no-auth method is gone. Tests: `TestParseSpecNeedsHops`, `TestEmptyCredentialsRefused`,
  `TestMissingHopsAndEmptyCredentialsRefused`. Android (`ChainEngine.kt`) and Swift (`TunnelController`,
  `RuleRunner`) already always send `hops`.
- **H9** fixed: an empty token never authorizes, and `startChain` refuses one. The CONNECT failure log line has the
  kind only, no host. `helper.log` is 0600 in a 0700 folder (chmod'ed when it already exists). Test:
  `TestEmptyTokenNeverAuthorizes`.
- **I1** fixed: `fromSelf` (the node's own IPs) is checked in `ownDevice` and `servePush`, and so is WhoIs
  `StableID == Self.ID`. Test: `TestSelfDialIsNotOwnDevice`.
- **I2** fixed: `netutil.LimitListener(ln, 4)` on the push listener. `queuePush` drops the oldest non-own push to make
  room; it never drops an own push for another device's (that one is refused: "too many configs are waiting"). Tests:
  `TestPushListenerLimitsConnections`, `TestQueuePushKeepsOwnPushes`.
- **I3** fixed: refused or reset from the peer counts as a dial that worked for the watchdog. Test:
  `TestRefusedDialDoesNotCountAsNodeFailure`.
- **I4** fixed: `servePush` checks the wall-clock `until` (`windowOpen`) and closes the listener once it has passed.
  Test: `TestPushWindowUsesWallClock`.
- **I5** fixed: the state file goes to a tmp file that is synced, then renamed, then the folder is synced, and a `.bak`
  copy is written after the main file. Loading falls back to the copy and repairs the main file. An empty or cut-off
  file with no copy starts fresh. A file neither copy decrypts (wrong key) is still an error. "Remove this phone"
  deletes the whole folder on both apps, so `.bak` goes with it. Test: `TestEncryptedStoreRecoversFromDamagedFile`.
- **I6** fixed:
  - control.go: `Policy.roleOf`: the first entry with the pin decides, and an unknown role pairs nothing. It is used by
    `role()` and the dispatch check in `Next()`.
  - control.go: receipts are capped at 64 per client and 1024 in all; the global cap used to be 256.
  - `pair-control.py`: only a missing file means "no policy". A failed or cut-off read (end marker) and invalid
    JSON, or a missing or invalid `clients`, stop with a clear message and write nothing.
  - `CONTROL-API.md`: updated for the receipt caps, the first-entry rule and the script's refusal.
  - Login URLs are redacted from tsnet's logger (`redactAuthURL`: lines with "go to:", "authURL" or "visit" that
    contain a URL).
  - Tests: `TestRoleOfFirstEntryDecides`, `TestReceiptsAreCappedPerClient`, `TestLoginURLIsRedacted`.

## Not changed

- The vectors: I didn't edit them. `TestRulesNormalizeVector` already passes against `rules.json`'s 24 `normalize`
  cases.
- B2's iOS side: the iOS callers (`Native.swift` fetch, `RuleRunner` fetch) are IP checks and stay well under 256 KiB.

## Untested on a device

All of it. In particular:
- C2's exit-peer check with a real exit node and with Mullvad nodes. It relies on `ipnstate.PeerStatus.AllowedIPs`
  carrying the exit node's /0; the in-process exit-node tests confirm that.
- A9: `UseNetstackForIP` for accepted subnet routes on a real tailnet.
- The tailnet-names refusal on iOS after a node restart.
- The iOS gate closing on reconnect, which needs the Swift side to re-open it after the check.

## Questions for the user

1. **Public subnet routes**: they are refused by default now (`acceptPublicRoutes = false`, no setting). Should this
   become a setting, such as `tailnet.acceptPublicRoutes` in FORMAT.md on every platform?
2. **Swift**: the app should send `tailnetNames` from its saved `tailnet.json` when the tunnel starts, before the node
   runs, so names are refused even in a fresh process. Should the rules status show `rulesSkipped`?

---

## Chrome extension: audit fix results

Scope: `chrome/**` only. Verification: `npx tsc --noEmit` clean, `npm test` 141 passed (4 files; was 58), `node build.mjs` OK.
Real browser: new `chrome/test/browser-gate.mjs` (adapted from `repros/chrome/browser-real.mjs`), run in headless **Brave**
(`/Applications/Brave Browser.app`, temp profile, fake local proxy, no internet, no Go): **all 18 checks pass**.
Playwright's Chromium isn't installed on this Mac. The Brave runner is `BROWSER=… node test/browser-gate.mjs`.

Repros moved: `audit-core.test.ts` became `chrome/test/hardening.test.ts`, `audit-tunnel.test.ts` became `chrome/test/tunnel.test.ts`, both with the
assertions inverted and descriptive names. No `audit-*` files in `chrome/test`. The originals in `docs/audit-2026-12/repros/chrome` are left alone.

## Per finding

- **A4 (reload / update drops the proxy): fixed.** `Tunnel.resume(trigger)` with `'startup' | 'installed' | 'wake'`.
  If session storage is empty, `wasConnected` decides. After onInstalled (an update or reload) it reconnects through
  `connect()`, which closes the gate and sets the dead PAC first. After onStartup it reconnects only with auto-connect. The
  top-level `wake` call does nothing when the session is empty and leaves the decision to the event.
  Tests: `tunnel.test.ts` "extension reload / update…", "browser start without auto-connect…". Real Brave: a reload while
  connected comes back connected, and tabs go through the proxy afterwards.
- **A5 (gate skips service workers): fixed.** The block rule no longer has `excludedTabIds`, so it blocks every
  non-main-frame request with or without a tab. A priority-3 allow rule `{initiatorDomains: [extension id], tabIds: [-1]}` lets
  the worker's own checks through. Rules are now built by `gateRules()` (pure, tested). Real Brave: fetches from a site's SW and
  from an SW-controlled page are blocked, while the extension's own probe and IP check still pass the closed gate.
  Remaining gap: a site's SW can still answer a navigation from its **cache** (no network). That can't be stopped from an
  extension, and only shows content it already had.
- **A6 (ONLY_SELECTED checks on the real IP): fixed.** The PAC has `CHECK_HOSTS` (probe, IP echo, reputation APIs, DoH;
  subdomains included), which always go to `PROXY` before the LAN and split checks. This covers helper mode too, because
  checks go through the PAC to the helper. Side effect: in split mode, tabs that open those hosts use the proxy as well.
  Test: `hardening.test.ts` PAC.
- **A7 (stale check reopens the gate): fixed.** `gateGen` goes up on every `blockTraffic()`. `runCheck` records it per
  attempt, and `allowTraffic(ip, gen)` does nothing when the value is stale. A stale report is also dropped. Test: `tunnel.test.ts`
  "a check already running when New IP is clicked…", which follows the whole New IP flow until the new check opens the gate.
- **B2 (fetch over 1 MiB): fixed on the Chrome side.** `apiFetch` never sends `https://api.mullvad.net/app/v1/relays`
  through the helper (`BIG_ANSWERS`), and it falls back to Chrome's fetch on helper code `tooLarge` as well as `net`.
  Reputation fetches already fell back on any helper error.
- **B4 (rules): done.** Chrome has no rule editor. New `core/rules.ts` `normalizeMatch` / `normalizeMatches` is used by
  `normRule`, so entries stored from backups are normalised and invalid ones dropped. Tests run every case of the
  `rules.json` → `normalize` vector plus a backup round trip.
- **D2 (verdict fails open): fixed.** CLEAN now needs a risk source (`RISK_SOURCES`), otherwise the verdict is UNKNOWN.
  `interpretDnsbl(source, answers, control)` follows FORMAT.md, and the tunnel also looks up `2.0.0.127.<zone>`
  (`dnsblControlName`). `parseEcho` accepts exactly one IPv4 or IPv6 address (`core/net.ts`). The UNKNOWN message now
  names the risk sources. Tests: every `verdict`, `dnsbl` and `echo` case in `reputation.json`.
- **F1 (incognito goes direct): fixed (warning).** `connect()` records `status.incognitoDirect` when the extension isn't
  allowed in incognito. The popup shows a persistent red line with "Allow in Incognito", which opens
  `chrome://extensions/?id=…` through the new `openExtensionPage` message. The badge itself still says ON. Real Brave:
  the flag is set.
- **F2 (config error on a reconnect clears the proxy): fixed.** `connect(user)` only receives `true` from the popup's
  Connect. When nothing can be built (no account, unreadable secrets, unsupported chain, helper missing, another extension
  holding the proxy), a non-user connect goes to PROXY_DOWN with the dead PAC and the gate closed, and keeps retrying
  (`setupProblem`; `builtWith` is set so the next settings change rebuilds). With the kill switch off it disconnects. A
  failed user connect turns `wasConnected` off again. `loadSecrets` now throws `SecretsUnreadableError` when the blob can't be decrypted.
  `updateSecrets` refuses to overwrite unreadable data, except for a backup import or the new "Clear saved accounts"
  (`resetSecrets`). A failed IndexedDB open is retried instead of being cached forever. `state` reports `secretsError`,
  and the options page Backup section and the popup show it. Tests: 4 cases in `tunnel.test.ts`.
- **F3 (startup race): fixed.** The decision and cleanup in `resume` run inside `locked()`, and phase is re-checked
  there. The top-level `wake` does nothing on an empty session. Test: "browser start with auto-connect: the gate connect()
  closed stays closed…".
- **F4 (LAN / split allow rules): fixed.** LAN regexes are anchored to whole hosts plus `(:port)?([/?#]|$)`. Every allow
  rule now lists all resource types, `main_frame` included. Found in Brave: strict 0–255 octet patterns compile past
  DNR's 2 KB limit, which made `connect` throw, so the octets are `[0-9]{1,3}` across 7 smaller rules (ids 10–16; the gate
  owns ids 1–20). Tests: unit tests for the regexes, plus Brave checks that 10.evil / localhost.evil / 192.168.1.1.evil
  are blocked and a LAN page load opens.
- **F5 (blocked.html mangles the URL): fixed.** It uses `location.hash.slice(1)` unchanged, and a `%` no longer throws.
  Tests: unit tests, and in Brave the target text matches the original byte for byte.
- **F6 (EXIT chains flattened): fixed.** `chromeChainProblem(s)` in models accepts only [PROXY] and [VPN, PROXY].
  `checkConfig` refuses everything else with a clear message, both in connect and on every rebuild (it is part of the
  upstream key, so switching chains while connected rebuilds and fails closed). The popup gets a **Chain** select whenever
  there are 2+ chains or the active one is unsupported; unsupported chains are marked "(phone only)". Tests: unit + tunnel.
- **G1 (IPRoyal token to any URL): fixed.** `isIpRoyalRotate` parses the URL and requires `https:`, host exactly
  `apid.iproyal.com`, the default port, no userinfo, and the path prefix `/v1/reseller/orders/4g/rotate-ip/`. The token is
  added only when the selected provider is IPROYAL. Tests: 7 URL cases.
- **K9 (backup iterations): fixed.** `open()` refuses `iter` that isn't an integer in 1…1,000,000, before deriving, with
  "This backup uses settings this app doesn't support" (`MAX_ITERATIONS`). Test included.
- **L1 (stale auth cache after reconnect): fixed.** Direct mode keeps `proxyAuthKey` (host + hash of user/password) in
  `chrome.storage.local` and clears Chrome's auth cache for the host whenever the credentials differ from the last ones
  used. This survives disconnects and worker restarts.
- **L2 (.fritz.box): fixed.** Only the bare `fritz.box` counts as LAN, in both the PAC and the gate. Test included.
- **L3 (prefs not applied live): fixed.** `keys()` takes prefs: `useHelper` is part of the upstream key (rebuild), and
  `webRtcProtection` is applied at once from `settingsChanged`.
- **L4 (another extension takes the proxy): fixed.** A `chrome.proxy.settings.onChange` listener plus a check on every
  health tick. When another extension takes control: PROXY_DOWN with a message, and with the kill switch the gate closes
  (DNR still works). When control comes back, a repair re-applies the PAC. Not exercised in a real browser.
- **L5 (blocked.html web-accessible): restricted.** `use_dynamic_url: true`, and the page goes on by itself only after it
  has seen the gate closed. Otherwise it shows a "Continue to …" link. Brave confirms that the gate redirect still works,
  and that a web page can no longer fetch it or navigate to `chrome-extension://<id>/blocked.html` (verified by turning
  the flag off: both then succeed). Still possible: a page loaded under the extension's own dynamic URL can be detected,
  but only by the extension itself; the user can type the URL; MV3 has no "no web access" redirect target.
- **L6 (PAC directive host): fixed.** `startUpstream` refuses a host that isn't a valid name or IP (`isHostName`), and a
  port outside 0–65535, with a ConfigError, before anything goes into the PAC.
- **L7 (paste parser): fixed.** The parser was rewritten: an undecodable `%` is kept, `%40` is decoded, the host comes after
  the last `@`, `[v6]:port[:user:pass]` and `scheme://user:pass@[v6]:port` work, and `user:pass:host:port` is read when
  the first field isn't a host and the third is. The new `providers.json` paste case passes. Kotlin and Swift weren't
  checked here; that's for their agents.
- **L8 (`state` returns secrets): fixed.** New `core/mask.ts`. `state` returns a placeholder (`••••••••` + a 4-hex
  fingerprint, so pages see when the value changes) for account passwords / API tokens / dashboard password, static
  proxy passwords and change-IP links, API keys (not `scamalyticsUser` / `scamalyticsHost`), and the PrivateKey /
  PresharedKey lines of WireGuard configs. The Mullvad device key was already left out. `saveAccount` / `patchAccount` /
  `saveProxy` / `saveApiKeys` / `saveVpnProfile` swap an unchanged placeholder back to the stored value, so every edit
  flow keeps working. Pages checked: popup (New IP state, pickers), options (login, API tokens, proxy editor, reputation
  keys, the WireGuard list endpoint via `placeholderKeys`, profile editor validation, connection preview), pickers (the
  catalog effect depends on the token fingerprint), blocked (reads nothing). TextField selects a masked value on focus and hides the eye button
  for it, so the secret can't be shown again. Tests: mask round trips. Brave confirms `state` returns a placeholder.
- **L9 (direct mode keeps open tunnels after a gate close): not changed.** Extensions have no API to close Chrome's
  existing sockets or WebSockets. Changing the PAC or clearing browsing data doesn't drop active ones. Helper mode closes
  them (`closeConns`). Proposed AGENTS.md text documents this as an exception to invariant 3.
- **A7 Chrome part:** see A7.

## Not tested in a real browser

- F1 incognito: only the flag. Brave wasn't driven through an off-the-record context with the new build.
- L4 (another extension taking the proxy), L3 (prefs toggled while connected), L1 (auth cache across a disconnect),
  F6 popup chain picker UI, L8 editing flows by clicking through the options page (`state` masking itself was checked).
- Helper mode (no helper binary run): B2's fallback, F2 with a real helper failing `hello`.
- `test/e2e.mjs` (needs Go testproxy plus internet reputation sources) was not run. Under the new verdict rule it needs
  ipapi.is or proxycheck.io to answer, otherwise the verdict is UNKNOWN.
- Browser start (onStartup) ordering in a real browser: the harness covers it, Brave doesn't.

## Questions for the user

1. A6: the PAC now sends the check hosts (ipify, ifconfig.me, icanhazip, ipapi.is, proxycheck.io, ip-api.com,
   abuseipdb, ipqualityscore, scamalytics, cloudflare-dns.com, dns.google, connectivitycheck.gstatic.com) through the
   proxy for tabs too, even in "Only these sites" mode. OK, or should tabs be kept on the user's split?
2. F1: should the badge show "!" instead of ON while incognito windows go direct, or is the popup warning enough?
3. F2: secrets that can't be decrypted now block saving until the user imports a backup or clicks "Clear saved
   accounts" (Settings → Backup). OK?
4. L5: when blocked.html loads after the gate has already opened (a narrow race), it shows a "Continue to …" link
   instead of going on by itself. Acceptable?

---

## Android audit fixes: results

Scope: only `android/**` changed. No commits. `bash gradlew testDebugUnitTest assembleDebug` passes: 145 tests, 0 failures, 1 skipped (that test was already skipped before). The new tests are in `app/src/test/java/dev/resproxy/AuditFixesTest.kt` (13 tests), with additions to PushTest, ReputationTest and SharedVectorsTest.

## Per finding

- **A1 (QR link / external push links), fixed.**
  - `PushQr.parse` keeps only private or link-local IPv4 `host:port` entries (`lanAddress`, port 1–65535). The `push-qr.json` vector `filteredLink` / `filteredLinkAddrs` is checked in `PushTest.qrVector`.
  - Push page (`ui/PushSection.kt`), for a link that arrived from outside:
    - no part is ticked and "everything" is off;
    - before sending, a confirmation dialog names the parts, the receiver's name and its addresses (or Bluetooth);
    - the link is cleared after one send and when the page is left (`DisposableEffect`).
- **A3 (proxy-only order), fixed. Not tested on a device.**
  - Proxy-only now builds the system proxy (`LocalHttpProxy(null, …)`, which refuses while it has no upstream) and the TUN before `reloadChain` or any upstream I/O, as full mode does.
  - `restartUpstream` keeps the system proxy and its port: it sets `upstream = null` and calls `closeConnections`, so the TUN is no longer rebuilt.
  - `startUpstream` sets the new upstream on the existing system proxy.
- **A7 (stale check opening the gate; repair never closed it), fixed. Not tested on a device.**
  - `gateGen` is bumped by every `blockTraffic()`.
  - `allowTraffic(ip, gen)` does nothing when the generation is stale.
  - `launchCheck` takes the generation at the top of each round and again after the exit-IP step.
  - `repair()` now calls `blockTraffic()` before it rebuilds. The check that follows reopens the gate: at once for a chain without a proxy or with checks off, otherwise when the verdict passes or warn-only applies.
- **A8 (push confirm code), fixed.**
  - `PushKeys.confirm` = SHA-256("resproxy-push-confirm"‖Rpub‖Spub), first 4 bytes big-endian mod 1e6, 6 digits. Checked against `push-lan.json` `confirm`.
  - The sender shows `PushClient.confirmCode` while sending.
  - Before replying ok or showing the preview, the receiver asks for the code: 3 tries within 170 s. Wrong, cancel or timeout sends an error reply and counts as a failed session (`PushReceiver.awaitConfirm`).
  - The preview shows the transport and the peer address, marks the name as "(name not verified)" unless it came from the tailnet, and shows `PushMerge.warnings(payload, cur)`: gateway overrides, the active chain's hops changing, DIRECT rules, DNS changes, tailnet server change, VPN.
  - The LAN listener refuses connections that don't arrive on a Wi-Fi or Ethernet address (`PushNsd.isLanAddress`).
  - Tests: `wrongConfirmCodeThreeTimesDiscardsThePayload`, `confirmCodeDiffersFromTheFirstCode`, `warnsAboutWhatRedirectsTraffic`, and the full LAN/QR session tests with the confirm step.
  - The confirm dialog UI and the Wi-Fi interface filter are not tested on a device.
- **A10, fixed.** `Tailnet.Down(suffix, names)` refuses tailnet IPs, `*.suffix` and the last-known bare peer names (case-insensitive, trailing dot ignored) with reply 4, instead of letting them out through the proxy. Test: `tailnetDownRefusesKnownNames`.
- **B4, fixed.**
  - `normalizeMatch` follows FORMAT.md. It is used in the rule editor, where dropped entries are shown in red, and in `rulePlan()`: bad entries are skipped, and a rule left with no entries is skipped.
  - Tests: the `rules.json` `normalize` cases, and the plan dropping bad entries.
- **D1 (local relay reachable by any app), fixed.**
  - hev ↔ `LocalSocksServer`: a random user and password per start, RFC 1929 with a constant-time check. The credentials are written to hev's config, and only method 2 is accepted.
  - The app's own check proxies (`httpProxy` and the rule-chain check proxies) want a random token (407 otherwise). OkHttp sends it through `LocalProxyAuth`: a preemptive `proxyAuthenticator` for CONNECT, and a network interceptor for plain-http requests.
  - Handshake timeout 15 s.
  - **Not covered:** proxy-only's system proxy (`systemProxy`) can't require auth, because apps use it without credentials. Any local app can still use it while proxy-only mode is on. See the questions.
  - Tests: `relayRequiresItsLogin`, `httpCheckProxyWantsItsToken`.
  - hev authenticating against the relay is not tested on a device. hev-config.c does support `username` / `password`.
- **D2, fixed.**
  - Verdict: CLEAN needs at least one ok risk source (IPAPI_IS, PROXYCHECK, ABUSEIPDB, IPQS, SCAMALYTICS); otherwise UNKNOWN.
  - DNSBL: a control query `2.0.0.127.<zone>` runs first, and the source fails without a 127/8 answer. Answers outside 127/8 and 127.255.255.x fail. For Spamhaus only codes 10 and 11 are refusals.
  - The exit-IP echo must be exactly one IP literal (`ReputationRepository.parseEcho`).
  - Tests: every `reputation.json` verdict, dnsbl and echo case. The existing ReputationTest DNSBL test now gives the control query an answer.
- **D3 (rules not applied until the first apply), fixed. Not tested on a device.** `RuleRunner.prime(settings)` sets the matcher synchronously in `connectLocked`, before the relays start. BLOCK and DIRECT apply from the first connection; a rule chain's sites are refused until it is built and its IP has passed.
- **G1, fixed.**
  - `Providers.isIproyalRotateUrl` checks with java.net.URI: https, no userinfo, host `apid.iproyal.com`, default port, path prefix `/v1/reseller/orders/4g/rotate-ip/`.
  - `rotateMobile` passes the IPRoyal token only for an IPRoyal proxy.
  - Test: `iproyalTokenOnlyToIproyal`, which covers lookalike host, userinfo, query, fragment, http and path cases.
- **G2, fixed.**
  - `importChain` applies the link's WireGuard profile only to an imported-profile VPN hop, so `mullvad:se` stays Mullvad.
  - The import preview shows the profile and its Endpoint only in that case, and shows "Tailnet: on".
  - Test: `importChainKeepsMullvadHop`.
- **H8, verified, no change needed.** `ChainEngine.start` and `ruleChain` always `put("hops", JSONArray())`, even when there are no hops. org.json is a stub in JVM tests, so `chainSpecAlwaysSendsHops` guards this by checking the source.
- **J1, fixed.**
  - New `net/IpLiteral.kt`: a strict numeric IPv4 / IPv6 parser that never uses DNS.
  - It is used by `LanTargets`, `Resolver`, `Upstream.encodeAddress` (which also rejects empty names and names over 255 bytes), WireGuard DNS, `Tailnet.inRange`, `Routes`, rule CIDRs and push addresses.
  - Test: `ipLiteralsAreNumericOnly`, with `x:y.example.com` and `999.1.1.1` both false.
- **J2, fixed. Not tested on a device.**
  - The notification's Disconnect, New IP and Turn off tailnet actions use `setAuthenticationRequired(true)`, so the phone must be unlocked.
  - The QS tile's Disconnect runs through `unlockAndRun` while the phone is locked.
- **J3, fixed. Not tested on a device.** `reloadChain()` resets `chainBroken` first, so a chain without a VPN hop no longer inherits it.
- **J4, fixed. Not tested on a device.**
  - `launchCheck` uses what was built (`profile.proxy`, the `warnOnly` field) instead of the live settings.
  - `Keys.check` now includes `recheckOnConnect` and `rotateThreshold`, so changing either re-checks; the `warnOnly` field is refreshed first.
- **J5, fixed. Not tested on a device.**
  - Choice: `KeepAlive.shouldStart(wasConnected, autoConnect, bootOrUpdate)`. A tunnel that is gone is restarted whenever `wasConnected` is true, from the alarm, the watchdog job or opening the app (invariant 5).
  - "Reconnect automatically" (`autoConnect`) now only decides after a reboot or an app update (`BootReceiver` passes `bootOrUpdate = true`).
  - Before, with it off, a low-memory kill left the user unprotected without a word.
  - The setting's description now says this.
  - Test: `keepAliveRestartsRegardlessOfAutoConnect`.
- **J6, fixed.** `Frames.read` has a total deadline, so a slow drip is cut off. Push reads use bounded timeouts. Test: `slowDripIsCutOff`.
- **J7, fixed (one part left as it was).**
  - `RelayHealth` replaces the target host in its failure text with `‹site›` before it reaches diag.log or logcat, and the loopback server's logcat line no longer includes exception messages. Test: `relayFailuresDontNameSites`.
  - ip-api.com: the free tier is http-only (https needs a paid key). It is no longer asked about the real IP directly: it goes through the exit (proxy) client when one exists, and directly only when there is none (light Direct, where the real IP is the exit anyway).
- **K5, fixed.** `QrWindow.accept` remembers the sender public keys accepted in each window. A replayed QR frame is refused with "Already received". Test: `replayedQrFrameIsRefused`.
- **K9, fixed.** A backup with `iter` < 1 or > 1,000,000 is refused before key derivation with "This backup uses settings this app doesn't support". Test: `backupIterationsBounded`.
- **L7, fixed.**
  - The pasted-list parser handles bracketed IPv6 hosts and `user:pass:host:port` (via host heuristics).
  - In URL form, the last `@` splits the password from the host, so a password may contain `@`.
  - Percent-decoding keeps `+` and keeps the raw text when it is invalid.
  - Covered by the providers.json vector in SharedVectorsTest and by `pastedPasswordDecoding`.

## Untested on a device

- A3, A7, D3, J2, J3, J4, J5 (service lifecycle).
- D1: hev authenticating against the relay. Only the relay side is unit-tested.
- A8: the receiver's confirm dialog, the sender's code dialog and the Wi-Fi/Ethernet interface filter. The external-link confirmation for A1.
- Anything Bluetooth (unchanged: no device).

## Questions for the user / coordinator

1. **rules.json conflict:** the "IPv6 and single addresses" case expects the plan to carry `*.wild.example` verbatim, but B4 normalises entries in `rulePlan()` to `wild.example`. Matching is the same either way. SharedVectorsTest now runs the expected plan entries through `normalizeMatch` before comparing. Should the vector's expected `plan.rules` be updated to `wild.example`?
2. **Proxy-only system proxy (D1):** it can't require credentials because apps don't send any, so any local app can use it while proxy-only mode is on. Options: accept and document it, or restrict it in some other way. The app's own check proxies are now protected.
3. **J5:** OK that "Reconnect automatically" now only covers reboots and updates? A tunnel that dies on its own always comes back while the user had it on.
4. Push: the first QR frame read is bounded by the session's data timeout (3 min). Should that be shorter?

---

## iOS audit fixes: result

Only `ios/**` was edited. Nothing was committed. `shared/`, `docs/` and AGENTS.md were not touched.

Checks run:
- `cd ios/ResProxyCore && swift test`: 118 tests, 0 failures.
- `cd ios && RP_SKIP_NATIVE=1 xcodebuild … CODE_SIGNING_ALLOWED=NO build`: BUILD SUCCEEDED, with no new warnings in the files I changed.
- No Swift files were added or removed in App / Tunnel / Shared / Widget, so `gen-project.py` didn't need to run. The one new file is a test file in the Swift package.

Repros: the cases in `docs/audit-2026-12/repros/ios/AuditTests.swift` and `AuditCrashTests.swift` are now in
`ios/ResProxyCore/Tests/ResProxyCoreTests/SecurityTests.swift`. Their assertions are inverted and the tests have descriptive names. The crash cases are ordinary tests now. The wider-local-network case is in `TailnetTests.testRoutesOffLocal`. There are no `Audit*` files under ios/. The originals in `docs/audit-2026-12/repros/ios/` (untracked) were left alone because they're outside ios/**. The coordinator can delete them.

## Per finding

- **A1 (push links), fixed.**
  - `PushQrLink(link:)` keeps only private and link-local IPv4 `host:port` entries, at most 8 (`PushQrLink.lanAddress`). Covered by the vector `filteredLink` in PushTests and by `SecurityTests.testPushLinkDropsPublicAddresses`.
  - App: `AppModel.pushLinkExternal`. `onOpenURL` sets it to true. The in-app scanners (Push page, Import) set it to false.
  - On the Push page, an external link starts with nothing selected ("Choose", no parts), also when it arrives while the page is already open.
  - Sending to an external link shows an alert first: "Send <parts> to <name> at <addresses / Bluetooth>? Only if you scanned this code on your own device's screen."
  - An external link is cleared after one send. Any link is cleared when the user leaves the page.
- **A2, fixed (Swift side).**
  - `TunnelController.teardown` sends `gate {open:false}` before `stop` and bumps `gateGen` / `connGen`.
  - In `runCheck`, an `exitIp` failure that isn't warn-only now calls `blockTraffic()`.
- **A7, fixed.**
  - `gateGen` is bumped by every `blockTraffic()` and by teardown. `runCheck` records it at the start of each round (and again after its own block when the IP changes) and passes it to every `allowTraffic(_:gen:)`. A stale generation does nothing and is logged.
  - `Bridge.call` runs `gate` / `ruleGate` on a serial queue, so they arrive in order.
- **A8 (LAN / Bluetooth push), fixed.**
  - Core:
    - `PushCrypto.confirm`, checked against the vector `confirm` "862725".
    - The receiver session decrypts and validates the data, then returns `askConfirm` without sending `ok` or delivering the payload.
    - `confirm(_:)` gives 3 tries. `rejectConfirm(timedOut:)` handles cancel and timeout. The wait limit is 180 s.
    - A failure sends an error frame, throws the payload away, and counts as a failed session (`revealedKey && !delivered`).
    - The sender's step carries `confirm`, and `resultTimeout` is 200 s.
  - Preview:
    - The CONNECTION summary now names gateway overrides.
    - `Push.warnings` now also lists: gateway overrides, changes to the active chain's hops (or the whole new active chain), DIRECT rules with their sites, DNS server addresses, the default DNS, and the tailnet control server.
    - The sheet shows "From (not verified)" for LAN and Bluetooth, the transport, and the peer address. The warnings header is now "Check before applying".
  - Transport:
    - `LanPushReceiver` asks for the confirm code (`onConfirm` → `LanCodeSheet` confirm stage, showing tries left) before it sends `ok`.
    - `LanPushSend` gets a new `.confirming(code)` phase, and the sender sheet shows the code.
    - The LAN listener prohibits cellular and loopback. Each accepted connection is checked once ready: it must be Wi-Fi, wired Ethernet or AWDL/llw, otherwise it's cancelled.
  - Tests: PushTests session flow, `testReceiverNeedsTheConfirmCodeBeforeOk`, `testReceiverConfirmCancelAndTimeoutDiscard`, `testWarningsNameWhatRedirects`, plus SecurityTests.
- **A10, fixed.** The tunnel sends `tailnetNames {suffix, names}` at start, using the running node's status or else `tailnet.json`, and again on every tailnet status change, but only when the names changed. The names come from `Tailnet.downNames` (core, tested): the lowercased suffix without dots, plus peers' short names and hostnames and the device's own name.
- **B4, fixed.**
  - Added `Rule.normalizeMatch` / `Rule.normalized` (core), tested against the `rules.json` `normalize` vector.
  - `rulePlan()` normalizes every entry and skips rules that end up empty. The plan vector test now compares normalized entries.
  - The editor saves normalized entries and lists the ones it drops.
  - Added `TunnelStatus.rulesSkipped`. RuleRunner reads `rulesSkipped` from the `rules` reply, or failing that from `status`, and the Rules page shows a warning when it's above 0.
  - **Depends on the Go agent** adding that field. Until it does, nothing is shown.
- **D2 / K2, fixed.**
  - `Dnsbl.interpret(source, answers, control:)` follows the vector rules. The tunnel looks up `2.0.0.127.<zone>` alongside each name.
  - The aggregate verdict is UNKNOWN unless a risk source answered (IPAPI_IS, PROXYCHECK, ABUSEIPDB, IPQS, SCAMALYTICS) or something found the IP worse than clean.
  - `parseEcho` accepts exactly one IPv4 / IPv6 address.
  - Tests: `testReputationVector` (verdict / dnsbl / echo) and SecurityTests.
- **E1, fixed.** Numbers from the network can't trap any more:
  - Reputation `toInt` returns nil when the value is out of range.
  - `Providers.clamp`: NaN becomes 0 and other values are clamped to the Int64 range. It's used by traffic-left, dates and `int()`.
  - The low-traffic and low-days settings are clamped too.
- **G1, fixed.** `rotateRequest` parses the host with `URLComponents` (no host means no request) and adds `format=json` only when the host is exactly `changeip.mobileproxy.space`. Tested.
- **G2, fixed.**
  - `importChain` uses the link's VPN profile only if the chain's VPN hop names an imported profile, never for a Mullvad hop.
  - New `ChainShare.usedProfile`.
  - The import preview shows the profile's endpoint ("VPN server"), the chain's Tailnet setting, and "(from the link)" next to the profile name. Tested.
- **H8, verified, no change needed.** `chain` (TunnelController.startUpstream) and `ruleChain` (RuleRunner) always send `hops`.
- **K1, fixed.** With the kill switch off, `onProxyFailure` no longer tears down inline. It schedules a task under `lock` that runs only if `connGen` hasn't changed and the tunnel is still running. If the kill switch was turned on in the meantime, it stays blocked with PROXY_DOWN.
- **K3, fixed.** `routesOffLocal` removes only the local networks that sit inside a route. A local network wider than the route leaves the route alone. Tested.
- **K4, fixed.** `Cidr("")`, `"/8"` and `"10.0.0.0/+8"` return nil instead of trapping. Tested.
- **K5, fixed.** `PushQrWindow.accept(senderKey)` accepts each sender key once per window, so a replayed QR frame gets "already received". Tested.
- **K6, fixed.** `authenticationPolicy = .requiresAuthentication` on DisconnectIntent, SetProxyIntent, PauseIntent and SwitchChainIntent. ConnectIntent is unchanged. Side effect: because SetProxyIntent is the Control Center toggle, turning ResProxy *on* from it while the phone is locked now also asks for unlock.
- **K7, fixed.**
  - `SharedStore.updateSettings` holds a cross-process `flock` on `settings.lock` in the App Group around the read-modify-write. The section is short and synchronous.
  - It never overwrites a `settings.json` that exists but can't be read (e.g. data protection before the first unlock). A file that reads but won't decode is still replaced with defaults plus the change, as before.
  - `tailnetStateKey()` now throws, and creates a key only on `errSecItemNotFound`. TailnetNode calls it inside its existing do/catch, so a Keychain that can't be read yet means a retry, not a new key that would orphan the node state.
- **K8, fixed.** `Hev` has a per-start generation and a per-start semaphore, and its running flag is protected by an NSLock. A thread that outlives `stop()` can't mark the next hev as dead or signal the next stop. A stop that times out is logged.
- **K9, fixed.** Backup `iter` must be between 1 and 1,000,000, otherwise `.unsupported` with the message "This backup uses settings this app doesn't support". Tested.
- **K10 (invariant 7), not changed: please decide.** Importing a backup without a shared device drops the local Mullvad device the same way "Sign out here" does (and like Android's `setMullvadNumber`). It doesn't remove the device from the account. That leaves a slot taken, but it doesn't share or leak a key, so I don't think it breaks invariant 7. Removing the device on import could break other installs that share it. Users can remove stale devices in Settings → VPN.
- **L7, fixed.** `parseProxyLine` handles:
  - bracketed IPv6 (`[v6]:port:user:pass` and `socks5://u:p@[v6]:port`)
  - percent-decoding that falls back to the raw text (`p%zz` stays as is)
  - passwords containing `@` (the last `@` wins)
  - `user:pass:host:port` when the third field looks like a host and the first doesn't
  
  It passes all 6 paste vectors in `providers.json`.

## Untested on a device (simulator and unit tests only, or only compiled)

- All tunnel lifecycle changes: A2 (gate close at teardown, block on a failed exitIp), A7 (gate generation, serial gate queue), K1 (deferred kill-switch-off teardown), K8 (hev generation). These are correct by reading only.
- A10 `tailnetNames` (it also needs the Go command), the DNSBL control lookups in the tunnel, `rulesSkipped` display.
- A8 end to end: the LAN / Bluetooth confirm step in both directions, the Wi-Fi / Ethernet check on the listener (AWDL detection by interface name), the sender's confirm sheet. **Android ↔ iOS interop depends on Android making the same change.**
- A1 onOpenURL flow and the confirmation alert, K6 lock-screen auth prompts, the K7 flock between app, tunnel and widget, and the K7 Keychain-before-first-unlock path.

## Questions

1. K10: leave it as is (see above), or remove the local device from the account on import?
2. K6: should the Control Center toggle (SetProxyIntent) be split so turning *on* needs no unlock? That would mean a separate on-only intent and changing the widget.
3. B4: the Go `rulesSkipped` field name and where it lives (rules reply or status). I read both.
