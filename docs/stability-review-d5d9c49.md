# ResProxy stability review, second pass

Reviewed `d5d9c49`, including the fixes in `673f674`. This is a new handoff. The previous R1–R9 are excluded. Android paths below start at `android/app/src/main/java/dev/resproxy/`. Go paths start at `native/wgbridge/`.

**Start with S1 and S2.** A healthy upstream can coexist with a broken tunnel engine, and a successful connection can carry zero response bytes. Those are separate failure modes. A successful IP check alone cannot establish that an app can use the connection.

| ID | Priority | What a user can see | Evidence |
|---|---|---|---|
| S1 | High | Full tunnel green even though the packet engine failed to start | Android and iOS control flow |
| S2 | High | Successful connects hide silent sites and reset recovery counters | Go loopback observation, iOS and Chrome consumers traced |
| S3 | High | Android misses a burst of failures across multiple sites | Android JVM observation |
| S4 | High | Android misses unanswered requests on preconnected sockets | Android JVM loopback observation |
| S5 | High | iOS can keep the last green status when polling fails | App and extension messaging traced |
| S6 | High | One idle connection suppresses detection of a partially stalled engine | Both mobile watchdogs traced |
| S7 | Medium | Some sites stay unavailable after a transient rule-chain startup error | Both rule runners traced |
| S8 | Medium | Proxy-only Android has no real-request health feedback | HTTP relay traced |
| S9 | Medium | Chrome direct-mode watchdog can miss or count failures twice | Time-window arithmetic |
| S10 | Medium | Long green period after the first failed periodic check | All three health loops traced |
| S11 | Low | Android says the tailnet is on during plain Direct mode | Android UI traced |
| S12 | Low | Chrome tests sometimes fail after all assertions pass | Observed once in six runs |

The probes below measured components. No physical phone or browser session was used to reproduce a green button. Priority reflects likely impact and recovery cost. A high priority does not imply a measured field frequency.

## S1. Require local engine readiness before declaring recovery

**Android** — `vpn/ProxyVpnService.kt:578–595,1075–1120,1404–1423,1492–1503,1546–1564`. The service publishes upstream and the check proxy before starting hev. If native start returns false, startHev throws before setting hevRunning. With the kill switch enabled the service stays up in PROXY_DOWN, then launches the normal check. ProxyProbe talks to the upstream independently of hev. A successful probe can set CONNECTED and the IP check can complete. The engine watchdog requires hevRunning to be true. Periodic health attempts a start when false, but logs a failed attempt and proceeds with the success branch.

**iOS** — `ios/Tunnel/TunnelController.swift:789–808,1172–1182,1511–1522,1693–1713`. upstreamUp becomes true before the tunnel file descriptor is found. A missing descriptor throws. The normal check can still probe the bridge. In the health loop a missing engine triggers rebuild, its Boolean result is discarded, and the subsequent PROXY_DOWN branch can declare recovery after a failed rebuild.

**Fix** — Represent upstream readiness and packet engine readiness separately. Require a valid TUN, matching relay and live native thread for full mode. Clear readiness on startup failure and teardown. Keep a bounded retry independent of the long probe interval. Avoid requiring hev in proxy-only mode. Never publish a successful repair for an obsolete connection generation.

**Test** — Use fake native start and descriptor providers. Fail twice while upstream and reputation checks succeed. Assert no green state, no recovery notification and no blocked-policy relaxation. Let the third attempt succeed, then stop the thread immediately and verify detection. Check both the app and Android notification.

## S2. A completed dial is counted as a successful app response

**Where** — `cmd/resproxy-helper/proxy.go:216–227,365–389,451–477`, `socks.go:288–316`, `ios/Tunnel/TunnelController.swift:1407–1423`, `chrome/src/background/tunnel.ts:1082–1102`.

dialTarget increments ok when Dial returns. The subsequent copy tracks bytes but never changes this decision. iOS and Chrome helper mode use increases in conns to clear the failure streak and failed repair count. Successful handshakes followed by silent connections therefore look healthy. The separate probe may still work.

**Observed** — A temporary Go test used the existing testproxy, SOCKS front, socksGet and a loopback HTTP handler. Inside the handler, before writing any headers or body, status showed `conns=1 connFails=0 down=0 socksOpen=1`. The handler then returned hello and the client received it. This establishes the accounting point. It did not simulate a prolonged outage.

**Fix** — Keep dial successes as their own metric. Count a response after first downstream payload, and start an unanswered-request timer after first outbound payload. Give each flow one outcome. Exclude idle preconnections, deliberate refusals, internal checks and unrelated routes. Preserve existing consumers or version the status fields together.

**Test** — Use controlled peers that accept and read but withhold responses across two targets while the probe succeeds. Verify degraded status, bounded recovery, no reset from dial success alone, and recovery on genuine replies. Include slow first responses and connections that never send.

## S3. Android loses the first batch of failed hosts

**Where** — `net/LoopbackServers.kt:195–215`, `vpn/ProxyVpnService.kt:1377–1400,1789`.

The five-second poll sees a failure delta and sets failingSince to the poll time. distinctFailedHosts counts timestamps at or after that time. The failures that created the streak occurred earlier. With no further attempts, the streak can have three failures and zero qualifying hosts forever. The app might already be waiting on its own long retry timer.

**Observed** — A temporary JVM test recorded failures for a.test, b.test and c.test. At lastFailAt + 100 ms the total was 3, distinct hosts since that poll was 0, and distinct hosts since the preceding five-second boundary was 3.

**Fix and test** — Consume failure events using a sequence cursor or a coherent snapshot covering the previous poll interval. Anchor elapsed time to a monotonic clock. Test three failures before one poll, silence for 25 seconds and a successful upstream probe. Require a degraded signal. One failed host alone must not trigger wholesale repair. Include success and failure events in both orders within one tick.

## S4. Android's one-shot timer runs before the first request

**Where** — `net/LoopbackServers.kt:116–155,344–360,431`, `android/app/src/test/java/dev/resproxy/LocalServersTest.kt:97–116`.

The 20-second watchdog starts on SOCKS connection establishment. It does nothing if upCount is zero at expiry and never rearms. A later first write gets no timely failure signal if the remote stays silent. The final fallback runs only when relay returns.

**Observed** — In a temporary copy of silentConnectionCountsAsFailureWhileStillOpen, use the existing 300 ms timer, idle for 800 ms before writing the incomplete line, then wait 800 ms with the socket still open. Both ok and failed were zero. The original post-close assertion also saw zero after 200 ms in the first run. The focused rerun isolated the still-open result. Post-close timing is not assumed deterministic.

**Fix and test** — Arm once on the first successful nonempty upload. Cancel on reply or teardown. Preserve once-only accounting across timeout, close and reply races. Retain the existing immediate-write test and add delayed write, never write, and delayed successful reply cases with a scheduler controlled by the test.

## S5. iOS retains old green status indefinitely on missing replies

**Where** — `ios/App/AppModel.swift:245,379–382,405–440`, `ios/Shared/VpnSwitch.swift:178–193`, `ios/App/HomeView.swift:24–30,142,155–157`.

Every second refreshStatus launches an independent task. With the system VPN active, a nil or undecodable reply leaves the last status untouched. The continuation has no app-level deadline. A delayed callback can also overwrite a newer response. Home preserves a previous CONNECTED phase even during reassertion. These conditions can hide a stalled extension or stale status independently of network health.

**Fix and test** — Track the age of the last valid status per connection and allow one pending poll per generation. Complete timeout and callback exactly once. Ignore obsolete callbacks. After several missed polls show “Tunnel status unavailable” and the last response age. Do not disconnect on one delayed message. Test nil replies, no callback, a late old CONNECTED after a newer failure, background/foreground transitions and recovery. Ensure stopping polling retires outstanding work.

## S6. An idle socket can mask an engine that stopped forwarding new connections

**Where** — `vpn/ProxyVpnService.kt:1404–1424`, `net/LoopbackServers.kt:43,58–72,120–143`, `ios/Tunnel/TunnelController.swift:1425–1445`, `cmd/resproxy-helper/socks.go:260–270`.

Both watchdogs reset the 30-second quiet window on every tick with any open relay connection. An old idle socket counts even if no new app connection reaches the relay. The native thread may still be alive. A second blind spot is that each completed quiet window discards sub-threshold demand. Sparse retries may never exceed 8,000 bytes in one window. Upstream probes do not traverse the packet engine.

**Fix and test** — Track new connection attempts and actual per-flow progress separately from open counts. Prefer a native counter for new TCP flows entering hev and compare it with relay arrivals. Avoid interpreting ordinary uploads, UDP, idle devices or long downloads as stalls. With a fake clock, hold one idle connection open, inject repeated new-flow demand and freeze arrivals for 40 seconds. Require a degraded indication and a rate-limited engine repair. Repeat with one healthy large upload and no new flows, expecting no repair.

## S7. Transient secondary-chain startup failure is cached as completed work

**Where** — Android `vpn/RuleRunner.kt:106–147,158–176,198–208`, iOS `ios/Tunnel/RuleRunner.swift:36–60,97–115,129–140`. Active rebuild callers are `vpn/ProxyVpnService.kt:1110` and `ios/Tunnel/TunnelController.swift:1177`.

Both runners store builtKey before actual startup. A late failure such as first-hop resolution on Android or a bridge build error on iOS leaves a failed status with no check loop. An unchanged apply returns early. Active-chain repairs do not force rebuilding independent rules. The main connection may be healthy while a subset of sites remains unavailable. The Rules page can show the failure.

**Fix and test** — Track desired configuration separately from successful starts. Retry transient failures per chain with backoff and cancellation on removal or teardown. Keep permanent configuration failures visible without tight retries. Fail a nonshared chain's first build, restore the network without settings changes and verify it starts, checks its IP and recovers independently. Assert matching traffic remains blocked until ready and healthy siblings retain their sessions.

## S8. Android proxy-only mode lacks app-response monitoring

**Where** — `vpn/ProxyVpnService.kt:575,1097–1108,1384–1405`, `net/LoopbackServers.kt:461–541`, `net/ProxyProbe.kt:9–23`.

The full SOCKS path receives relayHealth. The system LocalHttpProxy does not. The health loop still reads the same counters, and the periodic probe connects directly to Upstream. The system HTTP proxy can stop returning useful responses without giving either signal a failure.

**Fix and test** — Instrument ordinary CONNECT and plain HTTP requests on the system proxy with the same outcome semantics as S2 and S4. Exclude internal check proxies, tailnet and other rules. Simulate responsive checks plus stalled proxied requests to multiple destinations. Require a visible warning and bounded recovery without changing the system proxy port unnecessarily.

## S9. Chrome direct-mode failures are counted using overlapping time windows

**Where** — `chrome/src/background/main.ts:83–90`, `chrome/src/background/tunnel.ts:32,579–584,1088–1102`.

A five-second tick sums all failures from the last six seconds. One event at 4.5 seconds contributes at ticks 5 and 10. A tick delayed beyond six seconds can lose events entirely. The distinct-host filter also starts one second before the first observing tick, dropping earlier hosts from the same batch. This makes repairs depend on scheduling.

**Fix and test** — Consume each event once, retain a bounded current streak and calculate host diversity from that same streak. Feed two failures at 4.5 seconds, run ticks at 5 and 10, and expect two total. Then simulate a delayed alarm and three failures at different times across two hosts. Verify the result is independent of tick alignment.

## S10. The first failed periodic probe leaves a full interval before confirmation

**Where** — Android `vpn/ProxyVpnService.kt:1481–1525`, iOS `ios/Tunnel/TunnelController.swift:1501–1545`, Chrome `chrome/src/background/tunnel.ts:1119–1156`.

With no other suspicion and a non-auth failure, the first failed probe increments fails. The shorter retry interval applies only after the phase is already down. The second attempt therefore waits for the normal interval measured from the previous probe start. An outage just after a successful probe can remain green for roughly 60 seconds at defaults or 20 minutes at the 600-second maximum, plus scheduling and final probe time. This is a conditional estimate, not a measured outage.

**Fix and test** — After one failure show a checking/degraded indication and schedule a short confirmation independent of the normal interval. Preserve the two-failure threshold for disruptive actions. Confirm with an independent target where feasible. Simulate interval 600, first failure, transient recovery and sustained failure. Verify no rotation from one failed endpoint.

## S11. Plain Direct is mislabeled on Android

`vpn/ProxyVpnService.kt:625–643` sets light for both tailnet states. `ui/HomeScreen.kt:154,414–418` always renders “Direct · tailnet on” when light is true. Mirror the distinction in `ios/App/HomeView.swift:155–157`. Test both settings and distinguish an enabled node that is still connecting from one that is ready.

## S12. Chrome suite has a delayed logging race

`chrome/src/background/log.ts:6–11` schedules a 300 ms flush. `chrome/test/tunnel.test.ts:95–103` resets modules and removes global mocks without draining the pending flush. The first run reported 145 passed tests but exited with an uncaught “chrome is not defined” at log.ts:11. Five subsequent full runs passed. Provide deterministic timer cleanup before removing mocks and verify no delayed write reaches the next test's storage.

## Blocked-traffic verification and implementation order

Existing defensive coverage includes Android TrafficGateTest (closed internet gate and system proxy 503), Go TestSocksFrontAndGate, TestGateClosesAcrossStopAndNewChain, TestExitChainFailsClosed and TestRules, and Chrome's restart and obsolete-check tests. These checks cover specific components. They do not establish device-wide behavior. No end-to-end traffic leak was confirmed. This review did not attempt to discover or exploit bypasses.

1. Fix S1 and S5 first. Define the UI state using engine readiness, status freshness and the actual traffic gate. A stale status must not become a positive claim that traffic is blocked or connected.
2. Implement S2–S4 and S8 together. Keep separate counters for accepted, dialed, written, answered, timed out and intentionally refused. Record elapsed time and aggregate counts only. Avoid logging destinations or credentials.
3. Fix S6, S9 and S10 using fake clocks. Show degraded status before a disruptive repair. Require evidence of demand, isolate expected refusals and preserve rate limits.
4. Fix S7 independently. Preserve the rule's blocked state while retrying. Include S11 and S12 in the next UI and test maintenance pass.

For release acceptance, use a controlled test network with synthetic endpoints and an independent traffic observer. For each supported mode assert the documented route and UI state during startup, explicit block, repair, network change, sleep/resume and teardown. Include existing and new flows. Check TCP, DNS, IPv4, IPv6 and supported UDP separately. Distinguish intended policy exceptions such as pause, Direct, tailnet and configured exclusions. Record the first failure time, first UI change, repair count and first real reply. Require zero unexpected deliveries during blocked periods. Do not infer delivery from the status label alone.

## Verification record

- Go race suite passed with `CGO_ENABLED=1 go test -race ./internal/... ./cmd/resproxy-helper/...`. The separate loopback observation also ran with the race detector.
- Swift core passed 122 tests. This suite excludes the app and Network Extension lifecycle.
- Chrome type checking passed. See S12 for the first Vitest run and five clean reruns.
- The standard Android suite passed 148 tests with one skipped vector writer on a fresh run. Android used temporary JVM fixtures outside the repository for S3 and S4. The first delayed-write variant failed its post-close expectation. The two isolated observation tests then passed with the measured values described above.
- No production code changes, live accounts or physical-device traffic captures. Temporary fixtures were not added to the repository. When implementing, update AGENTS.md for changed health invariants and test workflows.
