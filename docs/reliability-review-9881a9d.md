# ResProxy reliability review and implementation handoff

Reviewed revision `9881a9d` on 2026-12-21. This review covers selected mobile chain transitions, rule checks, partial config pushes, Go DNS and Chrome account refreshes. The only repository change is this report. Existing audit history remains in `docs/audit-2026-12/`.

**Start with R1 and R2 together.** Both affect which sticky session the engine uses. R3 can then reuse the same settings transition tests. R4 and R5 share a rule-runner test harness. R6–R9 are independently testable.

| ID | Priority | Symptom | Evidence |
|---|---|---|---|
| R1 | High | Switching places carries the previous chain's session into the new profile | Swift model probe, Android source |
| R2 | High | Multiple rule chains overwrite remembered sessions and can churn on rebuild | Swift snapshot probe, both runners traced |
| R3 | High | A partial push can change the displayed location while the running profile stays put | Both mobile paths traced |
| R4 | High | Reputation settings can leave old decisions in effect | Both runners and iOS active chain traced |
| R5 | Medium | A completed check can leave a rule labeled “Checking” | Timing-dependent source finding |
| R6 | Medium | Duplicate can change a chain's tailnet setting | Swift model probe, Android source |
| R7 | Medium | One canceled DNS request can fail other callers | Go resolver probe |
| R8 | Medium | Short-lived DNS answers persist for at least 30 seconds | Cache implementation traced |
| R9 | Medium | Chrome can apply an earlier account's refresh after an account change | Timing-dependent source finding |

High means the running profile or a user-selected decision can diverge from saved settings. Medium covers narrower triggers or temporary failures. These are engineering priorities. No security severity ratings are assigned. This is a functional review, with defensive test recommendations only. It does not establish the security of the product.

## R1. Restore the destination session when the active place changes

**Where** — iOS `ios/App/AppModel.swift:465–468`, `ios/ResProxyCore/Sources/ResProxyCore/Chains.swift:280–287,387–390`, `Models.swift:454–474`, `Presets.swift:37`, `ios/Tunnel/TunnelController.swift:740–741,1007–1012`. Android paths below are relative to `android/app/src/main/java/dev/resproxy/`. See `ui/HomeScreen.kt:170`, `data/Chains.kt:229–247`, `data/Models.kt:284–296`, `App.kt:254–259`, `vpn/ProxyVpnService.kt:533`.

Selecting a chain updates the provider and place through legacy mirroring. The previous scalar sessionId survives. The profile consumes that value, and a subsequent connect can remember it under the destination key. This defeats the per-place mapping in shared/FORMAT.md even if the provider happens to return the expected location.

**Observed** — In a temporary Swift program compiled with ResProxyCore sources, create residential IPRoyal chains A (FR) and B (DE). Normalize with A active, set `s = s.withSession("A")`, save a before copy, set activeChain to B and reconcile. The result was country DE, sessionId A, while `s.restoreSession().sessionId` was empty. No provider was contacted.

**Fix and test** — Compare the previous and final mirrored provider/place keys and proxy types during a save. Restore the destination's unexpired session when entering residential or changing place. If missing, clear the scalar and allocate once when building the sticky profile. Preserve an intentional same-place rotation. Exercise A → B → A with B missing, expired and already populated. Include an intermediate static chain, deletion of the active chain and selection after import. Assert the session ID on the resulting profile and both saved map entries. Keep explicit backup resets intact.

## R2. Allocate rule sessions once and merge against current storage

**Where** — `ios/Tunnel/RuleRunner.swift:32–40,143–158` and Android `vpn/RuleRunner.kt:98–110,132–143,209–225`. See the withSession methods in R1.

Each apply reads one snapshot. Each new place constructs a replacement sessions map from that original snapshot. The next write discards entries created by earlier iterations. Android also runs the session-creating path when calculating its comparison key and again when resolving real hops. A generated ID in the comparison key can differ from the one used to dial. Settings changes feed back into `watchSettings` after 1.5 seconds, so repeated rebuilds are plausible when multiple places keep missing. The frequency has not been measured on device.

**Observed** — A Swift probe reproduced the runner's map operations with one empty snapshot. For FR then DE, copy the snapshot, set the location, call withSession and assign the resulting sessions to live storage. Only `IPROYAL|DE||` remained. This exercised the value operations, without running the extension.

**Fix and test** — Resolve all distinct sticky keys in one settings transaction using its current value. Preserve the active scalar and unrelated entries. Return the selected IDs for both comparison and construction. Make key computation free of writes. With two missing places, two chains sharing a place, and a preexisting active session, require one ID per place and zero writes or rebuilds on a second unchanged apply. Interleave an active rotation and verify it survives.

## R3. Apply a location-only chain push to the running profile

**Where** — `ios/App/PushModel.swift:231–264`, `ios/ResProxyCore/Sources/ResProxyCore/Push.swift:198–220`, `ios/App/AppModel.swift:519–544`, `ios/Tunnel/TunnelController.swift:627–648,663–711`. Android `App.kt:120–148`, `vpn/ProxyVpnService.kt:389–456`.

The normal location picker sends a dedicated apply request. A partial CHAINS push replaces the matching chain through settings. Both upstream comparison keys include chain ID and hop kinds but omit residential location. When only the place changes, the settings watcher has no reason to refresh that active profile. A full push disconnects and is a different path.

**Fix and test** — Track the effective residential place in runtime settings comparisons. Coordinate the explicit picker action with the watcher so one change produces one update. Apply R1 before building the new profile. Connect a fake engine to chain A in FR, merge chain A in DE with the same credentials, DNS and hops, and advance the debounce. Assert one updated endpoint, the DE session, a new IP check and matching UI. Rename the location label alone and require zero rebuilds.

## R4. Invalidate completed decisions when check settings change

**Where** — `ios/Tunnel/RuleRunner.swift:39–45,119–123,167–205`, `ios/Tunnel/TunnelController.swift:627–648,685–711,1701–1746`, Android `vpn/RuleRunner.kt:110–112,231–266` and `vpn/ProxyVpnService.kt:408,431–456`.

Both rule keys omit rotateThreshold and recheckOnConnect. iOS also omits the target chain's warnOnly value. Once a check finishes, an unchanged key skips reevaluation. The iOS active path tracks badIpAction separately but omits threshold and recheck changes. Android's active check key already includes all three.

**Fix and test** — Track decision inputs separately from endpoint identity. Reevaluate affected chains without changing their sticky IDs. Use a controlled SUSPICIOUS report and switch the accepted threshold in both directions. Change a secondary chain from Block to Warn only with all hops unchanged. Verify both status and engine state, then repeat while an earlier check is delayed. A stale result must not replace a newer decision. Include recheckOnConnect toggles and confirm the intended behavior for UNKNOWN.

## R5. Publish rule state before starting checks

**Where** — `ios/Tunnel/RuleRunner.swift:76–99,216–220`, Android `vpn/RuleRunner.kt:130–157,192–196`.

Both runners launch checks while building a local map and assign the map to states only after the loop. If chain A finishes while B is still starting, finish can drop A because its ID is absent, or update an old entry that the final assignment replaces. A terminal check returns, leaving a stale progress message. On iOS the next bridge await allows this interleaving even on MainActor. Android also uses a read-copy-write map update across jobs.

**Fix and test** — Prepare and publish all initial states before scheduling checks. Serialize result updates and bind them to the specific build attempt. Hold B's startup behind a test barrier, finish A, release B and assert A's verdict remains visible. Then finish A and B concurrently, and repeat after replacing A with a new build of the same ID. Include teardown during startup.

## R6. Copy the source chain's tailnet preference

**Where** — `ios/App/ChainViews.swift:20–35`, `ios/App/AppModel.swift:480–488`, `ios/ResProxyCore/Sources/ResProxyCore/Chains.swift:126–129,273–274,298–302`. Android `ui/ChainSection.kt:391–398`, `data/Chains.kt:99,222–225`.

The copy constructors omit tailnet. Normalization fills nil from the aggregate switch, which may reflect another chain. On iOS every chip offers Duplicate. Android duplicates the active chain, so the difference appears when another chain used by a rule keeps the aggregate switch on.

**Observed** — With B active and enabled, constructing a copy of disabled A using the iOS helper's fields and reconciling produced source false, copy true.

**Fix and test** — Pass the source preference explicitly. Retain mandatory enablement for EXIT. Verify both directions for inactive iOS sources and the rule-dependent Android case. Remove the rule after duplication and ensure the copied preference remains correct.

## R7. Isolate DNS waiter cancellation

**Where** — `native/wgbridge/internal/chain/dns.go:96–125,138–145`, `chain.go:254–263` and `dns_fix_test.go:102–121`.

A shared lookup uses the first caller's context. All other callers receive its error through the same flight even if their deadlines have time left. Existing coalescing coverage checks query counts.

**Observed** — An isolated Go test overlay used a fake dialer that signaled entry, waited for its context to end and returned its error. Start lookup A for example.test, await entry, join with B on a one-second timeout, then cancel A after 30 ms. B returned `context canceled` while `B.Err()` was nil. No network was used.

**Fix and test** — Use a bounded shared lifetime with independent waiter cancellation, or let live waiters rejoin a new coalesced flight after leader cancellation. Keep the eight-lookup limit and avoid retrying permanent errors. Test a successful response for B, cancellation of all waiters, cleanup of the flight map and a burst of 50 callers. Use barriers instead of sleep in permanent tests.

## R8. Respect short DNS lifetimes

**Where** — `native/wgbridge/internal/chain/dns.go:166–178,261–277`.

The resolver clamps every positive answer to 30–300 seconds, including TTL zero. A service that changes its address quickly can keep failing against the previous address. The answer loop also skips CNAME lifetimes when computing the minimum. The 30-second floor may be deliberate load control. No field outage was confirmed.

**Fix and test** — Preserve coalescing for concurrent questions. Avoid retaining zero-TTL answers after completion and cap cache lifetime by applicable address and alias TTLs. Use a fake clock and rotating test answers for TTL 0, 5 and 600, plus a short alias followed by a long address record. Verify the upper cap remains and requests within a valid lifetime still share results.

## R9. Bind Chrome balance and import work to the account that started it

**Where** — `chrome/src/background/balances.ts:28–52,78–140,144–156`, `chrome/src/background/main.ts:282–309`.

The in-flight map and cached balances are keyed by provider. Editing an account under that provider can reuse the previous figures, including during the ten-second force-refresh gap. Import and expiry work reads the latest account at completion but merges a response fetched using the earlier account. A serialized write alone cannot establish which account the response belongs to.

**Fix and test** — Invalidate affected caches and pending results on account replacement, including backup restore. Compare an account revision inside the write operation. Preserve unrelated provider results and user edits. Keep credentials out of persisted cache keys and diagnostics. With a deferred mock fetch, start account A's refresh, switch to B, complete B then A. Assert B's figures, proxy list and alert state survive. Repeat for manual import and a token change within ten seconds. Verify same-account requests still coalesce.

## Verification and scope

| Run from | Command | Result |
|---|---|---|
| android | `bash gradlew --offline testDebugUnitTest` | 144 passed, one skipped vector writer (writeAndroidVector) |
| ios/ResProxyCore | `swift test` | 118 passed |
| chrome | `npm test` and `node_modules/.bin/tsc --noEmit` | 141 passed, type check passed |
| native/wgbridge | `CGO_ENABLED=0 go test ./cmd/... ./internal/...` | All packages with tests passed |

The initial Swift compiler cache and Go loopback attempts hit sandbox restrictions. The successful reruns had the required access. The focused probes used temporary files outside the repository. They are observations of current behavior, separate from the passing baseline suites. No app or extension was deployed. No live provider, Bluetooth, device sleep, JNI, or end-to-end VPN testing was performed.

**Defensive regression checklist** — Keep the existing backup round-trip, config preview and confirmation, rule isolation, and tunnel teardown tests in the release suite. Add assertions that canceled operations leave no pending jobs, status agrees with engine state, and diagnostics from the new tests contain no account data. Use synthetic accounts. Follow AGENTS.md for any changes to invariants or shared behavior. No schema change is proposed here.
