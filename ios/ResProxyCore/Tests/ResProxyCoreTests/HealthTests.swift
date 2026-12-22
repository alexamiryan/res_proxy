import XCTest
@testable import ResProxyCore

final class HealthTests: XCTestCase {
    let t0 = Date(timeIntervalSince1970: 1_000_000)

    func testBackoff() {
        XCTAssertEqual((0..<8).map { Backoff.delay(attempt: $0) }, [5, 10, 20, 40, 80, 120, 120, 120])
        XCTAssertEqual(Backoff.delay(attempt: -1), 5)
    }

    func testStatusPollOneOutstandingAndLatestOnly() {
        var p = StatusPoll(timeout: 3, staleAfter: 5)
        p.reset(now: t0)
        let a = p.begin(now: t0)!
        XCTAssertNil(p.begin(now: t0 + 1), "one poll at a time")
        // No callback: after the timeout a new poll starts, and the old one's late reply is ignored.
        let b = p.begin(now: t0 + 3.5)!
        XCTAssertNotEqual(a, b)
        XCTAssertFalse(p.finish(a, valid: true, now: t0 + 4), "late old CONNECTED must not win")
        XCTAssertTrue(p.finish(b, valid: true, now: t0 + 4))
        XCTAssertFalse(p.finish(b, valid: true, now: t0 + 4), "completes once")
        XCTAssertNil(p.staleAge(now: t0 + 8))
    }

    func testStatusPollStaleAfterMissedReplies() {
        var p = StatusPoll(timeout: 3, staleAfter: 5)
        p.reset(now: t0)
        var now = t0
        for _ in 0..<6 {
            if let n = p.begin(now: now) { XCTAssertFalse(p.finish(n, valid: false, now: now)) } // nil replies
            now += 1
        }
        XCTAssertEqual(p.staleAge(now: now), 6)
        let n = p.begin(now: now)!
        XCTAssertTrue(p.finish(n, valid: true, now: now))
        XCTAssertNil(p.staleAge(now: now), "recovers on a valid reply")
        // Stopping retires the outstanding poll.
        let m = p.begin(now: now + 1)!
        p.reset(now: now + 1)
        XCTAssertFalse(p.finish(m, valid: true, now: now + 2))
    }

    func testEngineWatchIdleConnectionDoesNotMaskStall() {
        var w = EngineWatch()
        // One idle connection open the whole time: accepted and relay bytes don't move, apps keep trying new ones.
        var up: Int64 = 0
        var flagged: Int64?
        for i in 0..<10 {
            up += 1_000
            if let d = w.observe(now: t0 + Double(i * 5), accepted: 7, relayBytes: 500, appUp: up, gateOpen: true) { flagged = d; break }
        }
        XCTAssertNotNil(flagged)
    }

    func testEngineWatchSparseDemandAddsUp() {
        var w = EngineWatch()
        var up: Int64 = 0
        var flagged = false
        // 1 KB every 5 s: never 8 KB within one 30 s period, but within 60 s it is.
        for i in 0..<20 {
            up += 1_000
            if w.observe(now: t0 + Double(i * 5), accepted: 1, relayBytes: 0, appUp: up, gateOpen: true) != nil { flagged = true; break }
        }
        XCTAssertTrue(flagged)
    }

    func testEngineWatchLongTransferAndIdleAreFine() {
        var w = EngineWatch()
        var up: Int64 = 0, relay: Int64 = 0
        for i in 0..<40 {
            up += 20_000; relay += 5_000_000 // one big download: no new connections, bytes move
            XCTAssertNil(w.observe(now: t0 + Double(i * 5), accepted: 3, relayBytes: relay, appUp: up, gateOpen: true))
        }
        var idle = EngineWatch()
        for i in 0..<100 {
            // Idle phone: a few keepalive bytes, nothing through the relay.
            XCTAssertNil(idle.observe(now: t0 + Double(i * 5), accepted: 3, relayBytes: 9, appUp: Int64(i * 60), gateOpen: true))
        }
        var closed = EngineWatch()
        for i in 0..<20 {
            XCTAssertNil(closed.observe(now: t0 + Double(i * 5), accepted: 3, relayBytes: 9, appUp: Int64(i * 50_000), gateOpen: false))
        }
    }

    func testEngineWatchStallsAtMostOncePerCooldown() {
        var w = EngineWatch()
        var up: Int64 = 0
        var verdicts: [Double] = []
        // Steady demand that never reaches the relay (e.g. apps' UDP): one verdict, then nothing for 2 min.
        for i in 0..<60 {
            up += 2_000
            let at = Double(i * 5)
            if w.observe(now: t0 + at, accepted: 1, relayBytes: 0, appUp: up, gateOpen: true) != nil { verdicts.append(at) }
        }
        XCTAssertGreaterThanOrEqual(verdicts.count, 1)
        for (a, b) in zip(verdicts, verdicts.dropFirst()) { XCTAssertGreaterThanOrEqual(b - a, 120) }
    }

    func testStatusPollMarkFresh() {
        var p = StatusPoll()
        p.reset(now: t0)
        p.markFresh(now: t0 + 10)
        XCTAssertNil(p.staleAge(now: t0 + 12))
        XCTAssertEqual(p.staleAge(now: t0 + 20), 10)
    }

    func testFlowOutcomes() {
        var f = FlowOutcomes()
        XCTAssertTrue(f.delta(answered: 5, unanswered: 1) == (0, 0))
        XCTAssertTrue(f.delta(answered: 5, unanswered: 3) == (0, 2))
        XCTAssertTrue(f.delta(answered: 9, unanswered: 3) == (4, 0))
        XCTAssertTrue(f.delta(answered: nil, unanswered: nil) == (0, 0), "an old bridge without the fields")
        XCTAssertTrue(f.delta(answered: 10, unanswered: 3) == (1, 0))
        // The bridge started a new upstream: its counters began again at zero.
        XCTAssertTrue(f.delta(answered: 2, unanswered: 1) == (2, 1))
    }

    private func report(_ ip: String, _ v: Verdict, at: Int64) -> ReputationReport {
        ReputationReport(ip: ip, verdict: v, reasons: [], results: [], geo: nil, proxyFlags: 0, checkedAt: at)
    }

    func testReportCacheKeepsVerdictsOnly() {
        var c = ReportCache(maxAgeMs: 1_000, capacity: 3)
        c.put(report("1.1.1.1", .UNKNOWN, at: 0))
        XCTAssertNil(c.get("1.1.1.1", now: 1), "no source answered: the next check must ask again")
        c.put(report("1.1.1.1", .CLEAN, at: 0))
        XCTAssertEqual(c.get("1.1.1.1", now: 999)?.verdict, .CLEAN)
        XCTAssertNil(c.get("1.1.1.1", now: 1_000))
        // A forced check without an answer replaces the old verdict.
        c.put(report("1.1.1.1", .UNKNOWN, at: 5))
        XCTAssertNil(c.get("1.1.1.1", now: 10))
        for i in 0..<10 { c.put(report("2.2.2.\(i)", .BAD, at: Int64(i))) }
        XCTAssertEqual(c.count, 3)
        XCTAssertNotNil(c.get("2.2.2.9", now: 10))
        XCTAssertNil(c.get("2.2.2.0", now: 10))
    }

    func testExitWatchConfirmsBeforeActing() {
        var w = ExitWatch()
        XCTAssertEqual(w.found("a", checked: "a"), .none)
        XCTAssertEqual(w.found("b", checked: "a"), .confirm)
        XCTAssertEqual(w.found("a", checked: "a"), .none, "one odd answer changes nothing")
        XCTAssertEqual(w.found("b", checked: "a"), .confirm)
        XCTAssertEqual(w.found("b", checked: "a"), .changed)
        XCTAssertEqual(w.found("a", checked: nil), .changed, "the first IP of a chain whose check had failed")

        XCTAssertEqual(w.failed(deadExit: true), .confirm)
        XCTAssertEqual(w.found("a", checked: "a"), .none)
        XCTAssertEqual(w.failed(deadExit: true), .confirm, "a success in between starts over")
        XCTAssertEqual(w.failed(deadExit: true), .failed(deadExit: true))
        XCTAssertEqual(w.failed(deadExit: false), .confirm)
        XCTAssertEqual(w.failed(deadExit: true), .failed(deadExit: false), "only when both were dead-exit replies")
    }
}
