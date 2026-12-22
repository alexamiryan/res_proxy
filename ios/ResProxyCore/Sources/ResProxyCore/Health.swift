// Pure pieces of the tunnel's health checks and the app's status polling (stability review d5d9c49: S5, S6, S7),
// kept here so they're testable without the Network Extension.

import Foundation

/// Retry delays: 5 s, 10 s, 20 s … up to `cap`.
public enum Backoff {
    public static func delay(attempt: Int, base: Double = 5, cap: Double = 120) -> Double {
        min(cap, base * pow(2, Double(min(max(attempt, 0), 10))))
    }
}

/// The app's status polling (S5): one poll outstanding at a time, a reply counts only for the latest poll, and the
/// age of the last valid status says when the shown status can't be trusted any more.
public struct StatusPoll: Sendable {
    /// A poll that got no answer within this is given up (its late reply is ignored).
    public var timeout: TimeInterval
    /// No valid status for this long: the status shown is stale ("Tunnel status unavailable").
    public var staleAfter: TimeInterval
    public private(set) var seq = 0
    public private(set) var pending: Int?
    private var pendingSince: Date?
    public private(set) var lastValid: Date?

    public init(timeout: TimeInterval = 3, staleAfter: TimeInterval = 5) {
        self.timeout = timeout; self.staleAfter = staleAfter
    }

    /// Starts a poll unless one is outstanding and not timed out yet. Returns its number, or nil (don't send).
    public mutating func begin(now: Date) -> Int? {
        if pending != nil, let since = pendingSince, now.timeIntervalSince(since) < timeout { return nil }
        seq += 1
        pending = seq
        pendingSince = now
        return seq
    }

    /// The reply (or the failure) of poll `n`. True when its status should be shown: it's the latest poll and valid.
    public mutating func finish(_ n: Int, valid: Bool, now: Date) -> Bool {
        guard n == pending else { return false }
        pending = nil
        pendingSince = nil
        if valid { lastValid = now }
        return valid
    }

    /// Polling (re)starts or stops, or the tunnel changed: outstanding polls are retired, the age starts over.
    public mutating func reset(now: Date) {
        seq += 1
        pending = nil
        pendingSince = nil
        lastValid = now
    }

    /// Not stale now, whatever came back (iOS is still starting the tunnel); outstanding polls stay outstanding.
    public mutating func markFresh(now: Date) { lastValid = now }

    /// Seconds since the last valid status, when that's longer than `staleAfter`; nil while fresh.
    public func staleAge(now: Date) -> Int? {
        guard let l = lastValid else { return nil }
        let age = now.timeIntervalSince(l)
        return age > staleAfter ? Int(age) : nil
    }
}

/// The tunnel engine's stall check (S6). Apps' packets (hev's upload counter) must turn into relay connections or
/// relay traffic. Evidence that the engine works: a new relay connection, or bytes moving through the relay (a long
/// download or upload on one connection). An open but idle connection is no evidence (it used to reset the window,
/// hiding an engine that stopped forwarding new connections). Demand is summed over a sliding window, so sparse
/// retries add up instead of being discarded every quiet period.
public struct EngineWatch: Sendable {
    public var quiet: TimeInterval
    public var window: TimeInterval
    public var demand: Int64
    /// At most one stall verdict per this long: each one restarts hev, which empties its fake-IP table (apps' cached
    /// addresses then fail for a minute), so a false one (apps' UDP that never reaches the relay) mustn't repeat.
    public var cooldown: TimeInterval
    private var lastStall: Date?
    private var lastAccepted: Int?
    private var lastRelayBytes: Int64?
    private var lastEvidence: Date?
    private var samples: [(at: Date, up: Int64)] = []

    public init(quiet: TimeInterval = 30, window: TimeInterval = 60, demand: Int64 = 8_000, cooldown: TimeInterval = 120) {
        self.quiet = quiet; self.window = window; self.demand = demand; self.cooldown = cooldown
    }

    /// One health tick. `accepted`: relay connections so far; `relayBytes`: bytes the relay moved so far (any route);
    /// `appUp`: bytes apps sent into the tunnel so far; `gateOpen`: the default chain's gate (closed = refusals are
    /// expected). Returns the unanswered demand (bytes) when the engine looks stalled, and starts over.
    public mutating func observe(now: Date, accepted: Int, relayBytes: Int64, appUp: Int64, gateOpen: Bool) -> Int64? {
        if !gateOpen || lastEvidence == nil || accepted != lastAccepted || relayBytes != lastRelayBytes {
            lastAccepted = accepted
            lastRelayBytes = relayBytes
            lastEvidence = now
            samples = [(now, appUp)]
            return nil
        }
        samples.append((now, appUp))
        // Keep the oldest sample still inside the window as the baseline.
        while samples.count > 1, now.timeIntervalSince(samples[1].at) >= window { samples.removeFirst() }
        if now.timeIntervalSince(samples[0].at) > window { samples.removeFirst() }
        guard let since = lastEvidence, now.timeIntervalSince(since) > quiet, let base = samples.first else { return nil }
        let sent = appUp - base.up
        guard sent > demand else { return nil }
        if let last = lastStall, now.timeIntervalSince(last) < cooldown { return nil }
        lastStall = now
        lastEvidence = nil
        samples = []
        return sent
    }

    public mutating func reset() {
        lastEvidence = nil
        samples = []
    }
}

/// The relay's per-flow outcomes (Go `status`: `answered`, `unanswered`; they start at zero with each upstream start,
/// so differences are taken, and a counter that went back counts from zero).
public struct FlowOutcomes: Sendable {
    private var answered: Int?
    private var unanswered: Int?
    public init() {}

    /// New answered and unanswered flows since the last call (0 on the first, and when a counter went back).
    public mutating func delta(answered a: Int?, unanswered u: Int?) -> (answered: Int, unanswered: Int) {
        defer { answered = a ?? answered; unanswered = u ?? unanswered }
        let da = a.flatMap { a in answered.map { a >= $0 ? a - $0 : a } } ?? 0
        let du = u.flatMap { u in unanswered.map { u >= $0 ? u - $0 : u } } ?? 0
        return (da, du)
    }
}

/// Reputation reports by IP, kept for an hour. A report without a verdict (no source answered) isn't kept: "retrying"
/// would get the same non-answer back for an hour, traffic blocked. Capped: endless auto-rotation sees a new IP every
/// 20 s, in an extension that iOS kills at about 50 MB.
public struct ReportCache: Sendable {
    public var maxAgeMs: Int64
    public var capacity: Int
    private var reports: [String: ReputationReport] = [:]

    public init(maxAgeMs: Int64 = Reputation.reportCacheMs, capacity: Int = 100) {
        self.maxAgeMs = maxAgeMs; self.capacity = capacity
    }

    public var count: Int { reports.count }

    public func get(_ ip: String, now: Int64) -> ReputationReport? {
        reports[ip].flatMap { now - $0.checkedAt < maxAgeMs ? $0 : nil }
    }

    public mutating func put(_ r: ReputationReport) {
        guard r.verdict != .UNKNOWN else { reports[r.ip] = nil; return }
        reports[r.ip] = r
        while reports.count > capacity, let oldest = reports.min(by: { $0.value.checkedAt < $1.value.checkedAt })?.key {
            reports[oldest] = nil
        }
    }

    public mutating func removeAll() { reports.removeAll() }
}

/// Watches a chain after its exit IP passed: is it still there, and is it still the same? One lookup now and then; a
/// failure or another IP is confirmed by a second lookup soon after, so one bad answer changes nothing.
public struct ExitWatch: Sendable {
    public enum Action: Equatable, Sendable {
        /// All well: look again after the usual interval.
        case none
        /// Look again in a few seconds.
        case confirm
        /// The exit IP isn't the checked one any more.
        case changed
        /// Two lookups in a row failed; `deadExit`: the proxy answered both times that its exit can't reach anything.
        case failed(deadExit: Bool)
    }
    private var failures = 0
    private var dead = 0
    private var differed = false

    public init() {}

    /// `checked`: the IP that passed (nil: it was never known).
    public mutating func found(_ ip: String, checked: String?) -> Action {
        failures = 0; dead = 0
        guard let checked, ip != checked else { let new = checked == nil; differed = false; return new ? .changed : .none }
        if differed { differed = false; return .changed }
        differed = true
        return .confirm
    }

    public mutating func failed(deadExit: Bool) -> Action {
        failures += 1
        dead = deadExit ? dead + 1 : 0
        guard failures >= 2 else { return .confirm }
        let d = dead >= 2
        failures = 0; dead = 0; differed = false
        return .failed(deadExit: d)
    }
}
