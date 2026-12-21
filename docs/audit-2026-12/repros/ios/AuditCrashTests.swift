// Audit repro tests that TRAP (each kills the test process): run one at a time with
//   AUDIT_CRASH=1 swift test --filter AuditCrashTests/<name>
// Without AUDIT_CRASH they are skipped, so the normal suite stays green.
import XCTest
@testable import ResProxyCore

final class AuditCrashTests: XCTestCase {
    override func setUpWithError() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["AUDIT_CRASH"] != nil)
    }

    /// Reputation's int(): a finite number beyond Int traps (runs in the packet tunnel).
    func testReputationHugeNumberTraps() throws {
        _ = try Parsers.abuseIpDb(#"{"data":{"abuseConfidenceScore":1e300}}"#)
    }

    /// Providers: Geonode's traffic left.
    func testGeonodeHugeNumberTraps() throws {
        _ = try Providers.geonodeTrafficLeft(#"{"data":{"bandwidth":{"data":{"default":1e300}}}}"#)
    }

    /// Cidr("") indexes an empty split.
    func testEmptyCidrTraps() {
        _ = Tailnet.routesOffLocal([""], local: [])
    }
}
