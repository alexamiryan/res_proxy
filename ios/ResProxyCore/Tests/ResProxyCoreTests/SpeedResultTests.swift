import XCTest
@testable import ResProxyCore

final class SpeedResultTests: XCTestCase {
    /// The bridge's reply: the envelope plus Go's speedResult, without at / chainName.
    func testDecodesBridgeReply() throws {
        let json = #"{"ok":true,"id":0,"latencyMs":42,"downMbps":81.5,"upMbps":20.25,"downBytes":26214400,"upBytes":10485760}"#
        let r = try JSONDecoder().decode(SpeedResult.self, from: Data(json.utf8))
        XCTAssertEqual(r.latencyMs, 42)
        XCTAssertEqual(r.downMbps, 81.5)
        XCTAssertEqual(r.upBytes, 10485760)
        XCTAssertNil(r.error)
        XCTAssertEqual(r.at, 0)
        XCTAssertEqual(r.chainName, "")
    }

    func testRoundTrip() throws {
        var r = SpeedResult(); r.latencyMs = 9; r.error = "x"; r.at = 5; r.chainName = "Home"
        XCTAssertEqual(try JSONDecoder().decode(SpeedResult.self, from: JSONEncoder().encode(r)), r)
    }
}
