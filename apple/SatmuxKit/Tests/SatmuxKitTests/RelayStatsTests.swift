import Foundation
import SatmuxProtocol
import XCTest

/// Decodes tests/vectors/stats.json: a relay's /stats.json, checked against a real relay by
/// tests/test_stats.py::test_app_stats_fixture_matches_a_real_relay.
final class RelayStatsTests: XCTestCase {
    static func fixture() throws -> Data {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("tests/vectors/stats.json")
        return try Data(contentsOf: url)
    }

    func testDecodesRelayStats() throws {
        let stats = try RelayStats.decode(Self.fixture())
        XCTAssertEqual(stats.minutes, 5)
        XCTAssertTrue(stats.server.hasPrefix("satmux/"))
        XCTAssertEqual(stats.window.payload, 126_588)
        XCTAssertEqual(stats.window.payloadOnWire, 46_665)
        XCTAssertEqual(stats.window.compressionSaved, 79_923)
        XCTAssertEqual(stats.window.compressionSavedShare ?? 0, 0.6314, accuracy: 0.001)
        XCTAssertEqual(stats.window.waitingSaved ?? 0, 9.3, accuracy: 0.001)   // 15 round trips x 620 ms
        XCTAssertEqual(stats.window.dropShare ?? 0, 0.01, accuracy: 0.0001)
        XCTAssertEqual(stats.window.rttP90, 760)

        XCTAssertEqual(stats.series.times.count, 5)
        XCTAssertEqual(stats.series.payload.count, 5)
        XCTAssertEqual(stats.series.rttP50[0], nil)
        XCTAssertEqual(stats.series.rttP50[1], 612.5)
        XCTAssertEqual(stats.series.tunBytes.last, 250_000)

        // key names with underscores stay as they are
        XCTAssertEqual(Set(stats.keys.keys), ["phone", "work_laptop"])
        XCTAssertEqual(stats.carriers.count, 2)
        XCTAssertEqual(stats.carriers.first?.packet, true)
    }

    func testPlacesAndVerdict() throws {
        let stats = try RelayStats.decode(Self.fixture())
        let english = Locale(identifier: "en_US")
        XCTAssertEqual(stats.places.relay?.placeName(locale: english), "Singapore")
        let exit = try XCTUnwrap(stats.currentExit)
        XCTAssertEqual(exit.geo?.placeName(locale: english), "Frankfurt am Main, Germany")
        XCTAssertEqual(exit.verdict, .far)
        XCTAssertTrue(exit.estimated)
        XCTAssertEqual(exit.distanceKm, 10_229)
        XCTAssertEqual(exit.groundShare ?? 0, 143.2 / 620, accuracy: 0.0001)
        XCTAssertNil(stats.places.exits[1].geo)
        XCTAssertNil(stats.places.exits[1].verdict)
    }

    func testToleratesMissingAndNullFields() throws {
        let stats = try RelayStats.decode(Data(#"{"window": {"rtt_p50": null, "opens": 2.0}, "places": {"relay": null}}"#.utf8))
        XCTAssertEqual(stats.window.opens, 2)
        XCTAssertNil(stats.window.rttP50)
        XCTAssertNil(stats.window.compressionSavedShare)
        XCTAssertNil(stats.currentExit)
        XCTAssertTrue(stats.series.times.isEmpty)
    }

    func testEndpoint() {
        XCTAssertEqual(RelayStats.endpoint(statsURL: "http://10.77.0.1:8445/", minutes: 60)?.absoluteString,
                       "http://10.77.0.1:8445/stats.json?minutes=60")
        XCTAssertEqual(RelayStats.endpoint(statsURL: "http://stats.satmux", minutes: 15)?.absoluteString,
                       "http://stats.satmux/stats.json?minutes=15")
    }
}
