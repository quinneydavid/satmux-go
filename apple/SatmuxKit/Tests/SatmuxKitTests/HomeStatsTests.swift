import Foundation
import SatmuxProtocol
import XCTest

final class HomeStatsTests: XCTestCase {
    func testRateFormatting() {
        XCTAssertEqual(HomeStatsFormat.rate(0), "0 kbps")
        XCTAssertEqual(HomeStatsFormat.rate(-500), "0 kbps")
        XCTAssertEqual(HomeStatsFormat.rate(.nan), "0 kbps")
        XCTAssertEqual(HomeStatsFormat.rate(850_000), "850 kbps")
        XCTAssertEqual(HomeStatsFormat.rate(1_000_000), "1.0 Mbps")
        XCTAssertEqual(HomeStatsFormat.rate(14_200_000), "14.2 Mbps")
    }

    func testSavedPercentFormatting() {
        XCTAssertNil(HomeStatsFormat.savedPercent(nil))
        XCTAssertNil(HomeStatsFormat.savedPercent(.nan))
        XCTAssertEqual(HomeStatsFormat.savedPercent(0), "0%")
        XCTAssertEqual(HomeStatsFormat.savedPercent(-0.1), "0%")
        XCTAssertEqual(HomeStatsFormat.savedPercent(0.312), "31%")
        XCTAssertEqual(HomeStatsFormat.savedPercent(0.316), "32%")
        XCTAssertEqual(HomeStatsFormat.savedPercent(1.2), "100%")
    }

    func testConnectedForFormatting() {
        XCTAssertEqual(HomeStatsFormat.connectedFor(-5), "0s")
        XCTAssertEqual(HomeStatsFormat.connectedFor(0), "0s")
        XCTAssertEqual(HomeStatsFormat.connectedFor(45.9), "45s")
        XCTAssertEqual(HomeStatsFormat.connectedFor(60), "1m")
        XCTAssertEqual(HomeStatsFormat.connectedFor(8 * 60 + 20), "8m")
        XCTAssertEqual(HomeStatsFormat.connectedFor(3_600), "1h")
        XCTAssertEqual(HomeStatsFormat.connectedFor(3_600 + 12 * 60 + 5), "1h 12m")
        XCTAssertEqual(HomeStatsFormat.connectedFor(86_400), "1d")
        XCTAssertEqual(HomeStatsFormat.connectedFor(86_400 + 3 * 3_600 + 40 * 60), "1d 3h")
    }

    func testLiveSampleWindowPruningAndLimit() {
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        var samples: [LiveThroughputSample] = []
        for second in 0..<75 {
            let sample = LiveThroughputSample(
                time: start.addingTimeInterval(Double(second)),
                rttMs: 120,
                downBps: Double(second) * 100_000,
                upBps: 50_000
            )
            samples = LiveSampleWindow.append(sample, to: samples)
        }
        XCTAssertEqual(samples.count, 60)
        XCTAssertEqual(samples.first?.time, start.addingTimeInterval(15))
        XCTAssertEqual(samples.last?.time, start.addingTimeInterval(74))
    }

    func testLiveSampleWindowDropsOlderThan60Seconds() {
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let old = LiveThroughputSample(time: start, rttMs: 100, downBps: 1e6, upBps: 1e5)
        let kept = LiveThroughputSample(time: start.addingTimeInterval(30), rttMs: 100, downBps: 2e6, upBps: 1e5)
        let latest = LiveThroughputSample(time: start.addingTimeInterval(70), rttMs: 100, downBps: 3e6, upBps: 1e5)

        var samples = LiveSampleWindow.append(old, to: [])
        samples = LiveSampleWindow.append(kept, to: samples)
        samples = LiveSampleWindow.append(latest, to: samples)
        XCTAssertEqual(samples, [kept, latest])
    }

    func testYCeiling() {
        XCTAssertEqual(LiveSampleWindow.yCeiling(for: []), 0.1, accuracy: 0.0001)
        let sample = LiveThroughputSample(
            time: Date(timeIntervalSince1970: 1_700_000_000), rttMs: nil, downBps: 10_000_000, upBps: 2_000_000
        )
        XCTAssertEqual(LiveSampleWindow.yCeiling(for: [sample]), 11.0, accuracy: 0.0001)
    }
}
