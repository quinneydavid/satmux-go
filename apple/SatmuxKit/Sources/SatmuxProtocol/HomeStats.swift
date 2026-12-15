import Foundation

/// Formatting for the Home screen's live figures and tiles.
public enum HomeStatsFormat {
    /// Throughput in Mbps or kbps: "14.2 Mbps", "850 kbps", "0 kbps".
    public static func rate(_ bitsPerSecond: Double) -> String {
        let bps = bitsPerSecond.isFinite ? max(0, bitsPerSecond) : 0
        if bps >= 1_000_000 {
            return String(format: "%.1f Mbps", bps / 1_000_000)
        }
        return String(format: "%.0f kbps", bps / 1_000)
    }

    /// Compression saving percentage ("31%"), or nil until known.
    public static func savedPercent(_ share: Double?) -> String? {
        guard let share = share, share.isFinite else { return nil }
        let percent = min(100, max(0, Int((share * 100).rounded())))
        return "\(percent)%"
    }

    /// Session duration for the "Connected For" tile: "1h 12m", "8m", "45s".
    public static func connectedFor(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.isFinite ? seconds : 0))
        if total < 60 {
            return "\(total)s"
        }
        if total < 3_600 {
            return "\(total / 60)m"
        }
        if total < 86_400 {
            let hours = total / 3_600
            let minutes = (total % 3_600) / 60
            return minutes > 0 ? "\(hours)h \(minutes)m" : "\(hours)h"
        }
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        return hours > 0 ? "\(days)d \(hours)h" : "\(days)d"
    }
}

/// One per-second sample of throughput and latency, newest last.
public struct LiveThroughputSample: Identifiable, Equatable {
    public let time: Date
    public let rttMs: Double?
    /// Bits per second since the previous sample.
    public let downBps: Double
    public let upBps: Double
    public var id: Date { time }

    public init(time: Date, rttMs: Double?, downBps: Double, upBps: Double) {
        self.time = time
        self.rttMs = rttMs
        self.downBps = downBps
        self.upBps = upBps
    }
}

/// Rolling 60-second window for the Home throughput chart.
public enum LiveSampleWindow {
    public static let duration: TimeInterval = 60
    public static let maxSamples = 60

    /// Appends `sample`, drops entries older than `window` seconds, and caps to `limit` samples.
    public static func append(
        _ sample: LiveThroughputSample,
        to samples: [LiveThroughputSample],
        window: TimeInterval = duration,
        limit: Int = maxSamples
    ) -> [LiveThroughputSample] {
        var result = samples
        result.append(sample)
        result.removeAll { entry in
            let age = sample.time.timeIntervalSince(entry.time)
            return age > window || age < 0
        }
        if result.count > limit {
            result.removeFirst(result.count - limit)
        }
        return result
    }

    /// Upper bound for the throughput chart Y axis (in Mbps), always positive.
    public static func yCeiling(for samples: [LiveThroughputSample]) -> Double {
        let peakBps = samples.reduce(0.0) { max($0, max($1.downBps, $1.upBps)) }
        let peakMbps = peakBps.isFinite ? max(0, peakBps) / 1_000_000 : 0
        return max(0.1, peakMbps * 1.1)
    }
}
