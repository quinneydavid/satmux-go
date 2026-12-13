import Foundation

/// One speed test: the same pages, servers and method for both sides. Times in milliseconds, loss in
/// percent; nil where a measurement failed. The JSON matches the router's speed test.
public struct SpeedTestResult: Codable, Equatable, Sendable {
    public struct Side: Codable, Equatable, Sendable {
        /// Page name -> load time (the page, then its first 12 scripts, styles and images).
        public var pages: [String: Double] = [:]
        /// Until an HTTPS connection is ready (TLS done), median of a few servers.
        public var web: Double?
        /// Until the SSH server's greeting arrives.
        public var ssh: Double?
        /// Until the IMAP server's greeting arrives over TLS.
        public var mail: Double?
        public var latency: Double?
        public var jitter: Double?
        public var loss: Double?

        public init() {}
    }

    /// Seconds since 1970 (JSON "t", as the router writes it).
    public var time: Double
    /// The network the test ran on ("Inflight Wi-Fi"), if known.
    public var network: String?
    public var direct = Side()
    public var satmux = Side()

    enum CodingKeys: String, CodingKey {
        case time = "t", network, direct, satmux
    }

    public init(time: Double = Date().timeIntervalSince1970, network: String? = nil) {
        self.time = time
        self.network = network
    }

    /// Pages that loaded both ways, in the order given.
    public func pagesBothWays(order: [String]) -> [String] {
        order.filter { direct.pages[$0] != nil && satmux.pages[$0] != nil }
    }

    /// The headline: total page time direct over total time through satmux, for pages that loaded
    /// both ways; without any, the geometric mean of how much faster connections open. 1 when
    /// nothing compares.
    public var factor: Double {
        let names = direct.pages.keys.filter { satmux.pages[$0] != nil }
        if !names.isEmpty {
            let totalDirect = names.reduce(0) { $0 + (direct.pages[$1] ?? 0) }
            let totalSatmux = names.reduce(0) { $0 + (satmux.pages[$1] ?? 0) }
            return totalSatmux > 0 ? totalDirect / totalSatmux : 1
        }
        let ratios = [(direct.web, satmux.web), (direct.ssh, satmux.ssh), (direct.mail, satmux.mail)]
            .compactMap { pair -> Double? in
                guard let viaDirect = pair.0, let viaSatmux = pair.1, viaDirect > 0, viaSatmux > 0 else { return nil }
                return viaDirect / viaSatmux
            }
        guard !ratios.isEmpty else { return 1 }
        return exp(ratios.reduce(0) { $0 + log($1) } / Double(ratios.count))
    }

    /// True when the headline is page loads (else it is connection setup).
    public var headlineIsPages: Bool { direct.pages.keys.contains { satmux.pages[$0] != nil } }

    /// Average time saved per page in ms (negative when satmux was slower), pages loaded both ways.
    public var savedPerPage: Double? {
        let names = direct.pages.keys.filter { satmux.pages[$0] != nil }
        guard !names.isEmpty else { return nil }
        let saved = names.reduce(0) { $0 + (direct.pages[$1] ?? 0) - (satmux.pages[$1] ?? 0) }
        return saved / Double(names.count)
    }

    /// Whether satmux's value is clearly better (shown highlighted): 10% faster for times, 20% less
    /// jitter, half the loss.
    public static func better(_ metric: Metric, direct: Double?, satmux: Double?) -> Bool {
        guard let viaDirect = direct, let viaSatmux = satmux else { return false }
        switch metric {
        case .time: return viaSatmux < viaDirect * 0.9
        case .jitter: return viaSatmux < viaDirect * 0.8
        case .loss: return viaDirect > 0 && viaSatmux < viaDirect * 0.5
        }
    }

    public enum Metric: Sendable { case time, jitter, loss }
}

/// How results read: "6.8 s", "641 ms", "1.6%", "2.4×".
public enum SpeedTestFormat {
    public static func time(_ ms: Double?) -> String {
        guard let ms = ms else { return "—" }
        return ms < 1000 ? "\(Int(ms.rounded())) ms" : String(format: "%.1f s", ms / 1000)
    }

    public static func percent(_ value: Double?) -> String {
        guard let value = value else { return "—" }
        return value > 0 && value < 0.1 ? "<0.1%" : String(format: "%.1f%%", value)
    }

    public static func factor(_ value: Double) -> String { String(format: "%.1f×", value) }
}
