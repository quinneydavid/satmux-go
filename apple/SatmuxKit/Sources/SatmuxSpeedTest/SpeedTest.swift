import Foundation

/// One way to the internet for the speed test: direct (the network the device is on) or through
/// satmux. Each measurement starts cold: no connection is reused from an earlier one.
public protocol SpeedTestSide {
    /// One page load in ms: the page, then its first 12 scripts, stylesheets and images, 6 at a time;
    /// nil when the page itself did not load.
    func pageLoad(_ url: URL) async -> Double?
    /// Until an HTTPS connection is ready, median over `urls`.
    func web(_ urls: [URL]) async -> Double?
    /// Until the server's greeting arrives (after TLS when `tls`).
    func greeting(host: String, port: UInt16, tls: Bool) async -> Double?
    /// Latency, jitter and loss from small requests to `url`.
    func quality(_ url: URL) async -> (latency: Double?, jitter: Double?, loss: Double?)
}

/// What the test measures; the same as the router's speed test.
public struct SpeedTestPlan: Sendable {
    public var pages: [(name: String, url: URL)]
    public var web: [URL]
    public var ssh: (host: String, port: UInt16)
    public var mail: (host: String, port: UInt16)
    public var quality: URL

    public static let standard = SpeedTestPlan(
        pages: [("Wikipedia", link("https://en.wikipedia.org/wiki/Satellite_Internet_access")),
                ("BBC News", link("https://www.bbc.com/news")),
                ("GitHub", link("https://github.com/")),
                ("Apple", link("https://www.apple.com/"))],
        web: [link("https://www.google.com/generate_204"),
              link("https://www.cloudflare.com/cdn-cgi/trace"),
              link("https://www.apple.com/library/test/success.html")],
        ssh: ("github.com", 22),
        mail: ("imap.gmail.com", 993),
        quality: link("https://www.google.com/generate_204"))

    public init(pages: [(name: String, url: URL)], web: [URL], ssh: (host: String, port: UInt16),
                mail: (host: String, port: UInt16), quality: URL) {
        self.pages = pages
        self.web = web
        self.ssh = ssh
        self.mail = mail
        self.quality = quality
    }

    public var pageNames: [String] { pages.map(\.name) }

    /// A fixed address from this file.
    private static func link(_ text: String) -> URL {
        URL(string: text)!   // swiftlint:disable:this force_unwrapping
    }
}

/// Where a running test is.
public struct SpeedTestProgress: Codable, Equatable, Sendable {
    public enum Phase: String, Codable, Sendable { case pages, connect, quality }
    public var phase: Phase
    /// Steps done and in all (each side of each measurement is one step).
    public var done: Int
    public var total: Int
    /// Pages loaded both ways so far, during the pages phase.
    public var pagesDone: Int
    public var pagesTotal: Int

    public init(phase: Phase, done: Int, total: Int, pagesDone: Int, pagesTotal: Int) {
        self.phase = phase
        self.done = done
        self.total = total
        self.pagesDone = pagesDone
        self.pagesTotal = pagesTotal
    }

    public var fraction: Double { total == 0 ? 0 : Double(done) / Double(total) }
}

/// Runs the plan on both sides. Which side goes first alternates from page to page and from
/// measurement to measurement, so neither always gets warm caches or a fresh radio.
public struct SpeedTest {
    public let plan: SpeedTestPlan
    public let direct: SpeedTestSide
    public let satmux: SpeedTestSide

    public init(plan: SpeedTestPlan = .standard, direct: SpeedTestSide, satmux: SpeedTestSide) {
        self.plan = plan
        self.direct = direct
        self.satmux = satmux
    }

    public var totalSteps: Int { 2 * plan.pages.count + 2 * 3 + 2 }

    /// Throws CancellationError when the task is cancelled (checked between steps).
    public func run(network: String? = nil, progress: (SpeedTestProgress) -> Void = { _ in }) async throws -> SpeedTestResult {
        var result = SpeedTestResult(network: network)
        var done = 0
        let total = totalSteps
        func report(_ phase: SpeedTestProgress.Phase, pages: Int) {
            progress(SpeedTestProgress(phase: phase, done: done, total: total, pagesDone: pages, pagesTotal: plan.pages.count))
        }
        func step() throws {
            done += 1
            try Task.checkCancellation()
        }
        func order(_ index: Int) -> [Bool] { index % 2 == 0 ? [false, true] : [true, false] }   // true: satmux

        for (index, page) in plan.pages.enumerated() {
            report(.pages, pages: index)
            for viaSatmux in order(index) {
                try Task.checkCancellation()
                let ms = await (viaSatmux ? satmux : direct).pageLoad(page.url)
                if viaSatmux { result.satmux.pages[page.name] = ms } else { result.direct.pages[page.name] = ms }
                try step()
            }
        }
        report(.connect, pages: plan.pages.count)
        for viaSatmux in order(0) {
            let ms = await (viaSatmux ? satmux : direct).web(plan.web)
            if viaSatmux { result.satmux.web = ms } else { result.direct.web = ms }
            try step()
            report(.connect, pages: plan.pages.count)
        }
        for viaSatmux in order(1) {
            let ms = await (viaSatmux ? satmux : direct).greeting(host: plan.ssh.host, port: plan.ssh.port, tls: false)
            if viaSatmux { result.satmux.ssh = ms } else { result.direct.ssh = ms }
            try step()
            report(.connect, pages: plan.pages.count)
        }
        for viaSatmux in order(0) {
            let ms = await (viaSatmux ? satmux : direct).greeting(host: plan.mail.host, port: plan.mail.port, tls: true)
            if viaSatmux { result.satmux.mail = ms } else { result.direct.mail = ms }
            try step()
            report(.connect, pages: plan.pages.count)
        }
        report(.quality, pages: plan.pages.count)
        for viaSatmux in order(1) {
            let measured = await (viaSatmux ? satmux : direct).quality(plan.quality)
            if viaSatmux {
                (result.satmux.latency, result.satmux.jitter, result.satmux.loss) = measured
            } else {
                (result.direct.latency, result.direct.jitter, result.direct.loss) = measured
            }
            try step()
            report(.quality, pages: plan.pages.count)
        }
        return result
    }
}

/// What the tunnel extension answers to "speedtest status": running with progress, or done with a
/// result, or an error ("Not connected.").
public struct SpeedTestStatus: Codable, Equatable, Sendable {
    public var running: Bool
    public var progress: SpeedTestProgress?
    public var result: SpeedTestResult?
    public var error: String?

    public init(running: Bool, progress: SpeedTestProgress? = nil, result: SpeedTestResult? = nil, error: String? = nil) {
        self.running = running
        self.progress = progress
        self.result = result
        self.error = error
    }
}
