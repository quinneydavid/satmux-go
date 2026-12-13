import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A speed test side over URLSession. Direct: no proxy. Through satmux: the tunnel extension's local
/// HTTPS proxy, which carries each connection as a satmux stream (what apps get with Fast web).
/// Run from the tunnel extension, whose own traffic never enters the tunnel, so both sides use the
/// same network, the same code and the same servers.
public struct URLSessionSide: SpeedTestSide {
    /// 127.0.0.1 port of the local HTTPS proxy; nil: direct.
    public let proxyPort: UInt16?
    /// Which absolute asset URLs a page load fetches (tests allow http).
    public let assetSchemes: Set<String>
    public let timeout: TimeInterval

    static let userAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
        + "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"

    public init(proxyPort: UInt16?, assetSchemes: Set<String> = ["https"], timeout: TimeInterval = 20) {
        self.proxyPort = proxyPort
        self.assetSchemes = assetSchemes
        self.timeout = timeout
    }

    /// A new session: nothing reused from another measurement (no connections, cookies or cache).
    func session(connections: Int = 6) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 10
        config.httpMaximumConnectionsPerHost = connections
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.httpAdditionalHeaders = ["User-Agent": Self.userAgent]
        if let port = proxyPort {
            config.connectionProxyDictionary = [
                "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": Int(port),
                "HTTPEnable": 0
            ]
        } else {
            config.connectionProxyDictionary = [:]   // never the system proxy
        }
        return URLSession(configuration: config)
    }

    static func now() -> Double { Date().timeIntervalSinceReferenceDate * 1000 }

    public func pageLoad(_ url: URL) async -> Double? {
        let session = session()
        defer { session.invalidateAndCancel() }
        let start = Self.now()
        guard let (data, response) = try? await session.data(from: url),
              let http = response as? HTTPURLResponse, (200..<400).contains(http.statusCode) else { return nil }
        let html = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) ?? ""
        let assets = PageAssets.parse(html, base: http.url ?? url, schemes: assetSchemes)
        // 6 at a time, as a browser does; a missing image does not fail the page
        await withTaskGroup(of: Void.self) { group in
            var next = 0
            for _ in 0..<min(6, assets.count) {
                let asset = assets[next]
                next += 1
                group.addTask { _ = try? await session.data(from: asset) }
            }
            while await group.next() != nil, next < assets.count {
                let asset = assets[next]
                next += 1
                group.addTask { _ = try? await session.data(from: asset) }
            }
        }
        return Self.now() - start
    }

    public func web(_ urls: [URL]) async -> Double? {
        var times: [Double] = []
        for url in urls {
            if let ms = await connectTime(url) { times.append(ms) }
        }
        return Self.median(times)
    }

    /// Until the connection is ready (DNS, TCP and TLS done; through satmux, until the proxy's
    /// stream is up and TLS is done). Where URLSession gives no metrics, the time to the response.
    func connectTime(_ url: URL) async -> Double? {
        let session = session(connections: 1)
        defer { session.invalidateAndCancel() }
        #if canImport(Darwin)
        let metrics = MetricsDelegate()
        let start = Self.now()
        guard (try? await session.data(from: url, delegate: metrics)) != nil else { return nil }
        if let transaction = metrics.metrics?.transactionMetrics.last, let begin = transaction.fetchStartDate,
           let ready = transaction.secureConnectionEndDate ?? transaction.connectEndDate {
            return ready.timeIntervalSince(begin) * 1000
        }
        return Self.now() - start
        #else
        let start = Self.now()
        guard (try? await session.data(from: url)) != nil else { return nil }
        return Self.now() - start
        #endif
    }

    public func greeting(host: String, port: UInt16, tls: Bool) async -> Double? {
        #if canImport(Network)
        return await NWGreeting.measure(host: host, port: port, tls: tls, httpsProxyPort: proxyPort, timeout: timeout)
        #else
        return nil
        #endif
    }

    /// 20 small requests on one warm connection, one after another: a request on a warm HTTPS
    /// connection is one round trip, so its median is the latency; jitter is the mean change from
    /// one to the next; a request that fails counts as lost.
    public func quality(_ url: URL) async -> (latency: Double?, jitter: Double?, loss: Double?) {
        let session = session(connections: 1)
        defer { session.invalidateAndCancel() }
        _ = try? await session.data(from: url)   // warm: DNS, TCP, TLS
        var times: [Double] = []
        var lost = 0
        let count = 20
        for _ in 0..<count {
            var request = URLRequest(url: url, timeoutInterval: 5)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let start = Self.now()
            if (try? await session.data(for: request)) != nil {
                times.append(Self.now() - start)
            } else {
                lost += 1
            }
        }
        let jitter: Double? = times.count > 2
            ? zip(times, times.dropFirst()).map { abs($0 - $1) }.reduce(0, +) / Double(times.count - 1) : nil
        return (Self.median(times), jitter, Double(lost) * 100 / Double(count))
    }

    static func median(_ values: [Double]) -> Double? {
        guard !values.isEmpty else { return nil }
        let sorted = values.sorted()
        let mid = sorted.count / 2
        return sorted.count % 2 == 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
    }
}

#if canImport(Darwin)
private final class MetricsDelegate: NSObject, URLSessionTaskDelegate {
    var metrics: URLSessionTaskMetrics?
    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        self.metrics = metrics
    }
}
#endif
