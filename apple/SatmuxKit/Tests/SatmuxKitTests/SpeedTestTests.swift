// swiftlint:disable force_unwrapping identifier_name
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SatmuxSpeedTest

final class PageAssetsTests: XCTestCase {
    /// The same page as the router's `page_assets` gives the same list (checked against routerapi.py).
    func testMatchesTheRouter() {
        let html = """
        <html><head><link rel="stylesheet" href="/s/site.css"><link rel="canonical" href="https://x.example/page">
        <link href="/favicon.ico" rel="icon"><script src="app.js?v=1&amp;b=2"></script><script src="https://cdn.example/lib.js"></script>
        <script src="https://cdn.example/lib.js"></script><img src="http://insecure.example/a.png"><img src="#top"><IMG SRC='/img/b.png'>
        <link rel=preload href="/font.woff2"></head></html>
        """
        let assets = PageAssets.parse(html, base: URL(string: "https://www.example.org/news/index.html")!)
        XCTAssertEqual(assets.map(\.absoluteString), [
            "https://www.example.org/s/site.css", "https://www.example.org/news/app.js?v=1&b=2",
            "https://cdn.example/lib.js", "https://www.example.org/img/b.png", "https://www.example.org/font.woff2"
        ])
    }

    func testFirstTwelveOnly() {
        let html = (0..<20).map { "<img src=\"/i\($0).png\">" }.joined()
        let assets = PageAssets.parse(html, base: URL(string: "https://e.example/")!)
        XCTAssertEqual(assets.count, 12)
        XCTAssertEqual(assets.first?.absoluteString, "https://e.example/i0.png")
    }
}

final class SpeedTestResultTests: XCTestCase {
    func testHeadlineIsPageLoads() {
        var r = SpeedTestResult(time: 0)
        r.direct.pages = ["A": 6000, "B": 9000, "C": 5000]
        r.satmux.pages = ["A": 2000, "B": 4000]   // C failed through satmux: left out of both totals
        XCTAssertEqual(r.factor, 15000.0 / 6000.0, accuracy: 1e-9)
        XCTAssertEqual(r.savedPerPage!, 4500, accuracy: 1e-9)
        XCTAssertTrue(r.headlineIsPages)
        XCTAssertEqual(r.pagesBothWays(order: ["C", "B", "A"]), ["B", "A"])
        XCTAssertEqual(SpeedTestFormat.factor(r.factor), "2.5×")
    }

    func testWithoutPagesConnectionSetup() {
        var r = SpeedTestResult(time: 0)
        r.direct.web = 2000; r.satmux.web = 500     // 4×
        r.direct.ssh = 1000; r.satmux.ssh = 1000    // 1×
        r.direct.mail = 3000                        // no satmux value: left out
        XCTAssertFalse(r.headlineIsPages)
        XCTAssertEqual(r.factor, 2, accuracy: 1e-9)
        XCTAssertNil(r.savedPerPage)
        XCTAssertEqual(SpeedTestResult(time: 0).factor, 1)
    }

    func testWhatCountsAsBetter() {
        XCTAssertTrue(SpeedTestResult.better(.time, direct: 1000, satmux: 899))
        XCTAssertFalse(SpeedTestResult.better(.time, direct: 1000, satmux: 950))
        XCTAssertFalse(SpeedTestResult.better(.time, direct: 641, satmux: 652))
        XCTAssertTrue(SpeedTestResult.better(.jitter, direct: 38, satmux: 29))
        XCTAssertTrue(SpeedTestResult.better(.loss, direct: 1.6, satmux: 0))
        XCTAssertFalse(SpeedTestResult.better(.loss, direct: 0, satmux: 0))
        XCTAssertFalse(SpeedTestResult.better(.time, direct: nil, satmux: 100))
    }

    func testFormat() {
        XCTAssertEqual(SpeedTestFormat.time(641.4), "641 ms")
        XCTAssertEqual(SpeedTestFormat.time(6849), "6.8 s")
        XCTAssertEqual(SpeedTestFormat.time(nil), "—")
        XCTAssertEqual(SpeedTestFormat.percent(1.6), "1.6%")
        XCTAssertEqual(SpeedTestFormat.percent(0.04), "<0.1%")
        XCTAssertEqual(SpeedTestFormat.percent(0), "0.0%")
    }

    /// A router result decodes as is (same JSON), and a result survives a round trip.
    func testRouterJSON() throws {
        let json = """
        {"t": 1796900000, "network": "Inflight Wi-Fi",
         "direct": {"pages": {"Wikipedia": 6800}, "web": 2600, "ssh": 1900, "mail": 2700, "latency": 641, "jitter": 38, "loss": 1.6},
         "satmux": {"pages": {"Wikipedia": 2600}, "web": 900, "ssh": 700, "mail": null, "latency": 652, "jitter": 29, "loss": 0}}
        """
        let r = try JSONDecoder().decode(SpeedTestResult.self, from: Data(json.utf8))
        XCTAssertEqual(r.network, "Inflight Wi-Fi")
        XCTAssertEqual(r.direct.pages["Wikipedia"], 6800)
        XCTAssertNil(r.satmux.mail)
        XCTAssertEqual(try JSONDecoder().decode(SpeedTestResult.self, from: JSONEncoder().encode(r)), r)
    }
}

/// Records what it was asked, in order, and answers with fixed numbers.
private final class FakeSide: SpeedTestSide {
    let name: String
    let log: CallLog
    let pageMs: Double?
    init(_ name: String, log: CallLog, pageMs: Double?) {
        self.name = name
        self.log = log
        self.pageMs = pageMs
    }
    func pageLoad(_ url: URL) async -> Double? {
        log.add("\(name) page \(url.lastPathComponent)")
        return pageMs
    }
    func web(_ urls: [URL]) async -> Double? { log.add("\(name) web"); return 100 }
    func greeting(host: String, port: UInt16, tls: Bool) async -> Double? { log.add("\(name) \(host)"); return tls ? 300 : 200 }
    func quality(_ url: URL) async -> (latency: Double?, jitter: Double?, loss: Double?) {
        log.add("\(name) quality")
        return (600, 30, name == "direct" ? 1.5 : 0)
    }
}

private final class CallLog {
    private let lock = NSLock()
    private(set) var calls: [String] = []
    func add(_ call: String) { lock.lock(); calls.append(call); lock.unlock() }
}

final class SpeedTestRunTests: XCTestCase {
    let plan = SpeedTestPlan(
        pages: [("A", URL(string: "https://a.example/a")!), ("B", URL(string: "https://b.example/b")!),
                ("C", URL(string: "https://c.example/c")!)],
        web: [URL(string: "https://w.example/")!], ssh: ("ssh.example", 22), mail: ("mail.example", 993),
        quality: URL(string: "https://q.example/")!)

    func testBothSidesAlternatingAndProgress() async throws {
        let log = CallLog()
        let test = SpeedTest(plan: plan, direct: FakeSide("direct", log: log, pageMs: 6000),
                             satmux: FakeSide("satmux", log: log, pageMs: nil))
        var progress: [SpeedTestProgress] = []
        let r = try await test.run(network: "Inflight Wi-Fi") { progress.append($0) }
        XCTAssertEqual(log.calls, [
            "direct page a", "satmux page a", "satmux page b", "direct page b", "direct page c", "satmux page c",
            "direct web", "satmux web", "satmux ssh.example", "direct ssh.example",
            "direct mail.example", "satmux mail.example", "satmux quality", "direct quality"
        ])
        XCTAssertEqual(r.network, "Inflight Wi-Fi")
        XCTAssertEqual(r.direct.pages, ["A": 6000, "B": 6000, "C": 6000])
        XCTAssertEqual(r.satmux.pages, [:], "a page that did not load is left out")
        XCTAssertEqual(r.direct.ssh, 200)
        XCTAssertEqual(r.satmux.mail, 300)
        XCTAssertEqual(r.direct.loss, 1.5)
        XCTAssertEqual(r.satmux.loss, 0)
        XCTAssertEqual(test.totalSteps, 14)
        XCTAssertEqual(progress.first, SpeedTestProgress(phase: .pages, done: 0, total: 14, pagesDone: 0, pagesTotal: 3))
        XCTAssertEqual(progress.last?.done, 14)
        XCTAssertEqual(progress.last?.phase, .quality)
        XCTAssertEqual(progress.map(\.done), progress.map(\.done).sorted(), "never goes backwards")
    }

    func testStops() async {
        let log = CallLog()
        let test = SpeedTest(plan: plan, direct: FakeSide("direct", log: log, pageMs: 1), satmux: FakeSide("satmux", log: log, pageMs: 1))
        let task = Task { try await test.run { p in if p.done == 2 { withUnsafeCurrentTask { $0?.cancel() } } } }
        do {
            _ = try await task.value
            XCTFail("should have stopped")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
        XCTAssertEqual(log.calls.count, 2)
    }
}

/// A real page load over URLSession against a local server: the page, then its assets.
final class URLSessionSideTests: XCTestCase {
    func testLoadsThePageAndItsAssets() async throws {
        #if os(Linux)
        // swift-corelibs URLSession hangs on this test; the speed test only runs on Apple platforms,
        // where it passes (the Mac check runs it)
        throw XCTSkip("URLSession page loads are tested on Apple platforms")
        #endif
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("speedtest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try #"<html><link rel="stylesheet" href="s.css"><script src="/a.js"></script><img src="i.png"><img src="missing.png"></html>"#
            .write(to: dir.appendingPathComponent("index.html"), atomically: true, encoding: .utf8)
        for name in ["s.css", "a.js", "i.png"] {
            try "x".write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
        guard let server = LocalServer(dir: dir) else { throw XCTSkip("python3 not available") }
        defer { server.stop() }

        let side = URLSessionSide(proxyPort: nil, assetSchemes: ["http"], timeout: 5)
        let ms = await side.pageLoad(URL(string: "http://127.0.0.1:\(server.port)/index.html")!)
        XCTAssertNotNil(ms)
        let fetched = server.requests()
        for path in ["/index.html", "/s.css", "/a.js", "/i.png", "/missing.png"] {
            XCTAssertTrue(fetched.contains(path), "\(path) not fetched: \(fetched)")
        }
        let gone = await side.pageLoad(URL(string: "http://127.0.0.1:\(server.port)/nothing.html")!)
        XCTAssertNil(gone, "a page that does not load gives no time")
        let q = await side.quality(URL(string: "http://127.0.0.1:\(server.port)/s.css")!)
        XCTAssertEqual(q.loss, 0)
        XCTAssertNotNil(q.latency)
    }
}

/// python3's http.server in a directory, on a free port; its log names each request.
private final class LocalServer {
    let process = Process()
    let port: Int
    let logURL: URL

    init?(dir: URL) {
        guard let python = ["/usr/bin/python3", "/usr/local/bin/python3"].first(where: { FileManager.default.isExecutableFile(atPath: $0) })
        else { return nil }
        port = Int.random(in: 20000..<40000)
        logURL = dir.appendingPathComponent("server.log")
        _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
        process.executableURL = URL(fileURLWithPath: python)
        process.arguments = ["-m", "http.server", "\(port)", "--bind", "127.0.0.1", "--directory", dir.path]
        process.standardError = try? FileHandle(forWritingTo: logURL)
        process.standardOutput = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        for _ in 0..<50 {   // until it accepts connections
            if Self.accepts(port: port) { return }
            Thread.sleep(forTimeInterval: 0.1)
        }
        process.terminate()
        return nil
    }

    static func accepts(port: Int) -> Bool {
        #if os(Linux)
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #else
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #endif
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    func requests() -> [String] {
        let log = (try? String(contentsOf: logURL, encoding: .utf8)) ?? ""
        return log.split(separator: "\n").compactMap { line in
            guard let range = line.range(of: "\"GET ") else { return nil }
            return line[range.upperBound...].split(separator: " ").first.map(String.init)
        }
    }

    func stop() { process.terminate(); process.waitUntilExit() }
}
