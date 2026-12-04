import Foundation
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore
import XCTest

final class RecordingStream: LocalStream {
    var received = Data()
    var finished = false
    var resetReason: String?
    func deliver(_ data: Data) { received.append(data) }
    func remoteFinished() { finished = true }
    func reset(_ reason: String) { resetReason = reason }
}

final class StreamMuxTests: XCTestCase {
    func spin(_ queue: DispatchQueue, until condition: @escaping () -> Bool, timeout: TimeInterval = 5) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if queue.sync(execute: condition) { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return queue.sync(execute: condition)
    }

    func makeEngine(_ relay: FakeRelay, _ queue: DispatchQueue) -> PacketTunnelEngine {
        let engine = PacketTunnelEngine(profile: relay.profile, factory: relay,
                                        options: CarrierPool.Options(carriers: 2, packetMode: true, maxBackoff: 0.05), queue: queue)
        let started = expectation(description: "config")
        engine.start(timeout: 5) { result in if case .success = result { started.fulfill() } }
        wait(for: [started], timeout: 5)
        XCTAssertTrue(spin(queue) { engine.pool.readyCarriers.count == 2 })
        return engine
    }

    func testStreamsRideTheTunnelCarriersWithZeroRTTOpen() throws {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.streams")
        let engine = makeEngine(relay, queue)
        let app = RecordingStream()
        let hello = Data("client hello".utf8)
        let handle = try XCTUnwrap(queue.sync { engine.streams.open(host: "example.com", port: 443, initial: hello, local: app) })
        XCTAssertTrue(spin(queue) { app.received == hello }, "the first bytes went out with the OPEN")
        let opens = relay.received.filter { $0.kind == .open }
        XCTAssertEqual(opens.count, 1)
        XCTAssertEqual(String(bytes: opens[0].payload.prefix { $0 != 0 }, encoding: .utf8), "example.com")
        queue.sync { engine.streams.send(Data(repeating: 7, count: 40_000), on: handle) }   // split into frames
        XCTAssertTrue(spin(queue) { app.received.count == hello.count + 40_000 })
        queue.sync { engine.streams.finish(handle) }
        XCTAssertTrue(spin(queue) { app.finished })
        engine.stop()
    }

    func testRefusedOpenAndLostCarrierResetTheAppConnection() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.reset")
        let engine = makeEngine(relay, queue)
        let refused = RecordingStream()
        _ = queue.sync { engine.streams.open(host: "refused.example", port: 443, initial: Data(), local: refused) }
        XCTAssertTrue(spin(queue) { refused.resetReason == "the relay could not connect" })

        let lost = RecordingStream()
        _ = queue.sync { engine.streams.open(host: "example.com", port: 443, initial: Data("x".utf8), local: lost) }
        XCTAssertTrue(spin(queue) { !lost.received.isEmpty })
        queue.sync { for transport in relay.transports { transport.kill() } }
        XCTAssertTrue(spin(queue) { lost.resetReason == "carrier lost" })
        XCTAssertTrue(spin(queue) { engine.streams.activeStreams == 0 })
        engine.stop()
    }

    func testPacketsStillFlowAlongsideStreams() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.mixed")
        let engine = makeEngine(relay, queue)
        let record = IORecord()
        engine.attach(RecordingIO(record))
        let app = RecordingStream()
        _ = queue.sync { engine.streams.open(host: "example.com", port: 443, initial: Data("s".utf8), local: app) }
        XCTAssertTrue(spin(queue) { record.reader != nil })
        let packet = PacketTools.icmpEcho(source: [10, 77, 0, 9], destination: [8, 8, 8, 8], ident: 1, sequence: 1, payload: [])
        let reader = queue.sync { record.reader }
        queue.sync { reader?([packet]) }
        XCTAssertTrue(spin(queue) { record.written.count == 1 && app.received == Data("s".utf8) })
        engine.stop()
    }

    func testZlibFramesFromThePythonRelayInflate() throws {
        #if canImport(Compression)
        // zlib.compress(b"satmux stream " * 20, 6) in Python
        let compressed = try XCTUnwrap(Data(hexString: "789c2b4e2cc92dad50282e294a4dcc55281ee5417900c9a56c99"))
        XCTAssertEqual(Zlib.inflate(compressed), Data(String(repeating: "satmux stream ", count: 20).utf8))
        XCTAssertNil(Zlib.inflate(Data([1, 2, 3, 4, 5, 6, 7, 8])))
        #else
        throw XCTSkip("no Compression framework on this platform")
        #endif
    }
}
