import Foundation
import XCTest
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore

/// An in-memory relay: runs the server side of the v4 handshake and answers TUN_OPEN and PING.
final class FakeRelayTransport: CarrierTransport {
    var onReady: ((Data) -> Void)?
    var onData: ((Data) -> Void)?
    var onClose: ((Error?) -> Void)?

    let queue: DispatchQueue
    let psk: Data
    let certHash: Data
    let relay: FakeRelay
    private var nonce = SatmuxCrypto.randomBytes(32)
    private var inbound = Data()
    private var authed = false
    private var decoder = FrameDecoder()
    private(set) var cancelled = false

    init(relay: FakeRelay, queue: DispatchQueue) {
        self.relay = relay
        self.queue = queue
        self.psk = relay.psk
        self.certHash = relay.certHash
    }

    func start() {
        relay.transports.append(self)
        queue.asyncAfter(deadline: .now() + relay.delay) {
            self.onReady?(self.certHash)
            self.onData?(Data("SMX4".utf8) + self.nonce)
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            completion(nil)
            self.handle(data)
        }
    }

    func cancel() { cancelled = true }

    func kill() {
        queue.async { self.onClose?(TransportError.closed) }
    }

    func push(_ frame: Frame) {
        queue.async { self.onData?(frame.encoded()) }
    }

    private func handle(_ data: Data) {
        guard !authed else {
            for frame in decoder.append(data) { relay.received.append(frame) ; reply(to: frame) }
            return
        }
        inbound.append(data)
        guard inbound.count >= 54 else { return }
        let sess = inbound.subdata(in: 6..<22), flags = inbound[inbound.startIndex + 5]
        let expected = ClientHandshake.clientMAC(psk: psk, nonce: nonce, flags: flags, sessionID: sess, certHash: certHash)
        guard SatmuxCrypto.equal(inbound.subdata(in: 22..<54), expected) else {
            onClose?(TransportError.closed)
            return
        }
        authed = true
        relay.sessions.insert(sess)
        let info = Data(#"{"server":"fake","features":["tun"],"ping_interval":5,"idle_timeout":30}"#.utf8)
        let mac = ClientHandshake.serverMAC(psk: psk, nonce: nonce, sessionID: sess, certHash: certHash)
        onData?(mac + Data([0, UInt8(info.count)]) + info)
    }

    private func reply(to frame: Frame) {
        switch frame.kind {
        case .tunOpen?:
            let exit = relay.exit.map { #","exit":"\#($0)""# } ?? ""
            let cfg = Data(#"{"ipv4":"\#(relay.tunAddress)","prefix":24,"gateway":"192.0.2.1","dns":["1.1.1.1"],"mtu":1380\#(exit)}"#.utf8)
            onData?(Frame(.tunConfig, payload: cfg).encoded())
        case .ping?:
            onData?(Frame(.pong, payload: frame.payload).encoded())
        case .ipPacket?:
            onData?(Frame(.ipPacket, payload: frame.payload).encoded())   // mirror
        case .open?:
            let host = String(bytes: frame.payload.prefix { $0 != 0 }, encoding: .utf8) ?? ""
            if host == "refused.example" {
                onData?(Frame(.rst, streamID: frame.streamID, payload: Data([1])).encoded())
            }
        case .data?:
            onData?(Frame(.data, streamID: frame.streamID, payload: frame.payload).encoded())   // echo
        case .fin?:
            onData?(Frame(.fin, streamID: frame.streamID).encoded())
        default:
            break
        }
    }
}

final class FakeRelay: CarrierTransportFactory {
    let psk: Data
    let certHash: Data
    /// Time before the relay answers (a far-away relay).
    var delay: TimeInterval = 0
    /// The tunnel address it gives, and the device's public address it reports (nil: none).
    var tunAddress = "192.0.2.9"
    var exit: String?

    init(psk: Data = Data(repeating: 7, count: 32), certHash: Data = Data(repeating: 0xAB, count: 32)) {
        self.psk = psk
        self.certHash = certHash
    }
    var transports: [FakeRelayTransport] = []
    var received: [Frame] = []
    var sessions = Set<Data>()

    var deadPorts: Set<UInt16> = []
    var dialed: [UInt16] = []

    func makeTransport(profile: Profile, port: UInt16, queue: DispatchQueue) -> CarrierTransport {
        dialed.append(port)
        return deadPorts.contains(port) ? ClosingTransport(queue: queue) : FakeRelayTransport(relay: self, queue: queue)
    }

    var profile: Profile { Profile(host: "relay.invalid", port: 8444, psk: psk, pin: certHash) }
}

/// A port that refuses the connection.
final class ClosingTransport: CarrierTransport {
    var onReady: ((Data) -> Void)?
    var onData: ((Data) -> Void)?
    var onClose: ((Error?) -> Void)?
    let queue: DispatchQueue

    init(queue: DispatchQueue) { self.queue = queue }
    func start() { queue.async { self.onClose?(TransportError.connectFailed(61)) } }
    func send(_ data: Data, completion: @escaping (Error?) -> Void) { completion(TransportError.closed) }
    func cancel() {}
}

final class FakeIO: PacketIO {
    var written: [Data] = []
    var pending: [[Data]] = []
    var reader: (([Data]) -> Void)?

    func readPackets(_ handler: @escaping ([Data]) -> Void) {
        if pending.isEmpty { reader = handler } else { handler(pending.removeFirst()) }
    }

    func writePackets(_ packets: [Data]) { written += packets }
}

/// What a PacketIO saw, kept by the test while the PacketIO itself is held by nobody but the engine
/// (as PacketFlowIO is in the apps).
final class IORecord {
    var written: [Data] = []
    var reader: (([Data]) -> Void)?
}

final class RecordingIO: PacketIO {
    let record: IORecord
    init(_ record: IORecord) { self.record = record }
    func readPackets(_ handler: @escaping ([Data]) -> Void) { record.reader = handler }
    func writePackets(_ packets: [Data]) { record.written += packets }
}

final class CarrierPoolTests: XCTestCase {
    func spin(_ queue: DispatchQueue, until condition: @escaping () -> Bool, timeout: TimeInterval = 5) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if queue.sync(execute: condition) { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return queue.sync(execute: condition)
    }

    func testEngineStartsMirrorsPacketsAndRecoversFromCarrierLoss() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.engine")
        let engine = PacketTunnelEngine(profile: relay.profile, factory: relay,
                                        options: CarrierPool.Options(carriers: 3, packetMode: true, maxBackoff: 0.05), queue: queue)
        let started = expectation(description: "config")
        engine.start(timeout: 5) { result in
            if case .success(let cfg) = result, cfg.ipv4 == "192.0.2.9" { started.fulfill() }
        }
        wait(for: [started], timeout: 5)
        XCTAssertTrue(spin(queue) { engine.pool.readyCarriers.count == 3 })
        XCTAssertEqual(relay.sessions.count, 1, "all carriers share one session id")

        let io = FakeIO()
        engine.attach(io)
        let packets = (0..<10).map { PacketTools.icmpEcho(source: [192, 0, 2, 9], destination: [8, 8, 8, 8],
                                                         ident: UInt16($0), sequence: 1, payload: []) }
        queue.sync { io.reader?(packets) }
        XCTAssertTrue(spin(queue) { io.written.count == 10 })

        queue.sync { relay.transports[0].kill() }
        XCTAssertTrue(spin(queue) { engine.pool.readyCarriers.count == 3 && relay.transports.count >= 4 })
        XCTAssertEqual(relay.sessions.count, 1, "reconnects keep the session id")
        XCTAssertGreaterThanOrEqual(engine.currentStats().reconnects, 1)
        engine.stop()
    }

    func testEngineKeepsThePacketIOItIsHanded() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.retain")
        let engine = PacketTunnelEngine(profile: relay.profile, factory: relay,
                                        options: CarrierPool.Options(carriers: 2, packetMode: true, maxBackoff: 0.05), queue: queue)
        let started = expectation(description: "config")
        engine.start(timeout: 5) { result in
            if case .success = result { started.fulfill() }
        }
        wait(for: [started], timeout: 5)
        XCTAssertTrue(spin(queue) { engine.pool.readyCarriers.count == 2 })

        let record = IORecord()
        engine.attach(RecordingIO(record))   // like the apps: nobody else holds the adapter
        for round in 1...3 {
            XCTAssertTrue(spin(queue) { record.reader != nil }, "round \(round): the engine asked for packets")
            let reader = queue.sync { () -> (([Data]) -> Void)? in
                defer { record.reader = nil }
                return record.reader
            }
            let packet = PacketTools.icmpEcho(source: [192, 0, 2, 9], destination: [8, 8, 8, 8],
                                              ident: UInt16(round), sequence: 1, payload: [])
            queue.sync { reader?([packet]) }
            XCTAssertTrue(spin(queue) { record.written.count == round }, "round \(round): the echo came back")
        }
        engine.stop()
    }

    func testGoawayClosesCarrierAndPoolRedials() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.goaway")
        let pool = CarrierPool(profile: relay.profile, factory: relay,
                               options: CarrierPool.Options(carriers: 1, packetMode: false, maxBackoff: 0.05), queue: queue)
        queue.sync { pool.start() }
        XCTAssertTrue(spin(queue) { pool.readyCarriers.count == 1 })
        queue.sync { relay.transports[0].push(Frame(.goaway, payload: Data(#"{"reason":"test"}"#.utf8))) }
        XCTAssertTrue(spin(queue) { relay.transports.count == 2 && pool.readyCarriers.count == 1 })
        XCTAssertTrue(relay.transports[0].cancelled)
        queue.sync { pool.stop() }
    }

    func testFallsBackToTheAltPortWhenTheFirstIsBlocked() {
        let relay = FakeRelay()
        relay.deadPorts = [443]
        let queue = DispatchQueue(label: "test.altport")
        var profile = relay.profile
        profile.port = 443
        profile.altPorts = [8444]
        let pool = CarrierPool(profile: profile, factory: relay,
                               options: CarrierPool.Options(carriers: 2, packetMode: false, maxBackoff: 0.05), queue: queue)
        queue.sync { pool.start() }
        XCTAssertTrue(spin(queue) { pool.readyCarriers.count == 2 })
        queue.sync {
            XCTAssertEqual(relay.dialed.first, 443)
            XCTAssertEqual(pool.currentPort, 8444)
            pool.stop()
        }
    }

    func testWrongPinNeverSendsCredentials() {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.pin")
        var profile = relay.profile
        profile.pin = Data(repeating: 1, count: 32)
        let pool = CarrierPool(profile: profile, factory: relay, options: CarrierPool.Options(carriers: 1, packetMode: false), queue: queue)
        queue.sync { pool.start() }
        XCTAssertTrue(spin(queue) { pool.lastError as? HandshakeError == .pinMismatch })
        XCTAssertTrue(relay.sessions.isEmpty)
        queue.sync { pool.stop() }
    }
}
