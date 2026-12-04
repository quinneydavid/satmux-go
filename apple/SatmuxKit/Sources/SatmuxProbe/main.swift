import Foundation
import SatmuxProtocol
import SatmuxTunnelCore

// satmux-probe: drives the Swift client core (CarrierPool, PacketTunnelEngine) against a real relay.
//
//   satmux-probe --profile 'satmux://...' --connect 127.0.0.1:9000 --echo 127.0.0.1:7000
//
// --connect points at a local TLS-terminating proxy in front of the relay (Linux has no
// Network.framework); the handshake still binds the relay certificate hash from the profile.
// Checks: packet mode (address, ICMP + UDP round trips spread over carriers) and stream mode
// (0-RTT FT_OPEN + data + FIN to an echo server). Exit status 0 when every check passes.

func argument(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let index = args.firstIndex(of: name), index + 1 < args.count else { return nil }
    return args[index + 1]
}

func hostPort(_ value: String) -> (String, UInt16)? {
    guard let colon = value.lastIndex(of: ":"), let port = UInt16(value[value.index(after: colon)...]) else { return nil }
    return (String(value[..<colon]), port)
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("probe FAILED: \(message)\n".utf8))
    exit(1)
}

guard let uri = argument("--profile"), var profile = try? Profile(uri: uri) else { fail("need --profile satmux://...") }
if let connect = argument("--connect") {
    guard let (host, port) = hostPort(connect) else { fail("bad --connect") }
    profile.host = host
    profile.port = port
}
guard let echo = argument("--echo").flatMap(hostPort) else { fail("need --echo host:port") }
let carriers = Int(argument("--carriers") ?? "3") ?? 3
// --transport nw: Network.framework TLS + certificate pinning straight to the relay (macOS), the
// transport the apps use. Default plain: through a local TLS-terminating proxy (Linux).
let transportName = argument("--transport") ?? "plain"
func makeFactory() -> CarrierTransportFactory {
    #if canImport(Network)
    if transportName == "nw" { return NWCarrierTransportFactory() }
    #endif
    guard transportName == "plain" else { fail("--transport \(transportName) is not available on this platform") }
    return PlainTCPTransportFactory()
}
let factory = makeFactory()
print("transport: \(transportName)")

/// Collects packets the engine writes "to the device".
final class FakePacketIO: PacketIO {
    let lock = NSLock()
    var received: [Data] = []
    var outgoing: [Data] = []
    var reader: (([Data]) -> Void)?

    func readPackets(_ handler: @escaping ([Data]) -> Void) {
        lock.lock()
        if outgoing.isEmpty {
            reader = handler
            lock.unlock()
        } else {
            let batch = outgoing
            outgoing = []
            lock.unlock()
            handler(batch)
        }
    }

    func inject(_ packets: [Data]) {
        lock.lock()
        if let handler = reader {
            reader = nil
            lock.unlock()
            handler(packets)
        } else {
            outgoing += packets
            lock.unlock()
        }
    }

    func writePackets(_ packets: [Data]) {
        lock.lock()
        received += packets
        lock.unlock()
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return received.count
    }
}

func waitUntil(_ timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        Thread.sleep(forTimeInterval: 0.05)
    }
    return condition()
}

// ---------- packet mode ----------
let engine = PacketTunnelEngine(profile: profile, factory: factory,
                                options: CarrierPool.Options(carriers: carriers, packetMode: true))
let started = DispatchSemaphore(value: 0)
var startResult: Result<TunnelConfig, Error>?
engine.start(timeout: 15) { result in
    startResult = result
    started.signal()
}
started.wait()
guard case .success(let config)? = startResult, let addressText = config.ipv4, let address = IPv4Header.parse(addressText) else {
    fail("packet mode start: \(String(describing: startResult))")
}
print("packet mode: address \(addressText)/\(config.prefix ?? 0) dns \(config.dns ?? []) mtu \(config.mtu ?? 0)")
_ = waitUntil(10) { engine.currentStats().carriersReady == carriers }

let io = FakePacketIO()
engine.attach(io)
let target: [UInt8] = [8, 8, 8, 8]
var pings: [Data] = []
for ident in 0..<24 {
    pings.append(PacketTools.icmpEcho(source: address, destination: target, ident: UInt16(1000 + ident),
                                      sequence: 1, payload: Array("probe-\(ident)".utf8)))
}
pings.append(Data([0x60] + [UInt8](repeating: 0, count: 39)))   // IPv6: must be dropped locally
io.inject(pings)
guard waitUntil(10, { io.count >= 24 }) else { fail("only \(io.count)/24 ICMP replies came back") }
for reply in io.received {
    guard let header = IPv4Header(reply), header.source == target, header.destination == address else {
        fail("reply has wrong addresses")
    }
}
let stats = engine.currentStats()
guard stats.packetsUp == 24, stats.packetsDown == 24, stats.dropsIPv6 == 1 else { fail("stats \(stats)") }
print("packet mode: 24/24 ICMP replies, carriers \(stats.carriersReady)/\(stats.carriersWanted), IPv6 dropped locally")
engine.stop()

// ---------- stream mode ----------
final class StreamCollector: CarrierPoolDelegate {
    let lock = NSLock()
    var data = Data()
    var ended: UInt8?
    var readyCount = 0

    func carrierPool(_ pool: CarrierPool, didReceive frames: [Frame], on carrier: Carrier) {
        lock.lock()
        defer { lock.unlock() }
        for frame in frames where frame.streamID == 1 {
            if frame.kind == .data { data.append(frame.payload) }
            if frame.kind == .fin || frame.kind == .rst { ended = frame.type }
        }
    }

    func carrierPool(_ pool: CarrierPool, readyCountChanged ready: Int) {
        lock.lock()
        readyCount = ready
        lock.unlock()
    }

    func carrierPool(_ pool: CarrierPool, carrierBecameReady carrier: Carrier) {}
}

let streamQueue = DispatchQueue(label: "probe.stream")
let pool = CarrierPool(profile: profile, factory: factory, options: CarrierPool.Options(carriers: 2, packetMode: false), queue: streamQueue)
let collector = StreamCollector()
pool.delegate = collector
streamQueue.sync { pool.start() }
guard waitUntil(10, { collector.lock.lock(); defer { collector.lock.unlock() }; return collector.readyCount == 2 }) else {
    fail("stream carriers did not come up")
}
let payload = SatmuxCrypto.randomBytes(3000)   // random: the relay sends it back uncompressed
streamQueue.sync {
    guard let carrier = pool.carrierForNewStream() else { return }
    // 0-RTT: OPEN, the first bytes and FIN leave in one write.
    var frames = [Frame.open(streamID: 1, host: echo.0, port: echo.1)]
    var offset = 0
    while offset < payload.count {
        let end = min(offset + 1000, payload.count)
        frames.append(Frame(.data, streamID: 1, payload: payload.subdata(in: offset..<end)))
        offset = end
    }
    frames.append(Frame(.fin, streamID: 1))
    carrier.send(frames)
}
guard waitUntil(10, { collector.lock.lock(); defer { collector.lock.unlock() }; return collector.ended != nil }) else {
    fail("stream never ended")
}
guard collector.ended == FrameType.fin.rawValue, collector.data == payload else {
    fail("stream echo mismatch: end=\(String(describing: collector.ended)) bytes=\(collector.data.count)")
}
print("stream mode: 0-RTT open + \(payload.count) bytes echoed + FIN")
streamQueue.sync { pool.stop() }
print("probe OK")
exit(0)
