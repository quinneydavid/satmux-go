import Foundation
import SatmuxProtocol
import SatmuxRust
import SatmuxTunnelCore

// Runs the Rust core through RustTunnelEngine against a real relay, the way the tunnel extension
// would: satmux-rust-probe --profile 'satmux://...' --relay 127.0.0.1:8444 --echo 127.0.0.1:7
// (tests/probe_harness.py starts the relay and the echo server).

final class ProbeIO: PacketIO {
    var pending: [Data] = []
    var handler: (([Data]) -> Void)?
    let replies = DispatchSemaphore(value: 0)
    var got = 0

    func readPackets(_ handler: @escaping ([Data]) -> Void) {
        if pending.isEmpty { self.handler = handler; return }
        let batch = pending
        pending = []
        handler(batch)
    }

    func push(_ packets: [Data]) {
        if let waiting = handler { handler = nil; waiting(packets) } else { pending += packets }
    }

    func writePackets(_ packets: [Data]) {
        for packet in packets where packet.count > 20 && packet[9] == 1 && packet[20] == 0 {
            got += 1
            replies.signal()
        }
    }
}

func arg(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let index = args.firstIndex(of: name), index + 1 < args.count else { return nil }
    return args[index + 1]
}

func icmpEcho(src: [UInt8], dst: [UInt8], ident: UInt16) -> Data {
    func sum(_ bytes: [UInt8]) -> UInt16 {
        var total: UInt32 = 0
        var index = 0
        while index < bytes.count {
            total += UInt32(bytes[index]) << 8 | UInt32(index + 1 < bytes.count ? bytes[index + 1] : 0)
            index += 2
        }
        while total > 0xFFFF { total = (total & 0xFFFF) + (total >> 16) }
        return ~UInt16(total)
    }
    var icmp: [UInt8] = [8, 0, 0, 0, UInt8(ident >> 8), UInt8(ident & 0xFF), 0, 1] + Array("satmux-swift".utf8)
    let icmpSum = sum(icmp)
    icmp[2] = UInt8(icmpSum >> 8); icmp[3] = UInt8(icmpSum & 0xFF)
    let total = 20 + icmp.count
    var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 1, 0, 0, 64, 1, 0, 0] + src + dst
    let ipSum = sum(ip)
    ip[10] = UInt8(ipSum >> 8); ip[11] = UInt8(ipSum & 0xFF)
    return Data(ip + icmp)
}

func fail(_ why: String) -> Never {
    print("probe failed: \(why)")
    exit(1)
}

guard let uri = arg("--profile"), let relay = arg("--relay"), let echo = arg("--echo"),
      let full = try? Profile(uri: uri) else { fail("usage: --profile URI --relay host:port --echo host:port") }
var profile = full.forRelay(full.endpoints[0])
let parts = relay.split(separator: ":")
profile.host = String(parts[0])
profile.port = UInt16(parts[1]) ?? 8444
profile.altPorts = []

print("core \(RustTunnelEngine.coreVersion)")
let engine: RustTunnelEngine
do {
    engine = try RustTunnelEngine(profile: profile, options: CarrierPool.Options(carriers: 3), client: "satmux-rust-probe")
} catch { fail("\(error)") }
let up = DispatchSemaphore(value: 0)
var config: TunnelConfig?
engine.start { result in
    switch result {
    case .success(let cfg): config = cfg
    case .failure(let error): print("start: \(error)")
    }
    up.signal()
}
guard up.wait(timeout: .now() + 25) == .success, let cfg = config, let address = cfg.ipv4 else { fail("no tunnel configuration") }
print("tunnel up: address \(address)")
let io = ProbeIO()
engine.attach(io)
Thread.sleep(forTimeInterval: 0.5)
let src = address.split(separator: ".").compactMap { UInt8($0) }
engine.queue.async { io.push((0..<10).map { icmpEcho(src: src, dst: [1, 1, 1, 1], ident: UInt16(3000 + $0)) }) }
for _ in 0..<10 where io.replies.wait(timeout: .now() + 10) != .success { fail("\(io.got)/10 echo replies") }
print("packet mode: 10/10 echo replies")

guard let proxyPort = engine.startProxy() else { fail("proxy did not start") }
let echoParts = echo.split(separator: ":")
var payload = Data((0..<200_000).map { UInt8($0 % 251) })
let done = DispatchSemaphore(value: 0)
var echoed = Data()
Thread {
    #if os(Linux)
    let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    #else
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    #endif
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = proxyPort.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    let head = "CONNECT \(echoParts[0]):\(echoParts[1]) HTTP/1.1\r\n\r\n"
    _ = head.withCString { send(fd, $0, strlen($0), 0) }
    var buf = [UInt8](repeating: 0, count: 65536)
    var reply = Data()
    while reply.range(of: Data("\r\n\r\n".utf8)) == nil {   // Data.contains needs macOS 13
        let received = recv(fd, &buf, buf.count, 0)
        if received <= 0 { break }
        reply.append(contentsOf: buf[0..<received])
    }
    payload.withUnsafeBytes { _ = send(fd, $0.baseAddress, payload.count, 0) }
    while echoed.count < payload.count {
        let received = recv(fd, &buf, buf.count, 0)
        if received <= 0 { break }
        echoed.append(contentsOf: buf[0..<received])
    }
    close(fd)
    done.signal()
}.start()
guard done.wait(timeout: .now() + 20) == .success, echoed == payload else { fail("stream: \(echoed.count) of \(payload.count) bytes") }
print("stream mode (local proxy): 200 KB echoed intact")
let stats = engine.currentStats()
print("stats: carriers \(stats.carriersReady)/\(stats.carriersWanted), packets up \(stats.packetsUp), streams \(stats.streamsOpened)")
guard stats.packetsUp >= 10, stats.streamsOpened >= 1 else { fail("stats do not add up") }
engine.stop()
Thread.sleep(forTimeInterval: 0.3)
print("probe passed")
