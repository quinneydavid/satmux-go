#if canImport(SatmuxRustCore)
import Foundation
import SatmuxProtocol
import SatmuxRustCore
import SatmuxTunnelCore

/// The packet tunnel on the Rust core (rust/satmux-tunnel): the same surface as PacketTunnelEngine,
/// so the tunnel extension can use either. Carriers, packet mode and the local HTTPS proxy run in
/// Rust; filters and callbacks run on `queue`, as with the Swift engine.
public final class RustTunnelEngine: ProxyTunnelEngine {
    public let profile: Profile
    public let queue: DispatchQueue
    /// Packets from the system that something else takes (the home network): true when consumed.
    public var upFilter: ((Data) -> Bool)?
    /// Packets from the relay that something else takes (carried AmneziaWG datagrams).
    public var downFilter: ((Data) -> Bool)?
    public var onConfigChange: ((TunnelConfig) -> Void)?
    public var onReadyCountChange: ((Int) -> Void)?
    public private(set) var config: TunnelConfig?

    private var handle: OpaquePointer?
    private var packetIO: PacketIO?
    private var running = false
    private var diverted = 0
    private var startCompletion: ((Result<TunnelConfig, Error>) -> Void)?

    public enum EngineError: Error, CustomStringConvertible {
        case badProfile(String)
        public var description: String {
            switch self {
            case .badProfile(let why): return "profile not usable: \(why)"
            }
        }
    }

    public static var coreVersion: String { String(cString: satmux_version()) }

    public init(profile: Profile, options: CarrierPool.Options = CarrierPool.Options(), client: String = "satmux-apple",
                queue: DispatchQueue = DispatchQueue(label: "satmux.tunnel")) throws {
        self.profile = profile
        self.queue = queue
        let relay: [String: Any] = ["host": profile.host, "ports": profile.ports.map { Int($0) },
                                    "psk": profile.psk.hexString, "pin": profile.pin.hexString, "proto": Int(profile.proto)]
        let opts: [String: Any] = ["carriers": options.carriers, "packetMode": options.packetMode,
                                   "queueLimit": options.queueLimit, "handshakeTimeout": options.handshakeTimeout,
                                   "maxBackoff": options.maxBackoff, "client": "\(client)/\(SatmuxVersion.string)"]
        let relayJSON = String(data: try JSONSerialization.data(withJSONObject: relay), encoding: .utf8) ?? "{}"
        let optsJSON = String(data: try JSONSerialization.data(withJSONObject: opts), encoding: .utf8) ?? "{}"
        var error: UnsafeMutablePointer<CChar>?
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        handle = satmux_tunnel_new(relayJSON, optsJSON, ctx, { ctx, packets, lens, count in
            guard let ctx = ctx, let packets = packets, let lens = lens else { return }
            let engine = Unmanaged<RustTunnelEngine>.fromOpaque(ctx).takeUnretainedValue()
            var list: [Data] = []
            list.reserveCapacity(count)
            for index in 0..<count {
                if let bytes = packets[index] { list.append(Data(bytes: bytes, count: lens[index])) }
            }
            let batch = list
            engine.queue.async { engine.down(batch) }
        }, { ctx, json in
            guard let ctx = ctx, let json = json else { return }
            let engine = Unmanaged<RustTunnelEngine>.fromOpaque(ctx).takeUnretainedValue()
            let text = String(cString: json)
            engine.queue.async { engine.event(text) }
        }, &error)
        if handle == nil {
            let why = error.map { String(cString: $0) } ?? "unknown"
            if let error = error { satmux_string_free(error) }
            throw EngineError.badProfile(why)
        }
    }

    deinit {
        if let handle = handle { satmux_tunnel_free(handle) }
    }

    /// Connects and waits for the first tunnel configuration (completion on `queue`).
    public func start(timeout: TimeInterval = 45, completion: @escaping (Result<TunnelConfig, Error>) -> Void) {
        queue.async {
            self.running = true
            self.startCompletion = completion
            if let handle = self.handle { satmux_tunnel_start(handle) }
        }
    }

    /// Begin moving packets (after the system applied the tunnel settings).
    public func attach(_ io: PacketIO) {
        queue.async {
            self.packetIO = io
            self.readMore()
        }
    }

    /// The local HTTPS proxy on 127.0.0.1 (Fast Web); nil when it could not start.
    public func startProxy() -> UInt16? {
        guard let handle = handle else { return nil }
        let port = satmux_tunnel_proxy_start(handle)
        return port == 0 ? nil : port
    }

    public func reconnect() {
        if let handle = handle { satmux_tunnel_reconnect(handle) }
    }

    /// Stops carriers and callbacks; the engine is done after this.
    public func stop() {
        queue.async {
            self.running = false
            self.packetIO = nil
            if let handle = self.handle {
                self.handle = nil
                satmux_tunnel_free(handle)
            }
            self.finishStart(.failure(TunnelEngineError.stopped))
        }
    }

    /// Writes packets to the system (from a second tunnel). Call on `queue`.
    public func writeToSystem(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        packetIO?.writePackets(packets)
    }

    /// Sends IP packets to the relay, bypassing upFilter (carried datagrams). Call on `queue`.
    public func sendToRelay(_ packets: [Data]) {
        guard let handle = handle, !packets.isEmpty else { return }
        Self.withPointers(packets) { ptrs, lens in
            satmux_tunnel_send_packets(handle, ptrs, lens, packets.count)
        }
    }

    /// Sends one IP packet to the relay, bypassing upFilter (a carried datagram). Call on `queue`.
    @discardableResult
    public func sendToRelay(_ packet: Data) -> Bool {
        guard handle != nil else { return false }
        sendToRelay([packet])
        return true
    }

    /// Snapshot, safe from any thread.
    public func currentStats() -> TunnelStats {
        queue.sync {
            guard let handle = handle, let raw = satmux_tunnel_stats(handle) else { return TunnelStats() }
            defer { satmux_string_free(raw) }
            var stats = (try? JSONDecoder().decode(TunnelStats.self, from: Data(String(cString: raw).utf8))) ?? TunnelStats()
            stats.packetsDiverted = diverted
            return stats
        }
    }

    // MARK: on `queue`

    private func readMore() {
        guard running, let io = packetIO else { return }
        io.readPackets { [weak self] packets in
            guard let self = self else { return }
            self.queue.async {
                self.up(packets)
                self.readMore()
            }
        }
    }

    private func up(_ packets: [Data]) {
        var rest: [Data] = []
        rest.reserveCapacity(packets.count)
        for packet in packets {
            if let filter = upFilter, packet.first.map({ $0 >> 4 == 4 }) == true, filter(packet) {
                diverted += 1
            } else {
                rest.append(packet)
            }
        }
        sendToRelay(rest)
    }

    private func down(_ packets: [Data]) {
        guard running else { return }
        let keep = downFilter.map { filter in packets.filter { !filter($0) } } ?? packets
        if !keep.isEmpty { packetIO?.writePackets(keep) }
    }

    private func event(_ text: String) {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let type = obj["type"] as? String else { return }
        switch type {
        case "config", "config_change":
            guard let raw = obj["config"], let data = try? JSONSerialization.data(withJSONObject: raw),
                  let cfg = try? JSONDecoder().decode(TunnelConfig.self, from: data) else { return }
            config = cfg
            if type == "config" { finishStart(.success(cfg)) } else { onConfigChange?(cfg) }
        case "error":
            let why = obj["error"] as? String ?? "unknown"
            let prefix = "relay refused packet mode: "
            finishStart(.failure(why.hasPrefix(prefix) ? TunnelEngineError.relayRefused(String(why.dropFirst(prefix.count)))
                                                        : TunnelEngineError.timeout(why)))
        case "ready":
            onReadyCountChange?(obj["carriers"] as? Int ?? 0)
        default:
            break
        }
    }

    private func finishStart(_ result: Result<TunnelConfig, Error>) {
        guard let completion = startCompletion else { return }
        startCompletion = nil
        completion(result)
    }

    private static func withPointers(_ packets: [Data], _ body: (UnsafePointer<UnsafePointer<UInt8>?>, UnsafePointer<Int>) -> Void) {
        // Copies into one buffer so every pointer stays valid for the call
        let total = packets.reduce(0) { $0 + $1.count }
        var buffer = [UInt8](repeating: 0, count: max(total, 1))
        var lens: [Int] = []
        lens.reserveCapacity(packets.count)
        buffer.withUnsafeMutableBufferPointer { buf in
            var offsets: [Int] = []
            var at = 0
            for packet in packets {
                offsets.append(at)
                _ = packet.copyBytes(to: UnsafeMutableBufferPointer(rebasing: buf[at..<at + packet.count]))
                lens.append(packet.count)
                at += packet.count
            }
            guard let start = buf.baseAddress else { return }
            let base = UnsafePointer(start)
            let ptrs: [UnsafePointer<UInt8>?] = offsets.map { base + $0 }
            ptrs.withUnsafeBufferPointer { ptrBuf in
                lens.withUnsafeBufferPointer { lenBuf in
                    guard let ptrBase = ptrBuf.baseAddress, let lenBase = lenBuf.baseAddress else { return }
                    body(ptrBase, lenBase)
                }
            }
        }
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
#endif
