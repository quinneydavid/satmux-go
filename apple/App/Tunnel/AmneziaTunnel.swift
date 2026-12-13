import Foundation
import SatmuxAWG
import SatmuxProtocol

/// AmneziaWG inside the satmux extension (Go, apple/AmneziaWG; it runs plain WireGuard too), for the
/// VPNs on this device. Packets go in with `inject`; packets out of the tunnel arrive at `onPackets`.
/// Its UDP goes straight to the server, or, with `carried`, to `onCarriedSend` (the provider sends
/// it inside satmux). All callbacks run on `queue`.
final class AmneziaTunnel {
    enum AmneziaError: LocalizedError {
        case start(String)
        var errorDescription: String? {
            switch self {
            case .start(let why): return "Amnezia profile: \(why)"
            }
        }
    }

    let queue: DispatchQueue
    var onPackets: (([Data]) -> Void)?
    var onCarriedSend: ((Data, [UInt8], UInt16) -> Void)?
    private(set) var endpoint: (address: [UInt8], port: UInt16)?
    private(set) var addresses: [IPv4Prefix] = []
    /// The profile's own addresses (`Address =`, host bits kept): the server only accepts packets from these.
    private(set) var hostAddresses: [[UInt8]] = []
    private(set) var routes = RouteSet([])
    private(set) var dns: [String] = []
    private(set) var mtu = 1280
    private(set) var carried = false
    private var handle: Int32 = 0

    init(queue: DispatchQueue) {
        self.queue = queue
    }

    deinit { stop() }

    func start(config: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        guard let cfg = strdup(config) else { throw AmneziaError.start("out of memory") }
        defer { free(cfg) }
        let started = awg_start(cfg, amneziaOutput, amneziaCarried, ctx, &err)
        guard started != 0 else {
            let why = err.map { String(cString: $0) } ?? "could not start"
            if let err = err { awg_free(err) }
            throw AmneziaError.start(why)
        }
        handle = started
        if let raw = awg_endpoint(handle) {
            let text = String(cString: raw)
            awg_free(raw)
            if let colon = text.lastIndex(of: ":"), let address = IPv4Header.parse(String(text[..<colon])),
               let port = UInt16(text[text.index(after: colon)...]) {
                endpoint = (address, port)
            }
        }
        if let raw = awg_info(handle) {   // "addresses|routes|dns|mtu"
            let parts = String(cString: raw).split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            awg_free(raw)
            if parts.count == 4 {
                addresses = parts[0].split(separator: ",").compactMap { IPv4Prefix(String($0)) }
                hostAddresses = parts[0].split(separator: ",").compactMap {
                    IPv4Header.parse(String($0.split(separator: "/").first ?? ""))
                }
                routes = RouteSet(parsing: parts[1].split(separator: ",").map(String.init))
                dns = parts[2].split(separator: ",").map(String.init)
                mtu = Int(parts[3]) ?? 1280
            }
        }
    }

    @discardableResult
    func inject(_ packet: Data) -> Bool {
        guard handle != 0, !packet.isEmpty else { return false }
        return packet.withUnsafeBytes { raw -> Bool in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
            return awg_inject(handle, UnsafeMutablePointer(mutating: base), raw.count) == 1
        }
    }

    /// A datagram from the server that came back through satmux.
    func deliverCarried(_ data: Data, from address: [UInt8], port: UInt16) {
        guard handle != 0, !data.isEmpty, let ip = strdup(IPv4Header.format(address)) else { return }
        defer { free(ip) }
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = awg_deliver_carried(handle, UnsafeMutablePointer(mutating: base), raw.count, ip, port)
        }
    }

    func setCarried(_ on: Bool) {
        guard handle != 0 else { return }
        carried = on
        awg_set_carried(handle, on ? 1 : 0)
    }

    /// The newest handshake with the server (nil: none yet). Fresh handshakes over direct UDP mean
    /// UDP works on this network.
    var lastHandshake: Date? {
        guard handle != 0 else { return nil }
        let seconds = awg_last_handshake(handle)
        return seconds > 0 ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil
    }

    func stop() {
        guard handle != 0 else { return }
        awg_stop(handle)
        handle = 0
    }

    fileprivate func output(_ data: Data) {
        queue.async { [weak self] in self?.onPackets?([data]) }
    }

    fileprivate func carriedSend(_ data: Data, address: [UInt8], port: UInt16) {
        queue.async { [weak self] in self?.onCarriedSend?(data, address, port) }
    }
}

// C callbacks from Go (any thread): back to the Swift object through ctx.
private let amneziaOutput: awg_output_fn = { ctx, packet, len in
    guard let ctx = ctx, let packet = packet, len > 0 else { return }
    let tunnel = Unmanaged<AmneziaTunnel>.fromOpaque(ctx).takeUnretainedValue()
    tunnel.output(Data(bytes: packet, count: len))
}

private let amneziaCarried: awg_carried_fn = { ctx, data, len, ip, port in
    guard let ctx = ctx, let data = data, let ip = ip, len > 0,
          let address = IPv4Header.parse(String(cString: ip)) else { return }
    let tunnel = Unmanaged<AmneziaTunnel>.fromOpaque(ctx).takeUnretainedValue()
    tunnel.carriedSend(Data(bytes: data, count: len), address: address, port: port)
}
