import Foundation
import SatmuxProtocol

public protocol CarrierPoolDelegate: AnyObject {
    /// Non-control frames (data, stream ends, packets, tunnel config). Called on the pool queue.
    func carrierPool(_ pool: CarrierPool, didReceive frames: [Frame], on carrier: Carrier)
    func carrierPool(_ pool: CarrierPool, readyCountChanged ready: Int)
    func carrierPool(_ pool: CarrierPool, carrierBecameReady carrier: Carrier)
    /// A carrier that was ready went away (its streams are lost).
    func carrierPool(_ pool: CarrierPool, carrierDidClose carrier: Carrier)
}

public extension CarrierPoolDelegate {
    func carrierPool(_ pool: CarrierPool, carrierDidClose carrier: Carrier) {}
}

/// Keeps N warm carriers to one relay, all sharing one session id (so a packet session keeps its
/// address across reconnects). Reconnects with backoff, pings, and drops silent carriers.
public final class CarrierPool {
    public struct Options {
        public var carriers: Int
        public var packetMode: Bool
        public var queueLimit: Int
        public var handshakeTimeout: TimeInterval
        public var maxBackoff: TimeInterval
        public var defaultPingInterval: TimeInterval

        public init(carriers: Int = 6, packetMode: Bool = true, queueLimit: Int = 256 * 1024,
                    handshakeTimeout: TimeInterval = 20, maxBackoff: TimeInterval = 10, defaultPingInterval: TimeInterval = 15) {
            self.carriers = max(1, carriers)
            self.packetMode = packetMode
            self.queueLimit = queueLimit
            self.handshakeTimeout = handshakeTimeout
            self.maxBackoff = maxBackoff
            self.defaultPingInterval = defaultPingInterval
        }
    }

    /// A carrier as the apps show it.
    public struct CarrierSnapshot: Codable, Equatable {
        public var port: UInt16
        public var ready: Bool
        public var rttMs: Double?

        public init(port: UInt16, ready: Bool, rttMs: Double?) {
            self.port = port
            self.ready = ready
            self.rttMs = rttMs
        }
    }

    private struct Slot {
        var carrier: Carrier?
        var port: UInt16 = 0
        var backoff: TimeInterval = 1
        var pending: DispatchWorkItem?
    }

    public weak var delegate: CarrierPoolDelegate?
    public let profile: Profile
    public let options: Options
    public let sessionID: Data
    public let queue: DispatchQueue
    public private(set) var reconnects = 0
    public private(set) var lastError: Error?

    private let factory: CarrierTransportFactory
    private var slots: [Slot]
    private var running = false
    private var pingTimer: DispatchSourceTimer?
    /// Index into `profile.ports` that new carriers dial; moves on when a carrier on it never got
    /// through (port blocked, or a cabin proxy on 443 breaking TLS or the pin).
    public private(set) var portIndex = 0
    public var currentPort: UInt16 { profile.ports[portIndex % profile.ports.count] }

    public init(profile: Profile, factory: CarrierTransportFactory, options: Options, queue: DispatchQueue,
                sessionID: Data = SatmuxCrypto.randomBytes(16)) {
        self.profile = profile
        self.factory = factory
        self.options = options
        self.queue = queue
        self.sessionID = sessionID
        self.slots = Array(repeating: Slot(), count: options.carriers)
    }

    public var readyCarriers: [Carrier] {
        slots.compactMap { $0.carrier }.filter { $0.state == .ready }
    }

    public var pingInterval: TimeInterval {
        let advised = readyCarriers.compactMap { $0.info?.pingInterval }.min() ?? options.defaultPingInterval
        return min(max(advised, 5), 60)
    }

    /// One entry per carrier slot, for the statistics screen.
    public var carrierSnapshots: [CarrierSnapshot] {
        slots.map { slot in
            let ready = slot.carrier?.state == .ready
            return CarrierSnapshot(port: slot.port, ready: ready, rttMs: ready ? slot.carrier?.rttMs : nil)
        }
    }

    public var averageRTT: Double? {
        let rtts = readyCarriers.compactMap { $0.rttMs }
        return rtts.isEmpty ? nil : rtts.reduce(0, +) / Double(rtts.count)
    }

    public func start() {
        guard !running else { return }
        running = true
        for index in slots.indices { connect(index) }
        startPingTimer()
    }

    public func stop() {
        running = false
        pingTimer?.cancel()
        pingTimer = nil
        for index in slots.indices {
            slots[index].pending?.cancel()
            slots[index].pending = nil
            let carrier = slots[index].carrier
            slots[index].carrier = nil
            carrier?.close()
        }
    }

    /// After a network change or wake: drop every carrier and dial again at once.
    public func reconnectAll() {
        guard running else { return }
        for index in slots.indices {
            slots[index].backoff = 1
            slots[index].pending?.cancel()
            slots[index].pending = nil
            let carrier = slots[index].carrier
            slots[index].carrier = nil
            carrier?.close()
            connect(index)
        }
    }

    private func connect(_ index: Int) {
        guard running else { return }
        let port = currentPort
        let transport = factory.makeTransport(profile: profile, port: port, queue: queue)
        let flags = options.packetMode ? ClientHandshake.flagPacket : 0
        let carrier = Carrier(index: index, transport: transport, profile: profile, sessionID: sessionID, flags: flags, queue: queue)
        carrier.onReady = { [weak self] carrier in self?.carrierReady(carrier) }
        carrier.onFrames = { [weak self] carrier, frames in self?.handle(frames, on: carrier) }
        carrier.onClose = { [weak self] carrier, error in self?.carrierClosed(carrier, error: error) }
        slots[index].carrier = carrier
        slots[index].port = port
        carrier.start(handshakeTimeout: options.handshakeTimeout)
    }

    private func carrierReady(_ carrier: Carrier) {
        guard slots.indices.contains(carrier.index), slots[carrier.index].carrier === carrier else { return }
        slots[carrier.index].backoff = 1
        if options.packetMode {
            let request = TunnelOpenRequest(client: "satmux-swift/\(SatmuxVersion.string)")
            if let json = try? JSONEncoder().encode(request) {
                carrier.send(Frame(.tunOpen, payload: json))
            }
        }
        delegate?.carrierPool(self, carrierBecameReady: carrier)
        delegate?.carrierPool(self, readyCountChanged: readyCarriers.count)
    }

    private func carrierClosed(_ carrier: Carrier, error: Error?) {
        if let error = error { lastError = error }
        guard slots.indices.contains(carrier.index), slots[carrier.index].carrier === carrier else { return }
        slots[carrier.index].carrier = nil
        delegate?.carrierPool(self, carrierDidClose: carrier)
        if carrier.info == nil, profile.ports.count > 1, slots[carrier.index].port == currentPort {
            portIndex = (portIndex + 1) % profile.ports.count
            slots[carrier.index].backoff = 0.2   // the next port gets a quick try
        }
        delegate?.carrierPool(self, readyCountChanged: readyCarriers.count)
        guard running else { return }
        reconnects += 1
        let index = carrier.index
        let delay = slots[index].backoff
        slots[index].backoff = min(delay * 1.5, options.maxBackoff)
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            self.slots[index].pending = nil
            if self.slots[index].carrier == nil { self.connect(index) }
        }
        slots[index].pending = work
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func handle(_ frames: [Frame], on carrier: Carrier) {
        var forward: [Frame] = []
        for frame in frames {
            switch frame.kind {
            case .ping?:
                carrier.send(Frame(.pong, payload: frame.payload))
            case .pong?:
                if frame.payload.count == 8 {
                    let bits = frame.payload.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                    let sent = Double(bitPattern: bits)
                    carrier.rttMs = max(0, (Date().timeIntervalSince1970 - sent) * 1000)
                }
            case .goaway?:
                carrier.close()
                return
            default:
                forward.append(frame)
            }
        }
        if !forward.isEmpty { delegate?.carrierPool(self, didReceive: forward, on: carrier) }
    }

    private func startPingTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 5)
        var elapsed: TimeInterval = 0
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            elapsed += 5
            let interval = self.pingInterval
            let now = Date()
            for carrier in self.readyCarriers where now.timeIntervalSince(carrier.lastReceive) > max(3 * interval, 30) {
                carrier.close()   // silent carrier: cabin links stall without a reset
            }
            guard elapsed >= interval else { return }
            elapsed = 0
            let stamp = Date().timeIntervalSince1970.bitPattern.bigEndian
            let payload = withUnsafeBytes(of: stamp) { Data($0) }
            for carrier in self.readyCarriers { carrier.send(Frame(.ping, payload: payload)) }
        }
        timer.resume()
        pingTimer = timer
    }

    /// Packet mode: send one IP packet on the carrier its flow hashes to. False when dropped.
    @discardableResult
    public func send(packet: Data) -> Bool {
        let ready = readyCarriers
        guard !ready.isEmpty, packet.count <= Frame.maxPayload else { return false }
        let carrier = ready[Int(PacketTools.flowHash(packet) % UInt32(ready.count))]
        return carrier.sendIfRoom(Frame(.ipPacket, payload: packet), limit: options.queueLimit)
    }

    /// Stream mode: the least busy ready carrier.
    public func carrierForNewStream() -> Carrier? {
        readyCarriers.min { $0.queuedBytes < $1.queuedBytes }
    }
}

public enum SatmuxVersion {
    public static let string = "0.7.0"
}
