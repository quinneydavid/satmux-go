import Foundation
import SatmuxProtocol

/// Where packets come from and go to: NEPacketTunnelFlow in the apps, a fake in tests.
public protocol PacketIO: AnyObject {
    /// Deliver the next batch of outgoing packets once; the engine calls it again for more.
    func readPackets(_ handler: @escaping ([Data]) -> Void)
    func writePackets(_ packets: [Data])
}

public struct TunnelStats: Codable, Equatable {
    public var carriersReady = 0
    public var carriersWanted = 0
    public var packetsUp = 0
    public var packetsDown = 0
    public var bytesUp = 0
    public var bytesDown = 0
    public var dropsQueue = 0
    public var dropsNoCarrier = 0
    public var dropsIPv6 = 0
    /// Packets from the system handed to another tunnel (the home network).
    public var packetsDiverted = 0
    public var reconnects = 0
    public var rttMs: Double?
    public var address: String?
    public var statsURL: String?
    public var lastError: String?
    /// The relay this tunnel runs through (host name from the profile).
    public var relay: String?
    /// The tunnel extension's memory footprint now and its peak this run, in MB (iOS ends a packet
    /// tunnel extension at about 50 MB). Filled in by the extension, not the engine.
    /// The home network (AmneziaWG) in a word or three for the app; nil when it is off.
    public var homeNetwork: String?
    /// Stream mode (the local HTTPS proxy): streams open now and opened since start.
    public var streamsActive = 0
    public var streamsOpened = 0
    public var memoryMB: Double?
    public var memoryPeakMB: Double?
    /// The extension's recent events, newest first (starts, stops and their reasons, reconnects).
    public var events: [String]?
    /// Each carrier slot: the port it dials, whether it is up, its last measured round trip.
    public var carriers: [CarrierPool.CarrierSnapshot]?
    /// When the tunnel came up (seconds since 1970), for "Connected For".
    public var connectedSince: Double?
    /// The engine the extension runs: "Swift", or "Rust" (the Rust core). Filled in by the extension.
    public var engine: String?
    /// Each VPN on this device that runs, by id: "connected", "connected through satmux",
    /// "connecting…" or "not reachable". Filled in by the extension.
    public var vpns: [String: String]?
    /// The exit in use (`ExitChoice.rawValue`), filled in by the extension.
    public var exit: String?
    /// No relay answered although the internet works here: traffic is held until the user chooses.
    public var cantConnect: Bool?

    public init() {}
}

public enum TunnelEngineError: Error, Equatable, CustomStringConvertible {
    case relayRefused(String)
    case timeout(String)
    case stopped

    public var description: String {
        switch self {
        case .relayRefused(let why): return "relay refused packet mode: \(why)"
        case .timeout(let why): return "no tunnel configuration from the relay (\(why))"
        case .stopped: return "stopped"
        }
    }
}

/// Packet tunnel: carriers + TUN_OPEN/TUN_CONFIG + FT_IP both ways.
public final class PacketTunnelEngine: CarrierPoolDelegate {
    public let pool: CarrierPool
    public let queue: DispatchQueue
    /// Stream mode over the same carriers (the apps' local HTTPS proxy uses it).
    public private(set) lazy var streams = StreamMux(pool: pool)
    /// Packets from the system that something else takes (e.g. the home network's AmneziaWG
    /// routes): return true when the packet was consumed. Called on the engine queue.
    public var upFilter: ((Data) -> Bool)?
    /// Packets from the relay that something else takes (e.g. AmneziaWG datagrams carried inside
    /// satmux): return true when consumed. Called on the engine queue.
    public var downFilter: ((Data) -> Bool)?
    /// A later TUN_CONFIG with a different address (the relay forgot our session): re-apply settings.
    public var onConfigChange: ((TunnelConfig) -> Void)?
    /// The device's public address, from each TUN_CONFIG that carries it (one per carrier). Feed it
    /// to an ExitWatch to notice the exit moving.
    public var onExit: ((String) -> Void)?
    /// Ready carrier count changed (0 = reasserting).
    public var onReadyCountChange: ((Int) -> Void)?

    public private(set) var config: TunnelConfig?
    private var stats = TunnelStats()
    private var startCompletion: ((Result<TunnelConfig, Error>) -> Void)?
    private var timeoutItem: DispatchWorkItem?
    /// Held strongly: the apps hand over an adapter (PacketFlowIO) that nothing else keeps. A weak
    /// reference let it go after the first batch, so the tunnel moved one packet and then nothing.
    private var packetIO: PacketIO?
    private var running = false

    public init(profile: Profile, factory: CarrierTransportFactory,
                options: CarrierPool.Options = CarrierPool.Options(), queue: DispatchQueue = DispatchQueue(label: "satmux.tunnel")) {
        self.queue = queue
        self.pool = CarrierPool(profile: profile, factory: factory, options: options, queue: queue)
        self.pool.delegate = self
    }

    /// Connects and waits for the first tunnel configuration. Completion runs on the engine queue.
    public func start(timeout: TimeInterval = 45, completion: @escaping (Result<TunnelConfig, Error>) -> Void) {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.running = true
            self.startCompletion = completion
            let item = DispatchWorkItem { [weak self] in
                guard let self = self else { return }
                let why = self.pool.lastError.map { String(describing: $0) } ?? "no carrier came up"
                self.finishStart(.failure(TunnelEngineError.timeout(why)))
            }
            self.timeoutItem = item
            self.queue.asyncAfter(deadline: .now() + timeout, execute: item)
            self.pool.start()
        }
    }

    /// Begin moving packets (after the system applied the tunnel settings).
    public func attach(_ io: PacketIO) {
        queue.async {
            self.packetIO = io
            self.readMore()
        }
    }

    public func stop() {
        queue.async {
            self.running = false
            self.packetIO = nil
            self.streams.resetAll("tunnel stopped")
            self.pool.stop()
            self.finishStart(.failure(TunnelEngineError.stopped))
        }
    }

    public func reconnect() {
        queue.async { self.pool.reconnectAll() }
    }

    /// Writes packets to the system (from a second tunnel). Call on the engine queue.
    public func writeToSystem(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        stats.packetsDown += packets.count
        packetIO?.writePackets(packets)
    }

    /// Sends one IP packet to the relay, bypassing upFilter (a carried datagram). Engine queue.
    @discardableResult
    public func sendToRelay(_ packet: Data) -> Bool { pool.send(packet: packet) }

    /// Snapshot, safe from any thread.
    public func currentStats() -> TunnelStats {
        queue.sync {
            var snapshot = stats
            snapshot.carriersReady = pool.readyCarriers.count
            snapshot.carriersWanted = pool.options.carriers
            snapshot.reconnects = pool.reconnects
            snapshot.rttMs = pool.averageRTT
            snapshot.address = config?.ipv4
            snapshot.statsURL = config?.statsURL
            snapshot.relay = pool.profile.host
            snapshot.streamsActive = streams.activeStreams
            snapshot.streamsOpened = streams.opened
            snapshot.lastError = pool.lastError.map { String(describing: $0) }
            snapshot.carriers = pool.carrierSnapshots
            return snapshot
        }
    }

    private func finishStart(_ result: Result<TunnelConfig, Error>) {
        timeoutItem?.cancel()
        timeoutItem = nil
        guard let completion = startCompletion else { return }
        startCompletion = nil
        if case .failure = result { pool.stop() } else { stats.connectedSince = Date().timeIntervalSince1970 }
        completion(result)
    }

    private func readMore() {
        guard running, let io = packetIO else { return }
        io.readPackets { [weak self] packets in
            guard let self = self else { return }
            self.queue.async {
                self.sendUp(packets)
                self.readMore()
            }
        }
    }

    private func sendUp(_ packets: [Data]) {
        var rejects: [Data] = []
        for packet in packets {
            guard let first = packet.first else { continue }
            guard first >> 4 == 4 else {
                stats.dropsIPv6 += 1   // IPv6 is routed into the tunnel only so it cannot leak around it
                if let reset = PacketTools.ipv6Reject(packet) { rejects.append(reset) }
                continue
            }
            if let filter = upFilter, filter(packet) {
                stats.packetsDiverted += 1
                continue
            }
            if pool.readyCarriers.isEmpty {
                stats.dropsNoCarrier += 1
            } else if pool.send(packet: packet) {
                stats.packetsUp += 1
                stats.bytesUp += packet.count
            } else {
                stats.dropsQueue += 1
            }
        }
        if !rejects.isEmpty { packetIO?.writePackets(rejects) }
    }

    // MARK: CarrierPoolDelegate

    public func carrierPool(_ pool: CarrierPool, didReceive frames: [Frame], on carrier: Carrier) {
        var down: [Data] = []
        for frame in streams.handle(frames, on: carrier) {
            switch frame.kind {
            case .ipPacket?:
                if let filter = downFilter, filter(frame.payload) { continue }
                down.append(frame.payload)
            case .tunConfig?:
                handleConfig(frame.payload)
            default:
                break
            }
        }
        if !down.isEmpty {
            stats.packetsDown += down.count
            stats.bytesDown += down.reduce(0) { $0 + $1.count }
            packetIO?.writePackets(down)
        }
    }

    public func carrierPool(_ pool: CarrierPool, readyCountChanged ready: Int) {
        onReadyCountChange?(ready)
    }

    public func carrierPool(_ pool: CarrierPool, carrierBecameReady carrier: Carrier) {}

    public func carrierPool(_ pool: CarrierPool, carrierDidClose carrier: Carrier) {
        streams.carrierClosed(carrier)
    }

    private func handleConfig(_ payload: Data) {
        guard let cfg = try? JSONDecoder().decode(TunnelConfig.self, from: payload) else { return }
        if let error = cfg.error {
            if startCompletion != nil { finishStart(.failure(TunnelEngineError.relayRefused(error))) }
            return
        }
        guard cfg.ipv4 != nil else { return }
        if let exit = cfg.exit { onExit?(exit) }
        if config == nil {
            config = cfg
            finishStart(.success(cfg))
        } else if config?.ipv4 != cfg.ipv4 {
            config = cfg
            onConfigChange?(cfg)
        }
    }
}
