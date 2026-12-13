import Foundation
import SatmuxProtocol

/// Moves new connections to another relay while the ones already open finish on the relay they
/// started on (their packets leave the internet from that relay's address; moving them would break
/// them). Each relay's engine attaches to a `Lane` instead of the system's packet flow.
///
/// The system keeps one tunnel address (the first relay's). Another relay may have given another
/// address; packets are rewritten between the two on the way through (PacketTools.rewriteAddress).
/// All calls on `queue`, the engines' queue.
public final class FlowSplitter {
    /// One relay's view of the packet flow. Hand it to `PacketTunnelEngine.attach`.
    public final class Lane: PacketIO {
        public let name: String
        public fileprivate(set) var address: [UInt8]
        fileprivate weak var splitter: FlowSplitter?
        fileprivate var pending: [Data] = []
        fileprivate var reader: (([Data]) -> Void)?
        fileprivate var retired = false

        fileprivate init(name: String, address: [UInt8], splitter: FlowSplitter) {
            self.name = name
            self.address = address
            self.splitter = splitter
        }

        public func readPackets(_ handler: @escaping ([Data]) -> Void) {
            reader = handler
            flush()
        }

        public func writePackets(_ packets: [Data]) {
            splitter?.down(packets, from: self)
        }

        fileprivate func flush() {
            guard !pending.isEmpty, let reader = reader else { return }
            let batch = pending
            pending = []
            self.reader = nil
            reader(batch)
        }
    }

    /// One connection, seen from the system: protocol, local port, remote address and port.
    struct FlowKey: Hashable {
        let proto: UInt8
        let localPort: UInt16
        let remote: [UInt8]
        let remotePort: UInt16
    }

    struct Flow {
        let lane: Lane
        var lastSeen: Date
        var closing = false
    }

    public let queue: DispatchQueue
    /// The address the system's tunnel interface has.
    public let systemAddress: [UInt8]
    /// Idle limits before a connection counts as gone.
    public var tcpIdle: TimeInterval = 600
    public var otherIdle: TimeInterval = 60
    /// A lane left behind that carries no connection any more: stop its engine.
    public var onLaneIdle: ((Lane) -> Void)?
    /// Packets waiting for a lane's engine to read them, at most.
    public var laneQueueLimit = 1024
    private let io: PacketIO
    private let clock: () -> Date
    private var lanes: [Lane] = []
    private var flows: [FlowKey: Flow] = [:]
    private var lastSweep = Date.distantPast
    private var reading = false

    public init(io: PacketIO, systemAddress: [UInt8], queue: DispatchQueue, clock: @escaping () -> Date = Date.init) {
        self.io = io
        self.systemAddress = systemAddress
        self.queue = queue
        self.clock = clock
    }

    /// The lane new connections go to.
    public var current: Lane? { lanes.last }
    /// Lanes still carrying connections, oldest first, the current one last.
    public var activeLanes: [Lane] { lanes }

    /// Adds a relay's lane; from now on new connections go to it. Starts reading the system's
    /// packets on the first call.
    public func addLane(name: String, address: [UInt8]) -> Lane {
        let lane = Lane(name: name, address: address, splitter: self)
        lanes.append(lane)
        if !reading {
            reading = true
            readMore()
        }
        return lane
    }

    /// The relay gave a lane a new address (it forgot the session): no change for the system.
    public func setAddress(_ address: [UInt8], for lane: Lane) {
        lane.address = address
    }

    /// Connections each lane carries now.
    public func flowCount(_ lane: Lane) -> Int {
        flows.values.filter { $0.lane === lane }.count
    }

    /// Drops gone connections and retires lanes left behind that carry none. Called with each batch
    /// (at most once a second); call it from a timer too, so a quiet lane is retired.
    public func sweep() {
        let now = clock()
        lastSweep = now
        flows = flows.filter { key, flow in
            let idle = now.timeIntervalSince(flow.lastSeen)
            if flow.closing { return idle < 10 }
            return idle < (key.proto == 6 ? tcpIdle : otherIdle)
        }
        for lane in lanes.dropLast() where flowCount(lane) == 0 {
            retire(lane)
        }
    }

    /// Stops using a lane now (its engine failed); its connections move to the current lane.
    public func retire(_ lane: Lane) {
        guard !lane.retired else { return }
        lane.retired = true
        lane.pending = []
        lanes.removeAll { $0 === lane }
        flows = flows.filter { $0.value.lane !== lane }
        onLaneIdle?(lane)
    }

    private func readMore() {
        io.readPackets { [weak self] packets in
            guard let self = self else { return }
            self.queue.async {
                self.up(packets)
                self.readMore()
            }
        }
    }

    func up(_ packets: [Data]) {
        let now = clock()
        if now.timeIntervalSince(lastSweep) >= 1 { sweep() }
        guard let current = current else { return }
        var touched: [Lane] = []
        for packet in packets {
            var lane = current
            var out = packet
            if let (key, closing) = Self.key(packet, outbound: true) {
                if var flow = flows[key], !flow.lane.retired {
                    lane = flow.lane
                    flow.lastSeen = now
                    flow.closing = flow.closing || closing
                    flows[key] = flow
                } else {
                    flows[key] = Flow(lane: current, lastSeen: now, closing: closing)
                }
                if lane.address != systemAddress {
                    out = PacketTools.rewriteAddress(packet, source: lane.address)
                }
            }
            if lane.pending.count >= laneQueueLimit { lane.pending.removeFirst() }
            lane.pending.append(out)
            if !touched.contains(where: { $0 === lane }) { touched.append(lane) }
        }
        touched.forEach { $0.flush() }
    }

    func down(_ packets: [Data], from lane: Lane) {
        guard !lane.retired else { return }
        let now = clock()
        var out: [Data] = []
        out.reserveCapacity(packets.count)
        for packet in packets {
            guard let (key, closing) = Self.key(packet, outbound: false) else {
                out.append(packet)
                continue
            }
            if var flow = flows[key], flow.lane === lane {
                flow.lastSeen = now
                flow.closing = flow.closing || closing
                flows[key] = flow
            } else if flows[key] == nil {
                flows[key] = Flow(lane: lane, lastSeen: now, closing: closing)   // opened from outside
            }
            let header = IPv4Header(packet)
            out.append(header?.destination == lane.address && lane.address != systemAddress
                       ? PacketTools.rewriteAddress(packet, destination: systemAddress) : packet)
        }
        io.writePackets(out)
    }

    /// The connection an IPv4 packet belongs to, and whether it ends it (TCP FIN or RST). Outbound:
    /// from the system; inbound: to it. nil for IPv6 and malformed packets.
    static func key(_ packet: Data, outbound: Bool) -> (FlowKey, Bool)? {
        guard let header = IPv4Header(packet) else { return nil }
        let remote = outbound ? header.destination : header.source
        let fragmentOffset = packet.count > 7 ? (Int(packet[packet.startIndex + 6] & 0x1F) << 8) | Int(packet[packet.startIndex + 7]) : 0
        let l4 = packet.startIndex + header.headerLength
        guard header.proto == 6 || header.proto == 17, fragmentOffset == 0, packet.count >= header.headerLength + 4 else {
            return (FlowKey(proto: header.proto, localPort: 0, remote: remote, remotePort: 0), false)
        }
        let source = UInt16(packet[l4]) << 8 | UInt16(packet[l4 + 1])
        let destination = UInt16(packet[l4 + 2]) << 8 | UInt16(packet[l4 + 3])
        var closing = false
        if header.proto == 6, packet.count >= header.headerLength + 14 {
            closing = packet[l4 + 13] & 0x05 != 0   // FIN or RST
        }
        return (FlowKey(proto: header.proto, localPort: outbound ? source : destination, remote: remote,
                        remotePort: outbound ? destination : source), closing)
    }
}
