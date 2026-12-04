import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxTunnelCore

/// The home network through AmneziaWG, next to satmux. Packets for the home routes go to AmneziaWG
/// (and, with a full-tunnel profile, internet UDP too while UDP works here); everything else stays
/// with satmux. AmneziaWG's own UDP goes straight to the server; when no handshake gets through
/// (UDP blocked, typically on a plane) it moves inside satmux, and back to direct after a network
/// change. Use on `queue` (the engines' queue).
final class HomeNetwork {
    let tunnel: AmneziaTunnel
    let queue: DispatchQueue
    private let config: String
    private let log: (String) -> Void
    private weak var engine: PacketTunnelEngine?
    private var carriedPath: CarriedUDP?
    private var directSince = Date()
    private var startedAt = Date()
    private var timer: DispatchSourceTimer?
    /// Destinations that go to AmneziaWG.
    private(set) var homeRoutes = RouteSet([])
    /// Internet UDP over AmneziaWG too (only with a full-tunnel profile, and only while direct).
    private(set) var udpToo = false
    private var excluded = RouteSet([])   // the satmux tunnel's own subnet (relay gateway, stats)
    /// The system sends from satmux's tunnel address; the home VPN server only accepts the profile's
    /// own address (WireGuard/AmneziaWG allowed IPs). Rewritten going in, and back coming out.
    private var localAddress: [UInt8]?
    private var homeAddress: [UInt8]? { tunnel.hostAddresses.first }

    private static let privateRanges = RouteSet(parsing: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    private static let directGrace: TimeInterval = 10

    init(config: String, queue: DispatchQueue, log: @escaping (String) -> Void) {
        self.config = config
        self.queue = queue
        self.log = log
        self.tunnel = AmneziaTunnel(queue: queue)
    }

    func start() throws {
        try tunnel.start(config: config)
        startedAt = Date()
        directSince = startedAt
        homeRoutes = tunnel.routes.coversEverything ? Self.privateRanges
            : RouteSet(tunnel.routes.prefixes.filter { !$0.isDefault })
        udpToo = tunnel.routes.coversEverything
        log("home network: AmneziaWG to \(tunnel.endpoint.map { IPv4Header.format($0.address) } ?? "?"), "
            + "\(homeRoutes.prefixes.count) home route(s)\(udpToo ? ", internet UDP too while direct" : "")"
            + (tunnel.hostAddresses.first.map { ", as \(IPv4Header.format($0))" } ?? ""))
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in self?.checkPath() }
        timer.resume()
        self.timer = timer
    }

    /// DNS servers of the Amnezia profile (the home resolver), when it names any inside the home routes.
    var dnsServers: [String] {
        tunnel.dns.filter { IPv4Header.parse($0).map(homeRoutes.contains) ?? false }
    }

    /// Hooks into an engine (again after a relay switch): home packets diverted, AmneziaWG's output
    /// written to the system, its datagrams carried inside satmux when needed.
    func attach(to engine: PacketTunnelEngine, tunnelAddress: String?, tunnelPrefix: Int?) {
        self.engine = engine
        if let address = tunnelAddress, let net = IPv4Prefix("\(address)/\(tunnelPrefix ?? 24)") {
            excluded = RouteSet([net])
        }
        localAddress = tunnelAddress.flatMap(IPv4Header.parse)
        engine.upFilter = { [weak self] packet in self?.takes(packet) ?? false }
        tunnel.onPackets = { [weak self, weak engine] packets in engine?.writeToSystem(self?.toSystem(packets) ?? packets) }
        if let address = tunnelAddress.flatMap(IPv4Header.parse) {
            let carried = CarriedUDP(engine: engine, localAddress: address)
            carried.onDatagram = { [weak self] data, from, port in self?.tunnel.deliverCarried(data, from: from, port: port) }
            carried.install()
            carriedPath = carried
            tunnel.onCarriedSend = { [weak carried] data, address, port in _ = carried?.send(data, to: address, port: port) }
        }
    }

    private func takes(_ packet: Data) -> Bool {
        guard let header = IPv4Header(packet), !excluded.contains(header.destination) else { return false }
        if homeRoutes.contains(header.destination) || (udpToo && !tunnel.carried && header.proto == 17) {
            if let local = localAddress, let home = homeAddress, home != local, header.source == local {
                return tunnel.inject(PacketTools.rewriteAddress(packet, source: home))
            }
            return tunnel.inject(packet)
        }
        return false
    }

    /// Replies from home are addressed to the profile's address; the system knows satmux's.
    private func toSystem(_ packets: [Data]) -> [Data] {
        guard let local = localAddress, let home = homeAddress, home != local else { return packets }
        return packets.map { packet in
            IPv4Header(packet)?.destination == home ? PacketTools.rewriteAddress(packet, destination: local) : packet
        }
    }

    /// Direct until it proves not to work: no handshake within a few seconds of starting direct means
    /// UDP does not get through here, so AmneziaWG rides inside satmux.
    private func checkPath() {
        guard !tunnel.carried, carriedPath != nil else { return }
        let handshake = tunnel.lastHandshake
        let gotOne = handshake.map { $0 >= directSince.addingTimeInterval(-1) } ?? false
        if !gotOne && Date().timeIntervalSince(directSince) > Self.directGrace {
            tunnel.setCarried(true)
            log("home network: no answer over UDP here, moved inside satmux")
        }
    }

    /// After a network change (Wi-Fi to cellular, landing): a fresh start, direct first.
    func networkChanged() {
        tunnel.stop()
        do {
            try tunnel.start(config: config)
            directSince = Date()
            if let engine = engine, let carried = carriedPath {   // the new device needs the hooks again
                tunnel.onPackets = { [weak self, weak engine] packets in engine?.writeToSystem(self?.toSystem(packets) ?? packets) }
                tunnel.onCarriedSend = { [weak carried] data, address, port in _ = carried?.send(data, to: address, port: port) }
            }
            log("home network: network changed, trying UDP directly again")
        } catch {
            log("home network: restart failed: \(error.localizedDescription)")
        }
    }

    /// One line for the app.
    var status: String {
        guard let handshake = tunnel.lastHandshake, Date().timeIntervalSince(handshake) < 200 else {
            return Date().timeIntervalSince(startedAt) < 30 ? "connecting…" : "not reachable"
        }
        return tunnel.carried ? "connected through satmux" : "connected"
    }

    func stop() {
        timer?.cancel()
        timer = nil
        engine?.upFilter = nil
        tunnel.stop()
    }
}

/// "Amnezia only" (stealth): AmneziaWG carries everything, no satmux connection is made.
final class StealthTunnel {
    let tunnel: AmneziaTunnel
    private let flow: NEPacketTunnelFlow
    private var running = false
    private(set) var packetsUp = 0
    private(set) var packetsDown = 0

    init(config: String, flow: NEPacketTunnelFlow, queue: DispatchQueue) throws {
        self.flow = flow
        self.tunnel = AmneziaTunnel(queue: queue)
        try tunnel.start(config: config)
    }

    /// The tunnel settings from the Amnezia profile (addresses, routes, DNS, MTU).
    func settings() -> NEPacketTunnelNetworkSettings {
        let remote = tunnel.endpoint.map { IPv4Header.format($0.address) } ?? "127.0.0.1"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)
        let addresses = tunnel.addresses.isEmpty ? [IPv4Prefix("10.255.255.2/32")].compactMap { $0 } : tunnel.addresses
        let ipv4 = NEIPv4Settings(addresses: addresses.map(\.addressString), subnetMasks: addresses.map(\.maskString))
        ipv4.includedRoutes = tunnel.routes.coversEverything || tunnel.routes.isEmpty ? [NEIPv4Route.default()]
            : tunnel.routes.prefixes.map { NEIPv4Route(destinationAddress: $0.addressString, subnetMask: $0.maskString) }
        settings.ipv4Settings = ipv4
        if tunnel.routes.coversEverything {   // nothing leaks around it over IPv6 either
            let ipv6 = NEIPv6Settings(addresses: ["fd00:5a7:6d75::2"], networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        }
        if !tunnel.dns.isEmpty {
            let dns = NEDNSSettings(servers: tunnel.dns)
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }
        settings.mtu = NSNumber(value: tunnel.mtu)
        return settings
    }

    func run() {
        running = true
        tunnel.onPackets = { [weak self] packets in
            guard let self = self else { return }
            self.packetsDown += packets.count
            let families = packets.map { _ in NSNumber(value: AF_INET) }
            self.flow.writePackets(packets, withProtocols: families)
        }
        readMore()
    }

    private func readMore() {
        guard running else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self = self else { return }
            for packet in packets where packet.first.map({ $0 >> 4 == 4 }) ?? false {   // IPv6 is dropped
                if self.tunnel.inject(packet) { self.packetsUp += 1 }
            }
            self.readMore()
        }
    }

    func stop() {
        running = false
        tunnel.stop()
    }
}
