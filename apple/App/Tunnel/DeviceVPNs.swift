import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxTunnelCore

/// One VPN on this device (WireGuard or AmneziaWG, both run by amneziawg-go) next to Satmux. Its own
/// UDP goes straight to its server; when no handshake gets through (UDP blocked, typically on a
/// plane) it moves inside Satmux's carriers, and back to direct after a network change. Use on the
/// engines' queue.
final class DeviceVPN {
    let profile: VPNProfile
    let tunnel: AmneziaTunnel
    /// The config as it runs: AllowedIPs set to what it reaches (everything as the exit), DNS as edited.
    private let config: String
    private let log: (String) -> Void
    private let localPort: UInt16
    private var carriedPath: CarriedUDP?
    private var directSince = Date()
    private var startedAt = Date()
    /// The VPN server only accepts its profile's own address; the system sends from Satmux's.
    var ownAddress: [UInt8]? { tunnel.hostAddresses.first }

    private static let directGrace: TimeInterval = 10

    init(profile: VPNProfile, config: String, asExit: Bool, localPort: UInt16, queue: DispatchQueue,
         log: @escaping (String) -> Void) {
        self.profile = profile
        self.config = WireGuardConfig.rewriting(config, allowedIPs: asExit ? ["0.0.0.0/0"] : profile.reaches, dns: profile.dns)
        self.localPort = localPort
        self.log = log
        self.tunnel = AmneziaTunnel(queue: queue)
    }

    func start() throws {
        try tunnel.start(config: config)
        startedAt = Date()
        directSince = startedAt
        log("vpn \(profile.name): to \(tunnel.endpoint.map { IPv4Header.format($0.address) } ?? "?")"
            + (ownAddress.map { ", as \(IPv4Header.format($0))" } ?? ""))
    }

    /// Hooks into an engine (again after a relay switch): its output goes to `deliver`, its datagrams
    /// ride inside Satmux when needed.
    func attach(to engine: any TunnelEngine, localAddress: [UInt8]?, deliver: @escaping ([Data]) -> Void) {
        tunnel.onPackets = deliver
        guard let address = localAddress else { return }
        let carried = CarriedUDP(engine: engine, localAddress: address, localPort: localPort)
        carried.onDatagram = { [weak self] data, from, port in self?.tunnel.deliverCarried(data, from: from, port: port) }
        carried.install()
        carriedPath = carried
        tunnel.onCarriedSend = { [weak carried] data, address, port in _ = carried?.send(data, to: address, port: port) }
    }

    /// Direct until it proves not to work: no handshake within a few seconds of starting direct means
    /// UDP does not get through here, so the VPN rides inside Satmux.
    func checkPath() {
        guard !tunnel.carried, carriedPath != nil else { return }
        let gotOne = tunnel.lastHandshake.map { $0 >= directSince.addingTimeInterval(-1) } ?? false
        if !gotOne && Date().timeIntervalSince(directSince) > Self.directGrace {
            tunnel.setCarried(true)
            log("vpn \(profile.name): no answer over UDP here, moved inside satmux")
        }
    }

    /// After a network change: a fresh start, direct first.
    func networkChanged() {
        let deliver = tunnel.onPackets, carriedSend = tunnel.onCarriedSend
        tunnel.stop()
        do {
            try tunnel.start(config: config)
            directSince = Date()
            tunnel.onPackets = deliver
            tunnel.onCarriedSend = carriedSend
            log("vpn \(profile.name): network changed, trying UDP directly again")
        } catch {
            log("vpn \(profile.name): restart failed: \(error.localizedDescription)")
        }
    }

    /// For the app: "connected", "connected through satmux", "connecting…" or "not reachable".
    var status: String {
        guard let handshake = tunnel.lastHandshake, Date().timeIntervalSince(handshake) < 200 else {
            return Date().timeIntervalSince(startedAt) < 30 ? "connecting…" : "not reachable"
        }
        return tunnel.carried ? "connected through satmux" : "connected"
    }

    func stop() {
        tunnel.stop()
    }
}

/// The VPNs that run next to Satmux: each destination goes to the VPN whose Reaches match it most
/// specifically (`VPNRouter`), the exit VPN taking everything else; the rest stays with Satmux.
final class DeviceVPNSet {
    private(set) var running: [String: DeviceVPN] = [:]
    private(set) var router: VPNRouter
    let exitID: String?
    private let queue: DispatchQueue
    private let log: (String) -> Void
    private weak var engine: (any TunnelEngine)?
    private var timer: DispatchSourceTimer?
    private var excluded = RouteSet([])   // the satmux tunnel's own subnet (relay gateway, stats)
    private var localAddress: [UInt8]?

    /// `vpns` in the order the app lists them; `configs` by id. VPNs without a config are left out.
    init(vpns: [VPNProfile], configs: [String: String], exit: String?, queue: DispatchQueue, log: @escaping (String) -> Void) {
        self.queue = queue
        self.log = log
        let usable = vpns.filter { configs[$0.id] != nil }
        let exitID = exit.flatMap { id in usable.contains { $0.id == id } ? id : nil }
        self.exitID = exitID
        router = VPNRouter(vpns: usable, exit: exitID)
        for (index, vpn) in usable.enumerated() where router.vpnIDs.contains(vpn.id) {
            guard let config = configs[vpn.id] else { continue }
            running[vpn.id] = DeviceVPN(profile: vpn, config: config, asExit: vpn.id == exitID,
                                        localPort: 51_821 + UInt16(index % 64), queue: queue, log: log)
        }
    }

    var isEmpty: Bool { running.isEmpty }

    /// Starts every VPN; one that does not start is left out (logged) and its addresses stay with Satmux.
    func start() {
        var failed: [String] = []
        for (id, vpn) in running {
            do {
                try vpn.start()
            } catch {
                log("vpn \(vpn.profile.name) off: \(error.localizedDescription)")
                failed.append(id)
            }
        }
        for id in failed { running.removeValue(forKey: id) }
        if !failed.isEmpty {
            let left = running.values.map(\.profile)
            router = VPNRouter(vpns: left, exit: exitID.flatMap { running[$0] == nil ? nil : $0 })
        }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in self?.running.values.forEach { $0.checkPath() } }
        timer.resume()
        self.timer = timer
    }

    /// DNS servers to use: the exit VPN's, else those of the other VPNs that fall inside what they reach
    /// (a home resolver).
    var dnsServers: [String] {
        if let exit = exitID.flatMap({ running[$0] }) { return exit.tunnel.dns }
        return running.values.flatMap { vpn in
            vpn.tunnel.dns.filter { server in IPv4Header.parse(server).map { router.vpn(for: $0) == vpn.profile.id } ?? false }
        }
    }

    /// Hooks into an engine (again after a relay switch).
    func attach(to engine: any TunnelEngine, tunnelAddress: String?, tunnelPrefix: Int?) {
        self.engine = engine
        if let address = tunnelAddress, let net = IPv4Prefix("\(address)/\(tunnelPrefix ?? 24)") {
            excluded = RouteSet([net])
        }
        localAddress = tunnelAddress.flatMap(IPv4Header.parse)
        engine.upFilter = { [weak self] packet in self?.takes(packet) ?? false }
        for vpn in running.values {
            vpn.attach(to: engine, localAddress: localAddress) { [weak self, weak engine, weak vpn] packets in
                guard let vpn = vpn else { return }
                engine?.writeToSystem(self?.toSystem(packets, from: vpn) ?? packets)
            }
        }
    }

    private func takes(_ packet: Data) -> Bool {
        guard let header = IPv4Header(packet), !excluded.contains(header.destination),
              let id = router.vpn(for: header.destination), let vpn = running[id] else { return false }
        if let local = localAddress, let own = vpn.ownAddress, own != local, header.source == local {
            return vpn.tunnel.inject(PacketTools.rewriteAddress(packet, source: own))
        }
        return vpn.tunnel.inject(packet)
    }

    /// Replies are addressed to the VPN's own address; the system knows Satmux's.
    private func toSystem(_ packets: [Data], from vpn: DeviceVPN) -> [Data] {
        guard let local = localAddress, let own = vpn.ownAddress, own != local else { return packets }
        return packets.map { packet in
            IPv4Header(packet)?.destination == own ? PacketTools.rewriteAddress(packet, destination: local) : packet
        }
    }

    func networkChanged() {
        running.values.forEach { $0.networkChanged() }
    }

    /// Each running VPN's state, by id.
    var statuses: [String: String] { running.mapValues(\.status) }

    func stop() {
        timer?.cancel()
        timer = nil
        engine?.upFilter = nil
        running.values.forEach { $0.stop() }
    }
}

/// Can't Connect › Use <VPN>: that VPN carries everything and no Satmux connection is made.
final class DirectTunnel {
    let tunnel: AmneziaTunnel
    let name: String
    private let flow: NEPacketTunnelFlow
    private var running = false
    private(set) var packetsUp = 0
    private(set) var packetsDown = 0

    init(name: String, config: String, flow: NEPacketTunnelFlow, queue: DispatchQueue) throws {
        self.name = name
        self.flow = flow
        self.tunnel = AmneziaTunnel(queue: queue)
        try tunnel.start(config: config)
    }

    /// The tunnel settings from the VPN's profile (addresses, routes, DNS, MTU).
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
