import Foundation
import Network
import NetworkExtension
import os.log
import SatmuxProtocol
import SatmuxTunnelCore

/// Bridges NEPacketTunnelFlow to the engine.
final class PacketFlowIO: PacketIO {
    private let flow: NEPacketTunnelFlow

    init(flow: NEPacketTunnelFlow) {
        self.flow = flow
    }

    func readPackets(_ handler: @escaping ([Data]) -> Void) {
        flow.readPackets { packets, _ in handler(packets) }
    }

    func writePackets(_ packets: [Data]) {
        let families = packets.map { packet -> NSNumber in
            NSNumber(value: (packet.first ?? 0x40) >> 4 == 6 ? AF_INET6 : AF_INET)
        }
        flow.writePackets(packets, withProtocols: families)
    }
}

/// Whole-device VPN through a satmux relay: IP packets ride FT_IP frames over warm TLS carriers;
/// the relay forwards them with NAT. TLS from apps stays end to end (the relay only sees packets).
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = Logger(subsystem: "satmux", category: "tunnel")
    private let control = DispatchQueue(label: "satmux.relays")
    /// One queue for every engine and the local proxy (the proxy hands streams to the current engine).
    private let tunnelQueue = DispatchQueue(label: "satmux.tunnel")
    private var proxy: LocalHTTPSProxy?
    private var profileOptions = StoredProfile.Options()
    /// The home network over AmneziaWG (Home network on), or everything over it (Amnezia only).
    private var home: HomeNetwork?
    private var stealth: StealthTunnel?
    private var engine: PacketTunnelEngine?
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String?
    private var running = false
    private var profile: Profile?
    /// With a region chosen: the home relay, used when the region does not answer.
    private var regionFallback: Profile?
    private var carriers = 6
    /// The single-relay profile in use and its last handshake time.
    private var current: RelayProbe?
    private var recheckTimer: DispatchSourceTimer?
    private var noCarrierSince: Date?
    private var switching = false
    private let events = TunnelEventLog()
    private var memoryPeak: Double = 0
    private var memoryTimer: DispatchSourceTimer?
    private var asleepSince: Date?
    /// Ground exits change rarely (a gateway handover, or Starlink moving region over hours).
    private static let recheckInterval: TimeInterval = 30 * 60
    private static let deadRelayAfter: TimeInterval = 90
    private static let physicalTypes: [NWInterface.InterfaceType] = [.wifi, .cellular, .wiredEthernet]

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        do {
            guard let proto = proto else {
                throw StoredProfile.StoreError.missingConfiguration
            }
            let loaded = try StoredProfile.load(from: proto)
            profile = loaded.0
            carriers = loaded.1
            profileOptions = StoredProfile.options(from: proto)
            if let region = profileOptions.region, let home = profile {   // Location: one region
                var homeOnly = home
                homeOnly.relays = []
                regionFallback = homeOnly
                if let address = region.address, !address.isEmpty {
                    // dial the address (a new region's DNS name may be cached as missing); the key is
                    // the one derived for the region's name, and the pin is still checked
                    let key = home.keyDerivation ? Profile.relayKey(deviceKey: home.psk, relayName: region.host) : home.psk
                    profile = Profile(host: address, port: region.port, psk: key, pin: region.pin, name: home.name,
                                      proto: home.proto, altPorts: home.altPorts, relays: [], keyDerivation: false)
                } else {
                    profile = Profile(host: region.host, port: region.port, psk: home.psk, pin: region.pin, name: home.name,
                                      proto: home.proto, altPorts: home.altPorts, relays: [], keyDerivation: home.keyDerivation)
                }
            } else if profileOptions.homeOnly {
                profile?.relays = []   // the home relay only: one exit IP
            }
        } catch {
            log.error("cannot load profile: \(error.localizedDescription, privacy: .public)")
            completionHandler(error)
            return
        }
        guard let profile = profile else { return }
        log.info("starting: \(profile.endpoints.count) relay(s), carriers=\(self.carriers)")
        if events.previousRunEndedAbruptly {
            events.add("previous run ended without a stop: iOS ended the extension (memory/CPU limit or crash)")
        }
        let amnezia = StoredProfile.amneziaConfig(from: proto)
        if profileOptions.amneziaOnly {
            startStealth(amnezia, completionHandler: completionHandler)
            return
        }
        if profileOptions.homeNetwork, let amnezia = amnezia {
            let home = HomeNetwork(config: amnezia, queue: tunnelQueue) { [weak self] line in self?.events.add(line) }
            do {
                try home.start()
                self.home = home
            } catch {
                events.add("home network off: \(error.localizedDescription)")
            }
        }
        events.add("start: \(profile.endpoints.count) relay(s), \(carriers) carriers, memory \(Self.mb(TunnelEventLog.footprintMB()))")
        startMemoryWatch()
        RelayChooser(factory: NWCarrierTransportFactory(), queue: control).probe(profile) { [weak self] ranked in
            guard let self = self else { return }
            for probe in ranked {
                let state = probe.answered ? "\(Int(probe.handshakeMs ?? 0)) ms" : (probe.error ?? "no answer")
                self.log.info("relay \(probe.endpoint.host, privacy: .public): \(state, privacy: .public)")
            }
            let answered = ranked.filter(\.answered)
            if answered.isEmpty, let home = self.regionFallback {   // the region is off or not reachable
                self.events.add("region \(profile.host) not reachable: using Home")
                self.regionFallback = nil
                self.profile = home
                RelayChooser(factory: NWCarrierTransportFactory(), queue: self.control).probe(home) { [weak self] ranked in
                    self?.startFirst(of: ranked.filter(\.answered), completionHandler: completionHandler)
                }
                return
            }
            self.startFirst(of: answered, completionHandler: completionHandler)
        }
    }

    /// Milliseconds to open a TCP connection (nil: no answer within 5 s).
    static func connectTime(host: String, port: Network.NWEndpoint.Port, queue: DispatchQueue, done: @escaping (Double?) -> Void) {
        let connection = NWConnection(host: Network.NWEndpoint.Host(host), port: port, using: .tcp)
        let started = Date()
        var finished = false
        func finish(_ ms: Double?) {
            guard !finished else { return }
            finished = true
            connection.cancel()
            done(ms)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready: finish(Date().timeIntervalSince(started) * 1000)
            case .failed, .cancelled: finish(nil)
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 5) { finish(nil) }
    }

    /// Starts the tunnel on the fastest relay; when its tunnel does not come up, the next one.
    private func startFirst(of candidates: [RelayProbe], completionHandler: @escaping (Error?) -> Void) {
        guard let probe = candidates.first else {
            log.error("no relay answered")
            events.add("stop: no relay answered")
            completionHandler(RelayError.noRelayAnswered)
            return
        }
        startEngine(probe) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                self.log.error("relay \(probe.endpoint.host, privacy: .public) failed: \(String(describing: error), privacy: .public)")
                self.events.add("relay \(probe.endpoint.host) failed: \(error)")
                self.control.async { self.startFirst(of: Array(candidates.dropFirst()), completionHandler: completionHandler) }
                return
            }
            self.running = true
            self.startPathMonitor()
            self.startRecheckTimer()
            completionHandler(nil)
        }
    }

    /// Brings up an engine on one relay, applies its settings and moves the packet flow onto it.
    /// A running engine (the relay being left) is stopped once the new one has its configuration.
    private func startEngine(_ probe: RelayProbe, completion: @escaping (Error?) -> Void) {
        let relayProfile = probe.profile
        let engine = PacketTunnelEngine(profile: relayProfile, factory: NWCarrierTransportFactory(),
                                        options: CarrierPool.Options(carriers: carriers, packetMode: true), queue: tunnelQueue)
        engine.onConfigChange = { [weak self] config in
            self?.log.notice("relay assigned a new address \(config.ipv4 ?? "-", privacy: .public); re-applying")
            self?.apply(config, relayHost: relayProfile.host, proxyPort: self?.proxy?.port) { _ in }
        }
        engine.onReadyCountChange = { [weak self] ready in
            guard let self = self, self.running else { return }
            self.reasserting = ready == 0
            self.control.async { self.noCarrierSince = ready == 0 ? (self.noCarrierSince ?? Date()) : nil }
        }
        engine.start { [weak self] result in
            guard let self = self else { return }
            switch result {
            case .failure(let error):
                completion(error)
            case .success(let config):
                let previous = self.engine
                previous?.stop()
                self.startProxy(for: engine) { proxyPort in
                    self.apply(config, relayHost: relayProfile.host, proxyPort: proxyPort) { error in
                        if let error = error {
                            engine.stop()
                            completion(error)
                            return
                        }
                        self.engine = engine
                        self.control.async {
                            self.current = probe
                            self.noCarrierSince = nil
                        }
                        if let home = self.home {
                            self.tunnelQueue.async {
                                home.attach(to: engine, tunnelAddress: config.ipv4, tunnelPrefix: config.prefix)
                            }
                        }
                        engine.attach(PacketFlowIO(flow: self.packetFlow))
                        self.log.info("up via \(relayProfile.host, privacy: .public): address \(config.ipv4 ?? "-", privacy: .public)")
                        self.events.add("up via \(relayProfile.host):\(relayProfile.port), address \(config.ipv4 ?? "-")")
                        completion(nil)
                    }
                }
            }
        }
    }

    /// Amnezia only (stealth): AmneziaWG carries everything, no satmux connection is made.
    private func startStealth(_ config: String?, completionHandler: @escaping (Error?) -> Void) {
        guard let config = config else {
            events.add("stop: Amnezia only is on but there is no Amnezia profile")
            completionHandler(StoredProfile.StoreError.missingConfiguration)
            return
        }
        do {
            let stealth = try StealthTunnel(config: config, flow: packetFlow, queue: tunnelQueue)
            self.stealth = stealth
            events.add("stealth: AmneziaWG only, to \(stealth.tunnel.endpoint.map { IPv4Header.format($0.address) } ?? "?")")
            setTunnelNetworkSettings(stealth.settings()) { [weak self] error in
                if let error = error {
                    stealth.stop()
                    completionHandler(error)
                    return
                }
                stealth.run()
                self?.running = true
                completionHandler(nil)
            }
        } catch {
            events.add("stop: Amnezia profile did not start: \(error.localizedDescription)")
            completionHandler(error)
        }
    }

    /// Fast web: the local HTTPS proxy (stream mode) for this engine. Started once, moved to each new
    /// engine; nil port when it is off or could not start (the tunnel then runs packet mode only).
    private func startProxy(for engine: PacketTunnelEngine, completion: @escaping (UInt16?) -> Void) {
        guard profileOptions.fastWeb else { completion(nil); return }
        if let proxy = proxy {
            tunnelQueue.async {
                proxy.mux = engine.streams
                completion(proxy.port == 0 ? nil : proxy.port)
            }
            return
        }
        let proxy = LocalHTTPSProxy(queue: tunnelQueue)
        self.proxy = proxy
        proxy.start { [weak self] result in
            switch result {
            case .success(let port):
                proxy.mux = engine.streams
                self?.events.add("fast web: local proxy on 127.0.0.1:\(port)")
                completion(port)
            case .failure(let error):
                self?.events.add("fast web off: local proxy did not start (\(error))")
                self?.proxy = nil
                completion(nil)
            }
        }
    }

    /// Every few minutes: if the relay has had no carrier for a while, or the half-hourly re-check
    /// finds a relay that is clearly faster, move to it.
    private func startRecheckTimer() {
        guard let profile = profile, profile.endpoints.count > 1 else { return }
        let timer = DispatchSource.makeTimerSource(queue: control)
        var lastCheck = Date()
        timer.schedule(deadline: .now() + 30, repeating: 30)
        timer.setEventHandler { [weak self] in
            guard let self = self, self.running, !self.switching else { return }
            let dead = self.noCarrierSince.map { Date().timeIntervalSince($0) > Self.deadRelayAfter } ?? false
            guard dead || Date().timeIntervalSince(lastCheck) > Self.recheckInterval else { return }
            lastCheck = Date()
            self.recheck(profile, currentIsDead: dead)
        }
        timer.resume()
        recheckTimer = timer
    }

    private func recheck(_ profile: Profile, currentIsDead: Bool) {
        switching = true
        RelayChooser(factory: NWCarrierTransportFactory(), queue: control).probe(profile) { [weak self] ranked in
            guard let self = self else { return }
            let currentHost = self.current?.endpoint.host
            let now = ranked.first { $0.endpoint.host == currentHost }
            guard let best = ranked.first(where: { $0.answered && $0.endpoint.host != currentHost }),
                  currentIsDead || RelayChooser.shouldSwitch(currentMs: now?.handshakeMs, bestMs: best.handshakeMs) else {
                self.switching = false
                return
            }
            let why = currentIsDead ? "no carriers" : "\(Int(now?.handshakeMs ?? 0)) ms vs \(Int(best.handshakeMs ?? 0)) ms"
            self.log.notice("moving to relay \(best.endpoint.host, privacy: .public) (\(why, privacy: .public))")
            self.events.add("moving to relay \(best.endpoint.host) (\(why))")
            self.startEngine(best) { error in
                if let error = error {
                    self.log.error("move failed, staying: \(String(describing: error), privacy: .public)")
                }
                self.control.async { self.switching = false }
            }
        }
    }

    enum RelayError: LocalizedError {
        case noRelayAnswered
        var errorDescription: String? { "No relay in the profile answered" }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("stopping (reason \(reason.rawValue))")
        events.add("stop: \(Self.describe(reason)), memory peak \(Self.mb(memoryPeak))")
        running = false
        memoryTimer?.cancel()
        memoryTimer = nil
        recheckTimer?.cancel()
        recheckTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        engine?.stop()
        engine = nil
        let proxy = self.proxy, home = self.home, stealth = self.stealth
        self.proxy = nil
        self.home = nil
        self.stealth = nil
        tunnelQueue.async {
            proxy?.stop()
            home?.stop()
            stealth?.stop()
        }
        completionHandler()
    }

    /// The app asks for statistics with the message "stats"; the answer is TunnelStats as JSON.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // "captive": does this network show a login page? Checked from here, where connections bypass
        // the tunnel. Answers "portal", "ok" or "offline".
        if messageData == Data("captive".utf8) {
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 6
            config.connectionProxyDictionary = [:]
            guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else {
                completionHandler?(nil)
                return
            }
            URLSession(configuration: config).dataTask(with: url) { data, _, error in
                let body = data.map { String(decoding: $0, as: UTF8.self) } ?? ""
                let answer = error != nil ? "offline" : body.contains("<TITLE>Success</TITLE>") ? "ok" : "portal"
                completionHandler?(Data(answer.utf8))
            }.resume()
            return
        }
        // "probe <host> <port>": TCP connect time from here, outside the tunnel (the app's own
        // connections would go through the tunnel and measure the wrong path).
        if let text = String(data: messageData, encoding: .utf8), text.hasPrefix("probe ") {
            let parts = text.split(separator: " ")
            guard parts.count == 3, let port = Network.NWEndpoint.Port(String(parts[2])) else {
                completionHandler?(nil)
                return
            }
            Self.connectTime(host: String(parts[1]), port: port, queue: control) { ms in
                completionHandler?(ms.map { Data(String(format: "%.1f", $0).utf8) })
            }
            return
        }
        if let stealth = stealth {   // Amnezia only: no satmux engine
            var stats = TunnelStats()
            stats.relay = "Home VPN (Stealth Mode)"
            stats.packetsUp = stealth.packetsUp
            stats.packetsDown = stealth.packetsDown
            stats.homeNetwork = stealth.tunnel.lastHandshake.map { Date().timeIntervalSince($0) < 200 } == true
                ? "connected" : "connecting…"
            stats.memoryMB = TunnelEventLog.footprintMB()
            stats.memoryPeakMB = memoryPeak
            stats.events = events.recent()
            completionHandler?(try? JSONEncoder().encode(stats))
            return
        }
        guard let engine = engine else {
            completionHandler?(nil)
            return
        }
        if messageData == Data("reconnect".utf8) {
            events.add("reconnect: asked by the app")
            engine.reconnect()
            completionHandler?(nil)
            return
        }
        var stats = engine.currentStats()
        if let home = home {
            stats.homeNetwork = tunnelQueue.sync { home.status }
        }
        stats.memoryMB = TunnelEventLog.footprintMB()
        stats.memoryPeakMB = memoryPeak
        stats.events = events.recent()
        completionHandler?(try? JSONEncoder().encode(stats))
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        asleepSince = Date()
        completionHandler()
    }

    override func wake() {
        // Carriers rarely survive a long sleep on cabin Wi-Fi: dial again now instead of waiting for
        // the dead-carrier timeout. After a short sleep they are usually fine; tearing them all down
        // then would only interrupt traffic.
        let slept = asleepSince.map { Date().timeIntervalSince($0) } ?? 0
        asleepSince = nil
        guard slept > 60 || (engine?.currentStats().carriersReady ?? 0) == 0 else { return }
        events.add("reconnect: woke after \(Int(slept)) s asleep")
        engine?.reconnect()
    }

}

// Helpers: memory watch, settings, address resolution, path monitor.
extension PacketTunnelProvider {
    /// Every 10 s: the memory footprint, logged when it reaches a new 5 MB step above 20 MB.
    private func startMemoryWatch() {
        let timer = DispatchSource.makeTimerSource(queue: control)
        timer.schedule(deadline: .now() + 10, repeating: 10)
        var lastLogged = 20.0
        timer.setEventHandler { [weak self] in
            guard let self = self, let now = TunnelEventLog.footprintMB() else { return }
            self.memoryPeak = max(self.memoryPeak, now)
            if now >= lastLogged + 5 {
                lastLogged = (now / 5).rounded(.down) * 5
                self.events.add("memory \(Self.mb(now))")
            }
        }
        timer.resume()
        memoryTimer = timer
    }

    private static func mb(_ value: Double?) -> String {
        value.map { String(format: "%.1f MB", $0) } ?? "?"
    }

    private static let stopReasons: [NEProviderStopReason: String] = [
        .userInitiated: "stopped by the user", .providerFailed: "provider failed", .noNetworkAvailable: "no network",
        .unrecoverableNetworkChange: "unrecoverable network change", .providerDisabled: "VPN disabled",
        .authenticationCanceled: "authentication canceled", .configurationFailed: "configuration failed",
        .idleTimeout: "idle timeout", .configurationDisabled: "configuration disabled",
        .configurationRemoved: "configuration removed", .superceded: "superseded by another VPN",
        .userLogout: "user logout", .userSwitch: "user switch", .connectionFailed: "connection failed",
        .sleep: "sleep", .appUpdate: "app update"
    ]

    private static func describe(_ reason: NEProviderStopReason) -> String {
        stopReasons[reason] ?? "reason \(reason.rawValue)"
    }

    /// Addresses the proxy must not handle: the LAN, link-local and .local names go direct (packet
    /// path), so home-network access and captive portals are unaffected.
    private static let proxyExceptions = ["*.local", "localhost", "127.0.0.1", "169.254.*", "10.*", "192.168.*"]
        + (16...31).map { "172.\($0).*" }

    private func apply(_ config: TunnelConfig, relayHost: String, proxyPort: UInt16? = nil,
                       completion: @escaping (Error?) -> Void) {
        guard let address = config.ipv4 else {
            completion(StoredProfile.StoreError.missingConfiguration)
            return
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.remoteAddress(for: relayHost))
        let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: [IPv4Header.mask(prefix: config.prefix ?? 24)])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        // The relay is IPv4 only. Route IPv6 into the tunnel anyway so it cannot bypass it; the
        // engine answers IPv6 TCP SYNs with a reset so apps fall back to IPv4 at once.
        let ipv6 = NEIPv6Settings(addresses: ["fd00:5a7:6d75::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6
        // Home network with a resolver in the Amnezia profile: every lookup goes home (the home DNS,
        // its filtering and encrypted upstream), through AmneziaWG.
        let homeDNS = home?.dnsServers ?? []
        let servers = homeDNS.isEmpty ? (config.dns ?? []) : homeDNS
        let dns = NEDNSSettings(servers: servers.isEmpty ? ["1.1.1.1"] : servers)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: config.mtu ?? 1380)
        if let port = proxyPort {
            let proxy = NEProxySettings()
            proxy.httpsEnabled = true
            proxy.httpsServer = NEProxyServer(address: "127.0.0.1", port: Int(port))
            proxy.excludeSimpleHostnames = true
            proxy.exceptionList = Self.proxyExceptions
            proxy.matchDomains = [""]
            settings.proxySettings = proxy
        }
        setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    /// NEPacketTunnelNetworkSettings wants an address; resolve a host name once.
    private static func remoteAddress(for host: String) -> String {
        if IPv4Header.parse(host) != nil || host.contains(":") { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let info = result else { return host }
        defer { freeaddrinfo(result) }
        var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let status = getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST)
        guard status == 0 else {
            return host
        }
        return String(cString: buffer)
    }

    /// Reconnect every carrier when the underlying network changes (Wi-Fi to cellular, new cabin lease).
    /// Only physical interfaces count: the tunnel's own utun (and other VPNs) come and go with the
    /// tunnel itself, and reacting to them tore every carrier down in a loop.
    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            let physical = path.availableInterfaces.filter { Self.physicalTypes.contains($0.type) }
            let signature = physical.map { "\($0.name)" }.joined(separator: ",")
            guard path.status == .satisfied, !signature.isEmpty else { return }
            defer { self.lastPathSignature = signature }
            guard let previous = self.lastPathSignature, previous != signature else { return }
            self.log.notice("network changed (\(signature, privacy: .public)): reconnecting carriers")
            self.events.add("reconnect: network changed (\(previous) -> \(signature))")
            self.engine?.reconnect()
            self.tunnelQueue.async { self.home?.networkChanged() }
        }
        monitor.start(queue: DispatchQueue(label: "satmux.path"))
        pathMonitor = monitor
    }
}
