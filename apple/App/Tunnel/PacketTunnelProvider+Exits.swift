import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxTunnelCore

// The exit, the VPNs on this device, and Can't Connect.
extension PacketTunnelProvider {
    /// The relay the Exit setting names (one relay, or the server running the chosen VPN); nil for
    /// Automatic or a VPN on this device.
    var exitRelayHost: String? {
        switch profileOptions.exit {
        case .relay(let host): return host
        case .relayVPN(let key): return profile?.relayVPNs.first { $0.key == key }?.server
        case .automatic, .vpn: return nil
        }
    }

    /// The VPNs that are on (and the exit VPN) run next to Satmux.
    func startVPNs(proto: NETunnelProviderProtocol?) {
        let vpns = StoredProfile.vpns(from: proto)
        guard !vpns.isEmpty else { return }
        var configs: [String: String] = [:]
        for vpn in vpns { configs[vpn.id] = StoredProfile.vpnConfig(vpn.id, from: proto) }
        var exitID: String?
        if case .vpn(let id) = profileOptions.exit { exitID = id }
        let set = DeviceVPNSet(vpns: vpns, configs: configs, exit: exitID, queue: tunnelQueue) { [weak self] line in
            self?.events.add(line)
        }
        guard !set.isEmpty else { return }
        set.start()
        vpnSet = set.isEmpty ? nil : set
    }

    /// Can't Connect › Use <VPN>: that VPN carries everything, no Satmux connection is made.
    func startDirect(_ id: String, proto: NETunnelProviderProtocol?, completionHandler: @escaping (Error?) -> Void) {
        guard let vpn = StoredProfile.vpns(from: proto).first(where: { $0.id == id }),
              let config = StoredProfile.vpnConfig(id, from: proto) else {
            events.add("stop: the VPN to use alone is gone")
            completionHandler(StoredProfile.StoreError.missingConfiguration)
            return
        }
        let text = WireGuardConfig.rewriting(config, allowedIPs: vpn.fullTunnel ? ["0.0.0.0/0"] : vpn.reaches, dns: vpn.dns)
        do {
            let direct = try DirectTunnel(name: vpn.name, config: text, flow: packetFlow, queue: tunnelQueue)
            self.direct = direct
            events.add("\(vpn.name) alone, to \(direct.tunnel.endpoint.map { IPv4Header.format($0.address) } ?? "?")")
            setTunnelNetworkSettings(direct.settings()) { [weak self] error in
                if let error = error {
                    direct.stop()
                    completionHandler(error)
                    return
                }
                direct.run()
                self?.running = true
                WidgetState(connected: true, place: vpn.name, ms: nil).save()
                completionHandler(nil)
            }
        } catch {
            events.add("stop: \(vpn.name) did not start: \(error.localizedDescription)")
            completionHandler(error)
        }
    }

    // MARK: Can't Connect

    /// No relay answered. With a login page in the way or no internet, the tunnel stops (the app
    /// offers the login page). When the internet works, this network blocks Satmux: traffic is held
    /// (nothing is sent) and the user is told, until they choose in the app or a relay answers.
    func holdOrFail(completionHandler: @escaping (Error?) -> Void) {
        guard !holding else { return }
        Self.checkNetwork { [weak self] check in
            guard let self = self else { return }
            self.control.async {
                guard NetworkCheck.cantConnect(relayAnswered: false, check: check) else {
                    self.events.add("stop: no relay answered (\(check.rawValue))")
                    completionHandler(RelayError.noRelayAnswered)
                    return
                }
                self.hold(completionHandler: completionHandler)
            }
        }
    }

    private func hold(completionHandler: @escaping (Error?) -> Void) {
        holding = true
        events.add("can't connect: the internet works but no relay answers; holding traffic")
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.255.255.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        ipv4.excludedRoutes = alwaysReachable
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["fd00:5a7:6d75::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6
        let dns = NEDNSSettings(servers: ["1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                self.control.async { self.holding = false }
                completionHandler(error)
                return
            }
            self.dropHeldPackets()
            self.notify("", "Can’t connect on this network.")
            self.control.async { self.startHoldTimer() }
            completionHandler(nil)
        }
    }

    /// Reads what the system sends and drops it while held.
    private func dropHeldPackets() {
        packetFlow.readPackets { [weak self] _, _ in
            guard let self = self, self.holding else { return }
            self.dropHeldPackets()
        }
    }

    /// Every 20 s while held: a relay that answers ends the hold.
    private func startHoldTimer() {
        holdTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: control)
        timer.schedule(deadline: .now() + 20, repeating: 20)
        timer.setEventHandler { [weak self] in self?.retryHeld() }
        timer.resume()
        holdTimer = timer
    }

    /// Try Again, or the hold timer: probe every relay; the first that answers carries traffic.
    func retryHeld() {
        guard holding, let target = exitFallback ?? profile else { return }
        RelayChooser(factory: NWCarrierTransportFactory(), queue: control).probe(target) { [weak self] ranked in
            guard let self = self, self.holding else { return }
            let answered = ranked.filter(\.answered)
            guard !answered.isEmpty else { return }
            self.events.add("can't connect: \(answered[0].endpoint.host) answers now")
            self.endHold()
            self.profile = target
            self.startFirst(of: answered) { _ in }
        }
    }

    func endHold() {
        holding = false
        holdTimer?.cancel()
        holdTimer = nil
    }

    /// Does this network answer like the internet, show a login page, or nothing? Checked from the
    /// extension, whose own connections bypass the tunnel.
    static func checkNetwork(done: @escaping (NetworkCheck) -> Void) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        config.connectionProxyDictionary = [:]
        guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else { return done(.offline) }
        URLSession(configuration: config).dataTask(with: url) { data, _, error in
            let body = data.flatMap { String(bytes: $0, encoding: .utf8) } ?? ""
            done(error != nil ? .offline : body.contains("<TITLE>Success</TITLE>") ? .online : .portal)
        }.resume()
    }

    // MARK: Always reachable

    /// The travel router's page stays outside the tunnel, whatever Allow Local Network Access says.
    var alwaysReachable: [NEIPv4Route] {
        guard let address = routerPageAddress else { return [] }
        return [NEIPv4Route(destinationAddress: address, subnetMask: "255.255.255.255")]
    }

    /// Looks up satmux.router once at start (through the network, before the tunnel's settings apply).
    func resolveRouterPage() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var result: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo("satmux.router", nil, &hints, &result) == 0, let info = result else { return }
            defer { freeaddrinfo(result) }
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0,
                              NI_NUMERICHOST) == 0 else { return }
            let address = String(cString: buffer)
            guard let bytes = IPv4Header.parse(address), RouteSet(parsing: WireGuardConfig.privateRanges).contains(bytes) else { return }
            self?.control.async { self?.routerPageAddress = address }
        }
    }

    // MARK: Messages without a Satmux engine

    /// "retry" while held; "dnsrules <json>" (DNSRules for the server VPNs the app chose); statistics
    /// while held or while one VPN runs alone. True when handled.
    func handleWithoutEngine(_ message: Data, completionHandler: ((Data?) -> Void)?) -> Bool {
        if message.starts(with: Data("dnsrules ".utf8)) {
            let rules = (try? JSONDecoder().decode(DNSRules.self, from: message.dropFirst(9))) ?? DNSRules()
            tunnelQueue.async { self.dnsRedirect.rules = rules }
            control.async {
                guard self.exitDNS != rules.exitServers else { return }
                self.exitDNS = rules.exitServers
                self.reapplySettings()
            }
            completionHandler?(nil)
            return true
        }
        if message == Data("retry".utf8), holding {
            control.async { self.retryHeld() }
            completionHandler?(nil)
            return true
        }
        var stats = TunnelStats()
        if holding {
            stats.cantConnect = true
        } else if let direct = direct {
            stats.relay = direct.name
            stats.packetsUp = direct.packetsUp
            stats.packetsDown = direct.packetsDown
            let fresh = direct.tunnel.lastHandshake.map { Date().timeIntervalSince($0) < 200 } == true
            stats.homeNetwork = fresh ? "connected" : "connecting…"
            if let id = profileOptions.directVPN { stats.vpns = [id: stats.homeNetwork ?? ""] }
        } else {
            return false
        }
        stats.memoryMB = TunnelEventLog.footprintMB()
        stats.memoryPeakMB = memoryPeak
        stats.events = events.recent()
        completionHandler?(try? JSONEncoder().encode(stats))
        return true
    }
}
