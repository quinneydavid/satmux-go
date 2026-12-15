import Foundation
import NetworkExtension
import SatmuxProtocol

/// The VPNs on this device (WireGuard, AmneziaWG) and those the user's servers run.
extension TunnelController {
    // MARK: Migration

    /// Home Network and Stealth Mode of earlier versions become a VPN named Home: its config moves to a
    /// keychain item of its own, the old settings are removed. Runs once, after loading.
    func migrateIfNeeded() async {
        guard let proto = providerProtocol, var cfg = proto.providerConfiguration, cfg[StoredProfile.keyVPNs] == nil else { return }
        let result = StoredProfile.migration(cfg)
        var refs: [String: Data] = [:]
        if let vpn = result.vpn, let text = StoredProfile.vpnConfig(vpn.id, from: proto),
           let ref = try? StoredProfile.saveSecret(Data(text.utf8), account: StoredProfile.vpnAccount(vpn.id)) {
            refs[vpn.id] = ref
        }
        if result.vpn != nil, refs.isEmpty { return }   // the keychain refused: try again next time
        let migrated = result.vpn.map { [$0] } ?? []
        StoredProfile.store(migrated, into: &cfg)
        cfg[StoredProfile.keyVPNRefs] = refs
        cfg[StoredProfile.keyExit] = result.exit.rawValue
        for key in [StoredProfile.legacyHomeOnly, StoredProfile.legacyHomeNetwork, StoredProfile.legacyAmneziaOnly,
                    StoredProfile.legacyAmneziaRef, StoredProfile.legacyAmneziaServer] + StoredProfile.legacyRegionKeys {
            cfg.removeValue(forKey: key)
        }
        proto.providerConfiguration = cfg
        manager?.protocolConfiguration = proto
        do {
            try await manager?.saveToPreferences()
            try await manager?.loadFromPreferences()
            StoredProfile.deleteSecret(account: StoredProfile.legacyAmneziaAccount)
            vpns = migrated
            options.exit = result.exit
        } catch {
            message = "Couldn’t update settings. \(error.localizedDescription)"
        }
    }

    // MARK: VPNs on this device

    func vpn(_ id: String) -> VPNProfile? { vpns.first { $0.id == id } }

    /// Adds a VPN from its config; the config (private key inside) goes to the keychain.
    func addVPN(_ new: VPNProfile, config: String) {
        guard profile != nil else {
            message = "Add a Satmux link first."
            return
        }
        guard !VPNNaming.isTaken(new.name, among: vpnNamesTaken()) else {
            message = "Name already used."
            return
        }
        var added = new
        if added.on, let conflict = VPNRouter.conflict(turningOn: added, among: vpns) {
            message = conflict.message
            added.on = false
        }
        do {
            let ref = try StoredProfile.saveSecret(Data(config.utf8), account: StoredProfile.vpnAccount(added.id))
            vpns.append(added)
            let list = vpns
            saveConfiguration { cfg, _ in
                StoredProfile.store(list, into: &cfg)
                var refs = cfg[StoredProfile.keyVPNRefs] as? [String: Data] ?? [:]
                refs[added.id] = ref
                cfg[StoredProfile.keyVPNRefs] = refs
            }
        } catch {
            message = "Couldn’t add VPN. \(error.localizedDescription)"
        }
    }

    /// Saves an edited VPN (name, Reaches, DNS, On).
    func updateVPN(_ edited: VPNProfile) {
        guard let index = vpns.firstIndex(where: { $0.id == edited.id }), vpns[index] != edited else { return }
        if edited.name != vpns[index].name, VPNNaming.isTaken(edited.name, among: vpnNamesTaken(excluding: edited.id)) {
            message = "Name already used."
            return
        }
        var others = vpns
        others.remove(at: index)
        if edited.on, let conflict = VPNRouter.conflict(turningOn: edited, among: others) {
            message = conflict.message
            return
        }
        vpns[index] = edited
        let list = vpns
        saveConfiguration { cfg, _ in StoredProfile.store(list, into: &cfg) }
    }

    func setVPN(_ id: String, on: Bool) {
        guard var edited = vpn(id) else { return }
        edited.on = on
        updateVPN(edited)
    }

    func deleteVPN(_ id: String) {
        vpns.removeAll { $0.id == id }
        StoredProfile.deleteSecret(account: StoredProfile.vpnAccount(id))
        var opts = options
        if opts.exit == .vpn(id) { opts.exit = .automatic }
        if opts.directVPN == id { opts.directVPN = nil }
        options = opts
        let list = vpns
        saveConfiguration { cfg, proto in
            StoredProfile.store(list, into: &cfg)
            var refs = cfg[StoredProfile.keyVPNRefs] as? [String: Data] ?? [:]
            refs.removeValue(forKey: id)
            cfg[StoredProfile.keyVPNRefs] = refs
            StoredProfile.store(opts, into: &cfg)
            proto.excludeLocalNetworks = opts.allowLocalNetwork
        }
    }

    /// "Connected", "Connecting…", "Not Reachable" while it runs; otherwise "On" or "Off".
    func statusText(of vpn: VPNProfile) -> String {
        let on = vpn.on || options.exit == .vpn(vpn.id)
        guard on else { return "Off" }   // the last stats can still list it until the tunnel restarts
        if isConnected, let state = stats?.vpns?[vpn.id] {
            switch state {
            case "connected", "connected through satmux": return "Connected"
            case "not reachable": return "Not Reachable"
            default: return "Connecting…"
            }
        }
        return "On"
    }

    // MARK: Your VPNs on Home

    /// The VPNs that reach only some addresses, with their toggles.
    var yourVPNRows: [YourVPNRow] {
        let off = Set(UserDefaults.standard.stringArray(forKey: Self.relayVPNOffKey) ?? [])
        return YourVPNs.rows(vpns: vpns, relayVPNs: relayVPNs, exit: options.exit, connected: isConnected, relayVPNsOff: off,
                             deviceStates: stats?.vpns ?? [:], serverStates: relayVPNStates, serverSupport: relayVPNSupport)
    }

    /// The same as the On switch in Settings; while disconnected it is kept for the next connect.
    func setYourVPN(_ row: YourVPNRow, on: Bool) {
        switch row.kind {
        case .device(let id): setVPN(id, on: on)
        case .server(let key):
            guard let vpn = relayVPNs.first(where: { $0.key == key }) else { return }
            setRelayVPN(vpn, on: on)
        }
    }

    // MARK: Names

    /// The exits' names: Automatic, Home, the regions, the user's servers.
    var exitNames: [String] {
        var names = ["Automatic", "Home"]
        names += RegionNames.cities.values
        names += regions?.catalog.map(\.city) ?? []
        names += regions?.regions.map(\.city) ?? []
        names += satmuxExits.map(\.title)
        names += profile?.servers.map(\.label) ?? []
        return names
    }

    /// Names a VPN may not take: the exits' and the other VPNs'.
    func vpnNamesTaken(excluding id: String? = nil) -> [String] {
        let others: [String] = vpns.filter { $0.id != id }.map(\.name)
        return exitNames + others + relayVPNs.map(\.label)
    }

    /// Once, after loading: a VPN named like an exit or an earlier VPN becomes "<name> VPN".
    func renameClashingVPNs() {
        guard let renamed = VPNNaming.renamingClashes(vpns, exitNames: exitNames + relayVPNs.map(\.label)) else { return }
        vpns = renamed
        saveConfiguration(restart: false) { cfg, _ in StoredProfile.store(renamed, into: &cfg) }
    }

    // MARK: VPNs the user's servers run

    var relayVPNs: [RelayVPN] { profile?.relayVPNs ?? [] }

    static let relayVPNOffKey = "satmux.relayvpn.off"

    func relayVPNIsOn(_ vpn: RelayVPN) -> Bool {
        !(UserDefaults.standard.stringArray(forKey: Self.relayVPNOffKey) ?? []).contains(vpn.key)
    }

    func setRelayVPN(_ vpn: RelayVPN, on: Bool) {
        var off = Set(UserDefaults.standard.stringArray(forKey: Self.relayVPNOffKey) ?? [])
        if on { off.remove(vpn.key) } else { off.insert(vpn.key) }
        UserDefaults.standard.set(Array(off).sorted(), forKey: Self.relayVPNOffKey)
        objectWillChange.send()
        Task { await sendRelayVPNSelection() }
    }

    /// The label of the server that runs a VPN ("Home" for the home relay).
    func serverLabel(_ host: String) -> String {
        if host.lowercased() == profile?.host.lowercased() { return "Home" }
        return profile?.servers.first { $0.name.lowercased() == host.lowercased() }?.label ?? host
    }

    // MARK: Can't Connect

    /// Use <VPN>: that VPN alone carries everything until the network changes.
    func useVPNAlone(_ id: String) {
        cantConnect = false
        cantConnectRetry = Date()
        Task {
            UserDefaults.standard.set(await currentNetworkID(), forKey: Self.directNetworkKey)
            var opts = options
            opts.directVPN = id
            setOptions(opts)
        }
    }

    /// Try Again: the tunnel probes every relay again now.
    func tryAgain() {
        cantConnect = false
        cantConnectRetry = Date()
        try? connectionSession?.sendProviderMessage(Data("retry".utf8)) { _ in }
    }

    /// Use Without Satmux: off until the network changes (Connect On Demand skips this network).
    func useWithoutSatmux() {
        cantConnect = false
        Task {
            let network = await currentNetworkID()
            UserDefaults.standard.set(network, forKey: Self.bypassNetworkKey)
            manager?.connection.stopVPNTunnel()
            await applyOnDemand()
        }
    }

    static let directNetworkKey = "satmux.direct.network"
    static let bypassNetworkKey = "satmux.bypass.network"

    /// The Wi-Fi network's name, or "cellular" / "wired" when not on Wi-Fi.
    func currentNetworkID() async -> String {
        if let name = await currentWiFiName() { return "wifi:" + name }
        #if os(iOS)
        return "cellular"
        #else
        return "wired"
        #endif
    }

    /// After a network change, Use <VPN> and Use Without Satmux end.
    func checkNetworkChanged() async {
        let defaults = UserDefaults.standard
        let direct = defaults.string(forKey: Self.directNetworkKey)
        let bypass = defaults.string(forKey: Self.bypassNetworkKey)
        guard direct != nil || bypass != nil else { return }
        let now = await currentNetworkID()
        if let direct = direct, direct != now {
            defaults.removeObject(forKey: Self.directNetworkKey)
            if options.directVPN != nil {
                var opts = options
                opts.directVPN = nil
                setOptions(opts)
            }
        }
        if let bypass = bypass, bypass != now {
            defaults.removeObject(forKey: Self.bypassNetworkKey)
            await applyOnDemand()
        }
    }
}
