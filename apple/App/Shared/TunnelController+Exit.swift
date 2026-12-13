import Foundation
import Network
import NetworkExtension
import SatmuxProtocol
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// One row of the Exit screen.
struct ExitOption: Identifiable, Equatable {
    enum Kind: Equatable { case satmux, server, vpn }

    let choice: ExitChoice
    let kind: Kind
    /// "Singapore", "Parents’ House", "Home VPN".
    let title: String
    /// Own servers: the server's name; VPNs: "WireGuard", "WireGuard · via Home".
    let subtitle: String?
    /// "Satmux", or the server's label.
    let kindLabel: String
    let city: String?
    let ms: Double?
    /// A Satmux region that is off and would be started first.
    let stopped: Bool
    let enabled: Bool
    var id: String { choice.rawValue }

    /// "Singapore (Satmux)", "Singapore (Home)", "Parents’ House", "Home VPN".
    var place: String {
        switch kind {
        case .vpn: return title
        case .satmux, .server: return city.map { "\($0) (\(kindLabel))" } ?? kindLabel
        }
    }

    var candidate: ExitCandidate? {
        guard kind != .vpn, case .relay(let host) = choice else { return nil }
        return ExitCandidate(host: host, kind: kind == .satmux ? .satmux : .own, ms: ms, stopped: stopped)
    }
}

/// The Exit setting: Automatic, a Satmux region, one of the user's servers, or a VPN that carries
/// everything. The device's default comes from its control page until the user picks one here.
extension TunnelController {
    private static let overrideKey = "satmux.location.overridden"
    private static let regionsCacheKey = "satmux.regions.cache"

    /// The last region list, so the relay in use has a city name while the list is fetched.
    func loadCachedRegions() {
        guard regions == nil, let data = UserDefaults.standard.data(forKey: Self.regionsCacheKey),
              let info = try? JSONDecoder().decode(RegionsInfo.self, from: data) else { return }
        regions = info
    }

    /// True once the user picked an exit on this device; then the control page's default is not applied.
    var exitOverridden: Bool {
        get { UserDefaults.standard.bool(forKey: Self.overrideKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.overrideKey) }
    }

    func fetchRegions(statsURL: String? = nil) async {
        guard let base = statsURL ?? stats?.statsURL,
              let url = RegionsInfo.endpoint(statsURL: base, path: "regions.json") else { return }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let info = try? JSONDecoder().decode(RegionsInfo.self, from: data), info.available else { return }
        regions = info
        UserDefaults.standard.set(data, forKey: Self.regionsCacheKey)
        if !exitOverridden, let home = profile?.host {
            let wanted: ExitChoice = info.locationDefault == "home" ? .relay(home) : .automatic
            if wanted != options.exit { set(exit: wanted) }
        }
    }

    /// Picked on the Exit screen, the menu bar or a shortcut.
    func choose(exit: ExitChoice) {
        exitOverridden = true
        set(exit: exit)
    }

    private func set(exit: ExitChoice) {
        var opts = options
        opts.exit = exit
        setOptions(opts)
    }

    func setAllowLocalNetwork(_ on: Bool) {
        var opts = options
        opts.allowLocalNetwork = on
        setOptions(opts)
    }

    // MARK: Rows

    /// The Satmux regions (`relay=`), fastest first.
    var satmuxExits: [ExitOption] {
        let rows = (profile?.relays ?? []).map { relay -> ExitOption in
            let region = regions?.regions.first { $0.host.lowercased() == relay.host.lowercased() }
            let city = region?.city ?? RegionNames.cities[relay.host.split(separator: ".").first.map(String.init) ?? ""] ?? relay.host
            return ExitOption(choice: .relay(relay.host), kind: .satmux, title: city, subtitle: nil, kindLabel: "Satmux", city: city,
                              ms: latencies[relay.host.lowercased()], stopped: region.map { $0.state == "off" } ?? false, enabled: true)
        }
        return rows.enumerated().sorted { lhs, rhs in
            switch (lhs.element.ms, rhs.element.ms) {
            case let (left?, right?): return left == right ? lhs.offset < rhs.offset : left < right
            case (.some, nil): return true
            case (nil, .some): return false
            case (nil, nil): return lhs.offset < rhs.offset
            }
        }.map(\.element)
    }

    /// The home relay and the user's other servers (`srv=`).
    var serverExits: [ExitOption] {
        guard let profile = profile else { return [] }
        let home = ExitOption(choice: .relay(profile.host), kind: .server, title: "Home", subtitle: profile.host, kindLabel: "Home",
                              city: homePlace, ms: latencies[profile.host.lowercased()], stopped: false, enabled: true)
        return [home] + profile.servers.map { server in
            ExitOption(choice: .relay(server.name), kind: .server, title: server.label, subtitle: server.name, kindLabel: server.label,
                       city: nil, ms: latencies[server.name.lowercased()], stopped: false, enabled: true)
        }
    }

    /// VPNs that carry everything: on this device, and run by the user's servers.
    var vpnExits: [ExitOption] {
        let mine = vpns.filter(\.fullTunnel).map { vpn in
            ExitOption(choice: .vpn(vpn.id), kind: .vpn, title: vpn.name, subtitle: vpn.type, kindLabel: vpn.name, city: nil, ms: nil,
                       stopped: false, enabled: true)
        }
        let theirs = relayVPNs.filter(\.exit).map { vpn in
            ExitOption(choice: .relayVPN(vpn.key), kind: .vpn, title: vpn.label, subtitle: "WireGuard · via \(serverLabel(vpn.server))",
                       kindLabel: vpn.label, city: nil, ms: nil, stopped: false,
                       enabled: relayVPNSupport[vpn.server.lowercased()] != false)
        }
        return mine + theirs
    }

    /// What Automatic would pick now.
    var automaticPick: ExitOption? {
        let options = satmuxExits + serverExits
        guard let best = ExitChooser.best(options.compactMap(\.candidate)) else { return nil }
        return options.first { $0.candidate == best }
    }

    /// The relay the tunnel runs through now, as an Exit row.
    var currentExit: ExitOption? {
        guard isConnected, let relay = stats?.relay?.lowercased() else { return nil }
        return (satmuxExits + serverExits).first { option in
            if case .relay(let host) = option.choice { return host.lowercased() == relay }
            return false
        }
    }

    func option(for choice: ExitChoice) -> ExitOption? {
        (satmuxExits + serverExits + vpnExits).first { $0.choice == choice }
    }

    /// Under the status: "Automatic · Singapore (Satmux) · 35 ms".
    var exitLine: String {
        let shown: ExitOption?
        var parts: [String] = []
        if options.exit == .automatic {
            parts.append("Automatic")
            shown = currentExit ?? automaticPick
        } else {
            shown = option(for: options.exit)
        }
        if let shown = shown { parts.append(shown.place) }
        let ms = currentExit != nil && shown == currentExit ? stats?.rttMs : shown?.ms
        if let ms = ms, shown?.kind != .vpn { parts.append(StatsFormat.ms(ms)) }
        return parts.isEmpty ? "Automatic" : parts.joined(separator: " · ")
    }

    /// For the widgets and shortcuts: "Automatic", "Singapore", "Parents’ House".
    var exitName: String {
        options.exit == .automatic ? "Automatic" : option(for: options.exit)?.title ?? "Automatic"
    }

    /// "Singapore (Satmux) · 35 ms" under Automatic on the Exit screen.
    var automaticSubtitle: String? {
        guard let pick = currentExit.flatMap({ options.exit == .automatic ? $0 : nil }) ?? automaticPick else { return nil }
        let ms = pick == currentExit ? stats?.rttMs : pick.ms
        return ([pick.place] + [ms.map(StatsFormat.ms)].compactMap { $0 }).joined(separator: " · ")
    }

    // MARK: Latency

    /// Connect time to every relay: through the tunnel extension while connected (its connections
    /// bypass the tunnel), else directly. At most once a minute unless `force`.
    func measureLatencies(force: Bool = false) async {
        guard let profile = profile else { return }
        if !force, let last = latenciesMeasured, Date().timeIntervalSince(last) < 60 { return }
        latenciesMeasured = Date()
        let session = isConnected ? connectionSession : nil
        let targets = profile.endpoints.map { ($0.host, $0.port) }
        let results = await withTaskGroup(of: (String, Double?).self) { group -> [(String, Double?)] in
            for (host, port) in targets {
                group.addTask {
                    if let session = session { return (host, await Self.probe(host: host, port: port, through: session)) }
                    return (host, await Self.connectTime(host: host, port: port))
                }
            }
            var out: [(String, Double?)] = []
            for await result in group { out.append(result) }
            return out
        }
        for (host, ms) in results {
            latencies[host.lowercased()] = ms
        }
    }

    nonisolated private static func probe(host: String, port: UInt16, through session: NETunnelProviderSession) async -> Double? {
        await withCheckedContinuation { done in
            do {
                try session.sendProviderMessage(Data("probe \(host) \(port)".utf8)) { data in
                    done.resume(returning: data.flatMap { String(bytes: $0, encoding: .utf8) }.flatMap(Double.init))
                }
            } catch {
                done.resume(returning: nil)
            }
        }
    }

    /// Milliseconds to open a TCP connection (nil: no answer within 5 s).
    nonisolated private static func connectTime(host: String, port: UInt16) async -> Double? {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else { return nil }
        return await withCheckedContinuation { done in
            let connection = NWConnection(host: Network.NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let queue = DispatchQueue(label: "satmux.latency")
            let started = Date()
            var finished = false
            func finish(_ ms: Double?) {
                guard !finished else { return }
                finished = true
                connection.cancel()
                done.resume(returning: ms)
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
    }
}

extension TunnelController {
    var appIsActive: Bool {
        #if os(iOS)
        return UIApplication.shared.applicationState == .active
        #else
        return NSApp.isActive
        #endif
    }
}
