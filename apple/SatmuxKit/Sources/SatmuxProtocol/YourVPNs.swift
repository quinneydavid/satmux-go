import Foundation

/// VPN names: Add VPN's suggestion, and the rule that a VPN is never named like an exit (Automatic,
/// Home, a region, one of the user's servers) or another VPN.
public enum VPNNaming {
    public static let maxLength = 40

    /// The file's name without its extension, else the server's first label ("office.example.com" is
    /// Office), or its domain's when the first looks random ("k7xq2m9p4v.d.firewalla.example" is
    /// Firewalla). Never Home.
    public static func suggestedName(server: String?, fileName: String? = nil) -> String {
        var name = ""
        if let file = fileName {
            var stem = file.replacingOccurrences(of: "\\", with: "/").split(separator: "/").last.map(String.init) ?? ""
            if let dot = stem.lastIndex(of: "."), stem.distance(from: dot, to: stem.endIndex) <= 6, dot != stem.startIndex {
                stem = String(stem[..<dot])
            }
            name = words(stem).joined(separator: " ")
        }
        if name.isEmpty, let host = server?.trimmingCharacters(in: CharacterSet(charactersIn: ". ")), !host.isEmpty,
           IPv4Header.parse(host) == nil, !host.contains(":") {
            let labels = host.split(separator: ".").map(String.init)
            var first = labels.first ?? ""
            let hasDigit = first.contains(where: \.isNumber), hasLetter = first.contains(where: \.isLetter)
            if (first.count > 8 || (hasDigit && hasLetter)) && labels.count >= 3 { first = labels[labels.count - 2] }
            name = words(first).map { $0.lowercased() == "vpn" ? "VPN" : $0.prefix(1).uppercased() + $0.dropFirst() }
                .joined(separator: " ")
        }
        name = String(name.prefix(maxLength))
        if name.isEmpty { name = "VPN" }
        return name.lowercased() == "home" ? "Home VPN" : name
    }

    /// True when `name` equals one of `taken`, in any case.
    public static func isTaken(_ name: String, among taken: [String]) -> Bool {
        let wanted = name.trimmingCharacters(in: .whitespaces).lowercased()
        return taken.contains { $0.trimmingCharacters(in: .whitespaces).lowercased() == wanted }
    }

    /// `name`, or "<name> VPN", "<name> VPN 2"... when it is taken.
    public static func free(_ name: String, among taken: [String]) -> String {
        guard isTaken(name, among: taken) else { return name }
        let base = name.lowercased().hasSuffix(" vpn") ? name : String(name.prefix(maxLength - 4)) + " VPN"
        var out = base, number = 2
        while isTaken(out, among: taken) {
            out = String(base.prefix(maxLength - 1 - String(number).count)) + " \(number)"
            number += 1
        }
        return out
    }

    /// Once, on load: a VPN named like an exit or an earlier VPN becomes "<name> VPN". Nil when no
    /// name changes.
    public static func renamingClashes(_ vpns: [VPNProfile], exitNames: [String]) -> [VPNProfile]? {
        var taken = exitNames
        var changed = false
        let out = vpns.map { vpn -> VPNProfile in
            var renamed = vpn
            renamed.name = free(vpn.name, among: taken)
            changed = changed || renamed.name != vpn.name
            taken.append(renamed.name)
            return renamed
        }
        return changed ? out : nil
    }

    private static func words(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "-" || $0 == "_" || $0 == " " }).map(String.init)
    }
}

/// One row of Your VPNs on Home: a VPN that reaches only some addresses, with its toggle.
public struct YourVPNRow: Equatable, Identifiable {
    public enum Kind: Equatable {
        /// A VPN on this device, by id.
        case device(String)
        /// A VPN one of the user's servers runs (`RelayVPN.key`).
        case server(String)
    }

    /// How the second line reads.
    public enum Tone: Equatable { case primary, secondary, alert }

    public var kind: Kind
    public var name: String
    /// "192.0.2.0/24", "Connecting…", "Not Reachable".
    public var detail: String
    public var tone: Tone
    public var on: Bool
    /// False when its server doesn't run VPNs.
    public var enabled: Bool

    public var id: String {
        switch kind {
        case .device(let id): return "vpn:" + id
        case .server(let key): return "rvpn:" + key
        }
    }
}

public enum YourVPNs {
    /// "192.0.2.0/24, 198.51.100.0/24".
    public static func addresses(_ cidrs: [String]) -> String { cidrs.joined(separator: ", ") }

    /// The rows, device VPNs first. Left out: VPNs that carry everything (they are exits), and the one
    /// chosen as the exit. `deviceStates`: the tunnel's state by VPN id ("connected", "not reachable"...);
    /// `serverStates`: the server's by key ("up", "connecting", "error").
    public static func rows(vpns: [VPNProfile], relayVPNs: [RelayVPN], exit: ExitChoice, connected: Bool,
                            relayVPNsOff: Set<String>, deviceStates: [String: String] = [:],
                            serverStates: [String: String] = [:], serverSupport: [String: Bool] = [:]) -> [YourVPNRow] {
        let mine = vpns.filter { !$0.reachesEverything && exit != .vpn($0.id) }.map { vpn -> YourVPNRow in
            let (detail, tone) = line(addresses(vpn.reaches), on: vpn.on, connected: connected,
                                      state: deviceStates[vpn.id].map(deviceState))
            return YourVPNRow(kind: .device(vpn.id), name: vpn.name, detail: detail, tone: tone, on: vpn.on, enabled: true)
        }
        let theirs = relayVPNs.filter { !$0.exit && !WireGuardConfig.coversEverything($0.cidrs) }.map { vpn -> YourVPNRow in
            let on = !relayVPNsOff.contains(vpn.key)
            let supported = serverSupport[vpn.server.lowercased()] != false
            let (detail, tone) = line(addresses(vpn.cidrs), on: on, connected: connected && supported,
                                      state: serverStates[vpn.key].map(serverState))
            return YourVPNRow(kind: .server(vpn.key), name: vpn.label, detail: detail, tone: tone, on: on, enabled: supported)
        }
        return mine + theirs
    }

    enum State { case up, connecting, failed }

    static func deviceState(_ raw: String) -> State {
        switch raw {
        case "connected", "connected through satmux": return .up
        case "not reachable": return .failed
        default: return .connecting
        }
    }

    static func serverState(_ raw: String) -> State {
        switch raw {
        case "up": return .up
        case "error": return .failed
        default: return .connecting
        }
    }

    /// On while Satmux is connected: its addresses once up, else Connecting… or Not Reachable.
    /// Otherwise its addresses, dimmed.
    static func line(_ addresses: String, on: Bool, connected: Bool, state: State?) -> (String, YourVPNRow.Tone) {
        guard on, connected else { return (addresses, .secondary) }
        switch state {
        case .up: return (addresses, .primary)
        case .failed: return ("Not Reachable", .alert)
        case .connecting, nil: return ("Connecting…", .secondary)
        }
    }
}
