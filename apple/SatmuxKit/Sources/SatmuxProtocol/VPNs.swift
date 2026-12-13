import Foundation

/// What the app needs from a WireGuard or AmneziaWG client config (wg-quick format): its addresses,
/// DNS, the peer's endpoint and AllowedIPs. The private key stays in the text, which the app keeps in
/// the keychain; amneziawg-go runs both kinds.
public struct WireGuardConfig: Equatable {
    public var addresses: [String] = []
    public var dns: [String] = []
    public var allowedIPs: [String] = []
    public var endpoint: String?
    /// It sets AmneziaWG fields (Jc, S1, H1...).
    public var isAmnezia = false

    private static let amneziaKeys: Set<String> = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
                                                   "i1", "i2", "i3", "i4", "i5"]
    public static let privateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

    /// Nil when the text is not a client config (no private key, no peer with a public key).
    public init?(text: String) {
        var section = ""
        var hasKey = false, hasPeer = false
        for (key, value, inSection) in Self.entries(text) {
            section = inSection
            switch (section, key) {
            case ("interface", "privatekey"): hasKey = !value.isEmpty
            case ("interface", "address"): addresses += Self.list(value)
            case ("interface", "dns"): dns += Self.list(value)
            case ("interface", _) where Self.amneziaKeys.contains(key): isAmnezia = true
            case ("peer", "publickey"): hasPeer = hasPeer || !value.isEmpty
            case ("peer", "endpoint"): endpoint = endpoint ?? value
            case ("peer", "allowedips"): allowedIPs += Self.list(value)
            default: break
            }
        }
        guard hasKey, hasPeer else { return nil }
    }

    /// True when the text looks like a WireGuard/AmneziaWG client config.
    public static func looksLikeConfig(_ text: String) -> Bool {
        text.contains("[Interface]") && text.contains("[Peer]") && text.range(of: "PrivateKey", options: .caseInsensitive) != nil
    }

    public var typeName: String { isAmnezia ? "AmneziaWG" : "WireGuard" }

    /// The endpoint's host ("vpn.example.com", "203.0.113.4").
    public var server: String? {
        guard let endpoint = endpoint, !endpoint.isEmpty else { return nil }
        if endpoint.hasPrefix("["), let close = endpoint.firstIndex(of: "]") {
            return String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
        }
        guard let colon = endpoint.lastIndex(of: ":") else { return endpoint }
        return String(endpoint[..<colon])
    }

    /// The IPv4 AllowedIPs (IPv6 is not routed to other tunnels).
    public var ipv4AllowedIPs: [String] { allowedIPs.filter { IPv4Prefix($0) != nil } }

    /// AllowedIPs carry all IPv4 traffic (0.0.0.0/0, or its two halves).
    public var carriesEverything: Bool { Self.coversEverything(allowedIPs) }

    public static func coversEverything(_ cidrs: [String]) -> Bool {
        let prefixes = cidrs.compactMap(IPv4Prefix.init)
        if prefixes.contains(where: \.isDefault) { return true }
        let halves = Set(prefixes.filter { $0.length == 1 }.map(\.network))
        return halves.count == 2
    }

    /// For a full-tunnel config used only for its network: the /24 of each IPv4 address and of each
    /// IPv4 DNS server, in that order, without repeats.
    public var suggestedReaches: [String] {
        var out: [String] = []
        for text in addresses + dns {
            let host = text.split(separator: "/").first.map(String.init) ?? text
            guard let bytes = IPv4Header.parse(host), let prefix = IPv4Prefix("\(IPv4Header.format(bytes))/24") else { continue }
            let value = prefix.description
            if !out.contains(value) { out.append(value) }
        }
        return out
    }

    /// The config with each peer's AllowedIPs and the interface's DNS replaced (nil leaves one as it
    /// is; an empty DNS list removes the line).
    public static func rewriting(_ text: String, allowedIPs: [String]?, dns: [String]?) -> String {
        var out: [String] = []
        var section = ""
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                section = trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "[] ")).lowercased()
                out.append(line)
                if section == "interface", let dns = dns, !dns.isEmpty { out.append("DNS = " + dns.joined(separator: ", ")) }
                if section == "peer", let allowed = allowedIPs { out.append("AllowedIPs = " + allowed.joined(separator: ", ")) }
                continue
            }
            let key = trimmed.split(separator: "=", maxSplits: 1).first?.trimmingCharacters(in: .whitespaces).lowercased() ?? ""
            if section == "interface" && key == "dns" && dns != nil { continue }
            if section == "peer" && key == "allowedips" && allowedIPs != nil { continue }
            out.append(line)
        }
        return out.joined(separator: "\n")
    }

    /// (key lower-cased, value, section lower-cased) for each `key = value` line, comments removed.
    private static func entries(_ text: String) -> [(String, String, String)] {
        var section = ""
        var out: [(String, String, String)] = []
        for raw in text.components(separatedBy: .newlines) {
            var line = raw
            if let comment = line.firstIndex(where: { $0 == "#" || $0 == ";" }) { line = String(line[..<comment]) }
            line = line.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                section = line.trimmingCharacters(in: CharacterSet(charactersIn: "[] ")).lowercased()
                continue
            }
            let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            out.append((parts[0].lowercased(), parts[1], section))
        }
        return out
    }

    private static func list(_ value: String) -> [String] {
        value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}

/// A VPN on this device (WireGuard or AmneziaWG), as the app and the tunnel keep it. Its config,
/// private key inside, is a keychain item of its own.
public struct VPNProfile: Codable, Equatable, Identifiable, Hashable {
    public var id: String
    public var name: String
    /// "WireGuard" or "AmneziaWG".
    public var type: String
    /// The endpoint's host.
    public var server: String
    /// What goes to it when it is not the exit (CIDRs).
    public var reaches: [String]
    public var dns: [String]
    public var on: Bool
    /// The profile's AllowedIPs carry everything: it is offered as an exit.
    public var fullTunnel: Bool

    public init(id: String, name: String, type: String, server: String, reaches: [String], dns: [String], on: Bool,
                fullTunnel: Bool) {
        self.id = id
        self.name = name
        self.type = type
        self.server = server
        self.reaches = reaches
        self.dns = dns
        self.on = on
        self.fullTunnel = fullTunnel
    }

    /// A new VPN from a config: Reaches and DNS filled in from AllowedIPs and DNS.
    public init(id: String, name: String, config: WireGuardConfig) {
        let reaches = config.ipv4AllowedIPs
        self.init(id: id, name: name, type: config.typeName, server: config.server ?? "", reaches: reaches,
                  dns: config.dns, on: true, fullTunnel: config.carriesEverything)
    }

    public var reachesEverything: Bool { WireGuardConfig.coversEverything(reaches) }

    /// "Reaches everything", "Reaches 198.51.100.0/24", "Reaches 198.51.100.0/24 and 1 more".
    public var reachSummary: String {
        if reachesEverything { return "Reaches everything" }
        guard let first = reaches.first else { return "Reaches nothing" }
        return reaches.count == 1 ? "Reaches \(first)" : "Reaches \(first) and \(reaches.count - 1) more"
    }

    /// The IPv4 prefixes it carries when it is on and not the exit (none when it reaches everything:
    /// such a VPN carries traffic only as the exit).
    public var routedPrefixes: [IPv4Prefix] {
        reachesEverything ? [] : reaches.compactMap(IPv4Prefix.init)
    }
}

/// Two VPNs that would carry the same addresses.
public struct VPNConflict: Equatable {
    public var first: String
    public var second: String
    public var prefix: String

    /// "Home and Work both use 198.51.100.0/24."
    public var message: String { "\(first) and \(second) both use \(prefix)." }
}

/// Which VPN a destination goes to: longest-prefix match over the AllowedIPs (Reaches) of the VPNs
/// that are on, with the exit VPN (if any) as the default route.
public struct VPNRouter: Equatable {
    public struct Route: Equatable {
        public var prefix: IPv4Prefix
        public var vpn: String
    }

    /// Most specific first.
    public let routes: [Route]

    /// `vpns` in priority order: when two carry the same prefix, the first keeps it.
    public init(vpns: [VPNProfile], exit: String? = nil) {
        var routes: [Route] = []
        for vpn in vpns where vpn.on && vpn.id != exit {
            for prefix in vpn.routedPrefixes where !routes.contains(where: { $0.prefix == prefix }) {
                routes.append(Route(prefix: prefix, vpn: vpn.id))
            }
        }
        if let exit = exit, let all = IPv4Prefix("0.0.0.0/0") { routes.append(Route(prefix: all, vpn: exit)) }
        self.routes = routes.enumerated().sorted { lhs, rhs in
            lhs.element.prefix.length == rhs.element.prefix.length ? lhs.offset < rhs.offset
                : lhs.element.prefix.length > rhs.element.prefix.length
        }.map(\.element)
    }

    public var isEmpty: Bool { routes.isEmpty }

    /// The VPN for a destination, nil when it stays with Satmux.
    public func vpn(for address: [UInt8]) -> String? {
        routes.first { $0.prefix.contains(address) }?.vpn
    }

    /// The VPNs that carry anything.
    public var vpnIDs: [String] {
        var out: [String] = []
        for route in routes where !out.contains(route.vpn) { out.append(route.vpn) }
        return out
    }

    /// Turning `candidate` on would give an address range to two VPNs: the first such clash with a VPN
    /// that is on.
    public static func conflict(turningOn candidate: VPNProfile, among vpns: [VPNProfile]) -> VPNConflict? {
        for other in vpns where other.on && other.id != candidate.id {
            for prefix in candidate.routedPrefixes where other.routedPrefixes.contains(prefix) {
                return VPNConflict(first: other.name, second: candidate.name, prefix: prefix.description)
            }
        }
        return nil
    }
}

/// From the single home network profile of earlier versions (Home Network and Stealth Mode) to a VPN.
public enum VPNMigration {
    public struct Result: Equatable {
        public var vpn: VPNProfile?
        public var exit: ExitChoice
    }

    /// The settings of an earlier version.
    public struct Legacy: Equatable {
        /// The AmneziaWG profile's text.
        public var config: String?
        /// Home Network was on.
        public var homeNetwork: Bool
        /// Stealth Mode was on (everything through the VPN).
        public var stealth: Bool
        /// Location was Home (the home relay only).
        public var homeOnly: Bool
        public var homeHost: String

        public init(config: String?, homeNetwork: Bool = false, stealth: Bool = false, homeOnly: Bool = false, homeHost: String) {
            self.config = config
            self.homeNetwork = homeNetwork
            self.stealth = stealth
            self.homeOnly = homeOnly
            self.homeHost = homeHost
        }
    }

    public static func migrate(_ legacy: Legacy, id: String) -> Result {
        let (homeNetwork, stealth) = (legacy.homeNetwork, legacy.stealth)
        var exit: ExitChoice = legacy.homeOnly ? .relay(legacy.homeHost) : .automatic
        guard let text = legacy.config, let parsed = WireGuardConfig(text: text) else { return Result(vpn: nil, exit: exit) }
        var vpn = VPNProfile(id: id, name: "Home", config: parsed)
        vpn.on = homeNetwork || stealth
        if parsed.carriesEverything {
            // Home Network sent the private ranges to a full-tunnel profile: keep reaching home.
            let suggested = parsed.suggestedReaches
            vpn.reaches = suggested.isEmpty ? WireGuardConfig.privateRanges : suggested
            if stealth { exit = .vpn(id) }
        }
        return Result(vpn: vpn, exit: exit)
    }
}
