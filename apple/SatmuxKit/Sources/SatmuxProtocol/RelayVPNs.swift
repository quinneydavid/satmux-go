import Foundation

/// `GET /vpn.json` (and the answer to `POST /vpn/select`) on the tunnel gateway: the VPNs this
/// device may use on the server it is connected through, their state, and its choice. A server
/// without VPNs answers 404 (older relays, the Rust relay). See docs/PROTOCOL.md 3.5.
public struct RelayVPNDocument: Decodable, Equatable {
    public struct VPN: Decodable, Equatable {
        public var id: String
        public var label: String
        public var exit: Bool
        public var cidrs: [String]
        public var dns: [String]
        public var domains: [String]
        /// "up", "connecting" or "error".
        public var state: String

        enum CodingKeys: String, CodingKey { case id, label, exit, cidrs, dns, domains, state }

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            id = try kc.decode(String.self, forKey: .id)
            label = try kc.decodeIfPresent(String.self, forKey: .label) ?? id
            exit = try kc.decodeIfPresent(Bool.self, forKey: .exit) ?? false
            cidrs = try kc.decodeIfPresent([String].self, forKey: .cidrs) ?? []
            dns = try kc.decodeIfPresent([String].self, forKey: .dns) ?? []
            domains = try kc.decodeIfPresent([String].self, forKey: .domains) ?? []
            state = try kc.decodeIfPresent(String.self, forKey: .state) ?? "connecting"
        }
    }

    /// Two chosen VPNs whose ranges overlap.
    public struct Overlap: Decodable, Equatable {
        public var first: String
        public var second: String
        public var cidr: String

        enum CodingKeys: String, CodingKey {
            case first = "a", second = "b", cidrA = "cidr_a", cidrB = "cidr_b"
        }

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            first = try kc.decode(String.self, forKey: .first)
            second = try kc.decode(String.self, forKey: .second)
            cidr = try kc.decodeIfPresent(String.self, forKey: .cidrB) ?? kc.decodeIfPresent(String.self, forKey: .cidrA) ?? ""
        }
    }

    public var vpns: [VPN]
    public var exit: String?
    public var on: [String]
    public var overlaps: [Overlap]

    enum CodingKeys: String, CodingKey { case vpns, exit, on, overlaps }

    public init(from decoder: Decoder) throws {
        let kc = try decoder.container(keyedBy: CodingKeys.self)
        vpns = try kc.decodeIfPresent([VPN].self, forKey: .vpns) ?? []
        exit = try kc.decodeIfPresent(String.self, forKey: .exit)
        on = try kc.decodeIfPresent([String].self, forKey: .on) ?? []
        overlaps = try kc.decodeIfPresent([Overlap].self, forKey: .overlaps) ?? []
    }

    /// `http://<gateway>/vpn.json`, from the tunnel's statistics address.
    public static func endpoint(statsURL: String) -> URL? {
        guard var components = URLComponents(string: statsURL), components.host != nil else { return nil }
        components.path = "/vpn.json"
        components.query = nil
        return components.url
    }

    /// What the device does with DNS for the chosen VPNs: names under a VPN's `domains` go to its
    /// `dns`; with an exit chosen, everything goes to the exit's `dns`.
    public var dnsRules: DNSRules {
        let exitServers = vpns.first { $0.id == exit && $0.exit }?.dns ?? []
        let rules = vpns.filter { on.contains($0.id) && !$0.exit && !$0.domains.isEmpty && !$0.dns.isEmpty }
            .map { DNSRules.Rule(domains: $0.domains, servers: $0.dns) }
        return DNSRules(exitServers: exitServers, rules: rules)
    }

    /// "Office and Lab both use 198.51.100.0/24.", by label.
    public var overlapMessage: String? {
        guard let overlap = overlaps.first else { return nil }
        let name = { (id: String) in vpns.first { $0.id == id }?.label ?? id }
        return VPNConflict(first: name(overlap.first), second: name(overlap.second), prefix: overlap.cidr).message
    }
}

/// Where the device sends DNS questions besides its usual resolver.
public struct DNSRules: Codable, Equatable {
    public struct Rule: Codable, Equatable {
        public var domains: [String]
        public var servers: [String]

        public init(domains: [String], servers: [String]) {
            self.domains = domains
            self.servers = servers
        }
    }

    /// With an exit VPN chosen: its resolvers, for every name.
    public var exitServers: [String]
    public var rules: [Rule]

    public init(exitServers: [String] = [], rules: [Rule] = []) {
        self.exitServers = exitServers
        self.rules = rules
    }

    public var isEmpty: Bool { exitServers.isEmpty && rules.isEmpty }

    /// The resolvers for a name under one of the rules' domains (the longest matching domain wins).
    public func servers(for name: String) -> [String]? {
        let query = Self.normalized(name)
        var best: (length: Int, servers: [String])?
        for rule in rules {
            for domain in rule.domains.map(Self.normalized) where !domain.isEmpty {
                guard query == domain || query.hasSuffix("." + domain), domain.count > (best?.length ?? -1) else { continue }
                best = (domain.count, rule.servers)
            }
        }
        return best?.servers
    }

    private static func normalized(_ name: String) -> String {
        var out = name.lowercased().trimmingCharacters(in: .whitespaces)
        while out.hasSuffix(".") { out.removeLast() }
        while out.hasPrefix(".") { out.removeFirst() }
        return out
    }
}

/// Just enough of a DNS message to route a question by name.
public enum DNSMessage {
    /// The first question's name ("www.corp.example.com"); nil when the payload is not a query.
    public static func queryName(_ payload: Data) -> String? {
        let bytes = [UInt8](payload)
        guard bytes.count > 12, bytes[2] & 0x80 == 0, (UInt16(bytes[4]) << 8 | UInt16(bytes[5])) >= 1 else { return nil }
        var labels: [String] = []
        var index = 12
        while index < bytes.count {
            let length = Int(bytes[index])
            if length == 0 { return labels.isEmpty ? nil : labels.joined(separator: ".") }
            guard length < 64, index + 1 + length <= bytes.count else { return nil }   // no compression in a question
            guard let label = String(bytes: bytes[(index + 1)...(index + length)], encoding: .utf8) else { return nil }
            labels.append(label)
            index += 1 + length
        }
        return nil
    }

    /// The message id (to match an answer to its question).
    public static func id(_ payload: Data) -> UInt16? {
        let bytes = [UInt8](payload.prefix(2))
        return bytes.count == 2 ? UInt16(bytes[0]) << 8 | UInt16(bytes[1]) : nil
    }
}
