import Foundation

/// A server the user runs besides the home relay (`srv=<name>:<port>~<pin>~<label>`, the label
/// percent-encoded). Its key is derived for its name like a region's (`kd=1`).
public struct OwnServer: Codable, Equatable, Hashable {
    public var name: String
    public var port: UInt16
    public var pin: Data
    /// What people call it ("Parents’ House"); the name when the profile gives none.
    public var label: String

    public init(name: String, port: UInt16, pin: Data, label: String) {
        self.name = name
        self.port = port
        self.pin = pin
        self.label = label.isEmpty ? name : label
    }

    /// Parses the raw (still percent-encoded) parameter value; nil when it is malformed.
    public init?(parameter raw: String) {
        let parts = raw.split(separator: "~", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 2, let colon = parts[0].lastIndex(of: ":"),
              let port = UInt16(parts[0][parts[0].index(after: colon)...]), port > 0,
              let pin = Data(hexString: parts[1]), pin.count == 32 else { return nil }
        var name = String(parts[0][..<colon])
        if name.hasPrefix("[") && name.hasSuffix("]") { name = String(name.dropFirst().dropLast()) }
        guard !name.isEmpty else { return nil }
        let label = parts.count == 3 ? (parts[2].removingPercentEncoding ?? parts[2]) : ""
        self.init(name: name, port: port, pin: pin, label: label.trimmingCharacters(in: .whitespaces))
    }

    public var endpoint: RelayEndpoint { RelayEndpoint(host: name, port: port, pin: pin) }
}

/// A VPN that one of the user's servers runs (`vpn=<server>~<id>~<label>~<exit 0|1>~<cidrs>`, the
/// parts percent-encoded, the CIDRs comma-separated). It is turned on and chosen as the exit through
/// that server's tunnel gateway (`RelayVPNSelection`); the control page manages it.
public struct RelayVPN: Codable, Equatable, Hashable {
    /// The server (its name, as in `srv=` or the home relay's host) that runs it.
    public var server: String
    public var id: String
    public var label: String
    /// It carries everything: it can be the exit.
    public var exit: Bool
    public var cidrs: [String]

    public init(server: String, id: String, label: String, exit: Bool, cidrs: [String]) {
        self.server = server
        self.id = id
        self.label = label.isEmpty ? id : label
        self.exit = exit
        self.cidrs = cidrs
    }

    /// Parses the raw (still percent-encoded) parameter value; nil when it is malformed. A label may
    /// itself hold "~", so the server and id are read from the front, exit and CIDRs from the back.
    public init?(parameter raw: String) {
        let parts = raw.split(separator: "~", omittingEmptySubsequences: false).map { part -> String in
            String(part).removingPercentEncoding ?? String(part)
        }
        guard parts.count >= 5, !parts[0].isEmpty, !parts[1].isEmpty else { return nil }
        let exitFlag = parts[parts.count - 2]
        guard exitFlag == "0" || exitFlag == "1" else { return nil }
        let cidrs = parts[parts.count - 1].split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        self.init(server: parts[0], id: parts[1], label: parts[2..<(parts.count - 2)].joined(separator: "~"),
                  exit: exitFlag == "1" || cidrs.contains("0.0.0.0/0") || cidrs.contains("::/0"), cidrs: cidrs)
    }

    /// "rvpn:<server>~<id>", the key the app and the tunnel use for it.
    public var key: String { "\(server)~\(id)" }
}

/// What the tunnel's gateway is asked to do with the server's VPNs: `POST /vpn/select` with
/// `{"exit": "<id>" or null, "on": ["<id>", ...]}`. A server that does not answer 2xx (404 on servers
/// from before VPNs) does not run them yet.
public struct RelayVPNSelection: Codable, Equatable {
    public var exit: String?
    public var on: [String]

    public init(exit: String?, on: [String]) {
        self.exit = exit
        self.on = on
    }

    /// `http://<gateway>/vpn/select`, from the tunnel's statistics address.
    public static func endpoint(statsURL: String) -> URL? {
        guard var components = URLComponents(string: statsURL), components.host != nil else { return nil }
        components.path = "/vpn/select"
        components.query = nil
        return components.url
    }

    public var body: Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        // `exit` is written as null rather than left out, so the server turns the exit off.
        let on = (try? encoder.encode(on)).flatMap { String(bytes: $0, encoding: .utf8) } ?? "[]"
        let exitValue = exit.flatMap { try? encoder.encode($0) }.flatMap { String(bytes: $0, encoding: .utf8) } ?? "null"
        return Data("{\"exit\":\(exitValue),\"on\":\(on)}".utf8)
    }

    /// Whether the answer means the server runs VPNs: nil for an error worth retrying (5xx other
    /// than 501, no answer).
    public static func supported(statusCode: Int?) -> Bool? {
        guard let code = statusCode else { return nil }
        if (200..<300).contains(code) { return true }
        if [404, 405, 501].contains(code) { return false }
        return nil
    }
}

/// Where traffic leaves: chosen on the Exit screen.
public enum ExitChoice: Equatable, Hashable, Codable, RawRepresentable {
    /// The fastest relay (a Satmux region or one of the user's servers).
    case automatic
    /// One relay, by host: a Satmux region, the home relay or another of the user's servers.
    case relay(String)
    /// A VPN on this device that carries everything (by its id).
    case vpn(String)
    /// A VPN one of the user's servers runs (`RelayVPN.key`).
    case relayVPN(String)

    public init?(rawValue: String) {
        if rawValue == "auto" {
            self = .automatic
        } else if rawValue.hasPrefix("relay:"), rawValue.count > 6 {
            self = .relay(String(rawValue.dropFirst(6)))
        } else if rawValue.hasPrefix("vpn:"), rawValue.count > 4 {
            self = .vpn(String(rawValue.dropFirst(4)))
        } else if rawValue.hasPrefix("rvpn:"), rawValue.count > 5 {
            self = .relayVPN(String(rawValue.dropFirst(5)))
        } else {
            return nil
        }
    }

    public var rawValue: String {
        switch self {
        case .automatic: return "auto"
        case .relay(let host): return "relay:\(host)"
        case .vpn(let id): return "vpn:\(id)"
        case .relayVPN(let key): return "rvpn:\(key)"
        }
    }
}

/// One relay the Automatic exit can pick.
public struct ExitCandidate: Equatable {
    public enum Kind: Equatable {
        case satmux
        /// The home relay or another server the user runs.
        case own
    }

    public var host: String
    public var kind: Kind
    /// Measured latency (connect or handshake time); nil when unknown or not answering.
    public var ms: Double?
    /// The relay is off and would be started first.
    public var stopped: Bool

    public init(host: String, kind: Kind, ms: Double?, stopped: Bool = false) {
        self.host = host
        self.kind = kind
        self.ms = ms
        self.stopped = stopped
    }

    /// What it costs to use: its latency, plus about a minute when it must be started.
    public var cost: Double? {
        guard let ms = ms else { return stopped ? ExitChooser.startCost : nil }
        return ms + (stopped ? ExitChooser.startCost : 0)
    }
}

/// The Automatic exit: the fastest relay overall, except that one of the user's own servers wins
/// when it is within `ownMargin` of the fastest Satmux region.
public enum ExitChooser {
    public static let ownMargin = 20.0
    /// A stopped relay takes about a minute to start.
    public static let startCost = 60_000.0

    /// Candidates best first; those with no known cost last, in their order.
    public static func rank(_ candidates: [ExitCandidate]) -> [ExitCandidate] {
        let known = candidates.enumerated().filter { $0.element.cost != nil }
            .sorted { lhs, rhs in
                let (left, right) = (lhs.element.cost ?? 0, rhs.element.cost ?? 0)
                return left == right ? lhs.offset < rhs.offset : left < right
            }
            .map(\.element)
        var ranked = known
        if let fastest = known.first, fastest.kind == .satmux,
           let own = known.first(where: { $0.kind == .own }),
           let ownCost = own.cost, let fastestCost = fastest.cost, ownCost - fastestCost <= ownMargin {
            ranked.removeAll { $0 == own }
            ranked.insert(own, at: 0)
        }
        return ranked + candidates.filter { $0.cost == nil }
    }

    public static func best(_ candidates: [ExitCandidate]) -> ExitCandidate? {
        rank(candidates).first { $0.cost != nil }
    }
}

/// The Quality tile: Good, Fair or Poor, from how many connections are up and how steady latency is.
public enum ConnectionQuality: String, Equatable {
    case good = "Good", fair = "Fair", poor = "Poor"

    public static func grade(ready: Int, wanted: Int, jitterMs: Double?) -> ConnectionQuality {
        guard ready > 0 else { return .poor }
        let jitter = jitterMs ?? 0
        if jitter > 120 || (wanted > 1 && ready * 2 < wanted) { return .poor }
        if jitter > 40 || ready < wanted { return .fair }
        return .good
    }
}

/// What a check of the network says when no relay answered.
public enum NetworkCheck: String, Equatable {
    /// The internet answers (captive.apple.com says Success).
    case online = "ok"
    /// A login page is in the way.
    case portal
    /// Nothing answers.
    case offline

    /// Satmux can't connect here: the internet works, no login page, and no relay answered on any
    /// of its ports (8444, 993, 443).
    public static func cantConnect(relayAnswered: Bool, check: NetworkCheck) -> Bool {
        !relayAnswered && check == .online
    }
}
