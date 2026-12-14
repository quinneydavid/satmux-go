import Foundation

/// One relay of a profile: where it is and the certificate it must present.
public struct RelayEndpoint: Equatable, Codable {
    public var host: String
    public var port: UInt16
    public var pin: Data

    public init(host: String, port: UInt16, pin: Data) {
        self.host = host
        self.port = port
        self.pin = pin
    }
}

/// A relay connection profile:
/// `satmux://<psk hex>@<host>:<port>?pin=<cert sha256 hex>&name=<label>&proto=5`.
/// The same string the relay's `satmux.py keygen --host ...` prints; it can be a link or a QR code.
/// `proto=5` selects the v5 handshake (client speaks first); without it the client uses v4.
/// `relay=<host>:<port>~<pin>` (repeatable) adds relays; the client uses the one that answers fastest.
/// `kd=1`: the key is a device key and each relay's key is derived from it for that relay's name
/// (`Profile.relayKey`), so a relay holds nothing that works on any other relay.
/// `srv=<name>:<port>~<pin>~<label>` (repeatable): a server the user runs besides the home relay
/// (label percent-encoded). `vpn=<server>~<id>~<label>~<exit 0|1>~<cidrs>` (repeatable): a VPN that
/// one of the user's servers runs (see `RelayVPN`). Malformed `srv` and `vpn` values are skipped.
/// `plan=1`: the Satmux regions come with a plan (set only by a hosted service).
public struct Profile: Equatable, Codable {
    public var host: String
    public var port: UInt16
    public var psk: Data
    public var pin: Data
    public var name: String
    public var proto: UInt8 = 4
    /// More ports of the same relay, tried in turn when `port` does not connect (`alt=8444`).
    public var altPorts: [UInt16] = []
    /// More relays (the profile's own relay is `host`/`port`/`pin`).
    public var relays: [RelayEndpoint] = []
    /// `psk` is a device key: derive each relay's key for its name.
    public var keyDerivation = false
    /// Servers the user runs besides the home relay (`srv=`).
    public var servers: [OwnServer] = []
    /// VPNs the user's servers run (`vpn=`).
    public var relayVPNs: [RelayVPN] = []
    /// The Satmux regions come with a plan (`plan=1`).
    public var plan = false

    public enum ParseError: Error, Equatable {
        case notSatmuxURI
        case missingHost
        case badPSK
        case badPin
        case badProto
        case badPort
        case badRelay
    }

    public init(host: String, port: UInt16 = 8444, psk: Data, pin: Data, name: String = "", proto: UInt8 = 4,
                altPorts: [UInt16] = [], relays: [RelayEndpoint] = [], keyDerivation: Bool = false,
                servers: [OwnServer] = [], relayVPNs: [RelayVPN] = [], plan: Bool = false) {
        self.host = host
        self.port = port
        self.psk = psk
        self.pin = pin
        self.name = name
        self.proto = proto
        self.altPorts = altPorts.filter { $0 != port }
        self.relays = relays
        self.keyDerivation = keyDerivation
        self.servers = servers
        self.relayVPNs = relayVPNs
        self.plan = plan
    }

    public init(uri: String) throws {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed), comps.scheme == "satmux" else { throw ParseError.notSatmuxURI }
        guard var host = comps.host, !host.isEmpty else { throw ParseError.missingHost }
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard let psk = Data(hexString: comps.user ?? ""), psk.count >= 16 else { throw ParseError.badPSK }
        var query: [String: String] = [:]
        var relays: [RelayEndpoint] = []
        var servers: [OwnServer] = []
        var relayVPNs: [RelayVPN] = []
        for item in comps.percentEncodedQueryItems ?? [] {
            let raw = (item.value ?? "").replacingOccurrences(of: "+", with: " ")
            let value = raw.removingPercentEncoding ?? raw
            if item.name == "srv" {
                if let server = OwnServer(parameter: raw) { servers.append(server) }
            } else if item.name == "vpn" {
                if let vpn = RelayVPN(parameter: raw) { relayVPNs.append(vpn) }
            } else if item.name == "relay" {
                relays.append(try Profile.parseRelay(value))
            } else {
                query[item.name] = value
            }
        }
        guard let pin = Data(hexString: query["pin"] ?? ""), pin.count == 32 else { throw ParseError.badPin }
        guard let proto = UInt8(query["proto"] ?? "4"), proto == 4 || proto == 5 else { throw ParseError.badProto }
        var alt: [UInt16] = []
        for item in (query["alt"] ?? "").split(separator: ",") {
            guard let port = UInt16(item.trimmingCharacters(in: .whitespaces)), port > 0 else { throw ParseError.badPort }
            alt.append(port)
        }
        self.init(host: host, port: UInt16(comps.port ?? 8444), psk: psk, pin: pin, name: query["name"] ?? "", proto: proto,
                  altPorts: alt, relays: relays, keyDerivation: query["kd"] == "1", servers: servers, relayVPNs: relayVPNs,
                  plan: query["plan"] == "1")
    }

    /// The footer under the Satmux regions: only when they come with a plan.
    public var regionsFooter: String? { plan ? "Included with your plan." : nil }

    /// `host:port~pin`, with `[v6]:port~pin` for IPv6.
    static func parseRelay(_ value: String) throws -> RelayEndpoint {
        guard let tilde = value.lastIndex(of: "~"),
              let pin = Data(hexString: String(value[value.index(after: tilde)...])), pin.count == 32 else {
            throw ParseError.badRelay
        }
        let location = value[..<tilde]
        guard let colon = location.lastIndex(of: ":"), let port = UInt16(location[location.index(after: colon)...]), port > 0 else {
            throw ParseError.badRelay
        }
        var host = String(location[..<colon])
        if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard !host.isEmpty else { throw ParseError.badRelay }
        return RelayEndpoint(host: host, port: port, pin: pin)
    }

    /// The key a device uses with one relay: HMAC-SHA256(device key, "satmux/relay-key|" + name), the
    /// name lower-cased without a trailing dot. Same as satmux.py `relay_key`.
    public static func relayKey(deviceKey: Data, relayName: String) -> Data {
        var name = relayName.trimmingCharacters(in: .whitespaces).lowercased()
        while name.hasSuffix(".") { name.removeLast() }
        return SatmuxCrypto.hmacSHA256(key: deviceKey, message: Data("satmux/relay-key|".utf8) + Data(name.utf8))
    }

    /// Every relay, the profile's own first, then the Satmux regions, then the user's other servers.
    public var endpoints: [RelayEndpoint] {
        [RelayEndpoint(host: host, port: port, pin: pin)] + relays + servers.map(\.endpoint)
    }

    /// The home relay and the user's other servers (not Satmux regions), by host.
    public var ownHosts: Set<String> { Set([host.lowercased()] + servers.map { $0.name.lowercased() }) }

    /// The same profile with only one of its relays (nil when it has no relay with that host).
    public func only(_ relayHost: String) -> Profile? {
        guard let endpoint = endpoints.first(where: { $0.host.lowercased() == relayHost.lowercased() }) else { return nil }
        var single = self
        single.host = endpoint.host
        single.port = endpoint.port
        single.pin = endpoint.pin
        single.relays = []
        single.servers = []
        return single
    }

    /// A single-relay profile for one endpoint, with the key for that relay.
    public func forRelay(_ endpoint: RelayEndpoint) -> Profile {
        Profile(host: endpoint.host, port: endpoint.port,
                psk: keyDerivation ? Profile.relayKey(deviceKey: psk, relayName: endpoint.host) : psk,
                pin: endpoint.pin, name: name, proto: proto, altPorts: altPorts)
    }

    /// The profile port first, then the fallbacks.
    public var ports: [UInt16] { [port] + altPorts }

    enum CodingKeys: String, CodingKey { case host, port, psk, pin, name, proto, altPorts, relays, keyDerivation, servers, relayVPNs, plan }

    public init(from decoder: Decoder) throws {
        let kc = try decoder.container(keyedBy: CodingKeys.self)
        self.init(host: try kc.decode(String.self, forKey: .host), port: try kc.decode(UInt16.self, forKey: .port),
                  psk: try kc.decode(Data.self, forKey: .psk), pin: try kc.decode(Data.self, forKey: .pin),
                  name: try kc.decodeIfPresent(String.self, forKey: .name) ?? "",
                  proto: try kc.decodeIfPresent(UInt8.self, forKey: .proto) ?? 4,
                  altPorts: try kc.decodeIfPresent([UInt16].self, forKey: .altPorts) ?? [],
                  relays: try kc.decodeIfPresent([RelayEndpoint].self, forKey: .relays) ?? [],
                  keyDerivation: try kc.decodeIfPresent(Bool.self, forKey: .keyDerivation) ?? false,
                  servers: try kc.decodeIfPresent([OwnServer].self, forKey: .servers) ?? [],
                  relayVPNs: try kc.decodeIfPresent([RelayVPN].self, forKey: .relayVPNs) ?? [],
                  plan: try kc.decodeIfPresent(Bool.self, forKey: .plan) ?? false)
    }

    /// TLS ALPN the carrier offers: v5 looks like an ordinary HTTPS client.
    public var alpn: String { proto == 5 ? "http/1.1" : "satmux/4" }

    /// TLS server name to send: v5 sends the relay's host name like a browser (so a cabin proxy that
    /// routes by name forwards it); nothing for IP addresses or v4.
    public var serverName: String? {
        guard proto == 5, !host.contains(":"), !host.allSatisfy({ $0.isNumber || $0 == "." }) else { return nil }
        return host
    }

    public var displayName: String { name.isEmpty ? host : name }

    /// Short form of the pin for display, e.g. "ac05f493…aabf1581".
    public var pinSummary: String {
        let hex = pin.hexString
        return String(hex.prefix(8)) + "…" + String(hex.suffix(8))
    }
}

extension Data {
    public init?(hexString: String) {
        let chars = Array(hexString.utf8)
        guard chars.count % 2 == 0 else { return nil }
        var out = Data(capacity: chars.count / 2)
        var index = 0
        while index < chars.count {
            guard let high = Data.nibble(chars[index]), let low = Data.nibble(chars[index + 1]) else { return nil }
            out.append(high << 4 | low)
            index += 2
        }
        self = out
    }

    public var hexString: String { map { String(format: "%02x", $0) }.joined() }

    private static func nibble(_ char: UInt8) -> UInt8? {
        switch char {
        case 48...57: return char - 48
        case 97...102: return char - 87
        case 65...70: return char - 55
        default: return nil
        }
    }
}
