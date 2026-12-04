import Foundation

/// The relay's `/stats.json` (docs/PROTOCOL.md 4.4), as the apps show it. VPN clients reach it at the
/// tunnel config's `stats_url`. Every field is optional on the wire so an older or newer relay still
/// decodes; counters default to 0.
public struct RelayStats: Decodable, Equatable {
    public var minutes: Int
    public var window: Window
    public var series: Series
    public var keys: [String: KeyUsage]
    public var server: String
    public var uptime: Int
    public var now: Date
    public var carriers: [CarrierInfo]
    public var sessions: Int
    public var tunSessions: Int
    public var places: Places

    public struct Window: Decodable, Equatable {
        public var wireUp = 0, wireDown = 0
        public var payloadUp = 0, payloadDown = 0
        public var dwireUp = 0, dwireDown = 0
        public var opens = 0, fetches = 0, rttSaved = 0
        public var tunBytesUp = 0, tunBytesDown = 0, tunPacketsUp = 0, tunPacketsDown = 0
        public var drops = 0, handshakes = 0, authFailures = 0
        public var rttP50: Double?, rttP90: Double?, connectP50: Double?, connectP90: Double?

        enum CodingKeys: String, CodingKey {
            case wireUp = "wire_up", wireDown = "wire_down", payloadUp = "payload_up", payloadDown = "payload_down"
            case dwireUp = "dwire_up", dwireDown = "dwire_down", opens, fetches, rttSaved = "rtt_saved"
            case tunBytesUp = "tun_bytes_up", tunBytesDown = "tun_bytes_down"
            case tunPacketsUp = "tun_packets_up", tunPacketsDown = "tun_packets_down"
            case drops, handshakes, authFailures = "auth_failures"
            case rttP50 = "rtt_p50", rttP90 = "rtt_p90", connectP50 = "connect_p50", connectP90 = "connect_p90"
        }

        public init() {}

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            wireUp = kc.int(.wireUp); wireDown = kc.int(.wireDown)
            payloadUp = kc.int(.payloadUp); payloadDown = kc.int(.payloadDown)
            dwireUp = kc.int(.dwireUp); dwireDown = kc.int(.dwireDown)
            opens = kc.int(.opens); fetches = kc.int(.fetches); rttSaved = kc.int(.rttSaved)
            tunBytesUp = kc.int(.tunBytesUp); tunBytesDown = kc.int(.tunBytesDown)
            tunPacketsUp = kc.int(.tunPacketsUp); tunPacketsDown = kc.int(.tunPacketsDown)
            drops = kc.int(.drops); handshakes = kc.int(.handshakes); authFailures = kc.int(.authFailures)
            rttP50 = kc.double(.rttP50); rttP90 = kc.double(.rttP90)
            connectP50 = kc.double(.connectP50); connectP90 = kc.double(.connectP90)
        }

        /// Bytes the apps moved through streams and fetches.
        public var payload: Int { payloadUp + payloadDown }
        /// Bytes those streams and fetches took over the link after compression.
        public var payloadOnWire: Int { dwireUp + dwireDown }
        /// Everything over the satellite link (frames, handshakes, packets).
        public var wire: Int { wireUp + wireDown }
        public var compressionSaved: Int { max(0, payload - payloadOnWire) }
        /// Share of app bytes compression removed, 0...1; nil without stream traffic.
        public var compressionSavedShare: Double? {
            payload > 0 ? Double(compressionSaved) / Double(payload) : nil
        }
        /// Estimated waiting saved by 0-RTT opens and ground fetches, in seconds.
        public var waitingSaved: TimeInterval? {
            guard rttSaved > 0, let rtt = rttP50 else { return nil }
            return Double(rttSaved) * rtt / 1000
        }
        /// Share of downloaded VPN packets dropped because the link was full, 0...1.
        public var dropShare: Double? {
            drops + tunPacketsDown > 0 ? Double(drops) / Double(drops + tunPacketsDown) : nil
        }
    }

    /// Per-minute values, oldest first; all arrays have the same length as `times` (`t` on the wire).
    public struct Series: Decodable, Equatable {
        public var times: [Date] = []
        public var payload: [Double] = [], wire: [Double] = [], tunBytes: [Double] = []
        public var rttP50: [Double?] = [], rttP90: [Double?] = []
        public var opens: [Double] = [], fetches: [Double] = []

        enum CodingKeys: String, CodingKey {
            case times = "t", payload, wire, tunBytes = "tun_bytes", rttP50 = "rtt_p50", rttP90 = "rtt_p90", opens, fetches
        }

        public init() {}

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            times = ((try? kc.decodeIfPresent([Double].self, forKey: .times)) ?? nil ?? []).map(Date.init(timeIntervalSince1970:))
            func values(_ key: CodingKeys) -> [Double] {
                let raw = ((try? kc.decodeIfPresent([Double?].self, forKey: key)) ?? nil) ?? []
                return raw.map { $0 ?? 0 }
            }
            func optionals(_ key: CodingKeys) -> [Double?] {
                ((try? kc.decodeIfPresent([Double?].self, forKey: key)) ?? nil) ?? []
            }
            payload = values(.payload); wire = values(.wire); tunBytes = values(.tunBytes)
            opens = values(.opens); fetches = values(.fetches)
            rttP50 = optionals(.rttP50); rttP90 = optionals(.rttP90)
        }
    }

    public struct KeyUsage: Decodable, Equatable {
        public var wire = 0, tunBytes = 0, payload = 0
        public var lastSeen: Date?

        enum CodingKeys: String, CodingKey {
            case wireUp = "wire_up", wireDown = "wire_down", tunBytesUp = "tun_bytes_up", tunBytesDown = "tun_bytes_down"
            case payloadUp = "payload_up", payloadDown = "payload_down", lastSeen = "last_seen"
        }

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            wire = kc.int(.wireUp) + kc.int(.wireDown)
            tunBytes = kc.int(.tunBytesUp) + kc.int(.tunBytesDown)
            payload = kc.int(.payloadUp) + kc.int(.payloadDown)
            lastSeen = kc.double(.lastSeen).map(Date.init(timeIntervalSince1970:))
        }
    }

    public struct CarrierInfo: Decodable, Equatable {
        public var key: String?
        public var age: Int
        public var rttMs: Double?
        public var packet: Bool

        enum CodingKeys: String, CodingKey { case key, age, rttMs = "rtt_ms", packet }

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            key = try? kc.decodeIfPresent(String.self, forKey: .key)
            age = kc.int(.age)
            rttMs = kc.double(.rttMs)
            packet = ((try? kc.decodeIfPresent(Bool.self, forKey: .packet)) ?? nil) ?? false
        }
    }

    public struct Geo: Decodable, Equatable {
        public var city: String?
        public var region: String?
        public var country: String?
        public var org: String?
        /// [latitude, longitude] (city level), when known.
        public var loc: [Double]?

        /// "Singapore", "Frankfurt am Main, Germany"; nil when nothing is known.
        public func placeName(locale: Locale = .current) -> String? {
            let countryName = country.flatMap { locale.localizedString(forRegionCode: $0) } ?? country
            let parts = [city, countryName == city ? nil : countryName].compactMap { $0 }.filter { !$0.isEmpty }
            return parts.isEmpty ? nil : parts.joined(separator: ", ")
        }
    }

    public enum Verdict: String, Decodable, Equatable { case good, fair, far }

    /// Where a device's carriers reached the internet (e.g. the satellite operator's ground station).
    public struct Exit: Decodable, Equatable {
        public var carriers: Int
        public var lastSeen: Date?
        public var rttP50: Double?
        public var geo: Geo?
        public var groundMs: Double?
        public var estimated: Bool
        public var distanceKm: Int?
        public var verdict: Verdict?

        enum CodingKeys: String, CodingKey {
            case carriers, lastSeen = "last_seen", rttP50 = "rtt_p50", geo, groundMs = "ground_ms", method
            case distanceKm = "distance_km", verdict
        }

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            carriers = kc.int(.carriers)
            lastSeen = kc.double(.lastSeen).map(Date.init(timeIntervalSince1970:))
            rttP50 = kc.double(.rttP50)
            geo = try? kc.decodeIfPresent(Geo.self, forKey: .geo)
            groundMs = kc.double(.groundMs)
            estimated = ((try? kc.decodeIfPresent(String.self, forKey: .method)) ?? nil) == "distance estimate"
            distanceKm = kc.double(.distanceKm).map { Int($0.rounded()) }
            verdict = try? kc.decodeIfPresent(Verdict.self, forKey: .verdict)
        }

        /// Share of the device's round trip spent between this exit point and the relay, 0...1.
        public var groundShare: Double? {
            guard let ground = groundMs, let rtt = rttP50, rtt > 0 else { return nil }
            return min(1, ground / rtt)
        }
    }

    public struct Places: Decodable, Equatable {
        public var relay: Geo?
        public var exits: [Exit] = []
        public var lookups = false

        enum CodingKeys: String, CodingKey { case relay, exits, lookups }

        public init() {}

        public init(from decoder: Decoder) throws {
            let kc = try decoder.container(keyedBy: CodingKeys.self)
            relay = try? kc.decodeIfPresent(Geo.self, forKey: .relay)
            exits = ((try? kc.decodeIfPresent([Exit].self, forKey: .exits)) ?? nil) ?? []
            lookups = ((try? kc.decodeIfPresent(Bool.self, forKey: .lookups)) ?? nil) ?? false
        }
    }

    enum CodingKeys: String, CodingKey {
        case minutes, window, series, keys, server, uptime, now, carriers, sessions, tunSessions = "tun_sessions", places
    }

    public init(from decoder: Decoder) throws {
        let kc = try decoder.container(keyedBy: CodingKeys.self)
        minutes = kc.int(.minutes)
        window = ((try? kc.decodeIfPresent(Window.self, forKey: .window)) ?? nil) ?? Window()
        series = ((try? kc.decodeIfPresent(Series.self, forKey: .series)) ?? nil) ?? Series()
        keys = ((try? kc.decodeIfPresent([String: KeyUsage].self, forKey: .keys)) ?? nil) ?? [:]
        server = ((try? kc.decodeIfPresent(String.self, forKey: .server)) ?? nil) ?? "satmux"
        uptime = kc.int(.uptime)
        now = Date(timeIntervalSince1970: kc.double(.now) ?? Date().timeIntervalSince1970)
        carriers = ((try? kc.decodeIfPresent([CarrierInfo].self, forKey: .carriers)) ?? nil) ?? []
        sessions = kc.int(.sessions)
        tunSessions = kc.int(.tunSessions)
        places = ((try? kc.decodeIfPresent(Places.self, forKey: .places)) ?? nil) ?? Places()
    }

    public static func decode(_ data: Data) throws -> RelayStats {
        try JSONDecoder().decode(RelayStats.self, from: data)
    }

    /// `<stats_url>stats.json?minutes=N`; `statsURL` is the tunnel config's `stats_url`.
    public static func endpoint(statsURL: String, minutes: Int) -> URL? {
        guard var components = URLComponents(string: statsURL) else { return nil }
        var path = components.path
        if !path.hasSuffix("/") { path += "/" }
        components.path = path + "stats.json"
        components.queryItems = [URLQueryItem(name: "minutes", value: String(minutes))]
        return components.url
    }

    /// The most recent exit point (the one the current flight uses).
    public var currentExit: Exit? { places.exits.first }
}

extension KeyedDecodingContainer {
    /// Integer counters: missing, null or fractional values become 0 / rounded.
    func int(_ key: Key) -> Int {
        if let value = (try? decodeIfPresent(Int.self, forKey: key)) ?? nil { return value }
        if let value = (try? decodeIfPresent(Double.self, forKey: key)) ?? nil, value.isFinite { return Int(value.rounded()) }
        return 0
    }

    func double(_ key: Key) -> Double? {
        (try? decodeIfPresent(Double.self, forKey: key)) ?? nil
    }
}
