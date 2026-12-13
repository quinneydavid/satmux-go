import Foundation
import SatmuxProtocol

/// The home relay's region list for this device (`<stats_url>regions.json`, signed by satmuxctl and
/// handed out through the tunnel): this device's regions with their state and certificate pin, the
/// recommended ones, and every region it can choose from.
struct RegionsInfo: Decodable, Equatable {
    struct Region: Decodable, Equatable, Identifiable {
        var key: String
        var city: String
        var country: String?
        var continent: String?
        var loc: [Double]?
        var host: String
        var port: Int
        var pin: String
        var state: String   // "on", "starting", "off"
        var ip: String?
        var id: String { key }

        var isOn: Bool { state == "on" }
        var isStarting: Bool { state == "starting" }
        var countryName: String? { country.flatMap { Locale.current.localizedString(forRegionCode: $0) } }

        var chosen: StoredProfile.ChosenRegion? {
            guard let pinData = Data(hexString: pin), pinData.count == 32 else { return nil }
            return StoredProfile.ChosenRegion(key: key, host: host, port: UInt16(clamping: port), pin: pinData, address: ip)
        }
    }

    struct Place: Decodable, Equatable, Identifiable {
        var key: String
        var city: String
        var country: String?
        var continent: String?
        var id: String { key }
    }

    var regions: [Region]
    var catalog: [Place]
    var recommended: [String]
    var max: Int
    var `default`: String
    var canStart: Bool
    var available: Bool
    var idleMinutes: Int

    enum CodingKeys: String, CodingKey {
        case regions, catalog, recommended, max, `default`, available
        case canStart = "can_start", idleMinutes = "idle_minutes"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        regions = (try? c.decode([Region].self, forKey: .regions)) ?? []
        catalog = (try? c.decode([Place].self, forKey: .catalog)) ?? []
        recommended = (try? c.decode([String].self, forKey: .recommended)) ?? []
        max = (try? c.decode(Int.self, forKey: .max)) ?? 10
        `default` = (try? c.decode(String.self, forKey: .default)) ?? "auto"
        canStart = (try? c.decode(Bool.self, forKey: .canStart)) ?? false
        available = (try? c.decode(Bool.self, forKey: .available)) ?? false
        idleMinutes = (try? c.decode(Int.self, forKey: .idleMinutes)) ?? 15
    }

    func region(_ key: String) -> Region? { regions.first { $0.key == key } }

    /// The server's default Location, as "auto" or "home" (an older server may still name a region).
    var locationDefault: String { `default` == "home" ? "home" : "auto" }

    static func endpoint(statsURL: String, path: String) -> URL? {
        guard var components = URLComponents(string: statsURL) else { return nil }
        var base = components.path
        if !base.hasSuffix("/") { base += "/" }
        components.path = base + path
        components.query = nil
        return components.url
    }
}
