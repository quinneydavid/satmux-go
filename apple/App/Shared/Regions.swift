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

    static func endpoint(statsURL: String, path: String) -> URL? {
        guard var components = URLComponents(string: statsURL) else { return nil }
        var base = components.path
        if !base.hasSuffix("/") { base += "/" }
        components.path = base + path
        components.query = nil
        return components.url
    }
}

/// Latency estimates for regions that are off (nothing to measure): light in fibre covers about
/// 100 km per millisecond of round trip, and real routes are longer, so 0.014 ms per km.
enum LatencyEstimate {
    static let msPerKm = 0.014

    static func km(_ a: [Double], _ b: [Double]) -> Double {
        guard a.count == 2, b.count == 2 else { return 0 }
        let rad = Double.pi / 180
        let (la1, lo1, la2, lo2) = (a[0] * rad, a[1] * rad, b[0] * rad, b[1] * rad)
        let h = pow(sin((la2 - la1) / 2), 2) + cos(la1) * cos(la2) * pow(sin((lo2 - lo1) / 2), 2)
        return 2 * 6371 * asin(Swift.min(1, sqrt(h)))
    }

    /// Today's round trip to home, minus the part from where traffic enters the internet to home,
    /// plus the same for the region. `exit` is where traffic enters the internet (the satellite
    /// ground station on a flight; on the ground, about home).
    static func ms(homeRTT: Double, exit: [Double], home: [Double], region: [Double]) -> Double {
        Swift.max(5, homeRTT - km(exit, home) * msPerKm + km(exit, region) * msPerKm)
    }
}
