import Foundation
/// City names for region keys, until the server's list is known (also used by the tunnel and the widgets).
enum RegionNames {
    static let cities = ["nl": "Amsterdam", "de": "Frankfurt", "gb": "London", "fr": "Paris", "us": "New York",
                         "usw": "Los Angeles", "sg": "Singapore", "jp": "Tokyo", "au": "Sydney", "in": "Mumbai",
                         "dfw": "Dallas", "hnl": "Honolulu", "icn": "Seoul"]

    static func city(_ key: String) -> String { cities[key] ?? key.uppercased() }
}
