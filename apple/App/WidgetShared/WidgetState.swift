import Foundation
import Security
#if os(iOS)
import WidgetKit
#endif

/// What the widgets and the Control Center control show. The tunnel writes it when it comes up or
/// moves, the app when it disconnects and as the round trip changes; the widget extension reads it.
/// Kept in the shared keychain group, which the app, the tunnel and the widgets all have. iPhone and
/// iPad only: on the Mac it is not stored.
struct WidgetState: Codable, Equatable {
    var connected: Bool
    /// "Home", or the region's city.
    var place: String
    var ms: Int?

    static let off = WidgetState(connected: false, place: "Home", ms: nil)

    static func load() -> WidgetState? {
        #if os(iOS)
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(WidgetState.self, from: data)
        #else
        return nil
        #endif
    }

    /// Stores it and has the system redraw the widgets, when it changed.
    func save() {
        #if os(iOS)
        guard self != Self.load(), let data = try? JSONEncoder().encode(self) else { return }
        let status = SecItemUpdate(Self.baseQuery as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = Self.baseQuery
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            SecItemAdd(add as CFDictionary, nil)
        }
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
        #endif
    }

    private static var baseQuery: [String: Any] {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: "satmux.widget", kSecAttrAccount as String: "state"]
        if let group = Bundle.main.object(forInfoDictionaryKey: "SatmuxKeychainGroup") as? String, !group.isEmpty {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
