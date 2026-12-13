import Foundation
import NetworkExtension
import SatmuxProtocol
import Security

/// How a profile is kept: host, port, pin and name in the VPN configuration's providerConfiguration;
/// the PSK in the keychain (shared access group), referenced by the configuration's passwordReference.
enum StoredProfile {
    static let keyHost = "host"
    static let keyPort = "port"
    static let keyPin = "pin"
    static let keyName = "name"
    static let keyProto = "proto"
    static let keyAltPorts = "altPorts"
    static let keyRelays = "relays"
    static let keyDerivation = "kd"
    static let keyCarriers = "carriers"
    static let keyFastWeb = "fastWeb"
    static let keyHomeOnly = "homeOnly"
    static let keyHomeNetwork = "homeNetwork"
    static let keyAmneziaOnly = "amneziaOnly"
    static let keyRustCore = "rustCore"
    /// A chosen region: its key, and the relay to dial (from the home relay's signed region list).
    static let keyRegion = "region"
    static let keyRegionHost = "regionHost"
    static let keyRegionPort = "regionPort"
    static let keyRegionPin = "regionPin"
    static let keyRegionAddress = "regionAddress"
    /// When the app asked the server to start the chosen region (seconds since 1970): the tunnel then
    /// says so in a notification when it is ready, or when it did not start.
    static let keyRegionStart = "regionStart"
    /// The Amnezia profile (an AmneziaWG client .conf: private key inside) is a keychain item; the
    /// configuration keeps its persistent reference and, for display, the server it names.
    static let keyAmneziaRef = "amneziaRef"
    static let keyAmneziaServer = "amneziaServer"
    static let amneziaAccount = "amnezia"
    static let defaultCarriers = 6

    /// App settings kept next to the profile (they survive importing a new profile).
    struct Options: Equatable {
        /// Stream mode for apps that use the system proxy (local HTTPS proxy in the extension).
        var fastWeb = true
        /// Use only the home relay, never a cloud region: one exit IP, always home.
        var homeOnly = false
        /// The home network through AmneziaWG (needs an Amnezia profile).
        var homeNetwork = false
        /// Stealth: AmneziaWG only, no satmux connections at all (needs an Amnezia profile).
        var amneziaOnly = false
        /// Location set to one region: its key and relay (nil: Automatic or Home).
        var region: ChosenRegion?
        /// Set when the chosen region was off and the app just asked for it to start.
        var regionStart: Double?
        /// The tunnel on the Rust core instead of the Swift engine (only when the core is built in).
        var rustCore = false
    }

    struct ChosenRegion: Equatable {
        var key: String
        var host: String
        var port: UInt16
        var pin: Data
        /// The region relay's IP address, dialled instead of `host` (a freshly created DNS name may
        /// be cached as missing); the key is still derived for `host` and the pin still checked.
        var address: String?
    }

    static func options(from proto: NETunnelProviderProtocol?) -> Options {
        let cfg = proto?.providerConfiguration ?? [:]
        // Location is Automatic or Home: a region chosen in an older version counts as Automatic.
        return Options(fastWeb: cfg[keyFastWeb] as? Bool ?? true, homeOnly: cfg[keyHomeOnly] as? Bool ?? false,
                       homeNetwork: cfg[keyHomeNetwork] as? Bool ?? false, amneziaOnly: cfg[keyAmneziaOnly] as? Bool ?? false,
                       region: nil, regionStart: nil, rustCore: cfg[keyRustCore] as? Bool ?? false)
    }

    /// Writes the options into a provider configuration (the region keys are removed for none).
    static func store(_ options: Options, into cfg: inout [String: Any]) {
        cfg[keyFastWeb] = options.fastWeb
        cfg[keyHomeOnly] = options.homeOnly
        cfg[keyHomeNetwork] = options.homeNetwork
        cfg[keyAmneziaOnly] = options.amneziaOnly
        cfg[keyRustCore] = options.rustCore
        if let region = options.region {
            cfg[keyRegion] = region.key
            cfg[keyRegionHost] = region.host
            cfg[keyRegionPort] = Int(region.port)
            cfg[keyRegionPin] = region.pin.hexString
            cfg[keyRegionAddress] = region.address
            cfg[keyRegionStart] = options.regionStart
        } else {
            for key in [keyRegion, keyRegionHost, keyRegionPort, keyRegionPin, keyRegionAddress, keyRegionStart] {
                cfg.removeValue(forKey: key)
            }
        }
    }

    /// True when the text looks like an AmneziaWG/WireGuard client config.
    static func isAmneziaConfig(_ text: String) -> Bool {
        text.contains("[Interface]") && text.contains("[Peer]") && text.range(of: "PrivateKey", options: .caseInsensitive) != nil
    }

    /// The Endpoint host of an Amnezia config (shown in the app; not secret like the key).
    static func amneziaServer(in text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2, parts[0].lowercased() == "endpoint" { return parts[1] }
        }
        return nil
    }

    /// The Amnezia config text of a configuration (tunnel extension), or nil when there is none.
    static func amneziaConfig(from proto: NETunnelProviderProtocol?) -> String? {
        guard let ref = proto?.providerConfiguration?[keyAmneziaRef] as? Data,
              let data = try? readSecret(persistentRef: ref) else { return nil }
        return String(bytes: data, encoding: .utf8)
    }

    enum StoreError: LocalizedError {
        case keychain(OSStatus)
        case missingConfiguration
        case missingSecret

        var errorDescription: String? {
            switch self {
            case .keychain(let status): return "Keychain error \(status)"
            case .missingConfiguration: return "The VPN configuration has no satmux profile"
            case .missingSecret: return "The profile's key is missing from the keychain; import the profile again"
            }
        }
    }

    static var keychainGroup: String? {
        Bundle.main.object(forInfoDictionaryKey: "SatmuxKeychainGroup") as? String
    }

    static func providerConfiguration(for profile: Profile, carriers: Int = defaultCarriers,
                                      options: Options = Options()) -> [String: Any] {
        var cfg: [String: Any] = [
         keyHost: profile.host, keyPort: Int(profile.port), keyPin: profile.pin.hexString, keyName: profile.name,
         keyProto: Int(profile.proto), keyCarriers: carriers, keyAltPorts: profile.altPorts.map { Int($0) },
         keyRelays: profile.relays.map {
             ["host": $0.host, "port": Int($0.port), "pin": $0.pin.hexString] as [String: Any]
         },
         keyDerivation: profile.keyDerivation]
        store(options, into: &cfg)
        return cfg
    }

    /// Everything but the PSK, for display in the app.
    static func publicProfile(from proto: NETunnelProviderProtocol) -> Profile? {
        guard let cfg = proto.providerConfiguration,
              let host = cfg[keyHost] as? String,
              let port = cfg[keyPort] as? Int,
              let pin = Data(hexString: cfg[keyPin] as? String ?? "") else { return nil }
        let relays: [RelayEndpoint] = (cfg[keyRelays] as? [[String: Any]] ?? []).compactMap { item in
            guard let rHost = item["host"] as? String, let rPort = item["port"] as? Int,
                  let rPin = Data(hexString: item["pin"] as? String ?? ""), rPin.count == 32 else { return nil }
            return RelayEndpoint(host: rHost, port: UInt16(clamping: rPort), pin: rPin)
        }
        return Profile(host: host, port: UInt16(clamping: port), psk: Data(), pin: pin, name: cfg[keyName] as? String ?? "",
                       proto: UInt8(clamping: cfg[keyProto] as? Int ?? 4),
                       altPorts: (cfg[keyAltPorts] as? [Int] ?? []).map { UInt16(clamping: $0) },
                       relays: relays, keyDerivation: cfg[keyDerivation] as? Bool ?? false)
    }

    /// Full profile, PSK included (used by the tunnel extension).
    static func load(from proto: NETunnelProviderProtocol) throws -> (Profile, Int) {
        guard var profile = publicProfile(from: proto) else { throw StoreError.missingConfiguration }
        guard let ref = proto.passwordReference else { throw StoreError.missingSecret }
        profile.psk = try readSecret(persistentRef: ref)
        let carriers = proto.providerConfiguration?[keyCarriers] as? Int ?? defaultCarriers
        return (profile, max(1, min(carriers, 16)))
    }

    private static func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "satmux.psk",
            kSecAttrAccount as String: account
        ]
        if let group = keychainGroup { query[kSecAttrAccessGroup as String] = group }
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    /// Stores the PSK and returns a persistent reference for passwordReference.
    static func saveSecret(_ psk: Data, account: String) throws -> Data {
        let query = baseQuery(account: account)
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = psk
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        add[kSecReturnPersistentRef as String] = true
        var result: CFTypeRef?
        let status = SecItemAdd(add as CFDictionary, &result)
        guard status == errSecSuccess, let ref = result as? Data else { throw StoreError.keychain(status) }
        return ref
    }

    static func readSecret(persistentRef: Data) throws -> Data {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: persistentRef,
            kSecReturnData as String: true
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { throw StoreError.keychain(status) }
        return data
    }

    static func deleteSecret(account: String) {
        SecItemDelete(baseQuery(account: account) as CFDictionary)
    }
}
