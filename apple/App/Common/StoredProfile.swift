import Foundation
import NetworkExtension
import SatmuxProtocol
import Security

/// How a profile is kept: host, port, pin and name in the VPN configuration's providerConfiguration;
/// the PSK in the keychain (shared access group), referenced by the configuration's passwordReference.
/// The VPNs on this device are listed in the providerConfiguration; each config is a keychain item.
enum StoredProfile {
    static let keyHost = "host"
    static let keyPort = "port"
    static let keyPin = "pin"
    static let keyName = "name"
    static let keyProto = "proto"
    static let keyAltPorts = "altPorts"
    static let keyRelays = "relays"
    static let keyDerivation = "kd"
    static let keyServers = "servers"
    static let keyRelayVPNs = "relayVPNs"
    static let keyPlan = "plan"
    static let keyCarriers = "carriers"
    static let keyFastWeb = "fastWeb"
    static let keyRustCore = "rustCore"
    /// Where traffic leaves (`ExitChoice.rawValue`).
    static let keyExit = "exit"
    static let keyAllowLocal = "allowLocal"
    /// Can't Connect › Use <VPN>: that VPN alone, until the network changes.
    static let keyDirectVPN = "directVPN"
    /// The VPNs on this device ([VPNProfile] as JSON) and, by id, each config's keychain reference.
    static let keyVPNs = "vpns"
    static let keyVPNRefs = "vpnRefs"
    /// Before VPNs: one AmneziaWG profile (Home Network, Stealth Mode) and Location Home. Read once to
    /// migrate (`VPNMigration`), then removed.
    static let legacyHomeOnly = "homeOnly"
    static let legacyHomeNetwork = "homeNetwork"
    static let legacyAmneziaOnly = "amneziaOnly"
    static let legacyAmneziaRef = "amneziaRef"
    static let legacyAmneziaServer = "amneziaServer"
    static let legacyRegionKeys = ["region", "regionHost", "regionPort", "regionPin", "regionAddress", "regionStart"]
    static let legacyAmneziaAccount = "amnezia"
    /// The id a migrated home network profile gets.
    static let migratedVPNID = "home"
    static let defaultCarriers = 6

    /// App settings kept next to the profile (they survive importing a new profile).
    struct Options: Equatable {
        /// Stream mode for apps that use the system proxy (local HTTPS proxy in the extension).
        var fastWeb = true
        var exit: ExitChoice = .automatic
        /// Printers and TVs on this Wi-Fi stay reachable (the router page and login pages always are).
        var allowLocalNetwork = false
        /// Can't Connect › Use <VPN>: only that VPN, no Satmux, until the network changes.
        var directVPN: String?
        /// The tunnel on the Rust core instead of the Swift engine (only when the core is built in).
        var rustCore = false
    }

    static func options(from proto: NETunnelProviderProtocol?) -> Options {
        let cfg = proto?.providerConfiguration ?? [:]
        var exit = (cfg[keyExit] as? String).flatMap(ExitChoice.init(rawValue:)) ?? .automatic
        if cfg[keyExit] == nil, cfg[keyVPNs] == nil {   // not migrated yet: the same answer the app will store
            exit = migration(cfg).exit
        }
        return Options(fastWeb: cfg[keyFastWeb] as? Bool ?? true, exit: exit,
                       allowLocalNetwork: cfg[keyAllowLocal] as? Bool ?? false,
                       directVPN: cfg[keyDirectVPN] as? String, rustCore: cfg[keyRustCore] as? Bool ?? false)
    }

    /// Writes the options into a provider configuration.
    static func store(_ options: Options, into cfg: inout [String: Any]) {
        cfg[keyFastWeb] = options.fastWeb
        cfg[keyExit] = options.exit.rawValue
        cfg[keyAllowLocal] = options.allowLocalNetwork
        cfg[keyDirectVPN] = options.directVPN
        cfg[keyRustCore] = options.rustCore
    }

    // MARK: VPNs

    /// The VPNs of a configuration; one migrated from the home network profile when it has none yet.
    static func vpns(from proto: NETunnelProviderProtocol?) -> [VPNProfile] {
        let cfg = proto?.providerConfiguration ?? [:]
        if let data = cfg[keyVPNs] as? Data { return (try? JSONDecoder().decode([VPNProfile].self, from: data)) ?? [] }
        return migration(cfg).vpn.map { [$0] } ?? []
    }

    static func store(_ vpns: [VPNProfile], into cfg: inout [String: Any]) {
        cfg[keyVPNs] = try? JSONEncoder().encode(vpns)
    }

    /// A VPN's config text (private key inside), from the keychain.
    static func vpnConfig(_ id: String, from proto: NETunnelProviderProtocol?) -> String? {
        let cfg = proto?.providerConfiguration ?? [:]
        let refs = cfg[keyVPNRefs] as? [String: Data] ?? [:]
        if let ref = refs[id], let data = try? readSecret(persistentRef: ref) { return String(bytes: data, encoding: .utf8) }
        if id == migratedVPNID, cfg[keyVPNs] == nil { return legacyAmneziaConfig(cfg) }
        return nil
    }

    static func vpnAccount(_ id: String) -> String { "vpn.\(id)" }

    /// What the settings of an earlier version become.
    static func migration(_ cfg: [String: Any]) -> VPNMigration.Result {
        VPNMigration.migrate(.init(config: legacyAmneziaConfig(cfg), homeNetwork: cfg[legacyHomeNetwork] as? Bool ?? false,
                                   stealth: cfg[legacyAmneziaOnly] as? Bool ?? false, homeOnly: cfg[legacyHomeOnly] as? Bool ?? false,
                                   homeHost: cfg[keyHost] as? String ?? ""), id: migratedVPNID)
    }

    private static func legacyAmneziaConfig(_ cfg: [String: Any]) -> String? {
        guard let ref = cfg[legacyAmneziaRef] as? Data, let data = try? readSecret(persistentRef: ref) else { return nil }
        return String(bytes: data, encoding: .utf8)
    }

    enum StoreError: LocalizedError {
        case keychain(OSStatus)
        case missingConfiguration
        case missingSecret

        var errorDescription: String? {
            switch self {
            case .keychain(let status): return "Keychain error \(status)"
            case .missingConfiguration: return "No Satmux link."
            case .missingSecret: return "Key missing. Add the link again."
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
         keyDerivation: profile.keyDerivation,
         keyServers: profile.servers.map {
             ["name": $0.name, "port": Int($0.port), "pin": $0.pin.hexString, "label": $0.label] as [String: Any]
         }]
        cfg[keyRelayVPNs] = try? JSONEncoder().encode(profile.relayVPNs)
        cfg[keyPlan] = profile.plan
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
        let servers: [OwnServer] = (cfg[keyServers] as? [[String: Any]] ?? []).compactMap { item in
            guard let name = item["name"] as? String, let port = item["port"] as? Int,
                  let pin = Data(hexString: item["pin"] as? String ?? ""), pin.count == 32 else { return nil }
            return OwnServer(name: name, port: UInt16(clamping: port), pin: pin, label: item["label"] as? String ?? "")
        }
        let relayVPNs = (cfg[keyRelayVPNs] as? Data).flatMap { try? JSONDecoder().decode([RelayVPN].self, from: $0) } ?? []
        return Profile(host: host, port: UInt16(clamping: port), psk: Data(), pin: pin, name: cfg[keyName] as? String ?? "",
                       proto: UInt8(clamping: cfg[keyProto] as? Int ?? 4),
                       altPorts: (cfg[keyAltPorts] as? [Int] ?? []).map { UInt16(clamping: $0) },
                       relays: relays, keyDerivation: cfg[keyDerivation] as? Bool ?? false, servers: servers, relayVPNs: relayVPNs,
                       plan: cfg[keyPlan] as? Bool ?? false)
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
