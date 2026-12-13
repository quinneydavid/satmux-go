import Foundation
import SatmuxProtocol
import SatmuxTunnelCore

/// A tunnel engine with its own local HTTPS proxy (the Rust core).
public protocol ProxyTunnelEngine: TunnelEngine {
    /// The local HTTPS proxy on 127.0.0.1 (Fast Web); nil when it could not start.
    func startProxy() -> UInt16?
}

/// The Rust core, when the package was built with it (Rust/SatmuxRustCore.xcframework on the Mac,
/// SATMUX_RUST_LIB on Linux). Without it this module still builds: `isBuiltIn` is false and
/// `makeEngine` returns nil, so the apps link SatmuxRust either way.
public enum RustCore {
    #if canImport(SatmuxRustCore)
    public static let isBuiltIn = true
    public static var version: String? { RustTunnelEngine.coreVersion }
    #else
    public static let isBuiltIn = false
    public static var version: String? { nil }
    #endif

    /// A packet tunnel on the Rust core; nil when it is not built in. Throws when the profile is not
    /// usable by the core.
    public static func makeEngine(profile: Profile, options: CarrierPool.Options, client: String,
                                  queue: DispatchQueue) throws -> (any ProxyTunnelEngine)? {
        #if canImport(SatmuxRustCore)
        return try RustTunnelEngine(profile: profile, options: options, client: client, queue: queue)
        #else
        return nil
        #endif
    }
}
