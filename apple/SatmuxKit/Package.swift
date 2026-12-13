// swift-tools-version:5.9
import Foundation
import PackageDescription

// SatmuxKit: the satmux v4 client core shared by the iOS/iPadOS and macOS apps.
// - SatmuxProtocol: framing, handshake, profiles, IPv4 helpers (pure Swift, Linux + Apple)
// - SatmuxTunnelCore: carriers, carrier pool, packet-tunnel engine (Linux + Apple;
//   the Network.framework transport is compiled on Apple platforms only)
// - SatmuxSpeedTest: the apps' speed test (page loads, connect, quality; direct and through satmux)
// - satmux-probe: command-line client used to test the core against a real relay
// - SatmuxRust: the Rust core (rust/satmux-tunnel) as RustTunnelEngine, when it is built: on the
//   Mac, Rust/SatmuxRustCore.xcframework (scripts/build-rust-apple.sh); on Linux,
//   SATMUX_RUST_LIB=<dir with libsatmux_tunnel.a>. Without either SatmuxRust still builds, empty
//   (RustCore.isBuiltIn is false), so the apps always link it; satmux-rust-probe needs the core.
let rustLib = ProcessInfo.processInfo.environment["SATMUX_RUST_LIB"]
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let xcframework = "Rust/SatmuxRustCore.xcframework"
let hasXCFramework = FileManager.default.fileExists(atPath: packageDir + "/" + xcframework)

let package = Package(
    name: "SatmuxKit",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "SatmuxProtocol", targets: ["SatmuxProtocol"]),
        .library(name: "SatmuxTunnelCore", targets: ["SatmuxTunnelCore"]),
        .library(name: "SatmuxRust", targets: ["SatmuxRust"]),
        .library(name: "SatmuxSpeedTest", targets: ["SatmuxSpeedTest"]),
        .executable(name: "satmux-probe", targets: ["SatmuxProbe"])
    ],
    dependencies: [
        // CryptoKit's API on Linux. On Apple platforms CryptoKit itself is used.
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"4.0.0")
    ],
    targets: [
        .target(
            name: "SatmuxProtocol",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
            ]
        ),
        .target(name: "SatmuxTunnelCore", dependencies: ["SatmuxProtocol"]),
        .target(name: "SatmuxSpeedTest"),
        .executableTarget(name: "SatmuxProbe", dependencies: ["SatmuxTunnelCore"]),
        .testTarget(name: "SatmuxKitTests", dependencies: ["SatmuxProtocol", "SatmuxTunnelCore", "SatmuxRust", "SatmuxSpeedTest"])
    ]
)

var rustCore: [Target] = []
var rustLinker: [LinkerSetting] = []
if hasXCFramework {
    rustCore = [.binaryTarget(name: "SatmuxRustCore", path: xcframework)]
} else if let dir = rustLib {
    // Linux only, and outside Sources/: on the Mac the xcframework brings its own module map, and
    // this one's `link` line would make Xcode ask for -lsatmux_tunnel with no library path.
    rustCore = [.systemLibrary(name: "SatmuxRustCore", path: "Linux/SatmuxRustCore")]
    rustLinker = [.unsafeFlags(["-L", dir])]
}
package.targets += rustCore + [
    .target(name: "SatmuxRust", dependencies: rustCore.map { .target(name: $0.name) } + ["SatmuxProtocol", "SatmuxTunnelCore"],
            linkerSettings: rustLinker)
]
if !rustCore.isEmpty {
    package.targets.append(
        .executableTarget(name: "SatmuxRustProbe", dependencies: ["SatmuxRust", "SatmuxProtocol", "SatmuxTunnelCore"],
                          linkerSettings: rustLinker))
}
