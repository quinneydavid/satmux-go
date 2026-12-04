// swift-tools-version:5.9
import PackageDescription

// SatmuxKit: the satmux v4 client core shared by the iOS/iPadOS and macOS apps.
// - SatmuxProtocol: framing, handshake, profiles, IPv4 helpers (pure Swift, Linux + Apple)
// - SatmuxTunnelCore: carriers, carrier pool, packet-tunnel engine (Linux + Apple;
//   the Network.framework transport is compiled on Apple platforms only)
// - satmux-probe: command-line client used to test the core against a real relay
let package = Package(
    name: "SatmuxKit",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "SatmuxProtocol", targets: ["SatmuxProtocol"]),
        .library(name: "SatmuxTunnelCore", targets: ["SatmuxTunnelCore"]),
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
        .executableTarget(name: "SatmuxProbe", dependencies: ["SatmuxTunnelCore"]),
        .testTarget(name: "SatmuxKitTests", dependencies: ["SatmuxProtocol", "SatmuxTunnelCore"])
    ]
)
