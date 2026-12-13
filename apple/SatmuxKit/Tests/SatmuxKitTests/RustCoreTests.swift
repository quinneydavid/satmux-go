import Foundation
import SatmuxProtocol
import SatmuxRust
import SatmuxTunnelCore
import XCTest

/// SatmuxRust builds with or without the Rust core; the apps rely on that.
final class RustCoreTests: XCTestCase {
    let profile = Profile(host: "relay.invalid", port: 8444, psk: Data(repeating: 1, count: 32), pin: Data(repeating: 2, count: 32))

    func testEngineOnlyWhenBuiltIn() throws {
        let engine = try RustCore.makeEngine(profile: profile, options: CarrierPool.Options(carriers: 1), client: "satmux-test",
                                             queue: DispatchQueue(label: "test.rust"))
        XCTAssertEqual(engine != nil, RustCore.isBuiltIn)
        XCTAssertEqual(RustCore.version != nil, RustCore.isBuiltIn)
        engine?.stop()
    }

    func testSwiftEngineAsTunnelEngine() {
        let engine: any TunnelEngine = PacketTunnelEngine(profile: profile, factory: FakeRelays())
        XCTAssertEqual(engine.currentStats().carriersReady, 0)
        let carried = CarriedUDP(engine: engine, localAddress: [10, 0, 0, 2])
        carried.install()
        XCTAssertNotNil(engine.downFilter)
    }
}
