import Foundation
import XCTest
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore

/// Several fake relays behind one factory, picked by the host the client dials.
final class FakeRelays: CarrierTransportFactory {
    var relays: [String: FakeRelay] = [:]

    func makeTransport(profile: Profile, port: UInt16, queue: DispatchQueue) -> CarrierTransport {
        guard let relay = relays[profile.host] else { return ClosingTransport(queue: queue) }
        return relay.makeTransport(profile: profile, port: port, queue: queue)
    }
}

final class RelayChooserTests: XCTestCase {
    let deviceKey = Data(repeating: 0x42, count: 32)

    func makeRelay(_ host: String, pin: UInt8, delay: TimeInterval) -> FakeRelay {
        let relay = FakeRelay(psk: Profile.relayKey(deviceKey: deviceKey, relayName: host), certHash: Data(repeating: pin, count: 32))
        relay.delay = delay
        return relay
    }

    func probe(_ profile: Profile, _ relays: FakeRelays) -> [RelayProbe] {
        let queue = DispatchQueue(label: "test.chooser")
        let chooser = RelayChooser(factory: relays, queue: queue, timeout: 2)
        let done = expectation(description: "probed")
        var out: [RelayProbe] = []
        chooser.probe(profile) { out = $0; done.fulfill() }
        wait(for: [done], timeout: 5)
        return out
    }

    func testPicksTheFastestRelayAndSkipsDeadOnes() {
        let relays = FakeRelays()
        relays.relays["home.example"] = makeRelay("home.example", pin: 1, delay: 0.25)
        relays.relays["nl.home.example"] = makeRelay("nl.home.example", pin: 2, delay: 0.02)
        let profile = Profile(host: "home.example", port: 443, psk: deviceKey, pin: Data(repeating: 1, count: 32),
                              relays: [RelayEndpoint(host: "us.home.example", port: 443, pin: Data(repeating: 3, count: 32)),
                                       RelayEndpoint(host: "nl.home.example", port: 443, pin: Data(repeating: 2, count: 32))],
                              keyDerivation: true)
        let ranked = probe(profile, relays)
        XCTAssertEqual(ranked.map(\.endpoint.host), ["nl.home.example", "home.example", "us.home.example"])
        XCTAssertTrue(ranked[0].answered && ranked[1].answered && !ranked[2].answered)
        XCTAssertLessThan(ranked[0].handshakeMs ?? 999, ranked[1].handshakeMs ?? 0)
        let chosen = ranked[0].profile
        XCTAssertEqual(chosen.host, "nl.home.example")
        XCTAssertEqual(chosen.psk, Profile.relayKey(deviceKey: deviceKey, relayName: "nl.home.example"))
        XCTAssertNotEqual(chosen.psk, deviceKey, "the device key itself never goes to a relay")
    }

    func testAKeyDerivedForAnotherNameIsRefused() {
        let relays = FakeRelays()
        // the relay at nl.home.example only knows the key derived for "other.example"
        relays.relays["nl.home.example"] = makeRelay("other.example", pin: 2, delay: 0)
        let profile = Profile(host: "nl.home.example", port: 443, psk: deviceKey, pin: Data(repeating: 2, count: 32),
                              keyDerivation: true)
        let ranked = probe(profile, relays)
        XCTAssertFalse(ranked[0].answered)
    }

    func testFallsBackToTheAltPortAndRemembersIt() {
        let relays = FakeRelays()
        let relay = makeRelay("home.example", pin: 1, delay: 0)
        relay.deadPorts = [443]
        relays.relays["home.example"] = relay
        let profile = Profile(host: "home.example", port: 443, psk: deviceKey, pin: Data(repeating: 1, count: 32),
                              altPorts: [8444], keyDerivation: true)
        let ranked = probe(profile, relays)
        XCTAssertTrue(ranked[0].answered)
        XCTAssertEqual(ranked[0].profile.port, 8444)
        XCTAssertEqual(ranked[0].profile.altPorts, [443])
    }

    func testWrongPinCountsAsNoAnswer() {
        let relays = FakeRelays()
        relays.relays["home.example"] = makeRelay("home.example", pin: 9, delay: 0)
        let profile = Profile(host: "home.example", port: 443, psk: deviceKey, pin: Data(repeating: 1, count: 32),
                              keyDerivation: true)
        XCTAssertFalse(probe(profile, relays)[0].answered)
    }

    func testCompletesWithoutTheCallerKeepingTheChooser() {
        let relays = FakeRelays()
        relays.relays["home.example"] = makeRelay("home.example", pin: 1, delay: 0.05)
        let profile = Profile(host: "home.example", port: 443, psk: deviceKey, pin: Data(repeating: 1, count: 32),
                              relays: [RelayEndpoint(host: "gone.example", port: 443, pin: Data(repeating: 2, count: 32))],
                              keyDerivation: true)
        let done = expectation(description: "probed")
        RelayChooser(factory: relays, queue: DispatchQueue(label: "test.unretained"), timeout: 2).probe(profile) { ranked in
            XCTAssertEqual(ranked.first?.endpoint.host, "home.example")
            done.fulfill()
        }
        wait(for: [done], timeout: 5)
    }

    func testSwitchOnlyForAClearWin() {
        XCTAssertFalse(RelayChooser.shouldSwitch(currentMs: 600, bestMs: 500))     // 17% better: stay
        XCTAssertTrue(RelayChooser.shouldSwitch(currentMs: 900, bestMs: 500))      // 44% better: switch
        XCTAssertFalse(RelayChooser.shouldSwitch(currentMs: 100, bestMs: 65))      // 35% but only 35 ms
        XCTAssertTrue(RelayChooser.shouldSwitch(currentMs: nil, bestMs: 700))      // current relay gone
        XCTAssertFalse(RelayChooser.shouldSwitch(currentMs: 700, bestMs: nil))
    }
}
