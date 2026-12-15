import Foundation
@testable import SatmuxProtocol
import XCTest

final class VPNNamingTests: XCTestCase {
    func testSuggestedNames() {
        XCTAssertEqual(VPNNaming.suggestedName(server: "k7xq2m9p4v.d.firewalla.example"), "Firewalla")
        XCTAssertEqual(VPNNaming.suggestedName(server: "office.example.com"), "Office")
        XCTAssertEqual(VPNNaming.suggestedName(server: "vpn.example.com"), "VPN")
        XCTAssertEqual(VPNNaming.suggestedName(server: "home.example.net"), "Home VPN", "never Home")
        XCTAssertEqual(VPNNaming.suggestedName(server: "198.51.100.7"), "VPN")
        XCTAssertEqual(VPNNaming.suggestedName(server: "2001:db8::1"), "VPN")
        XCTAssertEqual(VPNNaming.suggestedName(server: nil), "VPN")
        XCTAssertEqual(VPNNaming.suggestedName(server: "office.example.com", fileName: "lab-net.conf"), "lab net")
        XCTAssertEqual(VPNNaming.suggestedName(server: "office.example.com", fileName: "Home.conf"), "Home VPN")
        XCTAssertEqual(VPNNaming.suggestedName(server: "office.example.com", fileName: ""), "Office")
    }

    func testTakenNames() {
        let exits = ["Automatic", "Home", "Singapore", "Parents’ House"]
        XCTAssertTrue(VPNNaming.isTaken("home", among: exits))
        XCTAssertTrue(VPNNaming.isTaken(" SINGAPORE ", among: exits))
        XCTAssertFalse(VPNNaming.isTaken("Office", among: exits))
        XCTAssertEqual(VPNNaming.free("Office", among: exits), "Office")
        XCTAssertEqual(VPNNaming.free("Home", among: exits), "Home VPN")
        XCTAssertEqual(VPNNaming.free("Home", among: exits + ["Home VPN"]), "Home VPN 2")
    }

    func testClashesRenamedOnce() throws {
        func vpn(_ id: String, _ name: String) -> VPNProfile {
            VPNProfile(id: id, name: name, type: "WireGuard", server: "", reaches: ["198.51.100.0/24"], dns: [], on: true,
                       fullTunnel: false)
        }
        let list = [vpn("a", "Home"), vpn("b", "Office"), vpn("c", "office"), vpn("d", "Tokyo")]
        let renamed = try XCTUnwrap(VPNNaming.renamingClashes(list, exitNames: ["Automatic", "Home", "Tokyo"]))
        XCTAssertEqual(renamed.map(\.name), ["Home VPN", "Office", "office VPN", "Tokyo VPN"])
        XCTAssertNil(VPNNaming.renamingClashes(renamed, exitNames: ["Automatic", "Home", "Tokyo"]))
    }
}

final class YourVPNsTests: XCTestCase {
    let lab = VPNProfile(id: "lab", name: "Firewalla", type: "WireGuard", server: "", reaches: ["192.0.2.0/24"], dns: [],
                         on: true, fullTunnel: false)
    let travel = VPNProfile(id: "travel", name: "Travel", type: "WireGuard", server: "", reaches: ["0.0.0.0/0"], dns: [],
                            on: false, fullTunnel: true)
    let office = RelayVPN(server: "vpn.example.com", id: "office", label: "Office", exit: false,
                          cidrs: ["198.51.100.0/24", "203.0.113.0/25"])
    let full = RelayVPN(server: "vpn.example.com", id: "full", label: "Away", exit: true, cidrs: ["0.0.0.0/0"])

    func testOnlyVPNsThatReachSomeAddresses() {
        let rows = YourVPNs.rows(vpns: [lab, travel], relayVPNs: [office, full], exit: .automatic, connected: false, relayVPNsOff: [])
        XCTAssertEqual(rows.map(\.name), ["Firewalla", "Office"])
        XCTAssertEqual(rows.map(\.detail), ["192.0.2.0/24", "198.51.100.0/24, 203.0.113.0/25"])
        XCTAssertEqual(rows.map(\.tone), [.secondary, .secondary])
        XCTAssertTrue(YourVPNs.rows(vpns: [travel], relayVPNs: [full], exit: .automatic, connected: true, relayVPNsOff: []).isEmpty)
        // a split VPN chosen as the exit carries everything: not a row
        XCTAssertTrue(YourVPNs.rows(vpns: [lab], relayVPNs: [], exit: .vpn("lab"), connected: true, relayVPNsOff: []).isEmpty)
    }

    func testSecondLine() {
        func row(_ connected: Bool, device: String? = nil, server: String? = nil, off: Set<String> = [],
                 support: [String: Bool] = [:]) -> [YourVPNRow] {
            YourVPNs.rows(vpns: [lab], relayVPNs: [office], exit: .automatic, connected: connected, relayVPNsOff: off,
                          deviceStates: device.map { ["lab": $0] } ?? [:], serverStates: server.map { [office.key: $0] } ?? [:],
                          serverSupport: support)
        }
        XCTAssertEqual(row(true).map(\.detail), ["Connecting…", "Connecting…"])
        let up = row(true, device: "connected", server: "up")
        XCTAssertEqual(up.map(\.detail), ["192.0.2.0/24", "198.51.100.0/24, 203.0.113.0/25"])
        XCTAssertEqual(up.map(\.tone), [.primary, .primary])
        let failed = row(true, device: "not reachable", server: "error")
        XCTAssertEqual(failed.map(\.detail), ["Not Reachable", "Not Reachable"])
        XCTAssertEqual(failed.map(\.tone), [.alert, .alert])
        let off = row(true, server: "up", off: [office.key])
        XCTAssertEqual(off[1].detail, "198.51.100.0/24, 203.0.113.0/25")
        XCTAssertEqual(off[1].tone, .secondary)
        XCTAssertFalse(off[1].on)
        let unsupported = row(true, support: ["vpn.example.com": false])
        XCTAssertFalse(unsupported[1].enabled)
        XCTAssertEqual(unsupported[1].tone, .secondary)
        XCTAssertEqual(row(true).map(\.id), ["vpn:lab", "rvpn:vpn.example.com~office"])
    }
}
