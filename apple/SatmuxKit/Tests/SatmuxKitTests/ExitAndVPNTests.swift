import Foundation
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore
import XCTest

final class ProfileServersTests: XCTestCase {
    let psk = String(repeating: "11", count: 32)
    let pin = String(repeating: "a7", count: 32)
    let pin2 = String(repeating: "5a", count: 32)

    /// The same string satmuxctl.py profile_uri writes: srv after the other parameters, the label
    /// percent-encoded with quote(safe='') (which leaves "~" as it is).
    func testOwnServersFromSrv() throws {
        let uri = "satmux://\(psk)@vpn.example.com:8444?pin=\(pin)&name=iPhone&proto=5&alt=993,443&kd=1"
            + "&relay=sg.vpn.example.com:8444~\(pin2)"
            + "&srv=parents-house.vpn.example.com:8444~\(pin2)~Parents%E2%80%99%20House"
            + "&srv=box.example.net:993~\(pin)~Lab~2"
        let profile = try Profile(uri: uri)
        XCTAssertEqual(profile.servers.count, 2)
        XCTAssertEqual(profile.servers[0], OwnServer(name: "parents-house.vpn.example.com", port: 8444,
                                                     pin: try XCTUnwrap(Data(hexString: pin2)), label: "Parents’ House"))
        XCTAssertEqual(profile.servers[1].label, "Lab~2", "a label may hold a tilde")
        XCTAssertEqual(profile.servers[1].port, 993)
        XCTAssertEqual(profile.endpoints.map(\.host),
                       ["vpn.example.com", "sg.vpn.example.com", "parents-house.vpn.example.com", "box.example.net"])
        XCTAssertEqual(profile.ownHosts, ["vpn.example.com", "parents-house.vpn.example.com", "box.example.net"])
        // each server gets the key derived for its name, like a region
        let single = profile.forRelay(profile.servers[0].endpoint)
        XCTAssertEqual(single.psk, Profile.relayKey(deviceKey: profile.psk, relayName: "parents-house.vpn.example.com"))
        let roundTrip = try JSONDecoder().decode(Profile.self, from: JSONEncoder().encode(profile))
        XCTAssertEqual(roundTrip, profile)
    }

    /// `plan=1` (only from a hosted service) puts "Included with your plan." under the regions.
    func testPlanShowsRegionsFooter() throws {
        let base = "satmux://\(psk)@vpn.example.com:8444?pin=\(pin)&relay=sg.vpn.example.com:8444~\(pin2)"
        let own = try Profile(uri: base)
        XCTAssertFalse(own.plan)
        XCTAssertNil(own.regionsFooter)
        XCTAssertNil(try Profile(uri: base + "&plan=0").regionsFooter)
        let hosted = try Profile(uri: base + "&plan=1")
        XCTAssertTrue(hosted.plan)
        XCTAssertEqual(hosted.regionsFooter, "Included with your plan.")
        XCTAssertEqual(try JSONDecoder().decode(Profile.self, from: JSONEncoder().encode(hosted)), hosted)
    }

    func testMalformedSrvAndVpnAreSkipped() throws {
        let base = "satmux://\(psk)@vpn.example.com:8444?pin=\(pin)"
        for bad in ["srv=nohost~\(pin)~x", "srv=h.example:0~\(pin)~x", "srv=h.example:8444~00~x", "srv=:8444~\(pin)~x",
                    "vpn=a~b~c~2~192.0.2.0/24", "vpn=~id~c~1~", "vpn=a~b~c"] {
            let profile = try Profile(uri: base + "&" + bad)
            XCTAssertTrue(profile.servers.isEmpty && profile.relayVPNs.isEmpty, bad)
        }
    }

    func testRelayVPNsFromVpn() throws {
        let uri = "satmux://\(psk)@vpn.example.com:8444?pin=\(pin)"
            + "&vpn=vpn.example.com~office~Office%20VPN~0~198.51.100.0/24,203.0.113.128/25"
            + "&vpn=parents-house.vpn.example.com~wg1~Mum~s~VPN~1~0.0.0.0/0"
        let profile = try Profile(uri: uri)
        XCTAssertEqual(profile.relayVPNs, [
            RelayVPN(server: "vpn.example.com", id: "office", label: "Office VPN", exit: false,
                     cidrs: ["198.51.100.0/24", "203.0.113.128/25"]),
            RelayVPN(server: "parents-house.vpn.example.com", id: "wg1", label: "Mum~s~VPN", exit: true, cidrs: ["0.0.0.0/0"])
        ])
        XCTAssertEqual(profile.relayVPNs[1].key, "parents-house.vpn.example.com~wg1")
    }

    func testOnlyKeepsOneRelay() throws {
        let uri = "satmux://\(psk)@vpn.example.com:8444?pin=\(pin)&kd=1&relay=sg.vpn.example.com:443~\(pin2)"
            + "&srv=box.example.net:993~\(pin2)~Lab"
        let profile = try Profile(uri: uri)
        let box = try XCTUnwrap(profile.only("BOX.example.net"))
        XCTAssertEqual(box.endpoints.map(\.host), ["box.example.net"])
        XCTAssertEqual(box.port, 993)
        XCTAssertTrue(box.keyDerivation, "the key is still derived per relay")
        XCTAssertNil(profile.only("other.example"))
    }

    func testExitChoiceRawValues() {
        for choice in [ExitChoice.automatic, .relay("sg.vpn.example.com"), .vpn("A1"), .relayVPN("box.example.net~wg1")] {
            XCTAssertEqual(ExitChoice(rawValue: choice.rawValue), choice)
        }
        XCTAssertNil(ExitChoice(rawValue: "relay:"))
        XCTAssertNil(ExitChoice(rawValue: "home"))
    }

    func testRelayVPNSelection() throws {
        let url = RelayVPNSelection.endpoint(statsURL: "http://192.0.2.1:8445/stats/?x=1")
        XCTAssertEqual(url?.absoluteString, "http://192.0.2.1:8445/vpn/select")
        XCTAssertEqual(String(bytes: RelayVPNSelection(exit: nil, on: ["office"]).body, encoding: .utf8),
                       #"{"exit":null,"on":["office"]}"#)
        XCTAssertEqual(String(bytes: RelayVPNSelection(exit: "wg1", on: []).body, encoding: .utf8), #"{"exit":"wg1","on":[]}"#)
        XCTAssertEqual(RelayVPNSelection.supported(statusCode: 204), true)
        XCTAssertEqual(RelayVPNSelection.supported(statusCode: 404), false)
        XCTAssertNil(RelayVPNSelection.supported(statusCode: 503))
        XCTAssertNil(RelayVPNSelection.supported(statusCode: nil))
    }
}

final class ExitChooserTests: XCTestCase {
    func testFastestOverall() {
        let picks = [ExitCandidate(host: "sg", kind: .satmux, ms: 35), ExitCandidate(host: "jp", kind: .satmux, ms: 80),
                     ExitCandidate(host: "home", kind: .own, ms: 190)]
        XCTAssertEqual(ExitChooser.best(picks)?.host, "sg")
        XCTAssertEqual(ExitChooser.rank(picks).map(\.host), ["sg", "jp", "home"])
    }

    func testOwnServerWinsWithinTwentyMilliseconds() {
        let close = [ExitCandidate(host: "sg", kind: .satmux, ms: 35), ExitCandidate(host: "home", kind: .own, ms: 54)]
        XCTAssertEqual(ExitChooser.best(close)?.host, "home")
        let far = [ExitCandidate(host: "sg", kind: .satmux, ms: 35), ExitCandidate(host: "home", kind: .own, ms: 56)]
        XCTAssertEqual(ExitChooser.best(far)?.host, "sg")
    }

    func testStoppedCountsAsAMinuteAndUnknownGoesLast() {
        let picks = [ExitCandidate(host: "jp", kind: .satmux, ms: 20, stopped: true),
                     ExitCandidate(host: "x", kind: .satmux, ms: nil),
                     ExitCandidate(host: "home", kind: .own, ms: 400)]
        XCTAssertEqual(ExitChooser.rank(picks).map(\.host), ["home", "jp", "x"])
        XCTAssertEqual(picks[0].cost, 60_020)
        XCTAssertNil(ExitChooser.best([ExitCandidate(host: "x", kind: .own, ms: nil)]))
    }

    func testRelayRankingPrefersOwnServer() throws {
        let pin = Data(repeating: 1, count: 32), key = Data(repeating: 2, count: 32)
        func probe(_ host: String, _ ms: Double?) -> RelayProbe {
            RelayProbe(endpoint: RelayEndpoint(host: host, port: 8444, pin: pin),
                       profile: Profile(host: host, psk: key, pin: pin), handshakeMs: ms, error: nil)
        }
        let probes = [probe("sg.example", 40), probe("home.example", 55), probe("jp.example", 90), probe("dead.example", nil)]
        XCTAssertEqual(RelayChooser.rank(probes, ownHosts: ["home.example"]).map(\.endpoint.host),
                       ["home.example", "sg.example", "jp.example", "dead.example"])
        XCTAssertEqual(RelayChooser.rank(probes, ownHosts: []).map(\.endpoint.host),
                       ["sg.example", "home.example", "jp.example", "dead.example"])
    }

    func testQualityAndCantConnect() {
        XCTAssertEqual(ConnectionQuality.grade(ready: 6, wanted: 6, jitterMs: 12), .good)
        XCTAssertEqual(ConnectionQuality.grade(ready: 5, wanted: 6, jitterMs: 12), .fair)
        XCTAssertEqual(ConnectionQuality.grade(ready: 6, wanted: 6, jitterMs: 60), .fair)
        XCTAssertEqual(ConnectionQuality.grade(ready: 2, wanted: 6, jitterMs: 10), .poor)
        XCTAssertEqual(ConnectionQuality.grade(ready: 0, wanted: 6, jitterMs: nil), .poor)
        XCTAssertTrue(NetworkCheck.cantConnect(relayAnswered: false, check: .online))
        XCTAssertFalse(NetworkCheck.cantConnect(relayAnswered: false, check: .portal))
        XCTAssertFalse(NetworkCheck.cantConnect(relayAnswered: false, check: .offline))
        XCTAssertFalse(NetworkCheck.cantConnect(relayAnswered: true, check: .online))
    }
}

final class VPNTests: XCTestCase {
    static let fullTunnel = """
    [Interface]
    PrivateKey = not-a-key
    Address = 198.51.100.3/32
    DNS = 203.0.113.1  # the home router
    Jc = 4
    H1 = 12345

    [Peer]
    PublicKey = not-a-key-either
    Endpoint = home.example.com:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    """

    static let limited = """
    [Interface]
    PrivateKey = not-a-key
    Address = 192.0.2.2/24

    [Peer]
    PublicKey = not-a-key-either
    Endpoint = [2001:db8::7]:51820
    AllowedIPs = 192.0.2.0/24, 203.0.113.0/24
    """

    func testParsesConfigs() throws {
        let full = try XCTUnwrap(WireGuardConfig(text: Self.fullTunnel))
        XCTAssertEqual(full.addresses, ["198.51.100.3/32"])
        XCTAssertEqual(full.dns, ["203.0.113.1"])
        XCTAssertEqual(full.server, "home.example.com")
        XCTAssertEqual(full.typeName, "AmneziaWG")
        XCTAssertTrue(full.carriesEverything)
        XCTAssertEqual(full.suggestedReaches, ["198.51.100.0/24", "203.0.113.0/24"])
        let limited = try XCTUnwrap(WireGuardConfig(text: Self.limited))
        XCTAssertEqual(limited.typeName, "WireGuard")
        XCTAssertEqual(limited.server, "2001:db8::7")
        XCTAssertFalse(limited.carriesEverything)
        XCTAssertTrue(WireGuardConfig.coversEverything(["0.0.0.0/1", "128.0.0.0/1"]))
        XCTAssertNil(WireGuardConfig(text: "[Interface]\nAddress = 192.0.2.2/32\n[Peer]\nPublicKey = x"))
        XCTAssertTrue(WireGuardConfig.looksLikeConfig(Self.limited))
        XCTAssertFalse(WireGuardConfig.looksLikeConfig("satmux://..."))
    }

    func testNewVPNIsFilledInFromTheProfile() throws {
        let full = VPNProfile(id: "a", name: "Home", config: try XCTUnwrap(WireGuardConfig(text: Self.fullTunnel)))
        XCTAssertTrue(full.fullTunnel && full.reachesEverything && full.on)
        XCTAssertEqual(full.reaches, ["0.0.0.0/0"], "IPv6 entries are not routed")
        XCTAssertEqual(full.reachSummary, "Reaches everything")
        XCTAssertTrue(full.routedPrefixes.isEmpty, "a VPN that reaches everything carries traffic only as the exit")
        let work = VPNProfile(id: "b", name: "Work", config: try XCTUnwrap(WireGuardConfig(text: Self.limited)))
        XCTAssertFalse(work.fullTunnel)
        XCTAssertEqual(work.reachSummary, "Reaches 192.0.2.0/24 and 1 more")
        XCTAssertEqual(work.server, "2001:db8::7")
    }

    func testRewriteReplacesAllowedIPsAndDNS() throws {
        let out = WireGuardConfig.rewriting(Self.fullTunnel, allowedIPs: ["203.0.113.0/24"], dns: ["203.0.113.53"])
        let parsed = try XCTUnwrap(WireGuardConfig(text: out))
        XCTAssertEqual(parsed.allowedIPs, ["203.0.113.0/24"])
        XCTAssertEqual(parsed.dns, ["203.0.113.53"])
        XCTAssertTrue(parsed.isAmnezia, "the AmneziaWG fields stay")
        XCTAssertTrue(out.contains("PrivateKey = not-a-key"))
        let noDNS = try XCTUnwrap(WireGuardConfig(text: WireGuardConfig.rewriting(Self.fullTunnel, allowedIPs: nil, dns: [])))
        XCTAssertEqual(noDNS.dns, [])
        XCTAssertEqual(noDNS.allowedIPs, ["0.0.0.0/0", "::/0"])
    }

    func testLongestPrefixWins() throws {
        var home = VPNProfile(id: "home", name: "Home", type: "WireGuard", server: "h", reaches: ["198.51.0.0/16"], dns: [],
                              on: true, fullTunnel: true)
        let work = VPNProfile(id: "work", name: "Work", type: "WireGuard", server: "w", reaches: ["198.51.100.0/24", "203.0.113.0/24"],
                              dns: [], on: true, fullTunnel: false)
        let off = VPNProfile(id: "off", name: "Lab", type: "WireGuard", server: "l", reaches: ["192.0.2.0/24"], dns: [],
                             on: false, fullTunnel: false)
        let router = VPNRouter(vpns: [home, work, off])
        XCTAssertEqual(router.vpn(for: [198, 51, 100, 9]), "work")
        XCTAssertEqual(router.vpn(for: [198, 51, 7, 9]), "home")
        XCTAssertEqual(router.vpn(for: [203, 0, 113, 3]), "work")
        XCTAssertNil(router.vpn(for: [192, 0, 2, 1]), "off VPNs carry nothing")
        XCTAssertNil(router.vpn(for: [8, 8, 8, 8]), "the rest stays with Satmux")
        XCTAssertEqual(router.vpnIDs, ["work", "home"])

        // Home as the exit: the default route, while Work keeps its own networks.
        home.reaches = ["0.0.0.0/0"]
        let withExit = VPNRouter(vpns: [home, work], exit: "home")
        XCTAssertEqual(withExit.vpn(for: [8, 8, 8, 8]), "home")
        XCTAssertEqual(withExit.vpn(for: [198, 51, 100, 1]), "work")
    }

    func testSameRangeInTwoVPNs() {
        let home = VPNProfile(id: "home", name: "Home", type: "WireGuard", server: "h", reaches: ["203.0.113.0/24"], dns: [],
                              on: true, fullTunnel: false)
        var parents = VPNProfile(id: "p", name: "Parents", type: "WireGuard", server: "p", reaches: ["203.0.113.0/24"], dns: [],
                                 on: false, fullTunnel: false)
        let conflict = VPNRouter.conflict(turningOn: parents, among: [home, parents])
        XCTAssertEqual(conflict?.message, "Home and Parents both use 203.0.113.0/24.")
        parents.reaches = ["192.0.2.0/24"]
        XCTAssertNil(VPNRouter.conflict(turningOn: parents, among: [home, parents]))
        // both on anyway (an older setup): the first keeps the range
        parents.reaches = ["203.0.113.0/24"]
        parents.on = true
        XCTAssertEqual(VPNRouter(vpns: [home, parents]).vpn(for: [203, 0, 113, 5]), "home")
    }

    func testMigratesTheHomeNetworkProfile() throws {
        let stealth = VPNMigration.migrate(.init(config: Self.fullTunnel, stealth: true, homeHost: "vpn.example.com"), id: "m")
        let vpn = try XCTUnwrap(stealth.vpn)
        XCTAssertEqual(vpn.name, "Home")
        XCTAssertTrue(vpn.on && vpn.fullTunnel)
        XCTAssertEqual(vpn.reaches, ["198.51.100.0/24", "203.0.113.0/24"])
        XCTAssertEqual(stealth.exit, .vpn("m"), "Stealth Mode: everything through the VPN")

        let home = VPNMigration.migrate(.init(config: Self.limited, homeNetwork: true, homeOnly: true, homeHost: "vpn.example.com"),
                                        id: "m")
        XCTAssertEqual(home.vpn?.reaches, ["192.0.2.0/24", "203.0.113.0/24"])
        XCTAssertEqual(home.exit, .relay("vpn.example.com"), "Location Home: the home relay")

        let noHints = Self.fullTunnel.replacingOccurrences(of: "DNS = 203.0.113.1  # the home router\n", with: "")
            .replacingOccurrences(of: "Address = 198.51.100.3/32", with: "Address = fd00::3/128")
        let offFull = VPNMigration.migrate(.init(config: noHints, homeHost: "h"), id: "m")
        XCTAssertEqual(offFull.vpn?.reaches, WireGuardConfig.privateRanges, "the private ranges, as Home Network did")
        XCTAssertEqual(offFull.vpn?.on, false)
        XCTAssertEqual(offFull.exit, .automatic)

        let none = VPNMigration.migrate(.init(config: nil, homeNetwork: true, stealth: true, homeHost: "h"), id: "m")
        XCTAssertNil(none.vpn)
        XCTAssertEqual(none.exit, .automatic)
    }
}
