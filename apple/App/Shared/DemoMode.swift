#if DEBUG
import Foundation
import SatmuxProtocol
import SatmuxSpeedTest
import SatmuxTunnelCore
#if os(iOS)
import UIKit
#endif

/// DEBUG builds only: `-satmuxDemo <screen>` fills the app with made-up data (no profile, no
/// keys, no VPN) so every screen can be screenshotted in the simulator. iOS screens: main, exit,
/// regions, settings, vpn, relayvpn, controlpage, diagnostics, statistics, ondemand, speedtest,
/// cantconnect, welcome. macOS: panel, or a Settings page (general, vpns, exit, statistics,
/// speedtest, diagnostics, controlpage, advanced).
enum DemoMode {
    /// The launch argument `-satmuxDemo x` lands in UserDefaults as "satmuxDemo" = "x".
    static var screen: String? { UserDefaults.standard.string(forKey: "satmuxDemo") }
    static var isOn: Bool { screen != nil && screen != "welcome" }

    static let host = "vpn.example.com"
    static let homeVPNID = "demo-home"
    static let relayVPNKey = "parents.vpn.example.com~office"

    /// Everything a connected app shows.
    @MainActor
    static func fill(_ controller: TunnelController) {
        controller.profile = profile
        controller.stats = stats
        controller.live = live
        controller.homePlace = "Singapore"
        controller.regions = regions
        controller.speedTests = speedTests
        controller.vpns = vpns
        controller.latencies = ["sg.\(host)": 35, "jp.\(host)": 82, "au.\(host)": 118, "usw.\(host)": 171,
                                "de.\(host)": 196, "us.\(host)": 224, host: 61, "parents.\(host)": 54]
        controller.relayVPNSupport = ["parents.\(host)": true]
        controller.loginPageNeeded = screen == "login"
        controller.cantConnect = screen == "cantconnect"
        controller.demoConnected()
        // every demo screen starts from the same state: Connect On Demand on, two networks
        UserDefaults.standard.set(true, forKey: "satmux.auto.on")
        UserDefaults.standard.set(["Home", "Office-5G"], forKey: "satmux.auto.trusted")
    }

    static var vpns: [VPNProfile] {
        [VPNProfile(id: homeVPNID, name: "Home VPN", type: "WireGuard", server: "home.example.com", reaches: ["198.51.100.0/24"],
                    dns: ["198.51.100.1"], on: true, fullTunnel: true),
         VPNProfile(id: "demo-work", name: "Work", type: "AmneziaWG", server: "203.0.113.20", reaches: ["203.0.113.128/25"],
                    dns: [], on: false, fullTunnel: false)]
    }

    static var profile: Profile {
        let relays = ["us", "de", "usw", "sg", "jp", "au"].map {
            RelayEndpoint(host: "\($0).\(host)", port: 8444, pin: Data(repeating: 0x5A, count: 32))
        }
        // Not a real key: 32 bytes of 0x01, and a pin no server has.
        let servers = [OwnServer(name: "parents.\(host)", port: 8444, pin: Data(repeating: 0x3C, count: 32), label: "Parents’ House")]
        let relayVPNs = [RelayVPN(server: "parents.\(host)", id: "office", label: "Office", exit: true, cidrs: ["0.0.0.0/0"])]
        return Profile(host: host, psk: Data(repeating: 0x01, count: 32), pin: Data(repeating: 0xA7, count: 32),
                       name: deviceName, altPorts: [993, 443], relays: relays, servers: servers, relayVPNs: relayVPNs)
    }

    static var deviceName: String {
        #if os(macOS)
        return "MacBook Pro"
        #else
        return UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #endif
    }

    static var stats: TunnelStats {
        var stats = TunnelStats()
        stats.carriersReady = 6
        stats.carriersWanted = 6
        stats.packetsUp = 12_880
        stats.packetsDown = 18_402
        stats.bytesUp = 6_400_000
        stats.bytesDown = 41_200_000
        stats.reconnects = 1
        stats.rttMs = 121
        stats.address = "192.0.2.6"
        stats.relay = "sg.\(host)"
        stats.homeNetwork = "connected"
        stats.vpns = [homeVPNID: "connected"]
        stats.packetsDiverted = 1_906
        stats.streamsActive = 3
        stats.streamsOpened = 412
        stats.memoryMB = 5.3
        stats.memoryPeakMB = 7.9
        stats.connectedSince = Date().timeIntervalSince1970 - 4_320
        stats.carriers = [
            .init(port: 8444, ready: true, rttMs: 118), .init(port: 8444, ready: true, rttMs: 122),
            .init(port: 8444, ready: true, rttMs: 119), .init(port: 8444, ready: true, rttMs: 131),
            .init(port: 8444, ready: true, rttMs: 124), .init(port: 8444, ready: false, rttMs: nil),
        ]
        stats.events = ["06:54:12  connected to \(host) (6 carriers)",
                        "06:54:12  vpn Home: to 203.0.113.9",
                        "06:54:12  local HTTPS proxy on 127.0.0.1:51342",
                        "06:54:10  started"]
        return stats
    }

    /// Made-up results in the shape of a real one: a flight, then an airport.
    static var speedTests: [SpeedTestResult] {
        var flight = SpeedTestResult(time: Date().timeIntervalSince1970 - 20, network: "Inflight Wi-Fi")
        flight.direct.pages = ["Wikipedia": 6800, "BBC News": 8900, "GitHub": 7400, "Apple": 6200]
        flight.satmux.pages = ["Wikipedia": 2600, "BBC News": 3900, "GitHub": 3100, "Apple": 2400]
        (flight.direct.web, flight.direct.ssh, flight.direct.mail) = (2600, 1900, 2700)
        (flight.satmux.web, flight.satmux.ssh, flight.satmux.mail) = (900, 700, 900)
        (flight.direct.latency, flight.direct.jitter, flight.direct.loss) = (641, 38, 1.6)
        (flight.satmux.latency, flight.satmux.jitter, flight.satmux.loss) = (652, 29, 0)
        var earlier = flight
        earlier.time -= 3 * 3600
        earlier.satmux.pages = ["Wikipedia": 3000, "BBC News": 4200, "GitHub": 3400, "Apple": 2900]
        var airport = SpeedTestResult(time: Date().timeIntervalSince1970 - 26 * 3600, network: "Airport Wi-Fi")
        airport.direct.pages = ["Wikipedia": 900, "BBC News": 1300, "GitHub": 1000, "Apple": 800]
        airport.satmux.pages = ["Wikipedia": 850, "BBC News": 1150, "GitHub": 950, "Apple": 750]
        return [flight, earlier, airport]
    }

    static var live: [TunnelController.LiveSample] {
        let now = Date()
        return (0..<60).map { second in
            let wave = sin(Double(second) / 4)
            let burst = (38...42).contains(second) ? 18e6 : 0
            return TunnelController.LiveSample(time: now.addingTimeInterval(Double(second - 59)),
                                               rttMs: 118 + 9 * wave + Double(second % 7),
                                               downBps: 3e6 + 2e6 * abs(wave) + burst,
                                               upBps: 4e5 + 3e5 * abs(wave) + burst / 8)
        }
    }

    static var regions: RegionsInfo? {
        let cities: [(String, String, String, String, [Double], String)] = [
            ("us", "New York", "US", "North America", [40.74, -74.17], "off"),
            ("de", "Frankfurt", "DE", "Europe", [50.11, 8.68], "off"),
            ("usw", "Los Angeles", "US", "North America", [34.05, -118.24], "off"),
            ("sg", "Singapore", "SG", "Asia", [1.35, 103.82], "off"),
            ("jp", "Tokyo", "JP", "Asia", [35.68, 139.69], "on"), ("au", "Sydney", "AU", "Australia", [-33.87, 151.21], "off"),
            ("dfw", "Dallas", "US", "North America", [32.78, -96.80], "off"),
            ("gb", "London", "GB", "Europe", [51.51, -0.13], "off")]
        let regions = cities.map { c in
            ["key": c.0, "city": c.1, "country": c.2, "continent": c.3, "loc": c.4, "host": "\(c.0).\(host)",
             "port": 8444, "pin": String(repeating: "ab", count: 32), "state": c.5] as [String: Any]
        }
        let extra: [(String, String, String, String)] = [("icn", "Seoul", "KR", "Asia"), ("itm", "Osaka", "JP", "Asia"),
                                                         ("cdg", "Paris", "FR", "Europe"), ("yto", "Toronto", "CA", "North America")]
        let catalog = cities.map { ["key": $0.0, "city": $0.1, "country": $0.2, "continent": $0.3] }
            + extra.map { ["key": $0.0, "city": $0.1, "country": $0.2, "continent": $0.3] }
        let json: [String: Any] = ["regions": regions, "catalog": catalog, "recommended": cities.map(\.0), "max": 10,
                                   "default": "auto", "can_start": true, "available": true, "idle_minutes": 15]
        guard let data = try? JSONSerialization.data(withJSONObject: json) else { return nil }
        return try? JSONDecoder().decode(RegionsInfo.self, from: data)
    }

    /// The last hour as the relay would report it.
    static var relayStats: RelayStats? {
        let now = Date().timeIntervalSince1970
        let minutes = 0..<60
        let json: [String: Any] = [
            "minutes": 60, "server": "satmux 0.9.3", "uptime": 1_036_800, "now": now,
            "window": ["wire_up": 52_000_000, "wire_down": 244_000_000, "payload_up": 70_000_000,
                       "payload_down": 342_000_000, "dwire_up": 52_000_000, "dwire_down": 244_000_000,
                       "rtt_saved": 1_284, "tun_packets_up": 12_880, "tun_packets_down": 18_402, "drops": 3,
                       "handshakes": 38, "auth_failures": 0, "rtt_p50": 121.0, "rtt_p90": 188.0,
                       "connect_p50": 9.0, "connect_p90": 31.0],
            "series": ["t": minutes.map { now - Double(59 - $0) * 60 },
                       "payload": minutes.map { _ in 0 },
                       "wire": minutes.map { 4_000_000 + Double(($0 * 37) % 11) * 1_500_000 },
                       "tun_bytes": minutes.map { 1_000_000 + Double(($0 * 13) % 7) * 900_000 },
                       "rtt_p50": minutes.map { 115 + Double(($0 * 7) % 13) },
                       "rtt_p90": minutes.map { 150 + Double(($0 * 11) % 60) }],
            "places": ["relay": ["city": "Singapore", "country": "SG"],
                       "exits": [["carriers": 6, "geo": ["city": "Singapore", "country": "SG"]]]],
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: json) else { return nil }
        return try? RelayStats.decode(data)
    }
}
#endif
