import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxSpeedTest
import SatmuxTunnelCore
import SwiftUI

/// Owns the app's single VPN configuration: import a profile, connect, disconnect, show status.
@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var profile: Profile?
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var stats: TunnelStats?
    @Published var message: String?
    @Published private(set) var options = StoredProfile.Options()
    /// The server of the imported Amnezia profile (nil: none imported).
    @Published private(set) var amneziaServer: String?
    /// The last minute of per-second samples for the Live statistics (newest last).
    @Published private(set) var live: [LiveSample] = []
    /// Where the home relay is ("Singapore"), from its statistics; nil until known.
    @Published private(set) var homePlace: String?
    /// This device's regions from the home relay (nil until fetched through the tunnel).
    @Published var regions: RegionsInfo?
    /// The speed test running in the tunnel extension (nil: none since the app opened).
    @Published var speedTestStatus: SpeedTestStatus?
    /// Finished speed tests, newest first (the last 10).
    @Published var speedTests: [SpeedTestResult] = []
    var speedTestTimer: Timer?
    /// This network shows a login page (hotel, airline): the app says so and offers to open it.
    @Published var loginPageNeeded = false
    private var noCarriersSince: Date?
    private var loginChecked: Date?
    /// Polls every second instead of every two while the statistics screen is open.
    var fastPolling = false {
        didSet {
            guard fastPolling != oldValue, statsTimer != nil else { return }
            statsTimer?.invalidate()
            statsTimer = nil
            startStatsTimer()
        }
    }

    struct LiveSample: Identifiable, Equatable {
        let time: Date
        let rttMs: Double?
        /// Bits per second since the previous sample.
        let downBps: Double
        let upBps: Double
        var id: Date { time }
    }

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var statsTimer: Timer?
    private let secretAccount = "default"

    init() {
        #if DEBUG
        if DemoMode.isOn {   // made-up data for screenshots; never in a release build
            profile = DemoMode.profile
            status = .connected
            stats = DemoMode.stats
            live = DemoMode.live
            homePlace = "Singapore"
            regions = DemoMode.regions
            speedTests = DemoMode.speedTests
            loginPageNeeded = DemoMode.screen == "login"
            // every demo screen starts from the same state: Connect Automatically on, two networks
            UserDefaults.standard.set(true, forKey: "satmux.auto.on")
            UserDefaults.standard.set(["Home", "Office-5G"], forKey: "satmux.auto.trusted")
            amneziaServer = "home.example.com"
            options.homeNetwork = true
            return
        }
        #endif
        loadCachedRegions()
        loadSpeedTests()
        let center = NotificationCenter.default
        statusObserver = center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
        Task { await load() }
    }

    var isConnected: Bool { status == .connected }
    var connectionSession: NETunnelProviderSession? { manager?.connection as? NETunnelProviderSession }

    /// One controller for the app, its intents (Shortcuts, Siri) and the Mac menu bar.
    static let shared = TunnelController()

    /// Changes the VPN configuration (on-demand rules) and saves it.
    func updateManager(_ change: @escaping (NETunnelProviderManager) -> Void) async {
        guard let manager = manager else { return }
        change(manager)
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        } catch {
            message = "Couldn’t save the setting: \(error.localizedDescription)"
        }
    }
    var isBusy: Bool { [.connecting, .disconnecting, .reasserting].contains(status) }

    var statusText: String {
        switch status {
        case .connected: return stats?.carriersReady == 0 && !options.amneziaOnly ? "Reconnecting…" : "Connected"
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnected, .invalid: return "Not Connected"
        @unknown default: return "Not Connected"
        }
    }

    /// "Automatic" or "Home": the Location setting.
    var locationName: String { options.homeOnly ? "Home" : "Automatic" }

    /// Under the status: where the traffic leaves ("Singapore · Home", "Tokyo"), or the setting.
    var statusDetail: String? {
        guard profile != nil else { return nil }
        guard isConnected else { return isBusy ? nil : "Location: \(locationName)" }
        if options.amneziaOnly { return "Stealth Mode · Home" }
        let place = currentPlace
        if place == "Home" { return [homePlace, "Home"].compactMap { $0 }.joined(separator: " · ") }
        return place
    }

    /// "Home", or the city of the region this tunnel runs through.
    var currentPlace: String? {
        guard let profile = profile, let relay = stats?.relay, !relay.isEmpty else { return nil }
        if let region = regions?.regions.first(where: { $0.host.lowercased() == relay.lowercased() || $0.ip == relay }) {
            return region.city
        }
        return Places.name(for: relay, home: profile.host)
    }

    var statusSymbol: String { isConnected ? "checkmark.shield.fill" : "shield" }

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first
            if let proto = manager?.protocolConfiguration as? NETunnelProviderProtocol {
                profile = StoredProfile.publicProfile(from: proto)
                options = StoredProfile.options(from: proto)
                amneziaServer = proto.providerConfiguration?[StoredProfile.keyAmneziaRef] == nil ? nil
                    : proto.providerConfiguration?[StoredProfile.keyAmneziaServer] as? String ?? "home"
            }
            refreshStatus()
        } catch {
            message = "Couldn't read the VPN settings: \(error.localizedDescription)"
        }
    }

    /// Accepts a `satmux://` profile (pasted, scanned with the Camera app, or opened as a link).
    func importProfile(_ text: String) async {
        do {
            let parsed = try Profile(uri: text)
            let ref = try StoredProfile.saveSecret(parsed.psk, account: secretAccount)
            let manager = self.manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
            proto.serverAddress = "\(parsed.host):\(parsed.port)"
            var cfg = StoredProfile.providerConfiguration(for: parsed, options: options)
            if let old = (self.manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration {
                for key in [StoredProfile.keyAmneziaRef, StoredProfile.keyAmneziaServer] { cfg[key] = old[key] }
            }
            proto.providerConfiguration = cfg
            proto.passwordReference = ref
            proto.disconnectOnSleep = false
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Satmux – \(parsed.displayName)"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            self.manager = manager
            var shown = parsed
            shown.psk = Data()
            profile = shown
            message = "Profile added for \(parsed.displayName)."
            refreshStatus()
        } catch let error as Profile.ParseError {
            message = "That isn't a valid Satmux profile."
        } catch {
            message = "Couldn't save the profile: \(error.localizedDescription)"
        }
    }

    func connect() {
        resumeOnDemand()
        guard let manager = manager else {
            message = "Add a profile first."
            return
        }
        Task {
            do {
                if !manager.isEnabled {
                    manager.isEnabled = true
                    try await manager.saveToPreferences()
                    try await manager.loadFromPreferences()
                }
                try manager.connection.startVPNTunnel()
            } catch {
                message = "Couldn't connect: \(error.localizedDescription)"
            }
        }
    }

    func disconnect() {
        pauseOnDemand()
        manager?.connection.stopVPNTunnel()
    }

    /// Keeps an AmneziaWG client config (exported by the Amnezia app or a router) for the home network
    /// and the "Amnezia only" mode. The config holds a private key: it goes to the keychain.
    func importAmnezia(_ text: String) async {
        guard StoredProfile.isAmneziaConfig(text) else {
            message = "That isn't a home network profile."
            return
        }
        guard let manager = manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
            message = "Add this device's Satmux profile first, then the home network profile."
            return
        }
        do {
            let ref = try StoredProfile.saveSecret(Data(text.utf8), account: StoredProfile.amneziaAccount)
            var cfg = proto.providerConfiguration ?? [:]
            cfg[StoredProfile.keyAmneziaRef] = ref
            let server = StoredProfile.amneziaServer(in: text) ?? "home"
            cfg[StoredProfile.keyAmneziaServer] = server
            cfg[StoredProfile.keyHomeNetwork] = true
            proto.providerConfiguration = cfg
            manager.protocolConfiguration = proto
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            amneziaServer = server
            options.homeNetwork = true
            message = "Home network profile added. Home network is on."
            if isConnected || isBusy { restartTunnel() }
        } catch {
            message = "Couldn't save the home network profile: \(error.localizedDescription)"
        }
    }

    func removeAmnezia() async {
        guard let manager = manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        StoredProfile.deleteSecret(account: StoredProfile.amneziaAccount)
        var cfg = proto.providerConfiguration ?? [:]
        for key in [StoredProfile.keyAmneziaRef, StoredProfile.keyAmneziaServer] { cfg.removeValue(forKey: key) }
        cfg[StoredProfile.keyHomeNetwork] = false
        cfg[StoredProfile.keyAmneziaOnly] = false
        proto.providerConfiguration = cfg
        manager.protocolConfiguration = proto
        try? await manager.saveToPreferences()
        amneziaServer = nil
        options.homeNetwork = false
        options.amneziaOnly = false
        if isConnected || isBusy { restartTunnel() }
    }

    private func restartTunnel() {
        guard let manager = manager else { return }
        manager.connection.stopVPNTunnel()
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            try? manager.connection.startVPNTunnel()
        }
    }

    /// Saves a changed setting; a running tunnel restarts so it takes effect (unless `restart` is
    /// false: kept for the next start).
    func setOptions(_ new: StoredProfile.Options, restart: Bool = true) {
        guard new != options else { return }
        options = new
        guard let manager = manager, let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        var cfg = proto.providerConfiguration ?? [:]
        StoredProfile.store(new, into: &cfg)
        proto.providerConfiguration = cfg
        manager.protocolConfiguration = proto
        let wasRunning = restart && (isConnected || isBusy)
        Task {
            do {
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
                if wasRunning {
                    manager.connection.stopVPNTunnel()
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    try manager.connection.startVPNTunnel()
                }
            } catch {
                message = "Couldn't save the setting: \(error.localizedDescription)"
            }
        }
    }

    func reconnectCarriers() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data("reconnect".utf8)) { _ in }
    }

    func removeProfile() async {
        disconnect()
        do {
            try await manager?.removeFromPreferences()
        } catch {
            message = "Couldn't remove the VPN configuration: \(error.localizedDescription)"
        }
        StoredProfile.deleteSecret(account: secretAccount)
        StoredProfile.deleteSecret(account: StoredProfile.amneziaAccount)
        manager = nil
        profile = nil
        amneziaServer = nil
        stats = nil
        refreshStatus()
    }

    private func refreshStatus() {
        let previous = status
        status = manager?.connection.status ?? .invalid
        if status == .connected, (stats?.carriersReady ?? 1) > 0 { loginPageNeeded = false }
        if status == .connecting {
            Task {   // still connecting after 8 s: maybe a login page is in the way
                try? await Task.sleep(nanoseconds: 8_000_000_000)
                if self.status == .connecting { await self.probeLoginPageDirectly() }
            }
        } else if status == .disconnected, previous == .connecting {
            Task { await self.probeLoginPageDirectly() }   // the tunnel gave up
        }
        if status == .connected || status == .reasserting {
            startStatsTimer()
        } else {
            statsTimer?.invalidate()
            statsTimer = nil
            if status == .disconnected {
                WidgetState(connected: false, place: locationName, ms: nil).save()
                stats = nil
                live = []
                placeAsked = false
                regionsAsked = false
            }
        }
    }

    /// The widgets show the round trip; they are redrawn only when it moved by a quarter or more.
    private func updateWidgetRoundTrip(_ rtt: Double?) {
        guard let rtt = rtt, var state = WidgetState.load(), state.connected else { return }
        let ms = Int(rtt.rounded())
        if let old = state.ms, abs(Double(ms - old)) < Double(max(old, 1)) * 0.25 { return }
        state.ms = ms
        state.save()
    }

    private func startStatsTimer() {
        guard statsTimer == nil else { return }
        pollStats()
        statsTimer = Timer.scheduledTimer(withTimeInterval: fastPolling ? 1 : 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.pollStats() }
        }
    }

    private func pollStats() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data("stats".utf8)) { [weak self] data in
            guard let data = data, let stats = try? JSONDecoder().decode(TunnelStats.self, from: data) else { return }
            Task { @MainActor in self?.received(stats) }
        }
    }

    private func received(_ new: TunnelStats) {
        let now = Date()
        var down = 0.0, up = 0.0
        if let old = stats, let last = live.last {
            let seconds = max(0.5, now.timeIntervalSince(last.time))
            down = Double(max(0, new.bytesDown - old.bytesDown)) * 8 / seconds
            up = Double(max(0, new.bytesUp - old.bytesUp)) * 8 / seconds
        }
        stats = new
        updateWidgetRoundTrip(new.rttMs)
        if new.carriersReady > 0 || options.amneziaOnly {
            noCarriersSince = nil
            loginPageNeeded = false
        } else {
            let since = noCarriersSince ?? now
            noCarriersSince = since
            if now.timeIntervalSince(since) > 10, now.timeIntervalSince(loginChecked ?? .distantPast) > 20 {
                loginChecked = now
                checkForLoginPage()
            }
        }
        live.append(LiveSample(time: now, rttMs: new.rttMs, downBps: down, upBps: up))
        live.removeAll { now.timeIntervalSince($0.time) > 60 }
        if homePlace == nil, let url = new.statsURL { fetchHomePlace(statsURL: url) }
        if regions == nil, let url = new.statsURL, !regionsAsked {
            regionsAsked = true
            Task { await fetchRegions(statsURL: url) }
        }
    }

    /// Asked once per connection, so a relay with location lookups off is not asked every poll.
    private var placeAsked = false
    var regionsAsked = false

    /// The relay knows where it is (its statistics name its city); asked once per launch.
    private func fetchHomePlace(statsURL: String) {
        guard !placeAsked, let url = RelayStats.endpoint(statsURL: statsURL, minutes: 5) else { return }
        placeAsked = true
        Task {
            guard let (data, _) = try? await URLSession.shared.data(from: url),
                  let relayStats = try? RelayStats.decode(data) else { return }
            homePlace = relayStats.places.relay?.city ?? relayStats.places.relay?.placeName()
        }
    }

    /// Jitter over the live samples: the mean change between consecutive latency readings.
    var jitterMs: Double? {
        let rtts = live.compactMap(\.rttMs)
        guard rtts.count > 2 else { return nil }
        let steps = zip(rtts, rtts.dropFirst()).map { abs($1 - $0) }
        return steps.reduce(0, +) / Double(steps.count)
    }
}
