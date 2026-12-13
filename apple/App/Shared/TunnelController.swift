import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxSpeedTest
import SatmuxTunnelCore
import SwiftUI

/// Owns the app's single VPN configuration: the Satmux link, the VPNs on this device, the exit;
/// connect, disconnect, show status.
@MainActor
final class TunnelController: ObservableObject {
    @Published var profile: Profile?
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var stats: TunnelStats?
    @Published var message: String?
    @Published var options = StoredProfile.Options()
    /// The VPNs on this device, in the order they are listed.
    @Published var vpns: [VPNProfile] = []
    /// The last minute of per-second samples for the Live statistics (newest last).
    @Published var live: [LiveSample] = []
    /// Where the home relay is ("Singapore"), from its statistics; nil until known.
    @Published var homePlace: String?
    /// This device's regions from the home relay (nil until fetched through the tunnel).
    @Published var regions: RegionsInfo?
    /// Connect time to each relay (lower-cased host), measured for the Exit screen.
    @Published var latencies: [String: Double] = [:]
    /// Whether each of the user's servers (lower-cased host) runs VPNs (`vpn=`); nil: not known yet.
    @Published var relayVPNSupport: [String: Bool] = [:]
    /// The state of each VPN the connected server runs (`RelayVPN.key` -> "up", "connecting", "error").
    @Published var relayVPNStates: [String: String] = [:]
    /// The tunnel session the server last got this device's VPN choice for (relay, address, reconnects).
    var relayVPNSession: String?
    var relayVPNChecked: Date?
    /// The speed test running in the tunnel extension (nil: none since the app opened).
    @Published var speedTestStatus: SpeedTestStatus?
    /// Finished speed tests, newest first (the last 10).
    @Published var speedTests: [SpeedTestResult] = []
    var speedTestTimer: Timer?
    /// This network shows a login page (hotel, airline): the app says so and offers to open it.
    @Published var loginPageNeeded = false
    /// The tunnel holds traffic: the internet works here but no relay answers (Can't Connect).
    @Published var cantConnect = false
    /// When Try Again was pressed: Can't Connect stays hidden while the tunnel tries.
    var cantConnectRetry: Date?
    var noCarriersSince: Date?
    var loginChecked: Date?
    /// Asked once per connection, so a relay with location lookups off is not asked every poll.
    var placeAsked = false
    var regionsAsked = false
    var latenciesMeasured: Date?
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

    var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    var statsTimer: Timer?
    private let secretAccount = "default"

    init() {
        #if DEBUG
        if DemoMode.isOn {   // made-up data for screenshots; never in a release build
            DemoMode.fill(self)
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

    #if DEBUG
    /// Demo mode: shown as connected.
    func demoConnected() { status = .connected }
    #endif

    var isConnected: Bool { status == .connected }
    var connectionSession: NETunnelProviderSession? { manager?.connection as? NETunnelProviderSession }
    var providerProtocol: NETunnelProviderProtocol? { manager?.protocolConfiguration as? NETunnelProviderProtocol }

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
            message = "Couldn’t save. \(error.localizedDescription)"
        }
    }

    var isBusy: Bool { [.connecting, .disconnecting, .reasserting].contains(status) }

    /// One VPN carries everything without Satmux (Can't Connect › Use <VPN>).
    var isDirect: Bool { options.directVPN != nil && isConnected }

    var statusText: String {
        switch status {
        case .connected:
            if cantConnect { return "Can’t Connect" }
            return stats?.carriersReady == 0 && !isDirect ? "Reconnecting…" : "Connected"
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnected, .invalid: return "Disconnected"
        @unknown default: return "Disconnected"
        }
    }

    var statusSymbol: String { isConnected && !cantConnect ? "checkmark.shield.fill" : "shield" }

    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first
            if let proto = providerProtocol {
                profile = StoredProfile.publicProfile(from: proto)
                options = StoredProfile.options(from: proto)
                vpns = StoredProfile.vpns(from: proto)
                await migrateIfNeeded()
            }
            refreshStatus()
        } catch {
            message = "Couldn’t read VPN settings. \(error.localizedDescription)"
        }
    }

    /// Accepts a `satmux://` link (pasted, scanned, or opened as a link). The VPNs and settings stay.
    func importProfile(_ text: String) async {
        do {
            let parsed = try Profile(uri: text)
            let ref = try StoredProfile.saveSecret(parsed.psk, account: secretAccount)
            let manager = self.manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
            proto.serverAddress = "\(parsed.host):\(parsed.port)"
            var cfg = StoredProfile.providerConfiguration(for: parsed, options: options)
            StoredProfile.store(vpns, into: &cfg)
            if let old = providerProtocol?.providerConfiguration { cfg[StoredProfile.keyVPNRefs] = old[StoredProfile.keyVPNRefs] }
            proto.providerConfiguration = cfg
            proto.passwordReference = ref
            proto.disconnectOnSleep = false
            proto.excludeLocalNetworks = options.allowLocalNetwork
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Satmux"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            self.manager = manager
            var shown = parsed
            shown.psk = Data()
            profile = shown
            message = nil
            refreshStatus()
        } catch is Profile.ParseError {
            message = "Not a Satmux link."
        } catch {
            message = "Couldn’t add link. \(error.localizedDescription)"
        }
    }

    func connect() {
        resumeOnDemand()
        guard let manager = manager else {
            message = "Add a Satmux link first."
            return
        }
        requestNotificationsIfNeeded()
        Task {
            do {
                if !manager.isEnabled {
                    manager.isEnabled = true
                    try await manager.saveToPreferences()
                    try await manager.loadFromPreferences()
                }
                try manager.connection.startVPNTunnel()
            } catch {
                message = "Couldn’t connect. \(error.localizedDescription)"
            }
        }
    }

    func disconnect() {
        pauseOnDemand()
        manager?.connection.stopVPNTunnel()
    }

    func restartTunnel() {
        guard let manager = manager else { return }
        manager.connection.stopVPNTunnel()
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            try? manager.connection.startVPNTunnel()
        }
    }

    /// Changes the stored configuration and saves it; a running tunnel restarts so it takes effect
    /// (unless `restart` is false: kept for the next start).
    func saveConfiguration(restart: Bool = true, _ change: (inout [String: Any], NETunnelProviderProtocol) -> Void) {
        guard let manager = manager, let proto = providerProtocol else { return }
        var cfg = proto.providerConfiguration ?? [:]
        change(&cfg, proto)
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
                message = "Couldn’t save. \(error.localizedDescription)"
            }
        }
    }

    /// Saves changed settings (a running tunnel restarts unless `restart` is false).
    func setOptions(_ new: StoredProfile.Options, restart: Bool = true) {
        guard new != options else { return }
        options = new
        saveConfiguration(restart: restart) { cfg, proto in
            StoredProfile.store(new, into: &cfg)
            proto.excludeLocalNetworks = new.allowLocalNetwork
        }
    }

    func reconnectCarriers() {
        try? connectionSession?.sendProviderMessage(Data("reconnect".utf8)) { _ in }
    }

    func removeProfile() async {
        disconnect()
        do {
            try await manager?.removeFromPreferences()
        } catch {
            message = "Couldn’t remove. \(error.localizedDescription)"
        }
        StoredProfile.deleteSecret(account: secretAccount)
        for vpn in vpns { StoredProfile.deleteSecret(account: StoredProfile.vpnAccount(vpn.id)) }
        manager = nil
        profile = nil
        vpns = []
        stats = nil
        refreshStatus()
    }

    func refreshStatus() {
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
                WidgetState(connected: false, place: exitName, ms: nil).save()
                stats = nil
                live = []
                cantConnect = false
                placeAsked = false
                regionsAsked = false
            }
        }
        Task { await checkNetworkChanged() }
    }
}
