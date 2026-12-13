import Foundation
import NetworkExtension
import UserNotifications
#if os(iOS)
import UIKit
#else
import AppKit
import CoreWLAN
#endif

/// Connect On Demand (on-demand rules), Wi-Fi login pages, and notifications.
extension TunnelController {
    private static let autoKey = "satmux.auto.on"
    private static let trustedKey = "satmux.auto.trusted"
    private static let pausedKey = "satmux.auto.paused"
    private static let resumeKey = "satmux.login.resume"

    // MARK: Connect On Demand

    var autoConnect: Bool { UserDefaults.standard.bool(forKey: Self.autoKey) }

    /// Wi-Fi networks (SSIDs) where Satmux stays off unless connected by hand.
    var trustedNetworks: [String] { UserDefaults.standard.stringArray(forKey: Self.trustedKey) ?? [] }

    func setAutoConnect(_ on: Bool) {
        UserDefaults.standard.set(on, forKey: Self.autoKey)
        UserDefaults.standard.set(false, forKey: Self.pausedKey)
        objectWillChange.send()
        Task { await applyOnDemand() }
    }

    func setTrustedNetworks(_ names: [String]) {
        var clean: [String] = []
        for name in names.map({ $0.trimmingCharacters(in: .whitespaces) }) where !name.isEmpty && !clean.contains(name) {
            clean.append(name)
        }
        UserDefaults.standard.set(clean, forKey: Self.trustedKey)
        objectWillChange.send()
        Task { await applyOnDemand() }
    }

    /// On-demand rules: stay off on the trusted Wi-Fi networks, connect everywhere else.
    func applyOnDemand() async {
        let on = autoConnect && !UserDefaults.standard.bool(forKey: Self.pausedKey)
        var rules: [NEOnDemandRule] = []
        if let bypass = UserDefaults.standard.string(forKey: Self.bypassNetworkKey) {   // Use Without Satmux
            let skip = NEOnDemandRuleDisconnect()
            if bypass.hasPrefix("wifi:") {
                skip.interfaceTypeMatch = .wiFi
                skip.ssidMatch = [String(bypass.dropFirst(5))]
            } else {
                #if os(iOS)
                skip.interfaceTypeMatch = .cellular
                #else
                skip.interfaceTypeMatch = .ethernet
                #endif
            }
            rules.append(skip)
        }
        if !trustedNetworks.isEmpty {
            let stay = NEOnDemandRuleDisconnect()
            stay.interfaceTypeMatch = .wiFi
            stay.ssidMatch = trustedNetworks
            rules.append(stay)
        }
        let connect = NEOnDemandRuleConnect()
        connect.interfaceTypeMatch = .any
        rules.append(connect)
        await updateManager { manager in
            manager.onDemandRules = rules
            manager.isOnDemandEnabled = on
        }
    }

    /// Disconnect by hand: Connect On Demand pauses until the next Connect (otherwise the
    /// system would reconnect at once).
    func pauseOnDemand() {
        guard autoConnect else { return }
        UserDefaults.standard.set(true, forKey: Self.pausedKey)
        Task { await applyOnDemand() }
    }

    func resumeOnDemand() {
        guard autoConnect, UserDefaults.standard.bool(forKey: Self.pausedKey) else { return }
        UserDefaults.standard.set(false, forKey: Self.pausedKey)
        Task { await applyOnDemand() }
    }

    /// The Wi-Fi network this device is on. The system tells only with location access in some
    /// cases (always on the Mac); with `ask`, that is asked for once and the name read again.
    func currentWiFiName(ask: Bool = false) async -> String? {
        if let name = await readWiFiName() { return name }
        guard ask else { return nil }
        await LocationPermission.shared.requestIfNeeded()
        return await readWiFiName()
    }

    private func readWiFiName() async -> String? {
        #if os(iOS)
        return await withCheckedContinuation { done in
            NEHotspotNetwork.fetchCurrent { network in done.resume(returning: network?.ssid) }
        }
        #else
        return CWWiFiClient.shared().interface()?.ssid()
        #endif
    }

    /// Adds the current Wi-Fi network to the trusted list; false when its name can't be read.
    func addCurrentNetwork() async -> Bool {
        guard let name = await currentWiFiName(ask: true) else { return false }
        setTrustedNetworks(trustedNetworks + [name])
        return true
    }

    // MARK: Wi-Fi login pages

    /// Asks the tunnel (whose own connections bypass the VPN) whether this network shows a login
    /// page. Called when the carriers don't come up.
    func checkForLoginPage() {
        guard let session = connectionSession else { return }
        try? session.sendProviderMessage(Data("captive".utf8)) { [weak self] data in
            let answer = data.map { String(decoding: $0, as: UTF8.self) }
            Task { @MainActor in self?.loginPageNeeded = answer == "portal" }
        }
    }

    /// The same check from the app, for when the tunnel is not up (still connecting, or it gave up):
    /// then the app's own requests do not go through the VPN.
    func probeLoginPageDirectly() async {
        guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else { return }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        config.connectionProxyDictionary = [:]
        guard let (data, _) = try? await URLSession(configuration: config).data(from: url) else { return }
        loginPageNeeded = !String(decoding: data, as: UTF8.self).contains("<TITLE>Success</TITLE>")
    }

    /// Pauses Satmux, opens the network's login page in the browser, and reconnects when the app
    /// is opened again.
    func openLoginPage() {
        UserDefaults.standard.set(true, forKey: Self.resumeKey)
        disconnect()
        loginPageNeeded = false
        guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else { return }
        #if os(iOS)
        UIApplication.shared.open(url)
        #else
        NSWorkspace.shared.open(url)
        #endif
    }

    /// The app is in front again: after a login page, connect.
    func appBecameActive() {
        guard UserDefaults.standard.bool(forKey: Self.resumeKey) else { return }
        UserDefaults.standard.set(false, forKey: Self.resumeKey)
        connect()
    }

    // MARK: Notifications

    func requestNotificationsIfNeeded() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func notify(_ title: String, _ body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
