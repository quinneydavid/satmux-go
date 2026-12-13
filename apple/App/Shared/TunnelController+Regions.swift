import Foundation
import Network
import NetworkExtension
import SatmuxProtocol
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// Location: Automatic or Home. The device's default comes from its Satmux server (set per device
/// on the page); picking one here overrides it on this device. Cloud regions are never picked: in
/// Automatic the tunnel uses the nearest relay that answers.
extension TunnelController {
    private static let overrideKey = "satmux.location.overridden"
    private static let regionsCacheKey = "satmux.regions.cache"

    /// The last region list, so the relay in use has a city name while the list is fetched.
    func loadCachedRegions() {
        guard regions == nil, let data = UserDefaults.standard.data(forKey: Self.regionsCacheKey),
              let info = try? JSONDecoder().decode(RegionsInfo.self, from: data) else { return }
        regions = info
    }

    /// True once the user picked a location on this device; then the server's default is not applied.
    var locationOverridden: Bool {
        get { UserDefaults.standard.bool(forKey: Self.overrideKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.overrideKey) }
    }

    /// "auto" or "home".
    var locationKey: String { options.homeOnly ? "home" : "auto" }

    func fetchRegions(statsURL: String? = nil) async {
        guard let base = statsURL ?? stats?.statsURL,
              let url = RegionsInfo.endpoint(statsURL: base, path: "regions.json") else { return }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let info = try? JSONDecoder().decode(RegionsInfo.self, from: data), info.available else { return }
        regions = info
        UserDefaults.standard.set(data, forKey: Self.regionsCacheKey)
        if !locationOverridden, info.locationDefault != locationKey {
            apply(location: info.locationDefault, byUser: false)
        }
    }

    /// Picked on the Location screen, the menu bar or a shortcut: "auto" or "home".
    func choose(location key: String) {
        apply(location: key, byUser: true)
    }

    /// The device's default, from its Satmux server.
    func useDefaultLocation() {
        guard let info = regions else { return }
        locationOverridden = false
        apply(location: info.locationDefault, byUser: false)
    }

    private func apply(location key: String, byUser: Bool) {
        var opts = options
        opts.region = nil
        opts.regionStart = nil
        opts.homeOnly = key == "home"
        if byUser { locationOverridden = key != regions?.locationDefault }
        setOptions(opts)
    }
}

extension TunnelController {
    var appIsActive: Bool {
        #if os(iOS)
        return UIApplication.shared.applicationState == .active
        #else
        return NSApp.isActive
        #endif
    }
}
