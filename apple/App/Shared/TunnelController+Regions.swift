import Foundation
import Network
import NetworkExtension
import SatmuxProtocol
#if os(iOS)
import UIKit
#else
import AppKit
#endif

/// Location: Automatic, Home or one region. The device's default comes from its Satmux server
/// (set per device on the page); picking something here overrides it on this device.
extension TunnelController {
    private static let overrideKey = "satmux.location.overridden"
    private static let regionsCacheKey = "satmux.regions.cache"

    /// The last region list, so Location shows regions while disconnected.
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

    /// "auto", "home" or a region key.
    var locationKey: String { options.region?.key ?? (options.homeOnly ? "home" : "auto") }

    func fetchRegions(statsURL: String? = nil) async {
        guard let base = statsURL ?? stats?.statsURL,
              let url = RegionsInfo.endpoint(statsURL: base, path: "regions.json") else { return }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let info = try? JSONDecoder().decode(RegionsInfo.self, from: data), info.available else { return }
        regions = info
        UserDefaults.standard.set(data, forKey: Self.regionsCacheKey)
        if !locationOverridden, info.default != locationKey {
            apply(location: info.default, byUser: false)
        }
        if let chosen = options.region, let fresh = info.region(chosen.key)?.chosen, fresh != chosen {
            var opts = options   // the region's address or pin changed: keep the setting current
            opts.region = fresh
            setOptions(opts)
        }
        if let starting = startingRegion, let ready = info.region(starting), ready.isOn {
            startingRegion = nil
            apply(location: starting, byUser: true)
            if !appIsActive { notify("\(ready.city) is ready", "You’re connected through \(ready.city).") }
        } else if startingRegion == nil, isConnected, let chosen = options.region,
                  let region = info.region(chosen.key), !region.isOn, info.canStart {
            // The chosen region is off (picked while disconnected, or turned off while unused): the
            // tunnel fell back to Home, so start it from here and switch when it is ready.
            start(region: region)
        }
    }

    /// Picked on the Location screen. While disconnected it is only remembered: Connect goes to the
    /// region if it is on, else starts it through Home.
    func choose(location key: String) {
        guard key != "auto", key != "home", let region = regions?.region(key) else {
            startingRegion = nil
            apply(location: key, byUser: true)
            return
        }
        if region.isOn || !isConnected {
            startingRegion = nil
            apply(location: key, byUser: true)
            return
        }
        guard regions?.canStart == true else {
            message = "\(region.city) is off. Ask the owner of your Satmux server to start it."
            return
        }
        start(region: region)
    }

    private func start(region: RegionsInfo.Region) {
        let key = region.key
        startingRegion = key
        requestNotificationsIfNeeded()
        Task {
            await post("regions/start", body: ["region": key])
            for _ in 0..<40 where startingRegion == key {   // up to about 3 minutes
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                await fetchRegions()
            }
            if startingRegion == key {
                startingRegion = nil
                message = "\(region.city) didn’t start. Try again in a few minutes."
                if !appIsActive { notify("\(region.city) didn’t start", "Try again in a few minutes.") }
            }
        }
    }

    /// Turns a running region off now (the server's idle stop would take 15 minutes). If this
    /// device is on it, the tunnel moves to Home first.
    func turnOff(region key: String) {
        if locationKey == key { apply(location: "home", byUser: true) }
        Task {
            await post("regions/stop", body: ["region": key])
            for _ in 0..<8 {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                await fetchRegions()
                if regions?.region(key)?.isOn != true { return }
            }
        }
    }

    /// The device's default, from its Satmux server.
    func useDefaultLocation() {
        guard let info = regions else { return }
        locationOverridden = false
        apply(location: info.default, byUser: false)
    }

    func saveRegionList(_ keys: [String]) async {
        await post("regions/choose", body: ["regions": keys])
        for _ in 0..<12 {   // the server applies it within half a minute
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            await fetchRegions()
            if regions?.regions.map(\.key) == keys { return }
        }
    }

    private func apply(location key: String, byUser: Bool) {
        var opts = options
        switch key {
        case "auto":
            opts.region = nil
            opts.homeOnly = false
        case "home":
            opts.region = nil
            opts.homeOnly = true
        default:
            guard let chosen = regions?.region(key)?.chosen else { return }
            opts.region = chosen
            opts.homeOnly = false
        }
        if byUser { locationOverridden = key != regions?.default }
        setOptions(opts)
    }

    private func post(_ path: String, body: [String: Any]) async {
        guard let base = stats?.statsURL, let url = RegionsInfo.endpoint(statsURL: base, path: path) else { return }
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        if let (_, response) = try? await URLSession.shared.data(for: request),
           let code = (response as? HTTPURLResponse)?.statusCode, code >= 400 {
            message = code == 403 ? "This device can’t change regions. The owner of your Satmux server can allow it."
                : "The server didn’t accept that."
        }
    }

    // MARK: latency

    /// Measured for regions that are on (TCP connect time, from the tunnel extension so it is the
    /// direct path), estimated from the distance for the others.
    func latency(for region: RegionsInfo.Region) -> (ms: Double, estimated: Bool)? {
        if region.isOn, let ms = regionLatency[region.key] { return (ms, false) }
        guard let loc = region.loc, let rtt = stats?.rttMs, let home = homeLoc else { return nil }
        return (LatencyEstimate.ms(homeRTT: rtt, exit: exitLoc ?? home, home: home, region: loc), true)
    }

    func measureRegions() {
        guard let session = connectionSession else { return }
        for region in regions?.regions ?? [] where region.isOn {
            let message = Data("probe \(region.host) \(region.port)".utf8)
            try? session.sendProviderMessage(message) { [weak self] data in
                guard let data = data, let ms = Double(String(decoding: data, as: UTF8.self)) else { return }
                Task { @MainActor in self?.regionLatency[region.key] = ms }
            }
        }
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

/// City names for region keys, until the server's list is known.
enum RegionNames {
    static let cities = ["nl": "Amsterdam", "de": "Frankfurt", "gb": "London", "fr": "Paris", "us": "New York",
                         "usw": "Los Angeles", "sg": "Singapore", "jp": "Tokyo", "au": "Sydney", "in": "Mumbai",
                         "dfw": "Dallas", "hnl": "Honolulu", "icn": "Seoul"]

    static func city(_ key: String) -> String { cities[key] ?? key.uppercased() }
}
