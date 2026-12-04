import SatmuxProtocol
import SatmuxTunnelCore
import SwiftUI

/// Automatic, Home, or one of this device's regions, with latency; regions that are off start when
/// chosen. Choose Regions… edits the device's list (up to 10).
struct LocationView: View {
    @EnvironmentObject var controller: TunnelController
    @State private var confirmOff: RegionsInfo.Region?
    @State private var confirmStart: RegionsInfo.Region?

    var body: some View {
        Form {
            if let starting = controller.startingRegion {
                Section {
                    HStack(spacing: 12) {
                        ProgressView()
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Starting \(controller.regions?.region(starting)?.city ?? RegionNames.city(starting))…")
                                .font(.headline)
                            Text("About 2 minutes. Home stays connected until then.")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            Section {
                row(key: "auto", title: "Automatic", detail: automaticDetail, latency: nil)
                row(key: "home", title: "Home", detail: controller.homePlace ?? controller.profile?.host,
                    latency: controller.stats?.rttMs.map { (ms: $0, estimated: false) })
            } footer: {
                Text("Automatic uses the fastest server. Home always exits through your home connection, "
                     + "with the same IP address and country.")
            }
            if let info = controller.regions, !info.regions.isEmpty {
                Section {
                    ForEach(sorted(info.regions)) { region in
                        row(key: region.key, title: region.city,
                            detail: [region.countryName, region.isOn ? "On" : region.isStarting ? "Starting…" : "Off"]
                                .compactMap { $0 }.joined(separator: " · "),
                            latency: controller.latency(for: region))
                        .swipeActions(edge: .trailing) {
                            if info.canStart, region.isOn || region.isStarting {
                                Button("Turn Off", role: .destructive) { confirmOff = region }
                            }
                        }
                        .contextMenu {
                            if info.canStart, region.isOn || region.isStarting {
                                Button("Turn Off \(region.city)", role: .destructive) { confirmOff = region }
                            }
                        }
                    }
                } header: {
                    Text("Regions")
                } footer: {
                    Text("Regions that are off start in about 2 minutes. They turn off \(info.idleMinutes) minutes after you disconnect"
                         + (info.canStart ? ", or swipe one to turn it off now." : "."))
                }
                if info.canStart {
                    Section {
                        NavigationLink("Choose Regions…") { ChooseRegionsView() }
                    }
                }
                if controller.locationOverridden, info.default != controller.locationKey {
                    Section {
                        Button("Use Default (\(defaultName(info)))") { controller.useDefaultLocation() }
                    } footer: {
                        Text("Set for this device on your Satmux server page.")
                    }
                }
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Location")
        .confirmationDialog("Start \(confirmStart?.city ?? "")?", isPresented: Binding(
            get: { confirmStart != nil }, set: { if !$0 { confirmStart = nil } }), titleVisibility: .visible) {
            Button("Start") {
                if let region = confirmStart { controller.choose(location: region.key) }
                confirmStart = nil
            }
        } message: {
            Text((controller.isConnected ? "" : "It starts when you connect. ")
                 + "It takes about 2 minutes. It turns off \(controller.regions?.idleMinutes ?? 15) minutes after you disconnect.")
        }
        .confirmationDialog("Turn off \(confirmOff?.city ?? "")?", isPresented: Binding(
            get: { confirmOff != nil }, set: { if !$0 { confirmOff = nil } }), titleVisibility: .visible) {
            Button("Turn Off", role: .destructive) {
                if let region = confirmOff { controller.turnOff(region: region.key) }
                confirmOff = nil
            }
        } message: {
            Text("Devices using it switch to Home.")
        }
        .task {
            await controller.fetchRegions()
            controller.measureRegions()
        }
    }

    /// "Fastest available server", plus where it is connected now when Automatic is on.
    private var automaticDetail: String {
        guard controller.locationKey == "auto", controller.isConnected, let place = controller.currentPlace else {
            return "Fastest available server"
        }
        return "Fastest available server · using \(place)"
    }

    /// Regions that are on first (the one in use is easy to find), then starting, then by latency.
    private func sorted(_ regions: [RegionsInfo.Region]) -> [RegionsInfo.Region] {
        func rank(_ r: RegionsInfo.Region) -> Int { r.isOn ? 0 : r.isStarting ? 1 : 2 }
        return regions.sorted {
            (rank($0), controller.latency(for: $0)?.ms ?? .infinity) < (rank($1), controller.latency(for: $1)?.ms ?? .infinity)
        }
    }

    private func defaultName(_ info: RegionsInfo) -> String {
        switch info.default {
        case "auto": return "Automatic"
        case "home": return "Home"
        default: return info.region(info.default)?.city ?? RegionNames.city(info.default)
        }
    }

    private func row(key: String, title: String, detail: String?, latency: (ms: Double, estimated: Bool)?) -> some View {
        Button {
            // a region that is off costs money once started: ask first (when connected it starts now;
            // when not, it starts on Connect)
            if let region = controller.regions?.region(key), !region.isOn, !region.isStarting,
               controller.regions?.canStart == true {
                confirmStart = region
            } else {
                controller.choose(location: key)
            }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    if let detail = detail {
                        Text(detail).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if let latency = latency {
                    Text((latency.estimated ? "≈ " : "") + "\(Int(latency.ms.rounded())) ms")
                        .font(.subheadline).monospacedDigit()
                        .foregroundStyle(latency.estimated ? .secondary : .primary)
                }
                Image(systemName: "checkmark").fontWeight(.semibold)
                    .foregroundStyle(Color.accentColor)
                    .opacity(controller.locationKey == key || controller.startingRegion == key ? 1 : 0)
                    .accessibilityHidden(controller.locationKey != key)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(controller.locationKey == key ? .isSelected : [])
    }
}

/// Which regions this device offers (up to 10), recommended ones first.
struct ChooseRegionsView: View {
    @EnvironmentObject var controller: TunnelController
    @Environment(\.dismiss) private var dismiss
    @State private var selected: [String] = []
    @State private var search = ""
    @State private var saving = false

    var body: some View {
        let info = controller.regions
        let max = info?.max ?? 10
        Form {
            Section {
                Text("\(selected.count) of \(max) selected").foregroundStyle(.secondary)
            } footer: {
                Text("★ Recommended: near where satellite Wi-Fi reaches the internet.")
            }
            ForEach(groups(info), id: \.0) { group in
                Section(group.0) {
                    ForEach(group.1) { place in
                        Button {
                            toggle(place.key, max: max)
                        } label: {
                            HStack {
                                Text(place.city).foregroundStyle(.primary)
                                if info?.recommended.contains(place.key) == true {
                                    Text("★").foregroundStyle(.secondary).accessibilityLabel("Recommended")
                                }
                                Spacer()
                                if selected.contains(place.key) {
                                    Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(Color.accentColor)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(!selected.contains(place.key) && selected.count >= max)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .searchable(text: $search)
        .navigationTitle("Regions")
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                if saving {
                    ProgressView()
                } else {
                    Button("Done") {
                        saving = true
                        Task {
                            await controller.saveRegionList(selected)
                            saving = false
                            dismiss()
                        }
                    }
                    .disabled(selected.isEmpty || selected == controller.regions?.regions.map(\.key))
                }
            }
        }
        .onAppear { selected = controller.regions?.regions.map(\.key) ?? [] }
    }

    private func toggle(_ key: String, max: Int) {
        if let index = selected.firstIndex(of: key) {
            selected.remove(at: index)
        } else if selected.count < max {
            selected.append(key)
        }
    }

    /// "Recommended" first, then by continent; filtered by the search text.
    private func groups(_ info: RegionsInfo?) -> [(String, [RegionsInfo.Place])] {
        guard let info = info else { return [] }
        let matches = info.catalog.filter {
            search.isEmpty || $0.city.localizedCaseInsensitiveContains(search)
                || ($0.country.flatMap { Locale.current.localizedString(forRegionCode: $0) } ?? "")
                    .localizedCaseInsensitiveContains(search)
        }
        let recommended = info.recommended.compactMap { key in matches.first { $0.key == key } }
        var out: [(String, [RegionsInfo.Place])] = recommended.isEmpty ? [] : [("Recommended", recommended)]
        var continents: [String] = []
        for place in matches where !continents.contains(place.continent ?? "Other") {
            continents.append(place.continent ?? "Other")
        }
        for continent in continents {
            let places = matches.filter { ($0.continent ?? "Other") == continent && !info.recommended.contains($0.key) }
            if !places.isEmpty { out.append((continent, places)) }
        }
        return out
    }
}

/// This device's profile and the home network profile: what they are, replace or remove them.
struct ProfilesView: View {
    @EnvironmentObject var controller: TunnelController
    @State private var confirmRemoveDevice = false
    @State private var confirmRemoveHome = false

    var body: some View {
        Form {
            if let profile = controller.profile {
                Section {
                    LabeledContent("Name", value: profile.displayName)
                    LabeledContent("Server", value: profile.host)
                    if !profile.relays.isEmpty {
                        LabeledContent("Regions", value: "\(profile.relays.count)")
                    }
                    LabeledContent("Certificate") {
                        Text(profile.pinSummary).font(.callout.monospaced())
                    }
                } header: {
                    Text(Self.deviceHeader)
                } footer: {
                    Text("Satmux only connects to a server with this certificate.")
                }
                Section {
                    AddProfileMenu { Text("Replace Profile") }
                    Button("Remove Profile", role: .destructive) { confirmRemoveDevice = true }
                }
            } else {
                Section {
                    AddProfileMenu { Text("Add Profile…") }
                } header: {
                    Text(Self.deviceHeader)
                } footer: {
                    Text("The QR code is on your Satmux server page.")
                }
            }
            if let server = controller.amneziaServer {
                Section {
                    LabeledContent("Server", value: server)
                    LabeledContent("Type", value: "AmneziaWG")
                } header: {
                    Text("Home Network")
                } footer: {
                    Text("Stored in the keychain on this device.")
                }
                Section {
                    AddProfileMenu { Text("Replace Home Network Profile") }
                    Button("Remove Home Network Profile", role: .destructive) { confirmRemoveHome = true }
                }
            } else if controller.profile != nil {
                Section {
                    AddProfileMenu { Text("Add Home Network Profile…") }
                } header: {
                    Text("Home Network")
                } footer: {
                    Text("The AmneziaWG profile from your router.")
                }
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Profiles")
        .confirmationDialog("Remove this device’s profile?", isPresented: $confirmRemoveDevice, titleVisibility: .visible) {
            Button("Remove Profile", role: .destructive) { Task { await controller.removeProfile() } }
        } message: {
            Text("Satmux disconnects and deletes this device’s key. You can add the profile again from your Satmux server page.")
        }
        .confirmationDialog("Remove the home network profile?", isPresented: $confirmRemoveHome, titleVisibility: .visible) {
            Button("Remove Profile", role: .destructive) { Task { await controller.removeAmnezia() } }
        }
    }

    static var deviceHeader: String {
        #if os(iOS)
        return "This Device"
        #else
        return "This Mac"
        #endif
    }
}

/// The connection's numbers, the activity log and the Local HTTPS Proxy switch.
struct DiagnosticsView: View {
    @EnvironmentObject var controller: TunnelController
    /// On the Mac, Statistics and Advanced are pages of their own in the Settings window.
    var compact = false

    var body: some View {
        Form {
            #if os(iOS)
            Section {
                NavigationLink("Statistics", value: Screen.statistics)
            }
            #endif
            if let stats = controller.stats {
                Section("Connection") { ConnectionRows(stats: stats) }
                if let events = stats.events, !events.isEmpty {
                    Section("Activity") {
                        ForEach(Array(events.prefix(30).enumerated()), id: \.offset) { _, line in
                            Text(line).font(.caption.monospaced()).textSelection(.enabled)
                        }
                    }
                }
            } else {
                Section("Connection") {
                    Text("Connect to see connection details.").foregroundStyle(.secondary)
                }
            }
            if !compact {
                AdvancedSection()
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Diagnostics")
    }
}

struct AdvancedSection: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Section {
            Toggle("Local HTTPS Proxy", isOn: controller.binding(\.fastWeb))
        } header: {
            Text("Advanced")
        } footer: {
            Text("Proxies HTTPS through the relay as 0-RTT streams. Turn off to troubleshoot apps that reject a system proxy.")
        }
    }
}

struct ConnectionRows: View {
    @EnvironmentObject var controller: TunnelController
    let stats: TunnelStats

    var body: some View {
        Group {
            if let relay = stats.relay { LabeledContent("Server", value: relay) }
            if let address = stats.address { LabeledContent("Address", value: address) }
            if !controller.options.amneziaOnly {
                LabeledContent("Latency", value: stats.rttMs.map(StatsFormat.ms) ?? "–")
                LabeledContent("Connections", value: "\(stats.carriersReady) of \(stats.carriersWanted)")
            }
            LabeledContent("Data Sent", value: StatsFormat.bytes(Double(stats.bytesUp)))
            LabeledContent("Data Received", value: StatsFormat.bytes(Double(stats.bytesDown)))
            if controller.options.fastWeb, !controller.options.amneziaOnly {
                LabeledContent("0-RTT Streams", value: "\(stats.streamsActive) active · \(stats.streamsOpened) total")
            } else if !controller.options.fastWeb {
                LabeledContent("Local HTTPS Proxy", value: "Off")
            }
            LabeledContent("Reconnects", value: "\(stats.reconnects)")
            if let error = stats.lastError, stats.carriersReady < stats.carriersWanted {
                LabeledContent("Last Error", value: error)
            }
        }
        .monospacedDigit()
    }
}

/// City names for the servers: "Home", or the city of a region.
enum Places {
    static func name(for host: String, home: String) -> String {
        if host.lowercased() == home.lowercased() { return "Home" }
        let first = host.split(separator: ".").first.map { String($0).lowercased() } ?? ""
        return RegionNames.cities[first] ?? host
    }
}
