import SatmuxProtocol
import SatmuxRust
import SatmuxTunnelCore
import SwiftUI

/// Automatic or Home.
struct LocationView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Form {
            Section {
                row(key: "auto", title: "Automatic", detail: automaticDetail)
                row(key: "home", title: "Home", detail: controller.homePlace ?? controller.profile?.host)
            }
            if let info = controller.regions, controller.locationOverridden, info.locationDefault != controller.locationKey {
                Section {
                    Button("Use Default (\(info.locationDefault == "home" ? "Home" : "Automatic"))") {
                        controller.useDefaultLocation()
                    }
                }
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Location")
        .task { await controller.fetchRegions() }
    }

    /// Where Automatic is connected now, while it is on.
    private var automaticDetail: String? {
        guard controller.locationKey == "auto", controller.isConnected else { return nil }
        return controller.currentPlace
    }

    private func row(key: String, title: String, detail: String?) -> some View {
        Button {
            controller.choose(location: key)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    if let detail = detail {
                        Text(detail).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Image(systemName: "checkmark").fontWeight(.semibold)
                    .foregroundStyle(Color.accentColor)
                    .opacity(controller.locationKey == key ? 1 : 0)
                    .accessibilityHidden(controller.locationKey != key)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(controller.locationKey == key ? .isSelected : [])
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
        #if DEBUG
        if RustCore.isBuiltIn {
            Section {
                Toggle("Rust Engine", isOn: controller.binding(\.rustCore))
            }
        }
        #endif
    }
}

struct ConnectionRows: View {
    @EnvironmentObject var controller: TunnelController
    let stats: TunnelStats

    var body: some View {
        Group {
            if let relay = stats.relay { LabeledContent("Server", value: relay) }
            if let address = stats.address { LabeledContent("Address", value: address) }
            #if DEBUG
            if RustCore.isBuiltIn, let engine = stats.engine { LabeledContent("Engine", value: engine) }
            #endif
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
