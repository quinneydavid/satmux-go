import SatmuxProtocol
import SwiftUI
#if os(iOS)
import UIKit
#endif

/// VPNs; Statistics, Diagnostics, Connect On Demand; Control Page and About.
struct SettingsView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Form {
            VPNsSection()
            Section {
                NavigationLink("Statistics", value: Screen.statistics)
                NavigationLink("Diagnostics", value: Screen.diagnostics)
                NavigationLink(value: Screen.onDemand) {
                    LabeledContent("Connect On Demand", value: controller.autoConnect ? "On" : "Off")
                }
            }
            Section {
                NavigationLink(value: Screen.controlPage) {
                    LabeledContent("Control Page", value: controller.profile?.host ?? "")
                }
                NavigationLink("About", value: Screen.about)
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
    }
}

/// Each VPN with what it reaches and its state, then Add VPN.
struct VPNsSection: View {
    @EnvironmentObject var controller: TunnelController
    @EnvironmentObject var importer: ProfileImporter

    var body: some View {
        Section("VPNs") {
            ForEach(controller.vpns) { vpn in
                NavigationLink(value: Screen.vpn(vpn.id)) {
                    row(vpn.name, vpn.reachSummary, controller.statusText(of: vpn))
                }
            }
            ForEach(controller.relayVPNs, id: \.key) { vpn in
                NavigationLink(value: Screen.relayVPN(vpn.key)) {
                    row(vpn.label, RelayVPNDetailView.reachSummary(vpn), relayStatus(vpn))
                }
            }
            Button("Add VPN…") { importer.addVPN = AddVPNRequest() }
        }
    }

    private func row(_ name: String, _ reach: String, _ status: String) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(name)
                Text(reach).font(.footnote).foregroundStyle(.secondary)
            }
            Spacer()
            Text(status).foregroundStyle(.secondary)
        }
    }

    private func relayStatus(_ vpn: RelayVPN) -> String { controller.statusText(of: vpn) }
}

/// A VPN on this device: On, what it reaches, where it connects from, Delete VPN.
struct VPNDetailView: View {
    @EnvironmentObject var controller: TunnelController
    @Environment(\.dismiss) private var dismiss
    let id: String
    @State private var addresses = ""
    @State private var dns = ""
    @State private var confirmDelete = false

    var body: some View {
        Form {
            if let vpn = controller.vpn(id) {
                Section {
                    Toggle("On", isOn: Binding(get: { vpn.on }, set: { controller.setVPN(id, on: $0) }))
                    LabeledContent("Type", value: vpn.type)
                    LabeledContent("Server", value: vpn.server)
                }
                Section("Reaches") {
                    FieldRow(title: "Addresses", text: $addresses, prompt: "Required") { save(vpn) }
                    FieldRow(title: "DNS", text: $dns, prompt: "Optional") { save(vpn) }
                }
                ConnectFromSection(server: nil)
                Section {
                    Button("Delete VPN", role: .destructive) { confirmDelete = true }
                }
                MessageSection()
            }
        }
        .formStyle(.grouped)
        .navigationTitle(controller.vpn(id)?.name ?? "VPN")
        .onAppear(perform: fill)
        .onDisappear { if let vpn = controller.vpn(id) { save(vpn) } }
        .confirmationDialog("Delete VPN?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete VPN", role: .destructive) {
                controller.deleteVPN(id)
                dismiss()
            }
        }
    }

    private func fill() {
        guard let vpn = controller.vpn(id) else { return }
        addresses = vpn.reaches.joined(separator: ", ")
        dns = vpn.dns.joined(separator: ", ")
    }

    private func save(_ vpn: VPNProfile) {
        guard let reaches = CIDRList.parse(addresses, allowHosts: false), let servers = CIDRList.parse(dns, allowHosts: true) else {
            controller.message = "Address not valid."
            return
        }
        var edited = vpn
        edited.reaches = reaches
        edited.dns = servers
        controller.message = nil
        controller.updateVPN(edited)
    }
}

/// This iPhone, or one of your servers. A VPN on this device connects from it; one your server runs
/// is set on the control page.
struct ConnectFromSection: View {
    @EnvironmentObject var controller: TunnelController
    /// The server that runs the VPN; nil: this device.
    let server: String?

    var body: some View {
        let servers = controller.serverExits
        if !(controller.profile?.servers ?? []).isEmpty || server != nil {
            Section {
                row(Self.thisDevice, checked: server == nil)
                ForEach(servers) { option in
                    row(option.title, checked: option.subtitle?.lowercased() == server?.lowercased())
                }
            } header: {
                Text("Connect From")
            } footer: {
                if server != nil { Text("Managed on your control page.") }
            }
        }
    }

    private func row(_ title: String, checked: Bool) -> some View {
        HStack {
            Text(title)
            Spacer()
            if checked { Image(systemName: "checkmark").foregroundStyle(Color.accentColor) }
        }
    }

    static var thisDevice: String {
        #if os(iOS)
        return UIDevice.current.userInterfaceIdiom == .pad ? "This iPad" : "This iPhone"
        #else
        return "This Mac"
        #endif
    }
}

/// A VPN one of your servers runs: read-only here, managed on the control page.
struct RelayVPNDetailView: View {
    @EnvironmentObject var controller: TunnelController
    let key: String

    var body: some View {
        Form {
            if let vpn = controller.relayVPNs.first(where: { $0.key == key }) {
                let supported = controller.relayVPNSupport[vpn.server.lowercased()] != false
                if !vpn.exit {
                    Section {
                        Toggle("On", isOn: Binding(get: { controller.relayVPNIsOn(vpn) }, set: { controller.setRelayVPN(vpn, on: $0) }))
                            .disabled(!supported)
                    }
                }
                Section("Reaches") {
                    LabeledContent("Addresses", value: Self.reachSummary(vpn).replacingOccurrences(of: "Reaches ", with: ""))
                }
                ConnectFromSection(server: vpn.server)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(controller.relayVPNs.first { $0.key == key }?.label ?? "VPN")
    }

    static func reachSummary(_ vpn: RelayVPN) -> String {
        if vpn.exit || WireGuardConfig.coversEverything(vpn.cidrs) { return "Reaches everything" }
        return "Reaches " + vpn.cidrs.joined(separator: ", ")
    }
}

/// The server this device's link comes from: its name, its certificate, Replace Link.
struct ControlPageView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Form {
            if let profile = controller.profile {
                Section {
                    LabeledContent("Server", value: profile.host)
                    LabeledContent("Device", value: profile.displayName)
                    LabeledContent("Certificate") {
                        Text(profile.pinSummary).font(.callout.monospaced())
                    }
                }
            }
            Section {
                AddProfileMenu { Text("Replace Link") }
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Control Page")
    }
}

struct AboutView: View {
    var body: some View {
        Form {
            Section {
                LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "–")
                LabeledContent("Build", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "–")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("About")
    }
}

/// Connect On Demand and the Wi-Fi networks where it stays off.
struct OnDemandView: View {
    @EnvironmentObject var controller: TunnelController
    @State private var current: String?
    @State private var adding = false
    @State private var newName = ""

    var body: some View {
        Form {
            Section {
                Toggle("Connect On Demand", isOn: Binding(get: { controller.autoConnect }, set: { controller.setAutoConnect($0) }))
            }
            Section("Except on These Networks") {
                ForEach(controller.trustedNetworks, id: \.self) { name in
                    LabeledContent(name, value: name == current ? "Current" : "")
                }
                .onDelete { offsets in
                    var names = controller.trustedNetworks
                    names.remove(atOffsets: offsets)
                    controller.setTrustedNetworks(names)
                }
                if current.map({ !controller.trustedNetworks.contains($0) }) ?? true {
                    Button("Add Current Network") {
                        Task {
                            if await controller.addCurrentNetwork() {
                                current = await controller.currentWiFiName()
                            } else {
                                adding = true   // the name can't be read: type it
                            }
                        }
                    }
                }
                Button("Add Network…") { adding = true }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Connect On Demand")
        .task { current = await controller.currentWiFiName() }
        .alert("Add Network", isPresented: $adding) {
            TextField("Wi-Fi Name", text: $newName)
            Button("Add") {
                controller.setTrustedNetworks(controller.trustedNetworks + [newName])
                newName = ""
            }
            Button("Cancel", role: .cancel) { newName = "" }
        }
    }
}

/// A label and a text field for addresses, trailing on iPhone.
struct FieldRow: View {
    let title: String
    @Binding var text: String
    let prompt: String
    var onSubmit: () -> Void = {}

    var body: some View {
        LabeledContent(title) {
            TextField(title, text: $text, prompt: Text(prompt))
                .labelsHidden()
                .multilineTextAlignment(.trailing)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.numbersAndPunctuation)
                #endif
                .onSubmit(onSubmit)
        }
    }
}

/// Comma- or space-separated CIDRs ("198.51.100.0/24, 203.0.113.0/24").
enum CIDRList {
    /// Nil when one entry is not valid. `allowHosts`: plain addresses (DNS servers) instead of ranges.
    static func parse(_ text: String, allowHosts: Bool) -> [String]? {
        let items = text.split(whereSeparator: { $0 == "," || $0 == " " || $0.isNewline }).map(String.init)
        var out: [String] = []
        for item in items {
            if allowHosts {
                guard IPv4Header.parse(item) != nil || item.contains(":") else { return nil }
                out.append(item)
            } else {
                guard item.contains("/"), let prefix = IPv4Prefix(item) else { return nil }
                out.append(prefix.description)
            }
        }
        return out
    }
}
