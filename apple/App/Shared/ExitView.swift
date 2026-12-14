import SatmuxProtocol
import SwiftUI

/// Where traffic leaves: Automatic, a Satmux region, one of your servers, or a VPN that carries
/// everything. Sections without rows are left out.
struct ExitView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Form {
            Section {
                ExitRow(choice: .automatic, title: "Automatic", subtitle: controller.automaticSubtitle)
            }
            let satmux = controller.satmuxExits
            if !satmux.isEmpty {
                Section {
                    ForEach(satmux.prefix(3)) { ExitRow(option: $0, fastest: $0.id == Self.fastest(satmux)) }
                    if satmux.count > 3 {
                        NavigationLink("\(satmux.count - 3) More", value: Screen.allRegions)
                    }
                } header: {
                    Text("Satmux")
                } footer: {
                    if let footer = controller.profile?.regionsFooter { Text(footer) }
                }
            }
            let servers = controller.serverExits
            if !servers.isEmpty {
                Section("Your Servers") {
                    ForEach(servers) { ExitRow(option: $0) }
                }
            }
            let vpns = controller.vpnExits
            if !vpns.isEmpty {
                Section("Your VPNs") {
                    ForEach(vpns) { ExitRow(option: $0) }
                }
            }
            Section {
                Toggle("Allow Local Network Access", isOn: Binding(get: { controller.options.allowLocalNetwork },
                                                                   set: { controller.setAllowLocalNetwork($0) }))
            } footer: {
                Text("Reach printers and TVs on this Wi-Fi.")
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Exit")
        .task {
            await controller.measureLatencies(force: true)
            await controller.fetchRegions()
        }
    }

    /// The fastest region that answered.
    static func fastest(_ options: [ExitOption]) -> String? {
        options.filter { $0.ms != nil && !$0.stopped }.min { ($0.ms ?? 0) < ($1.ms ?? 0) }?.id
    }
}

/// Every Satmux region.
struct AllRegionsView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        let satmux = controller.satmuxExits
        Form {
            Section {
                ForEach(satmux) { ExitRow(option: $0, fastest: $0.id == ExitView.fastest(satmux)) }
            } footer: {
                if let footer = controller.profile?.regionsFooter { Text(footer) }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Satmux")
    }
}

/// One choice: title, subtitle, latency, a check mark when chosen.
struct ExitRow: View {
    @EnvironmentObject var controller: TunnelController
    let choice: ExitChoice
    let title: String
    let subtitle: String?
    var ms: Double?
    var fastest = false
    var enabled = true

    init(choice: ExitChoice, title: String, subtitle: String?) {
        self.choice = choice
        self.title = title
        self.subtitle = subtitle
    }

    init(option: ExitOption, fastest: Bool = false) {
        choice = option.choice
        title = option.title
        subtitle = option.subtitle
        ms = option.ms
        self.fastest = fastest
        enabled = option.enabled
    }

    private var selected: Bool { controller.options.exit == choice }

    var body: some View {
        Button {
            controller.choose(exit: choice)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(enabled ? Color.primary : Color.secondary)
                    if let subtitle = subtitle {
                        Text(subtitle).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if fastest {
                    Text("Fastest")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.green)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.green.opacity(0.15)))
                }
                if let ms = ms {
                    Text(StatsFormat.ms(ms)).foregroundStyle(.secondary).monospacedDigit()
                }
                Image(systemName: "checkmark").fontWeight(.semibold)
                    .foregroundStyle(Color.accentColor)
                    .opacity(selected ? 1 : 0)
                    .accessibilityHidden(!selected)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
