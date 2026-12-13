import SatmuxProtocol
import SatmuxRust
import SatmuxTunnelCore
import SwiftUI

/// The connection's numbers, the activity log, Speed Test and the Local HTTPS Proxy switch.
struct DiagnosticsView: View {
    @EnvironmentObject var controller: TunnelController
    /// On the Mac, Speed Test and Advanced are pages of their own in the Settings window.
    var compact = false

    var body: some View {
        Form {
            if !compact {
                Section {
                    NavigationLink("Speed Test", value: Screen.speedTest)
                }
            }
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
                    Text("Not Connected").foregroundStyle(.secondary)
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
        Section("Advanced") {
            Toggle("Local HTTPS Proxy", isOn: controller.binding(\.fastWeb))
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
            if !controller.isDirect {
                LabeledContent("Latency", value: stats.rttMs.map(StatsFormat.ms) ?? "–")
                LabeledContent("Connections", value: "\(stats.carriersReady) of \(stats.carriersWanted)")
            }
            LabeledContent("Data Sent", value: StatsFormat.bytes(Double(stats.bytesUp)))
            LabeledContent("Data Received", value: StatsFormat.bytes(Double(stats.bytesDown)))
            if controller.options.fastWeb, !controller.isDirect {
                LabeledContent("0-RTT Streams", value: "\(stats.streamsActive) active · \(stats.streamsOpened) total")
            } else if !controller.options.fastWeb {
                LabeledContent("Local HTTPS Proxy", value: "Off")
            }
            ForEach(controller.vpns.filter { stats.vpns?[$0.id] != nil }) { vpn in
                LabeledContent(vpn.name, value: controller.statusText(of: vpn))
            }
            LabeledContent("Reconnects", value: "\(stats.reconnects)")
            if let error = stats.lastError, stats.carriersReady < stats.carriersWanted {
                LabeledContent("Last Error", value: error)
            }
        }
        .monospacedDigit()
    }
}

extension TunnelController {
    func binding(_ key: WritableKeyPath<StoredProfile.Options, Bool>) -> Binding<Bool> {
        Binding(get: { self.options[keyPath: key] },
                set: { var opts = self.options; opts[keyPath: key] = $0; self.setOptions(opts) })
    }
}
