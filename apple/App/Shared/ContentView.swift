import SatmuxProtocol
import SatmuxSpeedTest
import SatmuxTunnelCore
import SwiftUI
#if os(iOS)
import UIKit
import VisionKit
#else
import AppKit
#endif

/// The iPhone and iPad app: first run until there is a Satmux link, then Home.
struct ContentView: View {
    @EnvironmentObject var controller: TunnelController
    /// Opens a screen on the navigation stack (the exit line on Home).
    var open: (Screen) -> Void = { _ in }

    var body: some View {
        Group {
            if controller.profile == nil {
                FirstRunView()
            } else {
                HomeView(open: open)
            }
        }
    }
}

/// The screens pushed from Home and Settings.
enum Screen: Hashable {
    case exit, allRegions, settings, details, diagnostics, onDemand, speedTest, controlPage, about
    case vpn(String)
    case relayVPN(String)

    @ViewBuilder var destination: some View {
        switch self {
        case .exit: ExitView()
        case .allRegions: AllRegionsView()
        case .settings: SettingsView()
        case .details: StatisticsView()
        case .diagnostics: DiagnosticsView()
        case .onDemand: OnDemandView()
        case .speedTest: SpeedTestView()
        case .controlPage: ControlPageView()
        case .about: AboutView()
        case .vpn(let id): VPNDetailView(id: id)
        case .relayVPN(let key): RelayVPNDetailView(key: key)
        }
    }
}

/// Status, live throughput and tiles (while connected), Your VPNs, Details.
struct HomeView: View {
    @EnvironmentObject var controller: TunnelController
    @StateObject private var relayStats = RelayStatsModel()
    let open: (Screen) -> Void

    private var showLive: Bool { controller.isConnected && !controller.cantConnect }

    var body: some View {
        Form {
            StatusCard { open(.exit) }
            if showLive {
                Section {
                    LiveStatsCard(samples: controller.live)
                }
                Section {
                    HomeStatTiles(
                        latency: controller.isDirect ? nil : controller.stats?.rttMs.map(StatsFormat.ms),
                        saved: HomeStatsFormat.savedPercent(relayStats.stats?.window.compressionSavedShare),
                        connectedFor: controller.stats?.connectedSince.map {
                            HomeStatsFormat.connectedFor(Date().timeIntervalSince1970 - $0)
                        }
                    )
                }
            }
            YourVPNsSection()
            Section {
                NavigationLink("Details", value: Screen.details)
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Satmux")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                NavigationLink(value: Screen.settings) {
                    Image(systemName: "gearshape")
                }
                .accessibilityLabel("Settings")
            }
        }
        .onAppear { controller.beginFastPolling() }
        .onDisappear { controller.endFastPolling() }
        .task { await controller.measureLatencies() }
        .task(id: showLive ? (controller.stats?.statsURL ?? "") : "") {
            await relayStats.poll(statsURL: showLive ? controller.stats?.statsURL : nil)
        }
    }
}

/// The large status at the top: shield, Connected or Disconnected, the exit, the one button.
struct StatusCard: View {
    @EnvironmentObject var controller: TunnelController
    let onExit: () -> Void

    var body: some View {
        if controller.loginPageNeeded {
            loginCard
        } else {
            statusCard
        }
    }

    /// A network that wants a sign-in first (hotel, airline).
    private var loginCard: some View {
        Section {
            VStack(spacing: 6) {
                Image(systemName: "exclamationmark.shield")
                    .font(.system(size: 46))
                    .foregroundStyle(.orange)
                    .padding(.bottom, 4)
                Text("Wi-Fi Login Needed").font(.title2.weight(.semibold))
                Button {
                    controller.openLoginPage()
                } label: {
                    Text("Open Login Page").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                }
                .buttonStyle(.borderedProminent)
                .padding(.top, 12)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }

    private var statusCard: some View {
        Section {
            VStack(spacing: 6) {
                Image(systemName: connected ? "checkmark.shield" : "shield")
                    .font(.system(size: 46, weight: .regular))
                    .foregroundStyle(connected ? Color.green : Color.secondary)
                    .padding(.bottom, 4)
                Text(controller.statusText)
                    .font(.title2.weight(.semibold))
                Button(action: onExit) {
                    HStack(spacing: 4) {
                        Text(controller.exitLine)
                        Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                ConnectButton()
                    .padding(.top, 12)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }

    private var connected: Bool { controller.isConnected && !controller.cantConnect }
}

struct ConnectButton: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        if controller.isConnected || controller.isBusy {
            Button(role: .destructive) {
                controller.disconnect()
            } label: {
                Text("Disconnect").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
            }
            .buttonStyle(.bordered)
            .tint(.red)
        } else {
            Button {
                controller.connect()
            } label: {
                Text("Connect").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
        }
    }
}

/// The VPNs that reach only some addresses, each with its switch. Hidden when there are none.
struct YourVPNsSection: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        let rows = controller.yourVPNRows
        if !rows.isEmpty {
            Section("Your VPNs") {
                ForEach(rows) { YourVPNToggle(row: $0) }
            }
        }
    }
}

/// A VPN's name, its addresses or state, and its switch.
struct YourVPNToggle: View {
    @EnvironmentObject var controller: TunnelController
    let row: YourVPNRow
    var compact = false

    var body: some View {
        Toggle(isOn: Binding(get: { row.on }, set: { controller.setYourVPN(row, on: $0) })) {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.name).font(compact ? .callout : .body).lineLimit(1)
                Text(row.detail)
                    .font(compact ? .caption : .subheadline)
                    .foregroundStyle(color)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
        .disabled(!row.enabled)
    }

    private var color: Color {
        switch row.tone {
        case .primary: return .primary
        case .secondary: return .secondary
        case .alert: return .red
        }
    }
}

struct MessageSection: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        if let message = controller.message {
            Section {
                Text(message).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

/// First run: what Satmux does, and how to add the link. Room is left above the buttons for a
/// future sign-in.
struct FirstRunView: View {
    @EnvironmentObject var controller: TunnelController
    @EnvironmentObject var importer: ProfileImporter

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                AppIconImage()
                    .frame(width: 88, height: 88)
                    .padding(.top, 64)
                Text("Satmux")
                    .font(.largeTitle.weight(.bold))
                    .padding(.top, 18)
                Text("Faster internet on planes.")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.top, 4)
                VStack(alignment: .leading, spacing: 22) {
                    feature("airplane", "Pages Load Faster", "Even on slow, busy plane Wi-Fi.")
                    feature("lock.shield", "Private", "Encrypted from your device to the ground.")
                    feature("network", "Your VPNs Too", "Use your home and work VPNs.")
                }
                .padding(.top, 40)
                Spacer(minLength: 48)
                buttons
                if let message = controller.message {
                    Text(message).font(.footnote).foregroundStyle(.red).padding(.top, 10)
                }
                Text("Get a link from your Satmux control page.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.top, 14)
            }
            .padding(.horizontal, 32)
            .padding(.bottom, 24)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder private var buttons: some View {
        #if os(iOS)
        if DataScannerViewController.isSupported {
            Button {
                importer.showScanner = true
            } label: {
                Text("Scan QR Code").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
        } else {
            Button {
                importer.showPhotoPicker = true
            } label: {
                Text("Choose QR Code").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
        }
        Button {
            importer.pasteLink(into: controller)
        } label: {
            Text("Paste Link").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
        }
        .buttonStyle(.bordered)
        .padding(.top, 10)
        #else
        Button {
            importer.pasteLink(into: controller)
        } label: {
            Text("Paste Link").frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
        Button("Choose File…") { importer.showFileImporter = true }
            .controlSize(.large)
            .padding(.top, 8)
        #endif
    }

    private func feature(_ symbol: String, _ title: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 16) {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(Color.accentColor)
                .frame(width: 32)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(text).font(.subheadline).foregroundStyle(.secondary)
            }
        }
    }
}

/// The app's own icon (the shield symbol when it can't be loaded).
struct AppIconImage: View {
    var body: some View {
        if let icon = Self.icon {
            icon.resizable().scaledToFit().clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        } else {
            Image(systemName: "shield.fill").resizable().scaledToFit().foregroundStyle(Color.accentColor).padding(14)
        }
    }

    private static var icon: Image? {
        #if os(iOS)
        let icons = Bundle.main.object(forInfoDictionaryKey: "CFBundleIcons") as? [String: Any]
        let primary = icons?["CFBundlePrimaryIcon"] as? [String: Any]
        guard let name = (primary?["CFBundleIconFiles"] as? [String])?.last, let image = UIImage(named: name) else { return nil }
        return Image(uiImage: image)
        #else
        return Image(nsImage: NSApplication.shared.applicationIconImage)
        #endif
    }
}
