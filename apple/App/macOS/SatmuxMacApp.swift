import AppKit
import SatmuxProtocol
import ServiceManagement
import SwiftUI

/// Menu bar app (no Dock icon: LSUIElement). The panel is Home: status, the exit, Connect, live
/// throughput and tiles. The Settings window holds VPNs, Exit, Details, diagnostics and the control
/// page.
@main
struct SatmuxMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        MenuBarExtra {
            MenuPanel()
                .environmentObject(appDelegate.controller)
        } label: {
            MenuLabel(controller: appDelegate.controller)
        }
        .menuBarExtraStyle(.window)
    }
}

/// The shield, and where the Mac is connected ("Singapore", "Parents’ House"); nothing when off.
private struct MenuLabel: View {
    @ObservedObject var controller: TunnelController

    var body: some View {
        if controller.isConnected, let place = controller.currentExit?.title {
            Label(place, systemImage: controller.statusSymbol).labelStyle(.titleAndIcon)
        } else {
            Image(systemName: controller.statusSymbol)
        }
    }
}

/// The menu bar panel: status, the exit, Connect, live throughput and tiles (while connected),
/// Your VPNs, Details, Settings, Quit.
private struct MenuPanel: View {
    @EnvironmentObject var controller: TunnelController
    @StateObject private var relayStats = RelayStatsModel()

    private var showLive: Bool { controller.isConnected && !controller.cantConnect }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if controller.profile == nil {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Satmux").font(.headline)
                    Text("Get a link from your Satmux control page.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Paste Link") { pasteLink() }
                        .buttonStyle(.borderedProminent)
                }
                .padding(14)
            } else {
                header
                if showLive {
                    Divider()
                    LiveStatsCard(samples: controller.live, compact: true)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                    Divider()
                    HomeStatTiles(
                        latency: controller.isDirect ? nil : controller.stats?.rttMs.map(StatsFormat.ms),
                        saved: HomeStatsFormat.savedPercent(relayStats.stats?.window.compressionSavedShare),
                        connectedFor: controller.stats?.connectedSince.map {
                            HomeStatsFormat.connectedFor(Date().timeIntervalSince1970 - $0)
                        },
                        compact: true
                    )
                    .padding(.horizontal, 8)
                    .padding(.vertical, 8)
                }
                yourVPNs
            }
            if let message = controller.message {
                Divider()
                Text(message).font(.caption).foregroundStyle(.secondary).padding(14)
            }
            Divider()
            VStack(spacing: 0) {
                MenuItem(title: "Details…", shortcut: "") { SettingsWindow.show(controller: controller, page: .details) }
                MenuItem(title: "Settings…", shortcut: "⌘,") { SettingsWindow.show(controller: controller, page: .vpns) }
                    .keyboardShortcut(",")
                MenuItem(title: "Quit Satmux", shortcut: "⌘Q") { NSApplication.shared.terminate(nil) }
                    .keyboardShortcut("q")
            }
            .padding(6)
        }
        .frame(width: 300)
        .onAppear { controller.beginFastPolling() }
        .onDisappear { controller.endFastPolling() }
        .task { await controller.measureLatencies() }
        .task(id: showLive ? (controller.stats?.statsURL ?? "") : "") {
            await relayStats.poll(statsURL: showLive ? controller.stats?.statsURL : nil)
        }
        .sheet(isPresented: Binding(get: { controller.cantConnect }, set: { if !$0 { controller.cantConnect = false } })) {
            CantConnectView().environmentObject(controller)
        }
    }

    /// Your VPNs: the VPNs that reach only some addresses, each with its switch.
    @ViewBuilder private var yourVPNs: some View {
        let rows = controller.yourVPNRows
        if !rows.isEmpty {
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Text("Your VPNs").font(.caption.weight(.semibold)).foregroundStyle(.secondary).textCase(.uppercase)
                ForEach(rows) { row in
                    YourVPNToggle(row: row, compact: true).toggleStyle(.switch).controlSize(.small)
                }
            }
            .padding(14)
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: controller.isConnected && !controller.cantConnect ? "checkmark.shield" : "shield")
                    .font(.system(size: 28))
                    .foregroundStyle(controller.isConnected && !controller.cantConnect ? Color.green : Color.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(controller.statusText).font(.headline)
                    Button {
                        SettingsWindow.show(controller: controller, page: .exit)
                    } label: {
                        HStack(spacing: 3) {
                            Text(controller.exitLine)
                            Image(systemName: "chevron.right").font(.caption2.weight(.semibold))
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            if controller.isConnected || controller.isBusy {
                Button { controller.disconnect() } label: { Text("Disconnect").frame(maxWidth: .infinity) }
                    .controlSize(.large)
            } else {
                Button { controller.connect() } label: { Text("Connect").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
            }
        }
        .padding(14)
    }

    private func pasteLink() {
        guard let uri = ProfileImport.profile(in: Clipboard.string() ?? "") else {
            controller.message = "No Satmux link to paste."
            return
        }
        Task { await controller.importProfile(uri) }
    }
}

/// A menu-style row: title on the left, its shortcut on the right, highlighted on hover.
private struct MenuItem: View {
    let title: String
    let shortcut: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            HStack {
                Text(title)
                Spacer()
                Text(shortcut).foregroundStyle(hovering ? Color.white.opacity(0.8) : Color.secondary)
            }
            .padding(.horizontal, 8)
            .frame(height: 24)
            .foregroundStyle(hovering ? Color.white : Color.primary)
            .background(RoundedRectangle(cornerRadius: 5).fill(hovering ? Color.accentColor : Color.clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}

// MARK: - Settings window

enum SettingsPage: String, CaseIterable, Identifiable {
    case general = "General", vpns = "VPNs", exit = "Exit", details = "Details", speedTest = "Speed Test"
    case diagnostics = "Diagnostics", controlPage = "Control Page", advanced = "Advanced"
    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .general: return "gearshape"
        case .vpns: return "network"
        case .exit: return "arrow.up.right.circle"
        case .details: return "chart.xyaxis.line"
        case .speedTest: return "speedometer"
        case .diagnostics: return "waveform.path.ecg"
        case .controlPage: return "shield"
        case .advanced: return "slider.horizontal.3"
        }
    }
}

@MainActor
final class SettingsSelection: ObservableObject {
    @Published var page: SettingsPage? = .general
}

private struct SettingsWindowView: View {
    @EnvironmentObject var controller: TunnelController
    @ObservedObject var selection: SettingsSelection

    var body: some View {
        NavigationSplitView {
            List(SettingsPage.allCases, selection: $selection.page) { page in
                Label(page.rawValue, systemImage: page.symbol).tag(page)
            }
            .navigationSplitViewColumnWidth(190)
            #if DEBUG
            // snapshots cannot draw the translucent sidebar: a solid one in demo mode
            .scrollContentBackground(DemoMode.screen == nil ? .automatic : .hidden)
            .background(DemoMode.screen == nil ? Color.clear : Color(nsColor: .windowBackgroundColor))
            #endif
        } detail: {
            NavigationStack {
                page(selection.page ?? .general)
                    .navigationDestination(for: Screen.self) { $0.destination }
            }
            .id(selection.page)
        }
        .profileImporting()
        .frame(minWidth: 680, minHeight: 480)
    }

    @ViewBuilder private func page(_ page: SettingsPage) -> some View {
        switch page {
        case .general: GeneralPage()
        case .vpns:
            Form { VPNsSection() }
                .formStyle(.grouped)
                .navigationTitle("VPNs")
        case .exit: ExitView()
        case .details: StatisticsView()
        case .speedTest: SpeedTestView()
        case .diagnostics: DiagnosticsView(compact: true)
        case .controlPage: ControlPageView()
        case .advanced:
            Form { AdvancedSection() }
                .formStyle(.grouped)
                .navigationTitle("Advanced")
        }
    }
}

private struct GeneralPage: View {
    @EnvironmentObject var controller: TunnelController
    @State private var newNetwork = ""
    @State private var wifiNameMissing = false
    @State private var openAtLogin = SMAppService.mainApp.status == .enabled
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                Toggle("Open at Login", isOn: $openAtLogin)
                    .onChange(of: openAtLogin) { on in
                        do {
                            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                            error = nil
                        } catch {
                            self.error = error.localizedDescription
                            openAtLogin = SMAppService.mainApp.status == .enabled
                        }
                    }
            } footer: {
                if let error = error { Text(error) }
            }
            Section {
                Toggle("Connect On Demand", isOn: Binding(get: { controller.autoConnect }, set: { controller.setAutoConnect($0) }))
            }
            Section {
                ForEach(controller.trustedNetworks, id: \.self) { name in
                    HStack {
                        Text(name)
                        Spacer()
                        Button("Remove") { controller.setTrustedNetworks(controller.trustedNetworks.filter { $0 != name }) }
                            .buttonStyle(.link)
                    }
                }
                HStack {
                    TextField("Wi-Fi Name", text: $newNetwork)
                    Button("Add") {
                        controller.setTrustedNetworks(controller.trustedNetworks + [newNetwork])
                        newNetwork = ""
                    }
                    .disabled(newNetwork.trimmingCharacters(in: .whitespaces).isEmpty)
                    Button("Add Current Network") {
                        Task {
                            wifiNameMissing = !(await controller.addCurrentNetwork())
                        }
                    }
                }
            } header: {
                Text("Except on These Networks")
            } footer: {
                if wifiNameMissing { Text("Turn on Location Services for Satmux to read the Wi-Fi name.") }
            }
            Section {
                LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "–")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("General")
    }
}

/// The Settings window, a plain AppKit window: a SwiftUI `Window` scene may open by itself at
/// launch on macOS 13 and 14.
@MainActor
enum SettingsWindow {
    private static var window: NSWindow?
    private static let selection = SettingsSelection()
    static var current: NSWindow? { window }

    static func show(controller: TunnelController, page: SettingsPage) {
        selection.page = page
        if window == nil {
            let hosting = NSHostingController(rootView: SettingsWindowView(selection: selection).environmentObject(controller))
            let newWindow = NSWindow(contentViewController: hosting)
            newWindow.title = "Satmux Settings"
            newWindow.styleMask = [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView]
            newWindow.setContentSize(NSSize(width: 760, height: 560))
            newWindow.isReleasedWhenClosed = false
            newWindow.center()
            window = newWindow
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let controller = TunnelController.shared
    #if DEBUG
    private var demoWindow: NSWindow?

    /// `-satmuxDemo panel` shows the menu bar panel in a normal window; `-satmuxDemo vpns`
    /// (general, exit, details, speedtest, diagnostics, controlpage, advanced) opens that Settings
    /// page. Screenshots only.
    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let screen = DemoMode.screen else { return }
        if UserDefaults.standard.bool(forKey: "satmuxDemoDark") { NSApp.appearance = NSAppearance(named: .darkAqua) }
        if screen == "panel" {
            let window = NSWindow(contentViewController: NSHostingController(rootView: MenuPanel().environmentObject(controller)))
            window.title = "Satmux"
            window.styleMask = [.titled, .closable]
            window.center()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            demoWindow = window
        } else if screen == "statistics" {
            SettingsWindow.show(controller: controller, page: .details)
        } else if let page = SettingsPage.allCases.first(where: {
            $0.rawValue.lowercased().replacingOccurrences(of: " ", with: "") == screen
        }) {
            SettingsWindow.show(controller: controller, page: page)
        }
        // `-satmuxDemoOut <file.png>`: the app draws its own window into a PNG and quits. Needs no
        // Screen Recording permission, unlike screencapture.
        if let out = UserDefaults.standard.string(forKey: "satmuxDemoOut") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                // The window the demo opened: the key window is nil for a background menu bar app,
                // and the first visible window is the status item's.
                Self.snapshot(self.demoWindow ?? SettingsWindow.current, to: out)
                NSApp.terminate(nil)
            }
        }
    }

    /// The window's content at the screen's scale (2x on Retina). cacheDisplay does not draw
    /// vibrancy or control accent colours, so sidebars and switches look flatter than on screen.
    private static func snapshot(_ window: NSWindow?, to path: String) {
        guard let view = window?.contentView?.superview ?? window?.contentView else { return }
        let scale = max(window?.backingScaleFactor ?? 2, 2)   // 2x even on a non-Retina screen
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(view.bounds.width * scale),
                                         pixelsHigh: Int(view.bounds.height * scale), bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return }
        rep.size = view.bounds.size
        view.cacheDisplay(in: view.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
    }
    #endif

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            Task { await controller.importProfile(url.absoluteString) }
        }
    }
}
