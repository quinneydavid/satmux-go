import AppKit
import ServiceManagement
import SwiftUI

/// Menu bar app (no Dock icon: LSUIElement). The panel holds what you change day to day; the
/// Settings window holds profiles, statistics, diagnostics and the advanced switch.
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

/// The shield, and where the Mac is connected ("Home", "Tokyo"); nothing when off.
private struct MenuLabel: View {
    @ObservedObject var controller: TunnelController

    var body: some View {
        if controller.isConnected, let place = controller.currentPlace {
            Label(place, systemImage: controller.statusSymbol).labelStyle(.titleAndIcon)
        } else {
            Image(systemName: controller.statusSymbol)
        }
    }
}

/// The menu bar panel: status, Connect, Location, Home Network, Stealth Mode, Settings, Quit.
private struct MenuPanel: View {
    @EnvironmentObject var controller: TunnelController
    @State private var confirmStart: RegionsInfo.Region?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if controller.profile == nil {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Add a profile to get started").font(.headline)
                    Text("The QR code is on your Satmux server page. Drop a profile file or QR code image on the Settings window.")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Add Profile…") { SettingsWindow.show(controller: controller, page: .profiles) }
                        .buttonStyle(.borderedProminent)
                }
                .padding(14)
            } else {
                header
                Divider()
                location
                Divider()
                homeNetwork
            }
            if let message = controller.message {
                Divider()
                Text(message).font(.caption).foregroundStyle(.secondary).padding(14)
            }
            Divider()
            VStack(spacing: 0) {
                MenuItem(title: "Settings…", shortcut: "⌘,") { SettingsWindow.show(controller: controller, page: .general) }
                    .keyboardShortcut(",")
                MenuItem(title: "Quit Satmux", shortcut: "⌘Q") { NSApplication.shared.terminate(nil) }
                    .keyboardShortcut("q")
            }
            .padding(6)
        }
        .frame(width: 300)
        .alert("Start \(confirmStart?.city ?? "")?", isPresented: Binding(
            get: { confirmStart != nil }, set: { if !$0 { confirmStart = nil } })) {
            Button("Start") {
                if let region = confirmStart { controller.choose(location: region.key) }
                confirmStart = nil
            }
            Button("Cancel", role: .cancel) { confirmStart = nil }
        } message: {
            Text("It takes about 2 minutes. It turns off \(controller.regions?.idleMinutes ?? 15) minutes after you disconnect.")
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: controller.isConnected ? "checkmark.shield" : "shield")
                    .font(.system(size: 28))
                    .foregroundStyle(controller.isConnected ? Color.green : Color.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(controller.statusText).font(.headline)
                    if let detail = controller.statusDetail {
                        Text(detail).font(.caption).foregroundStyle(.secondary)
                    }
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

    private var location: some View {
        Picker("Location", selection: Binding(get: { controller.startingRegion ?? controller.locationKey },
                                              set: { key in
            if let region = controller.regions?.region(key), !region.isOn, !region.isStarting {
                confirmStart = region   // a region that is off costs money once started: ask first
            } else {
                controller.choose(location: key)
            }
        })) {
            Text("Automatic").tag("auto")
            Text("Home").tag("home")
            if let regions = controller.regions?.regions, !regions.isEmpty {
                Divider()
                ForEach(regions) { region in
                    Text(region.isOn ? region.city : "\(region.city) (off)").tag(region.key)
                }
            }
        }
        .pickerStyle(.menu)
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    @ViewBuilder private var homeNetwork: some View {
        VStack(alignment: .leading, spacing: 4) {
            if controller.amneziaServer != nil {
                Toggle("Home Network", isOn: controller.binding(\.homeNetwork))
                    .toggleStyle(.switch)
                    .disabled(controller.options.amneziaOnly)
                Text([controller.homeNetworkStatus, "Access computers and devices on your home network."]
                    .compactMap { $0 }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 8)
                Toggle("Stealth Mode", isOn: controller.binding(\.amneziaOnly))
                    .toggleStyle(.switch)
                Text("Sends all traffic through your home VPN. Use on networks that block VPN connections.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Home Network").font(.body)
                Button("Add Home Network Profile…") { SettingsWindow.show(controller: controller, page: .profiles) }
                    .buttonStyle(.link)
            }
        }
        .padding(14)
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
    case general = "General", profiles = "Profiles", statistics = "Statistics", diagnostics = "Diagnostics", advanced = "Advanced"
    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .general: return "gearshape"
        case .profiles: return "shield"
        case .statistics: return "chart.xyaxis.line"
        case .diagnostics: return "waveform.path.ecg"
        case .advanced: return "slider.horizontal.3"
        }
    }
}

@MainActor
final class SettingsSelection: ObservableObject {
    @Published var page: SettingsPage? = .general
}

private struct SettingsView: View {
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
                switch selection.page ?? .general {
                case .general: GeneralPage()
                case .profiles: ProfilesView()
                case .statistics: StatisticsView()
                case .diagnostics: DiagnosticsView(compact: true)
                case .advanced:
                    Form { AdvancedSection() }
                        .formStyle(.grouped)
                        .navigationTitle("Advanced")
                }
            }
        }
        .profileImporting()
        .frame(minWidth: 680, minHeight: 480)
    }
}

private struct GeneralPage: View {
    @EnvironmentObject var controller: TunnelController
    @State private var newNetwork = ""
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
                Toggle("Connect Automatically", isOn: Binding(get: { controller.autoConnect },
                                                              set: { controller.setAutoConnect($0) }))
                ForEach(controller.trustedNetworks, id: \.self) { name in
                    HStack {
                        Text(name)
                        Spacer()
                        Button("Remove") { controller.setTrustedNetworks(controller.trustedNetworks.filter { $0 != name }) }
                            .buttonStyle(.link)
                    }
                }
                HStack {
                    TextField("Wi-Fi name", text: $newNetwork)
                    Button("Add") {
                        controller.setTrustedNetworks(controller.trustedNetworks + [newNetwork])
                        newNetwork = ""
                    }
                    .disabled(newNetwork.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                Text("Connect Automatically")
            } footer: {
                Text("Satmux connects by itself on any network except the Wi-Fi networks listed here.")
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
            let hosting = NSHostingController(rootView: SettingsView(selection: selection).environmentObject(controller))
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

    /// `-satmuxDemo panel` shows the menu bar panel in a normal window; `-satmuxDemo profiles`
    /// (general, statistics, diagnostics, advanced) opens that Settings page. Screenshots only.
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
        } else if let page = SettingsPage.allCases.first(where: { $0.rawValue.lowercased() == screen }) {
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
