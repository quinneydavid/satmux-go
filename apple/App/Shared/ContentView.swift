import PhotosUI
import SatmuxProtocol
import SatmuxSpeedTest
import SatmuxTunnelCore
import SwiftUI
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
import VisionKit
#else
import AppKit
#endif

/// The iPhone app: the welcome screen until there is a profile, then the main screen.
struct ContentView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Group {
            if controller.profile == nil {
                WelcomeView()
            } else {
                MainView()
            }
        }
        .profileImporting()
    }
}

/// Connect Automatically and the Wi-Fi networks where it stays off.
struct AutoConnectView: View {
    @EnvironmentObject var controller: TunnelController
    @State private var current: String?
    @State private var adding = false
    @State private var newName = ""

    var body: some View {
        Form {
            Section {
                Toggle("Connect Automatically", isOn: Binding(get: { controller.autoConnect },
                                                              set: { controller.setAutoConnect($0) }))
            } footer: {
                Text("Satmux connects by itself on mobile data and on Wi-Fi, including in-flight Wi-Fi.")
            }
            Section {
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
            } header: {
                Text("Except on These Wi-Fi Networks")
            } footer: {
                Text("On these networks Satmux stays off unless you connect yourself.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Connect Automatically")
        .task { current = await controller.currentWiFiName() }
        .alert("Add Network", isPresented: $adding) {
            TextField("Wi-Fi name", text: $newName)
            Button("Add") {
                controller.setTrustedNetworks(controller.trustedNetworks + [newName])
                newName = ""
            }
            Button("Cancel", role: .cancel) { newName = "" }
        } message: {
            Text("The network’s name exactly as it appears in Wi-Fi settings.")
        }
    }
}

/// Status and Connect, Location, Home Network, Stealth Mode, then Profiles and Diagnostics. On an
/// iPad it is the sidebar of a split view (`sidebarSelection`), with Statistics in the list too.
struct MainView: View {
    @EnvironmentObject var controller: TunnelController
    var sidebarSelection: Binding<Screen?>?

    var body: some View {
        Group {
            if let selection = sidebarSelection {
                List(selection: selection) { rows(sidebar: true) }
                    #if os(iOS)
                    .listStyle(.insetGrouped)
                    #endif
            } else {
                Form { rows(sidebar: false) }
                    .formStyle(.grouped)
                    .navigationDestination(for: Screen.self) { $0.destination }
            }
        }
        .navigationTitle("Satmux")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                AddProfileMenu {
                    Label("Add Profile", systemImage: "plus")
                }
            }
        }
    }

    /// "Testing…", "2.4× faster", or nothing before the first test.
    private var speedTestSummary: String {
        if controller.speedTestRunning { return "Testing…" }
        guard let latest = controller.speedTests.first else { return "" }
        return "\(SpeedTestFormat.factor(latest.factor)) faster"
    }

    @ViewBuilder private func rows(sidebar: Bool) -> some View {
        StatusCard()
        Section {
            NavigationLink(value: Screen.location) {
                HStack {
                    Text("Location")
                    Spacer()
                    // On the selected (blue) sidebar row the value must stay readable.
                    Text(controller.locationName)
                        .foregroundStyle(sidebar && sidebarSelection?.wrappedValue == .location ? Color.white : Color.secondary)
                }
            }
            #if os(iOS)
            NavigationLink(value: Screen.autoConnect) {
                HStack {
                    Text("Connect Automatically")
                    Spacer()
                    Text(controller.autoConnect ? "On" : "Off")
                        .foregroundStyle(sidebar && sidebarSelection?.wrappedValue == .autoConnect ? Color.white : Color.secondary)
                }
            }
            #endif
        }
        HomeNetworkSections()
        Section {
            NavigationLink(value: Screen.speedTest) {
                HStack {
                    Text("Speed Test")
                    Spacer()
                    Text(speedTestSummary)
                        .foregroundStyle(sidebar && sidebarSelection?.wrappedValue == .speedTest ? Color.white : Color.secondary)
                }
            }
            if sidebar {
                NavigationLink("Statistics", value: Screen.statistics)
            }
            NavigationLink("Profiles", value: Screen.profiles)
            NavigationLink("Diagnostics", value: Screen.diagnostics)
        }
        MessageSection()
    }
}

/// The screens pushed from the main screen (and from Diagnostics, Statistics).
enum Screen: String, Hashable {
    case location, profiles, diagnostics, statistics, autoConnect, speedTest

    @ViewBuilder var destination: some View {
        switch self {
        case .location: LocationView()
        case .profiles: ProfilesView()
        case .diagnostics: DiagnosticsView()
        case .statistics: StatisticsView()
        case .autoConnect: AutoConnectView()
        case .speedTest: SpeedTestView()
        }
    }
}

/// The large status at the top with the one button.
struct StatusCard: View {
    @EnvironmentObject var controller: TunnelController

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
                Text("This network wants you to sign in first. Satmux connects once you’re online.")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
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
                Image(systemName: controller.isConnected ? "checkmark.shield" : "shield")
                    .font(.system(size: 46, weight: .regular))
                    .foregroundStyle(controller.isConnected ? Color.green : Color.secondary)
                    .padding(.bottom, 4)
                Text(controller.statusText)
                    .font(.title2.weight(.semibold))
                if let detail = controller.statusDetail {
                    Text(detail).font(.subheadline).foregroundStyle(.secondary)
                }
                ConnectButton()
                    .padding(.top, 12)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
    }
}

struct ConnectButton: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        let stop = controller.isConnected || controller.isBusy
        if stop {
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

/// Home Network with its status, and Stealth Mode in its own group.
struct HomeNetworkSections: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        if controller.amneziaServer != nil {
            Section {
                Toggle("Home Network", isOn: controller.binding(\.homeNetwork))
                    .disabled(controller.options.amneziaOnly)
                if let status = controller.homeNetworkStatus {
                    LabeledContent("Status", value: status)
                }
            } header: {
                Text("Home Network")
            } footer: {
                Text("Access computers and devices on your home network.")
            }
            Section {
                Toggle("Stealth Mode", isOn: controller.binding(\.amneziaOnly))
            } footer: {
                Text("Sends all traffic through your home VPN. Use on networks that block VPN connections.")
            }
        } else {
            Section {
                AddProfileMenu {
                    Text("Add Home Network Profile…")
                }
            } header: {
                Text("Home Network")
            } footer: {
                Text("Add the AmneziaWG profile from your router to access your home network and use Stealth Mode.")
            }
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

/// First launch: what Satmux does, and how to add the profile.
struct WelcomeView: View {
    @EnvironmentObject var importer: ProfileImporter

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                Image(systemName: "shield")
                    .font(.system(size: 60))
                    .foregroundStyle(Color.accentColor)
                    .padding(.top, 72)
                Text("Welcome to Satmux")
                    .font(.largeTitle.weight(.bold))
                    .multilineTextAlignment(.center)
                    .padding(.top, 20)
                Text("A private connection through your own server, built for in-flight Wi-Fi.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.top, 8)
                VStack(alignment: .leading, spacing: 22) {
                    feature("airplane", "Faster in the air", "Pages load in fewer round trips on satellite Wi-Fi.")
                    feature("house", "Your home connection", "Traffic leaves from your home internet, wherever you are.")
                    feature("lock", "Private by design", "Encrypted end to end to servers you control.")
                }
                .padding(.top, 40)
                Spacer(minLength: 48)
                primaryButton
                AddProfileMenu {
                    Text("Other Ways to Add a Profile").font(.body)
                }
                .padding(.top, 14)
                Text("The QR code is on your Satmux server page.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.top, 14)
            }
            .padding(.horizontal, 32)
            .padding(.bottom, 24)
        }
    }

    @ViewBuilder private var primaryButton: some View {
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
                Text("Choose QR Code from Photos").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
        }
        #else
        Button {
            importer.showFileImporter = true
        } label: {
            Text("Import Profile…").frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.large)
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

// MARK: - Settings bindings and wording

extension TunnelController {
    func binding(_ key: WritableKeyPath<StoredProfile.Options, Bool>) -> Binding<Bool> {
        Binding(get: { self.options[keyPath: key] },
                set: { var opts = self.options; opts[keyPath: key] = $0; self.setOptions(opts) })
    }

    /// The home network's state in the app's words; nil when it is off or not running.
    var homeNetworkStatus: String? {
        guard isConnected, options.homeNetwork, !options.amneziaOnly else { return nil }
        switch stats?.homeNetwork {
        case "connected": return "Connected"
        case "connected through satmux": return "Connected (Relayed)"
        case "not reachable": return "Not Reachable"
        default: return "Connecting…"
        }
    }
}

// MARK: - Adding profiles (camera, a photo or screenshot of a QR code, a file, pasted text)

/// Which import sheet is open. One per window, shared by every Add Profile menu in it.
@MainActor
final class ProfileImporter: ObservableObject {
    @Published var showScanner = false
    @Published var showPhotoPicker = false
    @Published var showFileImporter = false
    @Published var showPaste = false
    @Published var photoItem: PhotosPickerItem?
}

/// Scan QR Code, Choose from Photos, Import File, Paste.
struct AddProfileMenu<MenuLabel: View>: View {
    @EnvironmentObject var importer: ProfileImporter
    @ViewBuilder let label: () -> MenuLabel

    var body: some View {
        #if os(macOS)
        // On the Mac a Menu inside a Form draws without a bezel. The file picker takes profile files
        // and QR code images; files can also be dropped on the window.
        Button { importer.showFileImporter = true } label: { label() }
            .fixedSize()
        #else
        Menu {
            #if os(iOS)
            if DataScannerViewController.isSupported {
                Button { importer.showScanner = true } label: { Label("Scan QR Code", systemImage: "qrcode.viewfinder") }
            }
            #endif
            Button { importer.showPhotoPicker = true } label: { Label("Choose from Photos", systemImage: "photo") }
            Button { importer.showFileImporter = true } label: { Label("Import File", systemImage: "doc") }
            Button { importer.showPaste = true } label: { Label("Paste", systemImage: "doc.on.clipboard") }
        } label: {
            label()
        }
        #endif
    }
}

extension View {
    /// The import sheets and pickers, links and dropped files for one window.
    func profileImporting() -> some View { modifier(ProfileImporting()) }
}

private struct ProfileImporting: ViewModifier {
    @EnvironmentObject var controller: TunnelController
    @StateObject private var importer = ProfileImporter()

    func body(content: Content) -> some View {
        content
            .environmentObject(importer)
            .onOpenURL { url in
                if url.isFileURL {   // a profile file opened from Files, AirDrop or Mail
                    importText(ProfileImport.text(ofFile: url) ?? "")
                } else {
                    Task { await controller.importProfile(url.absoluteString) }
                }
            }
            .onDrop(of: [.fileURL], isTargeted: nil) { providers in
                for provider in providers {
                    _ = provider.loadObject(ofClass: URL.self) { url, _ in
                        guard let url = url else { return }
                        Task { @MainActor in importFile(url) }
                    }
                }
                return !providers.isEmpty
            }
            .photosPicker(isPresented: $importer.showPhotoPicker, selection: $importer.photoItem, matching: .images)
            .task(id: importer.photoItem) { await importPhoto() }
            .fileImporter(isPresented: $importer.showFileImporter, allowedContentTypes: [.plainText, .text, .image, .data]) { result in
                if case .success(let url) = result { importFile(url) }
            }
            .sheet(isPresented: $importer.showPaste) {
                PasteProfileView { text in importText(text) }
            }
            #if os(iOS)
            .sheet(isPresented: $importer.showScanner) {
                QRScannerView { code in
                    importer.showScanner = false
                    importText(code)
                }
                .ignoresSafeArea()
            }
            #endif
    }

    /// A text profile, or an image holding a QR code.
    private func importFile(_ url: URL) {
        let isImage = UTType(filenameExtension: url.pathExtension)?.conforms(to: .image) ?? false
        if isImage {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url) else {
                controller.message = "Couldn’t open that image."
                return
            }
            Task { await importCodes(ProfileImport.qrPayloads(in: data)) }
        } else {
            importText(ProfileImport.text(ofFile: url) ?? "")
        }
    }

    private func importText(_ text: String) {
        if StoredProfile.isAmneziaConfig(text) {   // an AmneziaWG profile (Amnezia app, router)
            Task { await controller.importAmnezia(text) }
            return
        }
        guard let uri = ProfileImport.profile(in: text) else {
            controller.message = "That isn’t a Satmux or home network profile."
            return
        }
        Task { await controller.importProfile(uri) }
    }

    private func importPhoto() async {
        guard let item = importer.photoItem else { return }
        importer.photoItem = nil
        guard let data = try? await item.loadTransferable(type: Data.self) else {
            controller.message = "Couldn’t open that image."
            return
        }
        await importCodes(ProfileImport.qrPayloads(in: data))
    }

    private func importCodes(_ codes: [String]) async {
        if let amnezia = codes.first(where: StoredProfile.isAmneziaConfig) {
            await controller.importAmnezia(amnezia)
            return
        }
        guard let uri = codes.lazy.compactMap(ProfileImport.profile(in:)).first else {
            controller.message = codes.isEmpty ? "No QR code found in that image." : "That QR code isn’t a Satmux profile."
            return
        }
        await controller.importProfile(uri)
    }
}

/// Paste a profile (a satmux:// link or a home network profile).
private struct PasteProfileView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    let onSave: (String) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $text)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 160)
                        .autocorrectionDisabled()
                } footer: {
                    Text("Paste the satmux:// link from your Satmux server page, or the AmneziaWG profile from your router.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Paste Profile")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        onSave(text)
                        dismiss()
                    }
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .onAppear { text = Clipboard.string() ?? "" }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 300)
        #endif
    }
}

enum Clipboard {
    static func string() -> String? {
        #if os(iOS)
        return UIPasteboard.general.string
        #else
        return NSPasteboard.general.string(forType: .string)
        #endif
    }
}
