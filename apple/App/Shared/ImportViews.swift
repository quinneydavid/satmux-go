import PhotosUI
import SatmuxProtocol
import SwiftUI
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
import VisionKit
#else
import AppKit
#endif

// MARK: - Getting a link or a VPN in (camera, a photo or screenshot of a QR code, a file, pasted text)

/// A VPN config to add (nil text: Add VPN asks where it is).
struct AddVPNRequest: Identifiable {
    let id = UUID()
    var text: String?
    /// From the file name ("home.conf" -> "home").
    var name: String?
}

/// Which import sheet is open. One per window, shared by every menu in it.
@MainActor
final class ProfileImporter: ObservableObject {
    @Published var showScanner = false
    @Published var showPhotoPicker = false
    @Published var showFileImporter = false
    @Published var showPaste = false
    @Published var photoItem: PhotosPickerItem?
    @Published var addVPN: AddVPNRequest?

    /// Paste Link: the satmux:// link on the clipboard, or a VPN config.
    func pasteLink(into controller: TunnelController) {
        let text = Clipboard.string() ?? ""
        if WireGuardConfig.looksLikeConfig(text) {
            addVPN = AddVPNRequest(text: text)
        } else if let uri = ProfileImport.profile(in: text) {
            Task { await controller.importProfile(uri) }
        } else {
            controller.message = "No Satmux link to paste."
        }
    }
}

/// Scan QR Code, Choose from Photos, Choose File, Paste: for a Satmux link.
struct AddProfileMenu<MenuLabel: View>: View {
    @EnvironmentObject var importer: ProfileImporter
    @ViewBuilder let label: () -> MenuLabel

    var body: some View {
        #if os(macOS)
        // On the Mac a Menu inside a Form draws without a bezel; links can also be dropped on the window.
        Menu {
            Button("Paste Link") { importer.showPaste = true }
            Button("Choose File…") { importer.showFileImporter = true }
        } label: {
            label()
        }
        .menuStyle(.button)
        .buttonStyle(.bordered)
        .fixedSize()
        #else
        Menu {
            if DataScannerViewController.isSupported {
                Button { importer.showScanner = true } label: { Label("Scan QR Code", systemImage: "qrcode.viewfinder") }
            }
            Button { importer.showPhotoPicker = true } label: { Label("Choose from Photos", systemImage: "photo") }
            Button { importer.showFileImporter = true } label: { Label("Choose File", systemImage: "doc") }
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
                if url.isFileURL {   // a link or VPN file opened from Files, AirDrop or Mail
                    importFile(url)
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
            .sheet(item: $importer.addVPN) { request in
                AddVPNView(request: request)
                    .environmentObject(controller)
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

    /// A text file (a link or a VPN config), or an image holding a QR code.
    private func importFile(_ url: URL) {
        let isImage = UTType(filenameExtension: url.pathExtension)?.conforms(to: .image) ?? false
        if isImage {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url) else {
                controller.message = "Couldn’t open image."
                return
            }
            importCodes(ProfileImport.qrPayloads(in: data))
        } else {
            importText(ProfileImport.text(ofFile: url) ?? "", name: url.deletingPathExtension().lastPathComponent)
        }
    }

    private func importText(_ text: String, name: String? = nil) {
        if WireGuardConfig.looksLikeConfig(text) {   // a WireGuard or AmneziaWG config
            importer.addVPN = AddVPNRequest(text: text, name: name)
            return
        }
        guard let uri = ProfileImport.profile(in: text) else {
            controller.message = "Not a Satmux link or VPN."
            return
        }
        Task { await controller.importProfile(uri) }
    }

    private func importPhoto() async {
        guard let item = importer.photoItem else { return }
        importer.photoItem = nil
        guard let data = try? await item.loadTransferable(type: Data.self) else {
            controller.message = "Couldn’t open image."
            return
        }
        importCodes(ProfileImport.qrPayloads(in: data))
    }

    private func importCodes(_ codes: [String]) {
        if let config = codes.first(where: WireGuardConfig.looksLikeConfig) {
            importer.addVPN = AddVPNRequest(text: config)
            return
        }
        guard let uri = codes.lazy.compactMap(ProfileImport.profile(in:)).first else {
            controller.message = codes.isEmpty ? "No QR code found." : "Not a Satmux link."
            return
        }
        Task { await controller.importProfile(uri) }
    }
}

/// Paste a satmux:// link (or a VPN config).
struct PasteProfileView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    var title = "Paste Link"
    let onSave: (String) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $text)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 160)
                        .autocorrectionDisabled()
                }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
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
