import SatmuxProtocol
import SwiftUI
import UniformTypeIdentifiers
#if os(iOS)
import VisionKit
#endif

/// Add VPN: where the profile is (QR code, file, clipboard), then its name and what it reaches,
/// filled in from the profile. A profile that carries everything is also offered in Exit.
struct AddVPNView: View {
    @EnvironmentObject var controller: TunnelController
    @Environment(\.dismiss) private var dismiss
    let request: AddVPNRequest
    @State private var text: String?
    @State private var parsed: WireGuardConfig?
    @State private var name = ""
    @State private var addresses = ""
    @State private var dns = ""
    @State private var showScanner = false
    @State private var showFile = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                if let parsed = parsed {
                    details(parsed)
                } else {
                    sources
                }
                if let error = error {
                    Section { Text(error).foregroundStyle(.red) }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Add VPN")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add", action: add)
                        .disabled(parsed == nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .onAppear {
                if parsed == nil, let text = request.text { use(text, name: request.name) }
            }
            .fileImporter(isPresented: $showFile, allowedContentTypes: [.plainText, .text, .image, .data]) { result in
                guard case .success(let url) = result else { return }
                let isImage = UTType(filenameExtension: url.pathExtension)?.conforms(to: .image) ?? false
                if isImage {
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    let codes = (try? Data(contentsOf: url)).map(ProfileImport.qrPayloads(in:)) ?? []
                    use(codes.first(where: WireGuardConfig.looksLikeConfig) ?? "")
                } else {
                    use(ProfileImport.text(ofFile: url) ?? "", name: url.deletingPathExtension().lastPathComponent)
                }
            }
            #if os(iOS)
            .sheet(isPresented: $showScanner) {
                QRScannerView { code in
                    showScanner = false
                    use(code)
                }
                .ignoresSafeArea()
            }
            #endif
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 420)
        #endif
    }

    @ViewBuilder private var sources: some View {
        Section {
            #if os(iOS)
            if DataScannerViewController.isSupported {
                Button("Scan QR Code") { showScanner = true }
            }
            #endif
            Button("Choose File") { showFile = true }
            Button("Paste") { use(Clipboard.string() ?? "") }
        }
    }

    @ViewBuilder private func details(_ config: WireGuardConfig) -> some View {
        Section {
            LabeledContent("Name") {
                TextField("Name", text: $name, prompt: Text("Home"))
                    .labelsHidden()
                    .multilineTextAlignment(.trailing)
            }
            LabeledContent("Type", value: config.typeName)
            LabeledContent("Server", value: config.server ?? "–")
        }
        let suggested = config.suggestedReaches
        let offer = config.carriesEverything && !suggested.isEmpty && CIDRList.parse(addresses, allowHosts: false) != suggested
        Section {
            FieldRow(title: "Addresses", text: $addresses, prompt: "Required")
            FieldRow(title: "DNS", text: $dns, prompt: "Optional")
            if offer {
                Button(suggested.joined(separator: ", ")) { addresses = suggested.joined(separator: ", ") }
            }
        } header: {
            Text("Reaches")
        } footer: {
            if offer { Text("Suggested.") }
        }
        ConnectFromSection(server: nil)
    }

    /// A profile from the camera, a file or the clipboard.
    private func use(_ candidate: String, name fileName: String? = nil) {
        guard let config = WireGuardConfig(text: candidate) else {
            error = "Not a WireGuard profile."
            return
        }
        error = nil
        text = candidate
        parsed = config
        let hostName = config.server.flatMap { IPv4Header.parse($0) == nil && !$0.contains(":") ? Self.niceName($0) : nil }
        name = fileName.map(Self.niceName) ?? hostName ?? "VPN"
        addresses = config.ipv4AllowedIPs.joined(separator: ", ")
        dns = config.dns.joined(separator: ", ")
    }

    private func add() {
        guard let config = parsed, let text = text else { return }
        guard let reaches = CIDRList.parse(addresses, allowHosts: false), !reaches.isEmpty,
              let servers = CIDRList.parse(dns, allowHosts: true) else {
            error = "Address not valid."
            return
        }
        var vpn = VPNProfile(id: UUID().uuidString, name: name.trimmingCharacters(in: .whitespaces), config: config)
        vpn.reaches = reaches
        vpn.dns = servers
        controller.addVPN(vpn, config: text)
        dismiss()
    }

    /// "home-wg" -> "Home Wg", "vpn.example.com" -> "Vpn".
    static func niceName(_ raw: String) -> String {
        let first = raw.split(separator: ".").first.map(String.init) ?? raw
        let words = first.split(whereSeparator: { $0 == "-" || $0 == "_" || $0 == " " })
        let name = words.map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")
        return name.isEmpty ? "VPN" : name
    }
}
