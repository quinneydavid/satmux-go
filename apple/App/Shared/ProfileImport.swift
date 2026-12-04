import Foundation
import ImageIO
import SwiftUI
import Vision
#if os(iOS)
import VisionKit
#endif

/// Getting a profile into the app from wherever it is: a QR code (camera, photo, screenshot), a file
/// (Files, AirDrop, Mail) or pasted text. Everything ends in `profile(in:)`.
enum ProfileImport {
    /// The first satmux:// profile in a piece of text (a QR payload, a file, a pasted message).
    static func profile(in text: String) -> String? {
        guard let start = text.range(of: "satmux://") else { return nil }
        let tail = text[start.lowerBound...]
        let end = tail.firstIndex { $0.isWhitespace || $0 == "\"" || $0 == "<" || $0 == "'" } ?? tail.endIndex
        return String(tail[..<end])
    }

    /// QR codes in an image (a screenshot of the satmux page or of a shared QR code).
    static func qrPayloads(in data: Data) -> [String] {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { return [] }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try? VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
        return (request.results ?? []).compactMap { $0.payloadStringValue }
    }

    /// The text of a file the user picked or opened (security-scoped when it comes from Files).
    static func text(ofFile url: URL) -> String? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url), data.count < 1 << 20 else { return nil }
        return String(bytes: data, encoding: .utf8)
    }
}

#if os(iOS)
/// The camera, looking for one QR code (iOS 16+, devices with a supported camera).
struct QRScannerView: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                qualityLevel: .balanced, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        if !scanner.isScanning { try? scanner.startScanning() }
    }

    func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let onCode: (String) -> Void
        private var done = false

        init(onCode: @escaping (String) -> Void) { self.onCode = onCode }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for item in addedItems {
                guard !done, case .barcode(let code) = item, let payload = code.payloadStringValue else { continue }
                done = true
                dataScanner.stopScanning()
                onCode(payload)
            }
        }
    }
}
#endif
