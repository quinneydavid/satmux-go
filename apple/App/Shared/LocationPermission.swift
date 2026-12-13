import CoreLocation
import Foundation

/// The system gives an app the Wi-Fi network's name only with location access (always on the Mac;
/// on iPhone when the VPN configuration alone isn't enough). Asked once, when Add Current Network
/// is used; Satmux never reads the location itself.
@MainActor
final class LocationPermission: NSObject, CLLocationManagerDelegate {
    static let shared = LocationPermission()
    private let manager = CLLocationManager()
    private var waiting: CheckedContinuation<Void, Never>?

    /// Asks when it hasn't been decided yet, and waits for the answer.
    func requestIfNeeded() async {
        guard manager.authorizationStatus == .notDetermined, waiting == nil else { return }
        manager.delegate = self
        await withCheckedContinuation { done in
            waiting = done
            manager.requestWhenInUseAuthorization()
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let decided = manager.authorizationStatus != .notDetermined
        Task { @MainActor in
            guard decided else { return }
            self.waiting?.resume()
            self.waiting = nil
        }
    }
}
