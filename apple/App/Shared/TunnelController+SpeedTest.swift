import Foundation
import NetworkExtension
import SatmuxSpeedTest

/// The speed test runs in the tunnel extension (see TunnelSpeedTest); the app starts it, follows it
/// once a second and keeps the last 10 results.
extension TunnelController {
    private static let speedTestsKey = "satmux.speedtests"

    var speedTestRunning: Bool { speedTestStatus?.running == true }

    func loadSpeedTests() {
        guard let data = UserDefaults.standard.data(forKey: Self.speedTestsKey),
              let saved = try? JSONDecoder().decode([SpeedTestResult].self, from: data) else { return }
        speedTests = saved
    }

    func startSpeedTest() {
        guard isConnected, !speedTestRunning else { return }
        speedTestStatus = SpeedTestStatus(running: true)
        Task {
            let network = await currentWiFiName()
            send("speedtest start" + (network.map { " \($0)" } ?? ""))
            followSpeedTest()
        }
    }

    func stopSpeedTest() {
        send("speedtest stop")
        speedTestTimer?.invalidate()
        speedTestTimer = nil
        speedTestStatus = nil
    }

    /// Picks up a test that is still running (the app was closed and opened again).
    func refreshSpeedTest() {
        guard isConnected else { return }
        send("speedtest status")
        followSpeedTest()
    }

    private func followSpeedTest() {
        guard speedTestTimer == nil else { return }
        speedTestTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.send("speedtest status") }
        }
    }

    private func send(_ command: String) {
        guard let session = connectionSession else { return }
        try? session.sendProviderMessage(Data(command.utf8)) { [weak self] data in
            guard let data = data, let status = try? JSONDecoder().decode(SpeedTestStatus.self, from: data) else { return }
            Task { @MainActor in self?.received(status) }
        }
    }

    private func received(_ status: SpeedTestStatus) {
        if status.running {
            speedTestStatus = status
            return
        }
        speedTestTimer?.invalidate()
        speedTestTimer = nil
        if let error = status.error {
            message = error
            speedTestStatus = nil
            return
        }
        if let result = status.result, !speedTests.contains(result) {
            speedTests = Array(([result] + speedTests).prefix(10))
            if let data = try? JSONEncoder().encode(speedTests) {
                UserDefaults.standard.set(data, forKey: Self.speedTestsKey)
            }
        }
        speedTestStatus = status.result == nil ? nil : status
    }
}
