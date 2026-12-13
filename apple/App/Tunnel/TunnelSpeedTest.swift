import Foundation
import SatmuxSpeedTest

/// The speed test, run in the tunnel extension: the extension's own connections never enter the
/// tunnel, so "direct" is the network the device is on, and "through satmux" goes through the local
/// HTTPS proxy, as apps with Fast web do. The same code, pages and servers on both sides.
///   "speedtest start <network name>"   starts it (answers the status)
///   "speedtest status"                 running with progress, or the last result
///   "speedtest stop"
final class TunnelSpeedTest {
    private let lock = NSLock()
    private var task: Task<Void, Never>?
    private var status = SpeedTestStatus(running: false)

    /// `proxyPort`: the local proxy; `finished` runs once the test ends (to stop a proxy started
    /// for it).
    func start(proxyPort: UInt16, network: String?, finished: @escaping () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !status.running else { return }
        let test = SpeedTest(direct: URLSessionSide(proxyPort: nil), satmux: URLSessionSide(proxyPort: proxyPort))
        status = SpeedTestStatus(running: true, progress: SpeedTestProgress(
            phase: .pages, done: 0, total: test.totalSteps, pagesDone: 0, pagesTotal: test.plan.pages.count))
        task = Task { [weak self] in
            let outcome: SpeedTestStatus
            do {
                let result = try await test.run(network: network) { progress in self?.update(progress) }
                outcome = SpeedTestStatus(running: false, result: result)
            } catch {
                outcome = SpeedTestStatus(running: false)
            }
            self?.finish(outcome)
            finished()
        }
    }

    func stop() {
        lock.lock()
        let task = self.task
        lock.unlock()
        task?.cancel()
    }

    func current() -> SpeedTestStatus {
        lock.lock()
        defer { lock.unlock() }
        return status
    }

    private func update(_ progress: SpeedTestProgress) {
        lock.lock()
        if status.running { status.progress = progress }
        lock.unlock()
    }

    private func finish(_ outcome: SpeedTestStatus) {
        lock.lock()
        status = outcome
        task = nil
        lock.unlock()
    }
}
