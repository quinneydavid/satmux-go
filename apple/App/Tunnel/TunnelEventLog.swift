import Darwin
import Foundation

/// A short log of what the tunnel extension did, kept in the extension's own container so it
/// survives the extension being stopped or killed, and shown in the app ("Tunnel log"). It lets a
/// screenshot explain a tunnel that keeps dropping: iOS kills, stop reasons, reconnect triggers.
final class TunnelEventLog {
    private let url: URL
    private let limit = 40
    private let lock = NSLock()
    private var lines: [String]
    private static let clock: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()

    init() {
        let dir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        url = dir.appendingPathComponent("satmux-tunnel-events.txt")
        lines = ((try? String(contentsOf: url, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }

    /// True when the last run wrote "start" but never "stop": iOS ended the extension without
    /// calling stopTunnel (a memory or CPU kill, or a crash).
    var previousRunEndedAbruptly: Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let lastStart = lines.lastIndex(where: { $0.contains(" start: ") }) else { return false }
        return !lines[lastStart...].contains { $0.contains(" stop: ") }
    }

    func add(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        lines.append("\(Self.clock.string(from: Date())) \(message)")
        if lines.count > limit { lines.removeFirst(lines.count - limit) }
        try? lines.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    func recent(_ count: Int = 25) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return Array(lines.suffix(count).reversed())
    }

    /// The extension's memory footprint (what iOS compares with its ~50 MB limit), in MB.
    static func footprintMB() -> Double? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : nil
    }
}
