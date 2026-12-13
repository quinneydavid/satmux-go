import Foundation
import SatmuxProtocol

/// Notices when the device's public address moves to another network: on Starlink, the plane moving
/// to another point of presence (2 to 5 times per flight). The relay reports the address in each
/// TUN_CONFIG (`exit`); carriers reconnect after such a move, so the new address arrives within
/// seconds. Not thread-safe: use it from one queue.
public final class ExitWatch {
    /// A new exit must hold this long before it counts (a brief flap back does not).
    public let settle: TimeInterval
    /// At least this long between two moves.
    public let holdoff: TimeInterval
    /// The network of the exit in use ("98.97.12.0/24").
    public private(set) var current: String?
    private var candidate: (network: String, since: Date)?
    private var lastMove: Date?

    public init(settle: TimeInterval = 60, holdoff: TimeInterval = 300) {
        self.settle = settle
        self.holdoff = holdoff
    }

    /// Feed each exit address the relay reports. True when the exit has moved for good: time to look
    /// for a nearer relay.
    @discardableResult
    public func observe(_ address: String, at now: Date = Date()) -> Bool {
        guard let network = Self.network(address) else { return false }
        guard let current = current else {
            self.current = network
            return false
        }
        if network == current {
            candidate = nil
        } else if candidate?.network != network {
            candidate = (network, now)
        }
        return tick(at: now)
    }

    /// Call now and then (the re-check timer): a new exit may have settled since it was seen.
    @discardableResult
    public func tick(at now: Date = Date()) -> Bool {
        guard let candidate = candidate, now.timeIntervalSince(candidate.since) >= settle else { return false }
        if let last = lastMove, now.timeIntervalSince(last) < holdoff { return false }
        current = candidate.network
        self.candidate = nil
        lastMove = now
        return true
    }

    /// The /24 of an IPv4 address, the /48 of an IPv6 one (relays report the same networks).
    public static func network(_ address: String) -> String? {
        if let v4 = IPv4Header.parse(address) {
            return "\(v4[0]).\(v4[1]).\(v4[2]).0/24"
        }
        guard address.contains(":") else { return nil }
        var groups = address.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        if let gap = groups.firstIndex(of: ""), address.contains("::") {
            let present = groups.filter { !$0.isEmpty }
            groups = Array(groups[..<gap].filter { !$0.isEmpty })
                + Array(repeating: "0", count: max(0, 8 - present.count))
                + Array(groups[(gap + 1)...].filter { !$0.isEmpty })
        }
        let words = groups.compactMap { $0.count <= 4 ? UInt16($0, radix: 16) : nil }
        guard groups.count == 8, words.count == 8 else { return nil }
        return words.prefix(3).map { String($0, radix: 16) }.joined(separator: ":") + "::/48"
    }
}
