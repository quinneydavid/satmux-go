import Foundation
import SatmuxProtocol

/// A packet tunnel to one relay, as the tunnel extension uses it: the Swift engine
/// (PacketTunnelEngine) or the Rust core (SatmuxRust's RustTunnelEngine).
/// Filters and callbacks run on the engine's queue.
public protocol TunnelEngine: AnyObject {
    /// Packets from the system that something else takes: true when consumed.
    var upFilter: ((Data) -> Bool)? { get set }
    /// Packets from the relay that something else takes: true when consumed.
    var downFilter: ((Data) -> Bool)? { get set }
    /// A later tunnel configuration with a different address: re-apply settings.
    var onConfigChange: ((TunnelConfig) -> Void)? { get set }
    /// Ready carrier count changed (0 = reasserting).
    var onReadyCountChange: ((Int) -> Void)? { get set }
    var config: TunnelConfig? { get }

    /// Connects and waits for the first tunnel configuration (completion on the engine queue).
    func start(timeout: TimeInterval, completion: @escaping (Result<TunnelConfig, Error>) -> Void)
    /// Begin moving packets (after the system applied the tunnel settings).
    func attach(_ io: PacketIO)
    func stop()
    func reconnect()
    /// Writes packets to the system (from a second tunnel). Engine queue.
    func writeToSystem(_ packets: [Data])
    /// Sends one IP packet to the relay, bypassing upFilter. Engine queue.
    @discardableResult
    func sendToRelay(_ packet: Data) -> Bool
    /// Snapshot, safe from any thread.
    func currentStats() -> TunnelStats
}

extension PacketTunnelEngine: TunnelEngine {}
