import Foundation
import SatmuxProtocol

/// Datagrams of a second tunnel (AmneziaWG) carried inside satmux when UDP is blocked: each one goes
/// up as a UDP packet from the tunnel address to the server's public address (the relay forwards it
/// with NAT), and the server's answers are taken out of the down path before they reach the system.
/// Use on the engine queue.
public final class CarriedUDP {
    public let engine: PacketTunnelEngine
    public let localAddress: [UInt8]
    public let localPort: UInt16
    public private(set) var sent = 0
    public private(set) var received = 0
    /// A datagram from `from` (the server) came back through satmux.
    public var onDatagram: ((Data, [UInt8], UInt16) -> Void)?

    public init(engine: PacketTunnelEngine, localAddress: [UInt8], localPort: UInt16 = 51_821) {
        self.engine = engine
        self.localAddress = localAddress
        self.localPort = localPort
    }

    /// Takes the server's answers out of the down path (chains any filter already installed).
    public func install() {
        let previous = engine.downFilter
        engine.downFilter = { [weak self] packet in
            if let self = self, let udp = UDPDatagram(packet: packet), udp.destination == self.localAddress,
               udp.destinationPort == self.localPort {
                self.received += 1
                self.onDatagram?(udp.payload, udp.source, udp.sourcePort)
                return true
            }
            return previous?(packet) ?? false
        }
    }

    @discardableResult
    public func send(_ datagram: Data, to address: [UInt8], port: UInt16) -> Bool {
        let packet = UDPDatagram(source: localAddress, destination: address, sourcePort: localPort,
                                 destinationPort: port, payload: datagram).packet()
        let ok = engine.sendToRelay(packet)
        if ok { sent += 1 }
        return ok
    }
}
