import Foundation
import SatmuxProtocol
import SatmuxTunnelCore

/// Names under a server VPN's `domains` go to that VPN's `dns` (docs/PROTOCOL.md 3.5): a question the
/// system sends to its resolver is readdressed to the VPN's resolver and sent to the relay, which
/// routes it into the VPN; the answer comes back with the system resolver's address again. Use on
/// the engines' queue.
final class DNSRedirect {
    var rules = DNSRules()
    /// The resolvers in the tunnel's settings (where the system sends its questions).
    var systemResolvers: Set<[UInt8]> = []
    /// Open questions: (client port, message id) -> the resolver the system asked.
    private var open: [UInt32: [UInt8]] = [:]

    /// Hooks into an engine, after anything else that filters its packets (the VPNs on this device).
    func install(on engine: any TunnelEngine) {
        let previousUp = engine.upFilter
        engine.upFilter = { [weak self, weak engine] packet in
            if let self = self, let engine = engine, let out = self.redirect(packet) {
                engine.sendToRelay(out)
                return true
            }
            return previousUp?(packet) ?? false
        }
        let previousDown = engine.downFilter
        engine.downFilter = { [weak self, weak engine] packet in
            if let self = self, let engine = engine, let back = self.restore(packet) {
                engine.writeToSystem([back])
                return true
            }
            return previousDown?(packet) ?? false
        }
    }

    func redirect(_ packet: Data) -> Data? {
        guard !rules.rules.isEmpty, let udp = UDPDatagram(packet: packet), udp.destinationPort == 53,
              systemResolvers.contains(udp.destination), let name = DNSMessage.queryName(udp.payload),
              let server = rules.servers(for: name)?.lazy.compactMap(IPv4Header.parse).first,
              let id = DNSMessage.id(udp.payload) else { return nil }
        if open.count > 1024 { open.removeAll() }
        open[UInt32(udp.sourcePort) << 16 | UInt32(id)] = udp.destination
        return PacketTools.rewriteAddress(packet, destination: server)
    }

    func restore(_ packet: Data) -> Data? {
        guard !open.isEmpty, let udp = UDPDatagram(packet: packet), udp.sourcePort == 53,
              let id = DNSMessage.id(udp.payload),
              let asked = open.removeValue(forKey: UInt32(udp.destinationPort) << 16 | UInt32(id)) else { return nil }
        return PacketTools.rewriteAddress(packet, source: asked)
    }
}
