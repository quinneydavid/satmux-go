import Foundation

/// An IPv4 prefix ("192.168.1.0/24"), for deciding which packets go to a second tunnel.
public struct IPv4Prefix: Equatable, CustomStringConvertible {
    public let network: UInt32
    public let length: Int

    public init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: "/", maxSplits: 1)
        guard let address = IPv4Header.parse(String(parts[0])) else { return nil }
        let length = parts.count == 2 ? Int(parts[1]) ?? -1 : 32
        guard (0...32).contains(length) else { return nil }
        self.length = length
        self.network = IPv4Prefix.value(address) & IPv4Prefix.mask(length)
    }

    public func contains(_ address: [UInt8]) -> Bool {
        address.count == 4 && IPv4Prefix.value(address) & IPv4Prefix.mask(length) == network
    }

    public var isDefault: Bool { length == 0 }

    public var description: String {
        let bytes = [UInt8(network >> 24), UInt8(network >> 16 & 0xFF), UInt8(network >> 8 & 0xFF), UInt8(network & 0xFF)]
        return "\(IPv4Header.format(bytes))/\(length)"
    }

    /// The dotted mask ("255.255.255.0"), for NEIPv4Route.
    public var maskString: String { IPv4Header.mask(prefix: length) }
    public var addressString: String { description.split(separator: "/")[0].description }

    static func value(_ bytes: [UInt8]) -> UInt32 {
        UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3])
    }

    static func mask(_ length: Int) -> UInt32 { length == 0 ? 0 : ~UInt32(0) << (32 - UInt32(length)) }
}

/// A set of prefixes; `matches` tells whether a packet's destination is in one of them.
public struct RouteSet: Equatable {
    public let prefixes: [IPv4Prefix]

    public init(_ prefixes: [IPv4Prefix]) { self.prefixes = prefixes }

    public init(parsing list: [String]) { self.prefixes = list.compactMap(IPv4Prefix.init) }

    public var isEmpty: Bool { prefixes.isEmpty }
    public var coversEverything: Bool { prefixes.contains { $0.isDefault } }

    public func contains(_ address: [UInt8]) -> Bool { prefixes.contains { $0.contains(address) } }

    public func matches(_ packet: Data) -> Bool {
        guard let header = IPv4Header(packet) else { return false }
        return contains(header.destination)
    }
}

/// A UDP datagram inside an IPv4 packet.
public struct UDPDatagram: Equatable {
    public var source: [UInt8]
    public var destination: [UInt8]
    public var sourcePort: UInt16
    public var destinationPort: UInt16
    public var payload: Data

    public init(source: [UInt8], destination: [UInt8], sourcePort: UInt16, destinationPort: UInt16, payload: Data) {
        self.source = source
        self.destination = destination
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.payload = payload
    }

    /// Parses an IPv4 UDP packet (nil for anything else, or a fragment).
    public init?(packet: Data) {
        guard let header = IPv4Header(packet), header.proto == 17 else { return nil }
        let bytes = [UInt8](packet)
        let flags = UInt16(bytes[6]) << 8 | UInt16(bytes[7])
        guard flags & 0x3FFF == 0, bytes.count >= header.headerLength + 8 else { return nil }   // no fragments
        let start = header.headerLength
        let length = Int(UInt16(bytes[start + 4]) << 8 | UInt16(bytes[start + 5]))
        guard length >= 8, start + length <= bytes.count else { return nil }
        self.source = header.source
        self.destination = header.destination
        self.sourcePort = UInt16(bytes[start]) << 8 | UInt16(bytes[start + 1])
        self.destinationPort = UInt16(bytes[start + 2]) << 8 | UInt16(bytes[start + 3])
        self.payload = Data(bytes[(start + 8)..<(start + length)])
    }

    /// The IPv4 packet (header checksum set; UDP checksum computed with the pseudo-header).
    public func packet(ttl: UInt8 = 64) -> Data {
        let udpLength = 8 + payload.count
        var udp: [UInt8] = [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xFF), UInt8(destinationPort >> 8),
                            UInt8(destinationPort & 0xFF), UInt8(udpLength >> 8), UInt8(udpLength & 0xFF), 0, 0]
        udp += payload
        let pseudo = source + destination + [0, 17, UInt8(udpLength >> 8), UInt8(udpLength & 0xFF)]
        var sum = PacketTools.checksum(pseudo + udp)
        if sum == 0 { sum = 0xFFFF }
        udp[6] = UInt8(sum >> 8)
        udp[7] = UInt8(sum & 0xFF)
        let total = 20 + udpLength
        var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0, ttl, 17, 0, 0]
        ip += source + destination
        let ipSum = PacketTools.checksum(ip)
        ip[10] = UInt8(ipSum >> 8)
        ip[11] = UInt8(ipSum & 0xFF)
        return Data(ip + udp)
    }
}
