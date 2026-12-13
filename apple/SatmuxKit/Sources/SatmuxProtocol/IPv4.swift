import Foundation

/// Minimal IPv4 helpers for packet mode.
public struct IPv4Header: Equatable {
    public var headerLength: Int
    public var totalLength: Int
    public var proto: UInt8
    public var source: [UInt8]
    public var destination: [UInt8]

    public init?(_ packet: Data) {
        let bytes = [UInt8](packet.prefix(60))
        guard bytes.count >= 20, bytes[0] >> 4 == 4 else { return nil }
        let ihl = Int(bytes[0] & 0x0F) * 4
        let total = Int(bytes[2]) << 8 | Int(bytes[3])
        guard ihl >= 20, total >= ihl, total <= packet.count, bytes.count >= ihl else { return nil }
        headerLength = ihl
        totalLength = total
        proto = bytes[9]
        source = Array(bytes[12..<16])
        destination = Array(bytes[16..<20])
    }

    public static func format(_ address: [UInt8]) -> String {
        address.map(String.init).joined(separator: ".")
    }

    public static func parse(_ dotted: String) -> [UInt8]? {
        let parts = dotted.split(separator: ".").compactMap { UInt8($0) }
        return parts.count == 4 ? parts : nil
    }

    /// Dotted subnet mask for a prefix length, e.g. 24 -> "255.255.255.0".
    public static func mask(prefix: Int) -> String {
        let bits: UInt32 = prefix <= 0 ? 0 : UInt32.max << (32 - UInt32(min(prefix, 32)))
        return format([UInt8(bits >> 24 & 0xFF), UInt8(bits >> 16 & 0xFF), UInt8(bits >> 8 & 0xFF), UInt8(bits & 0xFF)])
    }
}

public enum PacketTools {
    /// The packet with its source or destination IPv4 address replaced, the IP header checksum and
    /// the TCP/UDP checksum (pseudo-header) updated incrementally (RFC 1624). For the home network:
    /// the system sends from satmux's tunnel address, the home VPN only accepts its own address.
    /// Fragments after the first carry no TCP/UDP header and only get the IP checksum fixed.
    public static func rewriteAddress(_ packet: Data, source newSource: [UInt8]? = nil,
                                      destination newDestination: [UInt8]? = nil) -> Data {
        guard let header = IPv4Header(packet) else { return packet }
        var bytes = [UInt8](packet)
        var changes: [(old: UInt16, new: UInt16)] = []
        func replace(at offset: Int, with address: [UInt8]?) {
            guard let address = address, address.count == 4 else { return }
            for word in 0..<2 {
                let index = offset + word * 2
                let old = UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
                let new = UInt16(address[word * 2]) << 8 | UInt16(address[word * 2 + 1])
                changes.append((old, new))
                bytes[index] = address[word * 2]
                bytes[index + 1] = address[word * 2 + 1]
            }
        }
        replace(at: 12, with: newSource)
        replace(at: 16, with: newDestination)
        guard !changes.isEmpty else { return packet }
        adjust(&bytes, at: 10, changes, zeroMeansNone: false)
        let fragmentOffset = (Int(bytes[6] & 0x1F) << 8) | Int(bytes[7])
        let l4 = header.headerLength
        if fragmentOffset == 0 {
            if header.proto == 6, bytes.count >= l4 + 18 {
                adjust(&bytes, at: l4 + 16, changes, zeroMeansNone: false)
            } else if header.proto == 17, bytes.count >= l4 + 8 {
                adjust(&bytes, at: l4 + 6, changes, zeroMeansNone: true)
            }
        }
        return Data(bytes)
    }

    /// HC' = ~(~HC + ~m + m') for each changed 16-bit word (RFC 1624, eqn. 3).
    private static func adjust(_ bytes: inout [UInt8], at index: Int, _ changes: [(old: UInt16, new: UInt16)],
                               zeroMeansNone: Bool) {
        let stored = UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1])
        if zeroMeansNone && stored == 0 { return }   // UDP without a checksum stays without one
        var sum = UInt32(~stored)
        for change in changes {
            sum += UInt32(~change.old) + UInt32(change.new)
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        var result = ~UInt16(sum)
        if zeroMeansNone && result == 0 { result = 0xFFFF }   // 0 means "no checksum" in UDP
        bytes[index] = UInt8(result >> 8)
        bytes[index + 1] = UInt8(result & 0xFF)
    }

    /// Internet checksum (RFC 1071).
    public static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt32(bytes[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// Direction-independent flow hash (same value both ways), used to keep a flow on one carrier.
    /// Matches satmux.py flow_hash: crc32(proto | min(a, b) | max(a, b)), a/b = address + port.
    public static func flowHash(_ packet: Data) -> UInt32 {
        guard let header = IPv4Header(packet) else { return 0 }
        let bytes = [UInt8](packet.prefix(header.headerLength + 4))
        var ports: [UInt8] = []
        if header.proto == 6 || header.proto == 17, bytes.count >= header.headerLength + 4 {
            ports = Array(bytes[header.headerLength..<header.headerLength + 4])
        }
        let first = header.source + ports.prefix(2)
        let second = header.destination + ports.dropFirst(2).prefix(2)
        let (low, high) = first.lexicographicallyPrecedes(second) ? (first, second) : (second, first)
        return crc32([header.proto] + low + high)
    }

    /// ICMP echo request, for tests and the probe.
    public static func icmpEcho(source: [UInt8], destination: [UInt8], ident: UInt16, sequence: UInt16, payload: [UInt8]) -> Data {
        var icmp: [UInt8] = [8, 0, 0, 0, UInt8(ident >> 8), UInt8(ident & 0xFF), UInt8(sequence >> 8), UInt8(sequence & 0xFF)]
        icmp += payload
        let icmpSum = checksum(icmp)
        icmp[2] = UInt8(icmpSum >> 8)
        icmp[3] = UInt8(icmpSum & 0xFF)
        let total = 20 + icmp.count
        var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 1, 0, 0, 64, 1, 0, 0]
        ip += source + destination
        let ipSum = checksum(ip)
        ip[10] = UInt8(ipSum >> 8)
        ip[11] = UInt8(ipSum & 0xFF)
        return Data(ip + icmp)
    }

    /// For an IPv6 TCP SYN, a TCP RST|ACK back to the sender, so apps fall back to IPv4 at once
    /// instead of waiting for a timeout (the relay is IPv4 only; IPv6 is routed into the tunnel
    /// only so it cannot leak around it). Nil for anything else.
    public static func ipv6Reject(_ packet: Data) -> Data? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 60, bytes[0] >> 4 == 6, bytes[6] == 6 else { return nil }
        let tcp = Array(bytes[40...])
        let flags = tcp[13]
        guard flags & 0x02 != 0, flags & 0x10 == 0 else { return nil }   // SYN without ACK
        let seq = UInt32(tcp[4]) << 24 | UInt32(tcp[5]) << 16 | UInt32(tcp[6]) << 8 | UInt32(tcp[7])
        let ack = seq &+ 1
        var reply: [UInt8] = [tcp[2], tcp[3], tcp[0], tcp[1], 0, 0, 0, 0,
                              UInt8(ack >> 24), UInt8(ack >> 16 & 0xFF), UInt8(ack >> 8 & 0xFF), UInt8(ack & 0xFF),
                              0x50, 0x14, 0, 0, 0, 0, 0, 0]
        let source = Array(bytes[24..<40]), destination = Array(bytes[8..<24])
        let pseudo = source + destination + [0, 0, 0, UInt8(reply.count), 0, 0, 0, 6]
        let sum = checksum(pseudo + reply)
        reply[16] = UInt8(sum >> 8)
        reply[17] = UInt8(sum & 0xFF)
        let header: [UInt8] = [0x60, 0, 0, 0, 0, UInt8(reply.count), 6, 64]
        return Data(header + source + destination + reply)
    }

    private static let crcTable: [UInt32] = (0..<256).map { index -> UInt32 in
        var crc = UInt32(index)
        for _ in 0..<8 { crc = crc & 1 == 1 ? 0xEDB8_8320 ^ (crc >> 1) : crc >> 1 }
        return crc
    }

    public static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes { crc = crcTable[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8) }
        return crc ^ 0xFFFF_FFFF
    }
}

/// FT_TUN_CONFIG payload.
public struct TunnelConfig: Codable, Equatable {
    public var ipv4: String?
    public var prefix: Int?
    public var gateway: String?
    public var dns: [String]?
    public var mtu: Int?
    public var error: String?
    /// The relay's stats page, reachable through the tunnel (absent when the relay does not serve it).
    public var statsURL: String?
    /// The device's public address as the relay sees it (on Starlink it moves with the PoP).
    public var exit: String?

    enum CodingKeys: String, CodingKey {
        case ipv4, prefix, gateway, dns, mtu, error, exit
        case statsURL = "stats_url"
    }

    public init(ipv4: String?, prefix: Int?, gateway: String?, dns: [String]?, mtu: Int?, error: String? = nil,
                statsURL: String? = nil, exit: String? = nil) {
        self.ipv4 = ipv4
        self.prefix = prefix
        self.gateway = gateway
        self.dns = dns
        self.mtu = mtu
        self.error = error
        self.statsURL = statsURL
        self.exit = exit
    }
}

/// FT_TUN_OPEN payload.
public struct TunnelOpenRequest: Codable, Equatable {
    public var client: String
    public var want: [String]

    public init(client: String, want: [String] = ["ipv4"]) {
        self.client = client
        self.want = want
    }
}
