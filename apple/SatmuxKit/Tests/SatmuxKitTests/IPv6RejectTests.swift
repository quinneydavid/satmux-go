import Foundation
import XCTest
@testable import SatmuxProtocol

final class IPv6RejectTests: XCTestCase {
    func syn(flags: UInt8 = 0x02) -> Data {
        let src: [UInt8] = [0xfd, 0, 5, 0xa7, 0x6d, 0x75, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst: [UInt8] = [0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
        let tcp: [UInt8] = [0xC3, 0x50, 0x01, 0xBB, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
        return Data([0x60, 0, 0, 0, 0, UInt8(tcp.count), 6, 64] + src + dst + tcp)
    }

    func testRejectsSynWithValidReset() throws {
        let packet = syn()
        let reply = try XCTUnwrap(PacketTools.ipv6Reject(packet))
        let bytes = [UInt8](reply)
        XCTAssertEqual(Array(bytes[8..<24]), Array([UInt8](packet)[24..<40]))   // source = original destination
        XCTAssertEqual(Array(bytes[24..<40]), Array([UInt8](packet)[8..<24]))
        XCTAssertEqual(Array(bytes[40..<44]), [0x01, 0xBB, 0xC3, 0x50])         // ports swapped
        XCTAssertEqual(Array(bytes[48..<52]), [0x12, 0x34, 0x56, 0x79])         // ack = seq + 1
        XCTAssertEqual(bytes[53], 0x14)                                         // RST|ACK
        let pseudo = Array(bytes[8..<40]) + [0, 0, 0, 20, 0, 0, 0, 6]
        XCTAssertEqual(PacketTools.checksum(pseudo + Array(bytes[40...])), 0)   // checksum verifies
    }

    func testIgnoresNonSyn() {
        XCTAssertNil(PacketTools.ipv6Reject(syn(flags: 0x12)))   // SYN|ACK
        XCTAssertNil(PacketTools.ipv6Reject(syn(flags: 0x10)))   // ACK
        XCTAssertNil(PacketTools.ipv6Reject(PacketTools.icmpEcho(source: [10, 0, 0, 1], destination: [8, 8, 8, 8],
                                                                 ident: 1, sequence: 1, payload: [])))
    }
}
