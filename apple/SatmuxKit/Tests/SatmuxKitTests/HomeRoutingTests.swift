import Foundation
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore
import XCTest

final class HomeRoutingTests: XCTestCase {
    func spin(_ queue: DispatchQueue, until condition: @escaping () -> Bool, timeout: TimeInterval = 5) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if queue.sync(execute: condition) { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return queue.sync(execute: condition)
    }

    func testPrefixesAndRouteSets() throws {
        let lan = try XCTUnwrap(IPv4Prefix("192.0.2.0/24"))
        XCTAssertTrue(lan.contains([192, 0, 2, 10]))
        XCTAssertFalse(lan.contains([192, 0, 3, 10]))
        XCTAssertEqual(lan.description, "192.0.2.0/24")
        XCTAssertEqual(lan.maskString, "255.255.255.0")
        XCTAssertEqual(IPv4Prefix("198.51.100.7/16")?.description, "198.51.0.0/16", "host bits are cleared")
        XCTAssertNil(IPv4Prefix("192.0.2.0/33"))
        XCTAssertNil(IPv4Prefix("not an address"))
        let routes = RouteSet(parsing: ["192.0.2.0/24", "198.51.100.0/24", "junk"])
        XCTAssertEqual(routes.prefixes.count, 2)
        XCTAssertFalse(routes.coversEverything)
        XCTAssertTrue(RouteSet(parsing: ["0.0.0.0/0"]).coversEverything)
        let ping = PacketTools.icmpEcho(source: [192, 0, 2, 9], destination: [198, 51, 100, 5], ident: 1, sequence: 1, payload: [])
        XCTAssertTrue(routes.matches(ping))
    }

    func testUDPPacketsRoundTrip() throws {
        let udp = UDPDatagram(source: [192, 0, 2, 9], destination: [203, 0, 113, 7], sourcePort: 51_821,
                              destinationPort: 37_777, payload: Data("awg".utf8))
        let packet = udp.packet()
        XCTAssertEqual(PacketTools.checksum(Array(packet.prefix(20))), 0, "valid IPv4 header checksum")
        XCTAssertEqual(UDPDatagram(packet: packet), udp)
        XCTAssertNil(UDPDatagram(packet: PacketTools.icmpEcho(source: [1, 1, 1, 1], destination: [2, 2, 2, 2],
                                                              ident: 1, sequence: 1, payload: [])))
    }

    func testHomeTrafficIsDivertedAndCarriedDatagramsComeBack() throws {
        let relay = FakeRelay()
        let queue = DispatchQueue(label: "test.home")
        let engine = PacketTunnelEngine(profile: relay.profile, factory: relay,
                                        options: CarrierPool.Options(carriers: 2, packetMode: true, maxBackoff: 0.05), queue: queue)
        let started = expectation(description: "config")
        engine.start(timeout: 5) { result in if case .success = result { started.fulfill() } }
        wait(for: [started], timeout: 5)
        XCTAssertTrue(spin(queue) { engine.pool.readyCarriers.count == 2 })
        let record = IORecord()
        engine.attach(RecordingIO(record))

        // 1. packets for the home network go to the second tunnel, the rest to the relay
        let home = RouteSet(parsing: ["198.51.100.0/24"])
        var diverted: [Data] = []
        queue.sync { engine.upFilter = { packet in home.matches(packet) ? (diverted.append(packet), true).1 : false } }
        XCTAssertTrue(spin(queue) { record.reader != nil })
        let toHome = PacketTools.icmpEcho(source: [192, 0, 2, 9], destination: [198, 51, 100, 5], ident: 1, sequence: 1, payload: [])
        let toWeb = PacketTools.icmpEcho(source: [192, 0, 2, 9], destination: [8, 8, 8, 8], ident: 2, sequence: 1, payload: [])
        let reader = queue.sync { record.reader }
        queue.sync { reader?([toHome, toWeb]) }
        XCTAssertTrue(spin(queue) { diverted == [toHome] && record.written == [toWeb] }, "web packet mirrored back by the fake relay")
        XCTAssertEqual(engine.currentStats().packetsDiverted, 1)

        // 2. carried datagrams: up as UDP to the server, answers taken out of the down path
        let carried = CarriedUDP(engine: engine, localAddress: [192, 0, 2, 9])
        var back: [(Data, [UInt8], UInt16)] = []
        queue.sync {
            carried.onDatagram = { data, from, port in back.append((data, from, port)) }
            carried.install()
            carried.send(Data("handshake".utf8), to: [203, 0, 113, 7], port: 37_777)
        }
        XCTAssertTrue(spin(queue) {
            relay.received.contains { $0.kind == .ipPacket && UDPDatagram(packet: $0.payload)?.destinationPort == 37_777 }
        })
        let answer = UDPDatagram(source: [203, 0, 113, 7], destination: [192, 0, 2, 9], sourcePort: 37_777,
                                 destinationPort: 51_821, payload: Data("response".utf8)).packet()
        queue.sync { relay.transports[0].push(Frame(.ipPacket, payload: answer)) }
        XCTAssertTrue(spin(queue) { back.count == 1 && back[0].0 == Data("response".utf8) && back[0].2 == 37_777 })
        let writtenBefore = queue.sync { record.written.count }
        XCTAssertEqual(writtenBefore, 2, "the carried answer did not reach the system (only the mirrored packets did)")
        engine.stop()
    }

    /// The home VPN accepts only its own address, so the source is rewritten on the way in and the
    /// destination on the way back; the checksums must stay valid (checked by recomputing them).
    func testAddressRewriteKeepsChecksumsValid() throws {
        let satmux: [UInt8] = [10, 77, 0, 6], home: [UInt8] = [10, 6, 0, 3], server: [UInt8] = [192, 168, 1, 20]
        let udp = UDPDatagram(source: satmux, destination: server, sourcePort: 50_000, destinationPort: 53,
                              payload: Data("hello home".utf8)).packet()
        let rewritten = PacketTools.rewriteAddress(udp, source: home)
        let parsed = try XCTUnwrap(UDPDatagram(packet: rewritten))
        XCTAssertEqual(parsed.source, home)
        XCTAssertEqual(rewritten, UDPDatagram(source: home, destination: server, sourcePort: 50_000, destinationPort: 53,
                                              payload: Data("hello home".utf8)).packet(), "same as building it from scratch")
        let back = PacketTools.rewriteAddress(rewritten, destination: satmux)
        XCTAssertEqual(IPv4Header(back)?.destination, satmux)

        // TCP: a SYN from satmux's address; after the rewrite the TCP checksum verifies.
        var tcp: [UInt8] = [0x45, 0, 0, 40, 0x12, 0x34, 0x40, 0, 64, 6, 0, 0] + satmux + server
        tcp += [0xC3, 0x50, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0]
        let ipSum = PacketTools.checksum(Array(tcp[0..<20]))
        tcp[10] = UInt8(ipSum >> 8); tcp[11] = UInt8(ipSum & 0xFF)
        let tcpSum = PacketTools.checksum(satmux + server + [0, 6, 0, 20] + Array(tcp[20...]))
        tcp[36] = UInt8(tcpSum >> 8); tcp[37] = UInt8(tcpSum & 0xFF)
        let out = [UInt8](PacketTools.rewriteAddress(Data(tcp), source: home))
        XCTAssertEqual(Array(out[12..<16]), home)
        XCTAssertEqual(PacketTools.checksum(Array(out[0..<20])), 0, "IP header checksum valid")
        XCTAssertEqual(PacketTools.checksum(home + server + [0, 6, 0, 20] + Array(out[20...])), 0, "TCP checksum valid")

        // ICMP (ping): only the IP checksum changes.
        let ping = PacketTools.icmpEcho(source: satmux, destination: server, ident: 7, sequence: 1, payload: [1, 2, 3])
        let pingOut = [UInt8](PacketTools.rewriteAddress(ping, source: home))
        XCTAssertEqual(PacketTools.checksum(Array(pingOut[0..<20])), 0)
        XCTAssertEqual(Array(pingOut[20...]), Array([UInt8](ping)[20...]))
    }
}
