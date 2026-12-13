import Foundation
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore
import XCTest

/// A minimal IPv4 + TCP packet (20 + 20 bytes), valid IP header checksum.
func tcpPacket(_ source: [UInt8], _ destination: [UInt8], _ sourcePort: UInt16, _ destinationPort: UInt16,
               flags: UInt8 = 0x10) -> Data {
    var ip: [UInt8] = [0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0] + source + destination
    let sum = PacketTools.checksum(ip)
    ip[10] = UInt8(sum >> 8)
    ip[11] = UInt8(sum & 0xFF)
    let tcp: [UInt8] = [UInt8(sourcePort >> 8), UInt8(sourcePort & 0xFF), UInt8(destinationPort >> 8),
                        UInt8(destinationPort & 0xFF), 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
    return Data(ip + tcp)
}

final class LaneReader {
    var got: [Data] = []
    func attach(_ lane: FlowSplitter.Lane) {
        lane.readPackets { [weak self, weak lane] packets in
            self?.got += packets
            if let lane = lane { self?.attach(lane) }
        }
    }
}

final class ExitMoveTests: XCTestCase {
    let system: [UInt8] = [192, 0, 2, 9]
    let web: [UInt8] = [93, 184, 216, 34]

    func spin(_ queue: DispatchQueue, until condition: @escaping () -> Bool, timeout: TimeInterval = 5) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if queue.sync(execute: condition) { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return queue.sync(execute: condition)
    }

    func testExitNetworks() {
        XCTAssertEqual(ExitWatch.network("98.97.12.34"), "98.97.12.0/24")
        XCTAssertEqual(ExitWatch.network("2a0d:3344:5800:1::7"), "2a0d:3344:5800::/48")
        XCTAssertEqual(ExitWatch.network("::1"), "0:0:0::/48")
        XCTAssertNil(ExitWatch.network("relay.example"))
        XCTAssertNil(ExitWatch.network("1:2:3"))
    }

    func testExitWatchSettlesAndHoldsOff() {
        let watch = ExitWatch(settle: 60, holdoff: 300)
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertFalse(watch.observe("98.97.12.34", at: t0), "the first exit is where we are")
        XCTAssertFalse(watch.observe("98.97.12.99", at: t0 + 5), "same /24: same exit")
        XCTAssertFalse(watch.observe("9.161.188.7", at: t0 + 10), "new exit: wait for it to settle")
        XCTAssertFalse(watch.observe("98.97.12.34", at: t0 + 30), "back again: a flap")
        XCTAssertFalse(watch.tick(at: t0 + 120))
        XCTAssertFalse(watch.observe("9.161.188.7", at: t0 + 200))
        XCTAssertFalse(watch.tick(at: t0 + 250))
        XCTAssertTrue(watch.tick(at: t0 + 260), "held for a minute: moved")
        XCTAssertEqual(watch.current, "9.161.188.0/24")
        XCTAssertFalse(watch.tick(at: t0 + 270), "fires once")
        XCTAssertFalse(watch.observe("69.195.165.100", at: t0 + 300))
        XCTAssertFalse(watch.tick(at: t0 + 400), "settled, but the last move was under 5 minutes ago")
        XCTAssertTrue(watch.tick(at: t0 + 560))
        XCTAssertEqual(watch.current, "69.195.165.0/24")
    }

    func testNewConnectionsMoveAndOpenOnesFinishWhereTheyStarted() {
        let queue = DispatchQueue(label: "test.split")
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        let record = IORecord()
        let splitter = FlowSplitter(io: RecordingIO(record), systemAddress: system, queue: queue, clock: { now })
        let old = LaneReader(), new = LaneReader()
        var idle: [String] = []
        let laneA: FlowSplitter.Lane = queue.sync {
            splitter.onLaneIdle = { idle.append($0.name) }
            let lane = splitter.addLane(name: "home", address: system)
            old.attach(lane)
            return lane
        }
        XCTAssertTrue(spin(queue) { record.reader != nil })
        func fromSystem(_ packets: [Data]) {
            queue.sync {
                let reader = record.reader
                record.reader = nil
                reader?(packets)
            }
            XCTAssertTrue(spin(queue) { record.reader != nil })
        }
        let first = tcpPacket(system, web, 50_000, 443, flags: 0x02)
        fromSystem([first])
        XCTAssertEqual(queue.sync { old.got }, [first])

        // The exit moved: a nearer relay, which gave another address.
        let other: [UInt8] = [192, 0, 2, 9]
        let laneB: FlowSplitter.Lane = queue.sync {
            let lane = splitter.addLane(name: "gb", address: other)
            new.attach(lane)
            return lane
        }
        let more = tcpPacket(system, web, 50_000, 443)
        let second = tcpPacket(system, web, 50_001, 443, flags: 0x02)
        fromSystem([more, second])
        XCTAssertEqual(queue.sync { old.got }, [first, more], "the open connection stays")
        let moved = queue.sync { new.got }
        XCTAssertEqual(moved.count, 1)
        XCTAssertEqual(IPv4Header(moved[0])?.source, other, "sent from the new relay's address")
        XCTAssertEqual(PacketTools.checksum(Array(moved[0].prefix(20))), 0)

        // Answers come back to the system's address, from either relay.
        queue.sync {
            laneB.writePackets([tcpPacket(web, other, 443, 50_001)])
            laneA.writePackets([tcpPacket(web, system, 443, 50_000)])
        }
        let written = queue.sync { record.written }
        XCTAssertEqual(written.map { IPv4Header($0)?.destination }, [system, system])
        XCTAssertEqual(PacketTools.checksum(Array(written[0].prefix(20))), 0)

        // The old connection ends; the old relay is let go once it carries nothing.
        fromSystem([tcpPacket(system, web, 50_000, 443, flags: 0x11)])
        XCTAssertEqual(queue.sync { splitter.flowCount(laneA) }, 1)
        now += 11
        queue.sync { splitter.sweep() }
        XCTAssertEqual(queue.sync { idle }, ["home"])
        XCTAssertEqual(queue.sync { splitter.activeLanes.map(\.name) }, ["gb"])
        let later = tcpPacket(system, web, 50_002, 443, flags: 0x02)
        fromSystem([later])
        XCTAssertEqual(queue.sync { new.got.count }, 2, "everything new goes to the current relay")
    }

    /// A Starlink PoP change on a flight, end to end in the core: the relay in use reports the new
    /// exit after the carriers reconnect, the watch fires once it settles, a nearer relay takes the
    /// new connections and the open one keeps going through the first relay.
    func testPopChangeMovesNewConnections() {
        let queue = DispatchQueue(label: "test.popchange")
        let home = FakeRelay()
        home.exit = "98.97.12.34"
        let near = FakeRelay(psk: Data(repeating: 8, count: 32), certHash: Data(repeating: 0xCD, count: 32))
        near.tunAddress = "192.0.2.5"
        near.exit = "9.161.188.7"
        let options = CarrierPool.Options(carriers: 2, packetMode: true, maxBackoff: 0.05)
        let engineA = PacketTunnelEngine(profile: home.profile, factory: home, options: options, queue: queue)
        let watch = ExitWatch(settle: 60, holdoff: 300)
        var exits: [String] = []
        queue.sync { engineA.onExit = { exits.append($0) } }
        let started = expectation(description: "config")
        engineA.start(timeout: 5) { if case .success = $0 { started.fulfill() } }
        wait(for: [started], timeout: 5)
        XCTAssertTrue(spin(queue) { exits.count >= 1 })
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertFalse(queue.sync { watch.observe(exits.last ?? "", at: t0) })

        let record = IORecord()
        let splitter = FlowSplitter(io: RecordingIO(record), systemAddress: system, queue: queue)
        queue.sync { engineA.attach(splitter.addLane(name: "home", address: system)) }
        XCTAssertTrue(spin(queue) { record.reader != nil })
        func fromSystem(_ packets: [Data]) {
            queue.sync {
                let reader = record.reader
                record.reader = nil
                reader?(packets)
            }
            XCTAssertTrue(spin(queue) { record.reader != nil })
        }
        fromSystem([tcpPacket(system, web, 50_000, 443, flags: 0x02)])
        XCTAssertTrue(spin(queue) { home.received.filter { $0.kind == .ipPacket }.count == 1 })

        // The plane moves to another PoP: its address changes, the carriers drop and come back.
        queue.sync {
            home.exit = "9.161.188.7"
            home.transports.forEach { $0.kill() }
        }
        XCTAssertTrue(spin(queue) { exits.last == "9.161.188.7" && engineA.pool.readyCarriers.count == 2 })
        XCTAssertFalse(queue.sync { watch.observe(exits.last ?? "", at: t0 + 600) }, "settling")
        XCTAssertTrue(queue.sync { watch.tick(at: t0 + 661) }, "moved")

        // Look for a nearer relay (the apps probe them all) and move new connections to it.
        let engineB = PacketTunnelEngine(profile: near.profile, factory: near, options: options, queue: queue)
        let up = expectation(description: "near config")
        engineB.start(timeout: 5) { if case .success = $0 { up.fulfill() } }
        wait(for: [up], timeout: 5)
        queue.sync {
            let address = engineB.config.flatMap { IPv4Header.parse($0.ipv4 ?? "") } ?? []
            engineB.attach(splitter.addLane(name: "near", address: address))
        }
        fromSystem([tcpPacket(system, web, 50_000, 443), tcpPacket(system, web, 50_001, 443, flags: 0x02)])
        XCTAssertTrue(spin(queue) {
            home.received.filter { $0.kind == .ipPacket }.count == 2
                && near.received.filter { $0.kind == .ipPacket }.count == 1
        }, "the open connection stays on the first relay; the new one goes to the nearer one")
        let viaNear = queue.sync { near.received.first { $0.kind == .ipPacket } }
        XCTAssertEqual(viaNear.flatMap { IPv4Header($0.payload)?.source }, [192, 0, 2, 5])
        engineA.stop()
        engineB.stop()
    }
}
