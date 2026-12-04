import Foundation
import XCTest
@testable import SatmuxProtocol
@testable import SatmuxTunnelCore

struct FrameVector: Decodable {
    var type: UInt8
    var sid: UInt32
    var payload: String
    var wire: String
}

struct PacketVector: Decodable {
    var hex: String
    var proto: UInt8
    var src: String
    var dst: String
    var flowHash: UInt32

    enum CodingKeys: String, CodingKey {
        case hex, proto, src, dst
        case flowHash = "flow_hash"
    }
}

struct ProfileVector: Decodable {
    var uri: String
    var host: String
    var port: UInt16
    var name: String
    var proto: UInt8
    var altPorts: [UInt16]
    var kd: Bool?
    var relays: [RelayVector]?
    var relayKeys: [String: String]?

    struct RelayVector: Decodable {
        var host: String
        var port: UInt16
        var pin: String
    }

    enum CodingKeys: String, CodingKey {
        case uri, host, port, name, proto, kd, relays
        case altPorts = "alt_ports"
        case relayKeys = "relay_keys"
    }
}

struct V5Vector: Decodable {
    var time: UInt64
    var clientNonce: String
    var clientHelloFlags1: String
    var serverMac: String

    enum CodingKeys: String, CodingKey {
        case time
        case clientNonce = "client_nonce"
        case clientHelloFlags1 = "client_hello_flags1"
        case serverMac = "server_mac"
    }
}

struct Vectors: Decodable {
    var psk: String
    var serverNonce: String
    var sessionId: String
    var certSha256: String
    var clientHelloFlags0: String
    var clientHelloFlags1: String
    var serverMac: String
    var v5: V5Vector
    var frames: [FrameVector]
    var packets: [PacketVector]
    var profiles: [ProfileVector]
    var tunConfig: TunnelConfig

    enum CodingKeys: String, CodingKey {
        case psk, frames, packets, profiles, v5
        case serverNonce = "server_nonce"
        case sessionId = "session_id"
        case certSha256 = "cert_sha256"
        case clientHelloFlags0 = "client_hello_flags0"
        case clientHelloFlags1 = "client_hello_flags1"
        case serverMac = "server_mac"
        case tunConfig = "tun_config"
    }
}

/// Checks the Swift core against tests/vectors/v4.json, generated from satmux.py
/// (`make vectors`), so the Python relay and the Swift clients cannot drift apart.
final class VectorTests: XCTestCase {
    static func loadVectors() throws -> Vectors {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("tests/vectors/v4.json")
        return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }

    func hex(_ string: String) -> Data { Data(hexString: string) ?? Data() }

    func testClientHelloAndServerMAC() throws {
        let vec = try Self.loadVectors()
        let psk = hex(vec.psk), nonce = hex(vec.serverNonce), sess = hex(vec.sessionId), cert = hex(vec.certSha256)
        XCTAssertEqual(ClientHandshake.clientHello(psk: psk, nonce: nonce, flags: 0, sessionID: sess, certHash: cert),
                       hex(vec.clientHelloFlags0))
        XCTAssertEqual(ClientHandshake.clientHello(psk: psk, nonce: nonce, flags: 1, sessionID: sess, certHash: cert),
                       hex(vec.clientHelloFlags1))
        XCTAssertEqual(ClientHandshake.serverMAC(psk: psk, nonce: nonce, sessionID: sess, certHash: cert), hex(vec.serverMac))
    }

    func testHandshakeStateMachineByteByByte() throws {
        let vec = try Self.loadVectors()
        let psk = hex(vec.psk), nonce = hex(vec.serverNonce), sess = hex(vec.sessionId), cert = hex(vec.certSha256)
        let info = Data((#"{"server":"satmux/0.2.0","features":["stream","fetch","tun"],"#
                         + #""ping_interval":15,"idle_timeout":75,"max_streams":512}"#).utf8)
        var relayBytes = Data("SMX4".utf8)
        relayBytes.append(nonce)
        relayBytes.append(hex(vec.serverMac))
        relayBytes.append(contentsOf: [UInt8(info.count >> 8), UInt8(info.count & 0xFF)])
        relayBytes.append(info)
        relayBytes.append(Frame(.pong, payload: Data([1, 2])).encoded())   // a frame right behind the handshake
        var handshake = ClientHandshake(psk: psk, sessionID: sess, certHash: cert, flags: 1)
        var events: [ClientHandshake.Event] = []
        for byte in relayBytes { events += handshake.feed(Data([byte])) }
        XCTAssertEqual(events.count, 2)
        XCTAssertEqual(events.first, .send(hex(vec.clientHelloFlags1)))
        guard case .established(let serverInfo, let leftover)? = events.last else { return XCTFail("not established") }
        XCTAssertEqual(serverInfo.pingInterval, 15)
        XCTAssertEqual(serverInfo.features, ["stream", "fetch", "tun"])
        // Byte-by-byte feeding: the leftover frame arrives in later feeds, so it is empty here
        // or a prefix of the frame. Whole-buffer feeding must hand back the complete frame.
        XCTAssertTrue(Frame(.pong, payload: Data([1, 2])).encoded().starts(with: leftover))
        var whole = ClientHandshake(psk: psk, sessionID: sess, certHash: cert, flags: 1)
        guard case .established(_, let rest)? = whole.feed(relayBytes).last else { return XCTFail("not established") }
        XCTAssertEqual(rest, Frame(.pong, payload: Data([1, 2])).encoded())
    }

    func testV5HelloServerMACAndStateMachine() throws {
        let vec = try Self.loadVectors()
        let psk = hex(vec.psk), sess = hex(vec.sessionId), cert = hex(vec.certSha256), cnonce = hex(vec.v5.clientNonce)
        var handshake = ClientHandshake(psk: psk, sessionID: sess, certHash: cert, flags: 1, version: 5,
                                        time: vec.v5.time, clientNonce: cnonce)
        XCTAssertEqual(handshake.start(), [.send(hex(vec.v5.clientHelloFlags1))])
        XCTAssertEqual(handshake.start(), [])    // only once
        let info = Data(#"{"server":"satmux/0.3.0","features":["stream","tun"],"ping_interval":15,"idle_timeout":75}"#.utf8)
        var relayBytes = hex(vec.v5.serverMac)
        relayBytes.append(contentsOf: [UInt8(info.count >> 8), UInt8(info.count & 0xFF)])
        relayBytes.append(info)
        var events: [ClientHandshake.Event] = []
        for byte in relayBytes { events += handshake.feed(Data([byte])) }
        guard case .established(let serverInfo, _)? = events.last else { return XCTFail("not established: \(events)") }
        XCTAssertEqual(serverInfo.features, ["stream", "tun"])
    }

    func testV5DecoyMeansRejected() throws {
        let vec = try Self.loadVectors()
        var handshake = ClientHandshake(psk: hex(vec.psk), sessionID: hex(vec.sessionId), certHash: hex(vec.certSha256),
                                        version: 5)
        _ = handshake.start()
        var events: [ClientHandshake.Event] = []
        for byte in Data("HTTP/1.1 404 Not Found\r\nServer: nginx\r\n".utf8) { events += handshake.feed(Data([byte])) }
        XCTAssertEqual(events, [.failed(.rejected)])
        // a v5 handshake never accepts a v4 relay's greeting as the server MAC
        var wrong = ClientHandshake(psk: hex(vec.psk), sessionID: hex(vec.sessionId), certHash: hex(vec.certSha256), version: 5)
        _ = wrong.start()
        var greeting = Data("SMX4".utf8)
        greeting.append(Data(repeating: 1, count: 32))
        XCTAssertEqual(wrong.feed(greeting), [.failed(.badServerMAC)])
    }

    func testHandshakeRejectsWrongServerMAC() throws {
        let vec = try Self.loadVectors()
        var handshake = ClientHandshake(psk: Data(repeating: 9, count: 32), sessionID: hex(vec.sessionId),
                                        certHash: hex(vec.certSha256))
        var bytes = Data("SMX4".utf8)
        bytes.append(hex(vec.serverNonce))
        bytes.append(hex(vec.serverMac))
        bytes.append(contentsOf: [0, 2])
        bytes.append(Data("{}".utf8))
        XCTAssertEqual(handshake.feed(bytes).last, .failed(.badServerMAC))
        var notSatmux = ClientHandshake(psk: hex(vec.psk), sessionID: hex(vec.sessionId), certHash: hex(vec.certSha256))
        XCTAssertEqual(notSatmux.feed(Data(repeating: 0x48, count: 40)), [.failed(.notSatmux)])
    }

    func testFramesEncodeAndDecodeAtEverySplit() throws {
        let vec = try Self.loadVectors()
        var wire = Data()
        for frameVector in vec.frames {
            let frame = Frame(type: frameVector.type, streamID: frameVector.sid, payload: hex(frameVector.payload))
            XCTAssertEqual(frame.encoded(), hex(frameVector.wire))
            wire += frame.encoded()
        }
        for split in 0...wire.count {
            var decoder = FrameDecoder()
            let frames = decoder.append(wire.prefix(split)) + decoder.append(wire.dropFirst(split))
            XCTAssertEqual(frames.map { $0.encoded() }.reduce(Data(), +), wire, "split at \(split)")
            XCTAssertEqual(decoder.bufferedBytes, 0)
        }
    }

    func testPackets() throws {
        let vec = try Self.loadVectors()
        for packetVector in vec.packets {
            let packet = hex(packetVector.hex)
            let header = try XCTUnwrap(IPv4Header(packet))
            XCTAssertEqual(header.proto, packetVector.proto)
            XCTAssertEqual(IPv4Header.format(header.source), packetVector.src)
            XCTAssertEqual(IPv4Header.format(header.destination), packetVector.dst)
            XCTAssertEqual(PacketTools.flowHash(packet), packetVector.flowHash)
            XCTAssertEqual(PacketTools.checksum(Array(packet.prefix(20))), 0)
        }
        let ping = PacketTools.icmpEcho(source: [10, 77, 0, 2], destination: [8, 8, 8, 8], ident: 7, sequence: 9,
                                        payload: Array("vector".utf8))
        XCTAssertEqual(ping, hex(vec.packets[0].hex))
        XCTAssertNil(IPv4Header(Data([0x60] + [UInt8](repeating: 0, count: 39))))
        XCTAssertNil(IPv4Header(Data([0x45, 0, 0, 200] + [UInt8](repeating: 0, count: 16))))
        XCTAssertEqual(IPv4Header.mask(prefix: 24), "255.255.255.0")
        XCTAssertEqual(IPv4Header.mask(prefix: 30), "255.255.255.252")
    }

    func testProfiles() throws {
        let vec = try Self.loadVectors()
        for profileVector in vec.profiles {
            let profile = try Profile(uri: profileVector.uri)
            XCTAssertEqual(profile.host, profileVector.host)
            XCTAssertEqual(profile.port, profileVector.port)
            XCTAssertEqual(profile.name, profileVector.name)
            XCTAssertEqual(profile.proto, profileVector.proto)
            XCTAssertEqual(profile.alpn, profileVector.proto == 5 ? "http/1.1" : "satmux/4")
            XCTAssertEqual(profile.altPorts, profileVector.altPorts)
            XCTAssertEqual(profile.ports.first, profileVector.port)
            XCTAssertEqual(profile.serverName, profileVector.proto == 5 ? profileVector.host : nil)
            XCTAssertEqual(profile.psk, hex(vec.psk))
            XCTAssertEqual(profile.pin, hex(vec.certSha256))
            XCTAssertEqual(profile.keyDerivation, profileVector.kd ?? false)
            let relays = profileVector.relays ?? []
            XCTAssertEqual(profile.relays, relays.map { RelayEndpoint(host: $0.host, port: $0.port, pin: hex($0.pin)) })
            XCTAssertEqual(profile.endpoints.count, relays.count + 1)
            for endpoint in profile.endpoints {
                let single = profile.forRelay(endpoint)
                XCTAssertTrue(single.relays.isEmpty && !single.keyDerivation)
                XCTAssertEqual(single.altPorts, profile.altPorts.filter { $0 != endpoint.port })
                if let want = profileVector.relayKeys?[endpoint.host] {
                    XCTAssertEqual(single.psk, hex(want), "relay key for \(endpoint.host) matches satmux.py")
                } else {
                    XCTAssertEqual(single.psk, profile.psk)
                }
            }
            let roundTrip = try JSONDecoder().decode(Profile.self, from: JSONEncoder().encode(profile))
            XCTAssertEqual(roundTrip, profile)
        }
        XCTAssertThrowsError(try Profile(uri: "satmux://\(vec.psk)@h:1?pin=\(vec.certSha256)&relay=nl.example:443"))
        XCTAssertThrowsError(try Profile(uri: "satmux://\(vec.psk)@h:1?pin=\(vec.certSha256)&relay=nl.example:0~\(vec.certSha256)"))
        XCTAssertEqual(try Profile(uri: "satmux://\(vec.psk)@h:1?pin=\(vec.certSha256)&name=my+laptop%21").name, "my laptop!")
        XCTAssertThrowsError(try Profile(uri: "https://example.com"))
        XCTAssertThrowsError(try Profile(uri: "satmux://abcd@h:1?pin=\(vec.certSha256)"))
        XCTAssertThrowsError(try Profile(uri: "satmux://\(vec.psk)@h:1?pin=00"))
    }

    func testTunnelConfigDecodes() throws {
        let vec = try Self.loadVectors()
        XCTAssertEqual(vec.tunConfig.ipv4, "10.77.0.2")
        XCTAssertEqual(vec.tunConfig.dns ?? [], ["1.1.1.1", "9.9.9.9"])
        XCTAssertEqual(vec.tunConfig.statsURL, "http://10.77.0.1:8445/")
        let refused = try JSONDecoder().decode(TunnelConfig.self, from: Data(#"{"error":"packet mode is not enabled"}"#.utf8))
        XCTAssertNotNil(refused.error)
        XCTAssertNil(refused.ipv4)
    }
}
