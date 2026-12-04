import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum SatmuxCrypto {
    public static func hmacSHA256(key: Data, message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// Constant-time comparison.
    public static func equal(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (left, right) in zip(lhs, rhs) { diff |= left ^ right }
        return diff == 0
    }

    public static func randomBytes(_ count: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &rng) })
    }
}

/// What the relay says about itself after a successful handshake.
public struct ServerInfo: Decodable, Equatable {
    public var server: String
    public var features: [String]
    public var pingInterval: Double
    public var idleTimeout: Double
    public var maxStreams: Int?

    enum CodingKeys: String, CodingKey {
        case server, features
        case pingInterval = "ping_interval"
        case idleTimeout = "idle_timeout"
        case maxStreams = "max_streams"
    }
}

public enum HandshakeError: Error, Equatable {
    case notSatmux
    case badServerMAC
    case badServerInfo
    case pinMismatch
    /// v5: the relay answered like a web server (wrong or revoked key, or the device clock is off).
    case rejected
}

/// Carrier handshake, client side, run over an already-established TLS connection.
///
/// v5 (client speaks first; call `start()` as soon as TLS is up):
///
///     client -> relay  "SMX5" | 0x05 | flags | session_id[16] | time u64 | client_nonce[16] | mac
///                      mac = HMAC(psk, "satmux/5 client" | 0x05 | flags | session_id | time | client_nonce | cert_sha256)
///     relay -> client  HMAC(psk, "satmux/5 server" | client_nonce | session_id | cert_sha256) | u16 len | JSON info
///                      (or, without a valid key: "HTTP/1.1 404 Not Found ...")
///
/// v4 (relay speaks first):
///
///     relay -> client  "SMX4" | nonce[32]
///     client -> relay  "SMX4" | 0x04 | flags | session_id[16] | mac
///                      mac = HMAC(psk, "satmux/4 client" | nonce | 0x04 | flags | session_id | cert_sha256)
///     relay -> client  HMAC(psk, "satmux/4 server" | nonce | session_id | cert_sha256) | u16 len | JSON info
public struct ClientHandshake {
    public static let magic = Data("SMX4".utf8)
    public static let magic5 = Data("SMX5".utf8)
    public static let version: UInt8 = 4
    public static let version5: UInt8 = 5
    public static let flagPacket: UInt8 = 0x01

    public enum Event: Equatable {
        case send(Data)
        case established(ServerInfo, leftover: Data)
        case failed(HandshakeError)
    }

    private enum State { case awaitNonce, awaitServerMAC, awaitInfo(Int), done }

    let psk: Data
    let sessionID: Data
    let certHash: Data
    let flags: UInt8
    let protocolVersion: UInt8
    let time: UInt64
    let clientNonce: Data
    private var state = State.awaitNonce
    private var buffer = Data()
    private var nonce = Data()

    /// `version` 5 or 4 (the profile's `proto`). `time` and `clientNonce` are for tests.
    public init(psk: Data, sessionID: Data, certHash: Data, flags: UInt8 = 0, version: UInt8 = 4,
                time: UInt64 = UInt64(Date().timeIntervalSince1970), clientNonce: Data = SatmuxCrypto.randomBytes(16)) {
        precondition(sessionID.count == 16 && certHash.count == 32 && clientNonce.count == 16)
        self.psk = psk
        self.sessionID = sessionID
        self.certHash = certHash
        self.flags = flags
        self.protocolVersion = version
        self.time = time
        self.clientNonce = clientNonce
    }

    /// Call once TLS is up. v5: the hello to send now. v4: nothing (wait for the relay's nonce).
    public mutating func start() -> [Event] {
        guard protocolVersion == ClientHandshake.version5, case .awaitNonce = state else { return [] }
        nonce = clientNonce
        state = .awaitServerMAC
        return [.send(hello5)]
    }

    /// The v5 hello for this handshake's key, session, time and client nonce.
    public var hello5: Data {
        var stamp = Data()
        stamp.append(contentsOf: (0..<8).reversed().map { UInt8(truncatingIfNeeded: time >> (UInt64($0) * 8)) })
        var msg = Data("satmux/5 client".utf8)
        msg.append(contentsOf: [ClientHandshake.version5, flags])
        msg.append(sessionID)
        msg.append(stamp)
        msg.append(clientNonce)
        msg.append(certHash)
        var out = ClientHandshake.magic5
        out.append(contentsOf: [ClientHandshake.version5, flags])
        out.append(sessionID)
        out.append(stamp)
        out.append(clientNonce)
        out.append(SatmuxCrypto.hmacSHA256(key: psk, message: msg))
        return out
    }

    public static func serverMAC5(psk: Data, clientNonce: Data, sessionID: Data, certHash: Data) -> Data {
        var msg = Data("satmux/5 server".utf8)
        msg.append(clientNonce)
        msg.append(sessionID)
        msg.append(certHash)
        return SatmuxCrypto.hmacSHA256(key: psk, message: msg)
    }

    public static func clientMAC(psk: Data, nonce: Data, flags: UInt8, sessionID: Data, certHash: Data) -> Data {
        var msg = Data("satmux/4 client".utf8)
        msg.append(nonce)
        msg.append(contentsOf: [version, flags])
        msg.append(sessionID)
        msg.append(certHash)
        return SatmuxCrypto.hmacSHA256(key: psk, message: msg)
    }

    public static func serverMAC(psk: Data, nonce: Data, sessionID: Data, certHash: Data) -> Data {
        var msg = Data("satmux/4 server".utf8)
        msg.append(nonce)
        msg.append(sessionID)
        msg.append(certHash)
        return SatmuxCrypto.hmacSHA256(key: psk, message: msg)
    }

    public static func clientHello(psk: Data, nonce: Data, flags: UInt8, sessionID: Data, certHash: Data) -> Data {
        var out = magic
        out.append(contentsOf: [version, flags])
        out.append(sessionID)
        out.append(clientMAC(psk: psk, nonce: nonce, flags: flags, sessionID: sessionID, certHash: certHash))
        return out
    }

    /// Feed bytes received from the relay; returns what to do next (possibly several events).
    public mutating func feed(_ data: Data) -> [Event] {
        buffer.append(data)
        var events: [Event] = []
        while true {
            switch state {
            case .awaitNonce:
                guard protocolVersion != ClientHandshake.version5 else {   // start() was not called
                    state = .done
                    return events + [.failed(.notSatmux)]
                }
                guard buffer.count >= 36 else { return events }
                guard buffer.prefix(4) == ClientHandshake.magic else {
                    state = .done
                    return events + [.failed(.notSatmux)]
                }
                nonce = Data(buffer[buffer.startIndex + 4..<buffer.startIndex + 36])
                buffer = Data(buffer.dropFirst(36))
                state = .awaitServerMAC
                events.append(.send(ClientHandshake.clientHello(psk: psk, nonce: nonce, flags: flags,
                                                                sessionID: sessionID, certHash: certHash)))
            case .awaitServerMAC:
                let isV5 = protocolVersion == ClientHandshake.version5
                if isV5 && buffer.count >= 5 && buffer.prefix(5) == Data("HTTP/".utf8) {
                    state = .done
                    return events + [.failed(.rejected)]
                }
                guard buffer.count >= 34 else { return events }
                let mac = Data(buffer.prefix(32))
                let expected = isV5
                    ? ClientHandshake.serverMAC5(psk: psk, clientNonce: nonce, sessionID: sessionID, certHash: certHash)
                    : ClientHandshake.serverMAC(psk: psk, nonce: nonce, sessionID: sessionID, certHash: certHash)
                guard SatmuxCrypto.equal(mac, expected) else {
                    state = .done
                    return events + [.failed(.badServerMAC)]
                }
                let length = Int(buffer[buffer.startIndex + 32]) << 8 | Int(buffer[buffer.startIndex + 33])
                buffer = Data(buffer.dropFirst(34))
                state = .awaitInfo(length)
            case .awaitInfo(let length):
                guard buffer.count >= length else { return events }
                let json = Data(buffer.prefix(length))
                let leftover = Data(buffer.dropFirst(length))
                state = .done
                buffer = Data()
                guard let info = try? JSONDecoder().decode(ServerInfo.self, from: json) else {
                    return events + [.failed(.badServerInfo)]
                }
                return events + [.established(info, leftover: leftover)]
            case .done:
                return events
            }
        }
    }
}
