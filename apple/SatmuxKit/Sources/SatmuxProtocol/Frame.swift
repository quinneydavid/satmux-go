import Foundation

/// Frame types of the satmux carrier protocol (docs/PROTOCOL.md).
public enum FrameType: UInt8 {
    case open = 1
    case data = 4
    case dataZlib = 5
    case fin = 6
    case rst = 7
    case ping = 8
    case pong = 9
    case fetch = 10
    case dataEnc = 11
    case tunOpen = 12
    case tunConfig = 13
    case ipPacket = 14
    case goaway = 15
}

/// RST reason codes (optional single payload byte).
public enum ResetReason: UInt8 {
    case connectFailed = 1
    case policy = 2
    case limit = 3
    case protocolError = 4
    case unsupported = 5
}

/// One carrier frame: type u8, stream id u32 (big endian), payload length u16, payload.
public struct Frame: Equatable {
    public static let headerLength = 7
    public static let maxPayload = 65535

    public var type: UInt8
    public var streamID: UInt32
    public var payload: Data

    public init(type: UInt8, streamID: UInt32, payload: Data = Data()) {
        precondition(payload.count <= Frame.maxPayload, "payload too large for one frame")
        self.type = type
        self.streamID = streamID
        self.payload = payload
    }

    public init(_ type: FrameType, streamID: UInt32 = 0, payload: Data = Data()) {
        self.init(type: type.rawValue, streamID: streamID, payload: payload)
    }

    public var kind: FrameType? { FrameType(rawValue: type) }

    public func encoded() -> Data {
        var out = Data(capacity: Frame.headerLength + payload.count)
        out.append(type)
        out.append(contentsOf: withUnsafeBytes(of: streamID.bigEndian, Array.init))
        out.append(contentsOf: withUnsafeBytes(of: UInt16(payload.count).bigEndian, Array.init))
        out.append(payload)
        return out
    }

    /// FT_OPEN payload: host, a zero byte, port (u16 big endian).
    public static func open(streamID: UInt32, host: String, port: UInt16) -> Frame {
        var payload = Data(host.utf8)
        payload.append(0)
        payload.append(contentsOf: withUnsafeBytes(of: port.bigEndian, Array.init))
        return Frame(.open, streamID: streamID, payload: payload)
    }
}

/// Incremental decoder: feed it bytes in any split, get whole frames back.
public struct FrameDecoder {
    private var buffer: [UInt8] = []
    private var start = 0

    public init() {}

    public var bufferedBytes: Int { buffer.count - start }

    public mutating func append(_ data: Data) -> [Frame] {
        buffer.append(contentsOf: data)
        var frames: [Frame] = []
        while buffer.count - start >= Frame.headerLength {
            let length = Int(buffer[start + 5]) << 8 | Int(buffer[start + 6])
            guard buffer.count - start >= Frame.headerLength + length else { break }
            let sid = UInt32(buffer[start + 1]) << 24 | UInt32(buffer[start + 2]) << 16
                | UInt32(buffer[start + 3]) << 8 | UInt32(buffer[start + 4])
            let bodyStart = start + Frame.headerLength
            let payload = Data(buffer[bodyStart..<bodyStart + length])
            frames.append(Frame(type: buffer[start], streamID: sid, payload: payload))
            start = bodyStart + length
        }
        if start == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            start = 0
        } else if start > 65536 {
            buffer.removeFirst(start)
            start = 0
        }
        return frames
    }
}
