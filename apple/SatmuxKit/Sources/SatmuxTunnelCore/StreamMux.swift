import Foundation
import SatmuxProtocol

/// An app connection carried as one satmux stream (the local proxy's side of it).
public protocol LocalStream: AnyObject {
    /// Bytes from the relay, in order.
    func deliver(_ data: Data)
    /// The relay finished its side (FIN): no more bytes will come.
    func remoteFinished()
    /// The stream is gone (RST, carrier lost, refused): drop the app connection.
    func reset(_ reason: String)
}

/// Streams over the warm carriers of a CarrierPool (stream mode): each app connection is one OPEN on
/// the least busy carrier, with the first bytes in the same write (0-RTT), and stays on that carrier.
/// The relay resolves the host and connects on the ground. Use on the pool's queue only.
public final class StreamMux {
    public struct Handle: Hashable {
        let carrier: ObjectIdentifier
        let streamID: UInt32
    }

    private struct Entry {
        weak var carrier: Carrier?
        weak var local: LocalStream?
    }

    public let pool: CarrierPool
    private var streams: [Handle: Entry] = [:]
    public private(set) var opened = 0
    public private(set) var bytesUp = 0
    public private(set) var bytesDown = 0

    public init(pool: CarrierPool) {
        self.pool = pool
    }

    public var activeStreams: Int { streams.count }

    /// Bytes still queued on the carrier a stream rides (for the proxy's backpressure).
    public func queuedBytes(_ handle: Handle) -> Int {
        streams[handle]?.carrier?.queuedBytes ?? 0
    }

    /// Opens a stream to host:port with `initial` bytes in the same write. Nil when no carrier is up.
    public func open(host: String, port: UInt16, initial: Data, local: LocalStream) -> Handle? {
        guard let carrier = pool.carrierForNewStream() else { return nil }
        let sid = carrier.nextStreamID
        carrier.nextStreamID = sid == UInt32.max ? 1 : sid + 1
        let handle = Handle(carrier: ObjectIdentifier(carrier), streamID: sid)
        streams[handle] = Entry(carrier: carrier, local: local)
        var frames = [Frame.open(streamID: sid, host: host, port: port)]
        frames += Self.dataFrames(initial, streamID: sid)
        carrier.send(frames)
        opened += 1
        bytesUp += initial.count
        return handle
    }

    public func send(_ data: Data, on handle: Handle) {
        guard let carrier = streams[handle]?.carrier, !data.isEmpty else { return }
        carrier.send(Self.dataFrames(data, streamID: handle.streamID))
        bytesUp += data.count
    }

    /// The app closed its sending side.
    public func finish(_ handle: Handle) {
        streams[handle]?.carrier?.send(Frame(.fin, streamID: handle.streamID))
    }

    /// The app connection went away: tell the relay and forget the stream.
    public func abort(_ handle: Handle) {
        if let entry = streams.removeValue(forKey: handle) {
            entry.carrier?.send(Frame(.rst, streamID: handle.streamID))
        }
    }

    /// The app connection is fully done (both sides): forget it without a reset.
    public func close(_ handle: Handle) {
        streams.removeValue(forKey: handle)
    }

    /// Stream frames from the pool. Returns the frames that are not stream frames (for the caller).
    @discardableResult
    public func handle(_ frames: [Frame], on carrier: Carrier) -> [Frame] {
        var rest: [Frame] = []
        let cid = ObjectIdentifier(carrier)
        for frame in frames {
            guard frame.streamID != 0, let kind = frame.kind,
                  [.data, .dataZlib, .fin, .rst].contains(kind) else {
                rest.append(frame)
                continue
            }
            let handle = Handle(carrier: cid, streamID: frame.streamID)
            guard let local = streams[handle]?.local else {
                if kind != .rst && kind != .fin { carrier.send(Frame(.rst, streamID: frame.streamID)) }
                streams.removeValue(forKey: handle)
                continue
            }
            switch kind {
            case .data:
                bytesDown += frame.payload.count
                local.deliver(frame.payload)
            case .dataZlib:
                guard let plain = Zlib.inflate(frame.payload) else {
                    abort(handle)
                    local.reset("bad compressed data from the relay")
                    continue
                }
                bytesDown += plain.count
                local.deliver(plain)
            case .fin:
                local.remoteFinished()
            default:   // .rst
                streams.removeValue(forKey: handle)
                local.reset(Self.resetText(frame.payload.first))
            }
        }
        return rest
    }

    /// A carrier closed: every stream on it is lost (apps see a reset and retry).
    public func carrierClosed(_ carrier: Carrier) {
        let cid = ObjectIdentifier(carrier)
        for (handle, entry) in streams where handle.carrier == cid {
            streams.removeValue(forKey: handle)
            entry.local?.reset("carrier lost")
        }
    }

    /// Every stream ends (engine stopping or swapped for another relay).
    public func resetAll(_ reason: String) {
        let all = streams
        streams.removeAll()
        for (handle, entry) in all {
            entry.carrier?.send(Frame(.rst, streamID: handle.streamID))
            entry.local?.reset(reason)
        }
    }

    static func dataFrames(_ data: Data, streamID: UInt32) -> [Frame] {
        var frames: [Frame] = []
        var offset = data.startIndex
        while offset < data.endIndex {
            let end = min(offset + 16384, data.endIndex)
            frames.append(Frame(.data, streamID: streamID, payload: data.subdata(in: offset..<end)))
            offset = end
        }
        return frames
    }

    static func resetText(_ code: UInt8?) -> String {
        switch code.flatMap(ResetReason.init(rawValue:)) {
        case .connectFailed?: return "the relay could not connect"
        case .policy?: return "refused by the relay's policy"
        case .limit?: return "relay limit reached"
        default: return "reset by the relay"
        }
    }
}
