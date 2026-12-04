import Foundation
import SatmuxProtocol

/// One warm carrier: transport + v4 handshake + framing. Use from a single serial queue.
public final class Carrier {
    public enum State: Equatable { case connecting, handshaking, ready, closed }

    public let index: Int
    public private(set) var state = State.connecting
    public private(set) var info: ServerInfo?
    public private(set) var queuedBytes = 0
    public private(set) var lastReceive = Date()
    public internal(set) var rttMs: Double?
    public var nextStreamID: UInt32 = 1

    public var onReady: ((Carrier) -> Void)?
    public var onFrames: ((Carrier, [Frame]) -> Void)?
    public var onClose: ((Carrier, Error?) -> Void)?

    private let transport: CarrierTransport
    private let queue: DispatchQueue
    private let psk: Data
    private let pin: Data
    private let sessionID: Data
    private let flags: UInt8
    private let protocolVersion: UInt8
    private var handshake: ClientHandshake?
    private var decoder = FrameDecoder()
    private var handshakeTimer: DispatchWorkItem?

    public init(index: Int, transport: CarrierTransport, profile: Profile, sessionID: Data, flags: UInt8, queue: DispatchQueue) {
        self.index = index
        self.transport = transport
        self.queue = queue
        self.psk = profile.psk
        self.pin = profile.pin
        self.sessionID = sessionID
        self.flags = flags
        self.protocolVersion = profile.proto
    }

    public func start(handshakeTimeout: TimeInterval = 20) {
        transport.onReady = { [weak self] certHash in self?.transportReady(certHash) }
        transport.onData = { [weak self] data in self?.received(data) }
        transport.onClose = { [weak self] error in self?.finish(error ?? TransportError.closed) }
        let timer = DispatchWorkItem { [weak self] in
            if let self = self, self.state != .ready { self.finish(TransportError.timeout) }
        }
        handshakeTimer = timer
        queue.asyncAfter(deadline: .now() + handshakeTimeout, execute: timer)
        transport.start()
    }

    private func transportReady(_ certHash: Data) {
        guard state == .connecting else { return }
        guard SatmuxCrypto.equal(certHash, pin) else {
            finish(HandshakeError.pinMismatch)
            return
        }
        state = .handshaking
        var hs = ClientHandshake(psk: psk, sessionID: sessionID, certHash: certHash, flags: flags, version: protocolVersion)
        let events = hs.start()     // v5: the hello goes out at once
        handshake = hs
        handle(events)
    }

    private func received(_ data: Data) {
        lastReceive = Date()
        switch state {
        case .handshaking:
            guard var hs = handshake else { return }
            let events = hs.feed(data)
            handshake = hs
            handle(events)
        case .ready:
            deliver(data)
        case .connecting, .closed:
            break
        }
    }

    private func handle(_ events: [ClientHandshake.Event]) {
        for event in events {
            switch event {
            case .send(let bytes):
                write(bytes)
            case .failed(let error):
                finish(error)
                return
            case .established(let info, let leftover):
                self.info = info
                state = .ready
                handshake = nil
                handshakeTimer?.cancel()
                onReady?(self)
                if !leftover.isEmpty { deliver(leftover) }
            }
        }
    }

    private func deliver(_ data: Data) {
        let frames = decoder.append(data)
        if !frames.isEmpty { onFrames?(self, frames) }
    }

    private func write(_ bytes: Data) {
        queuedBytes += bytes.count
        transport.send(bytes) { [weak self] error in
            guard let self = self else { return }
            self.queuedBytes -= bytes.count
            if let error = error { self.finish(error) }
        }
    }

    /// Sends frames now (control frames, stream data).
    public func send(_ frames: [Frame]) {
        guard state == .ready else { return }
        var buffer = Data()
        for frame in frames { buffer.append(frame.encoded()) }
        write(buffer)
    }

    public func send(_ frame: Frame) { send([frame]) }

    /// Sends unless more than `limit` bytes are still queued (packets: drop like a router queue).
    public func sendIfRoom(_ frame: Frame, limit: Int) -> Bool {
        guard state == .ready, queuedBytes <= limit else { return false }
        write(frame.encoded())
        return true
    }

    public func close() { finish(nil) }

    private func finish(_ error: Error?) {
        guard state != .closed else { return }
        state = .closed
        handshakeTimer?.cancel()
        transport.onReady = nil
        transport.onData = nil
        transport.onClose = nil
        transport.cancel()
        onClose?(self, error)
        onReady = nil
        onFrames = nil
        onClose = nil
    }
}
