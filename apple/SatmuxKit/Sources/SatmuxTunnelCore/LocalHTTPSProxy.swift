#if canImport(Network)
import Foundation
import Network

/// The tunnel extension's local HTTPS proxy (stream mode for apps that use the system proxy:
/// Safari, URLSession and most apps). Set as the system HTTPS proxy on 127.0.0.1, it answers
/// `CONNECT host:port` at once and carries the connection as a satmux stream: no DNS, TCP or proxy
/// round trip over the satellite before the app's TLS ClientHello leaves. Everything runs on `queue`,
/// the queue of the engine whose StreamMux it uses.
public final class LocalHTTPSProxy {
    public private(set) var port: UInt16 = 0
    public let queue: DispatchQueue
    /// Where streams go; replaced when the tunnel moves to another relay.
    public var mux: StreamMux?
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: ProxyConnection] = [:]

    public init(queue: DispatchQueue) {
        self.queue = queue
    }

    /// Listens on 127.0.0.1 (a free port); the completion runs on `queue` with the port.
    public func start(completion: @escaping (Result<UInt16, Error>) -> Void) {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        params.allowLocalEndpointReuse = true
        let listener: NWListener
        do {
            listener = try NWListener(using: params)
        } catch {
            queue.async { completion(.failure(error)) }
            return
        }
        var reported = false
        listener.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.port = listener.port?.rawValue ?? 0
                if !reported { reported = true; completion(.success(self.port)) }
            case .failed(let error):
                if !reported { reported = true; completion(.failure(error)) }
                listener.cancel()
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self = self else { connection.cancel(); return }
            let pc = ProxyConnection(connection: connection, proxy: self)
            self.connections[ObjectIdentifier(pc)] = pc
            pc.start()
        }
        self.listener = listener
        listener.start(queue: queue)
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        for pc in connections.values { pc.close() }
        connections.removeAll()
    }

    public var activeConnections: Int { connections.count }

    fileprivate func forget(_ pc: ProxyConnection) {
        connections.removeValue(forKey: ObjectIdentifier(pc))
    }

    /// "CONNECT host:port HTTP/1.1" -> (host, port); IPv6 literals in brackets. Nil for anything else.
    public static func parseConnect(_ requestLine: String) -> (host: String, port: UInt16)? {
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2, parts[0].uppercased() == "CONNECT" else { return nil }
        let target = String(parts[1])
        if target.hasPrefix("[") {
            guard let close = target.firstIndex(of: "]") else { return nil }
            let host = String(target[target.index(after: target.startIndex)..<close])
            let rest = target[target.index(after: close)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0, !host.isEmpty else { return nil }
            return (host, port)
        }
        guard let colon = target.lastIndex(of: ":") else { return nil }
        let host = String(target[..<colon])
        guard let port = UInt16(target[target.index(after: colon)...]), port > 0, !host.isEmpty,
              !host.contains(":") else { return nil }
        return (host, port)
    }
}

/// One app connection to the proxy: reads the CONNECT head, answers 200 at once, then pipes bytes.
private final class ProxyConnection: LocalStream {
    private let connection: NWConnection
    private weak var proxy: LocalHTTPSProxy?
    private var head = Data()
    private var handle: StreamMux.Handle?
    private var localDone = false
    private var remoteDone = false
    private var closed = false
    private static let maxHead = 16 * 1024
    private static let crlf2 = Data("\r\n\r\n".utf8)
    /// Pause reading from the app while this much is still queued on the carrier.
    private static let highWater = 1 << 20

    init(connection: NWConnection, proxy: LocalHTTPSProxy) {
        self.connection = connection
        self.proxy = proxy
    }

    func start() {
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.appGone()
            default: break
            }
        }
        connection.start(queue: proxy?.queue ?? .main)
        readHead()
    }

    private func readHead() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let data = data { self.head.append(data) }
            if let end = self.head.range(of: Self.crlf2) {
                self.headComplete(end: end.upperBound)
            } else if error != nil || isComplete || self.head.count > Self.maxHead {
                self.respond("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", thenClose: true)
            } else {
                self.readHead()
            }
        }
    }

    private func headComplete(end: Data.Index) {
        let lineEnd = head.range(of: Data("\r\n".utf8))?.lowerBound ?? end
        let line = String(bytes: head[head.startIndex..<lineEnd], encoding: .utf8) ?? ""
        guard let target = LocalHTTPSProxy.parseConnect(line) else {
            respond("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n", thenClose: true)
            return
        }
        let initial = head.subdata(in: end..<head.endIndex)   // bytes the app sent early (rare)
        head = Data()
        guard let mux = proxy?.mux, let handle = mux.open(host: target.host, port: target.port, initial: initial, local: self) else {
            respond("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n", thenClose: true)
            return
        }
        self.handle = handle
        // 0-RTT: the app gets its 200 now and sends its ClientHello right behind the OPEN.
        respond("HTTP/1.1 200 Connection established\r\n\r\n", thenClose: false)
        pump()
    }

    private func pump() {
        guard let handle = handle, let mux = proxy?.mux, !closed, !localDone else { return }
        if mux.queuedBytes(handle) > Self.highWater {   // the satellite is the bottleneck: wait
            proxy?.queue.asyncAfter(deadline: .now() + 0.02) { [weak self] in self?.pump() }
            return
        }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let data = data, !data.isEmpty { self.proxy?.mux?.send(data, on: handle) }
            if error != nil {
                self.appGone()
            } else if isComplete {
                self.localDone = true
                self.proxy?.mux?.finish(handle)
                self.closeIfDone()
            } else {
                self.pump()
            }
        }
    }

    private func respond(_ text: String, thenClose: Bool) {
        connection.send(content: Data(text.utf8), completion: .contentProcessed { [weak self] _ in
            if thenClose { self?.close() }
        })
    }

    // MARK: LocalStream (called on the queue by StreamMux)

    func deliver(_ data: Data) {
        guard !closed else { return }
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if error != nil { self?.appGone() }
        })
    }

    func remoteFinished() {
        guard !closed else { return }
        remoteDone = true
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
        closeIfDone()
    }

    func reset(_ reason: String) {
        handle = nil
        close()
    }

    // MARK: ending

    private func closeIfDone() {
        guard localDone && remoteDone else { return }
        if let handle = handle { proxy?.mux?.close(handle) }
        handle = nil
        close()
    }

    private func appGone() {
        if let handle = handle { proxy?.mux?.abort(handle) }
        handle = nil
        close()
    }

    func close() {
        guard !closed else { return }
        closed = true
        connection.cancel()
        proxy?.forget(self)
    }
}
#endif
