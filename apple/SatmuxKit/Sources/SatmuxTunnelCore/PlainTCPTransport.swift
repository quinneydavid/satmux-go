import Foundation
import SatmuxProtocol
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

/// TEST ONLY: a plain TCP transport without TLS, for running the Swift core against a relay
/// through a local TLS-terminating proxy (tests/swift_probe.sh). It reports the profile pin as the
/// observed certificate hash, because the proxy did the TLS and the pin check. Never ship it.
public final class PlainTCPTransport: CarrierTransport {
    public var onReady: ((Data) -> Void)?
    public var onData: ((Data) -> Void)?
    public var onClose: ((Error?) -> Void)?

    private let host: String
    private let port: UInt16
    private let pin: Data
    private let queue: DispatchQueue
    private let writeQueue = DispatchQueue(label: "satmux.plain.write")
    private var fd: Int32 = -1
    private let lock = NSLock()
    private var cancelled = false

    public init(host: String, port: UInt16, pin: Data, queue: DispatchQueue) {
        self.host = host
        self.port = port
        self.pin = pin
        self.queue = queue
    }

    public func start() {
        let thread = Thread { [weak self] in self?.run() }
        thread.start()
    }

    private func run() {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        #if canImport(Glibc)
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #else
        hints.ai_socktype = SOCK_STREAM
        #endif
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &result) == 0, let info = result else {
            close(with: TransportError.resolveFailed(host))
            return
        }
        defer { freeaddrinfo(result) }
        let sock = socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
        guard sock >= 0 else {
            close(with: TransportError.connectFailed(errno))
            return
        }
        guard connect(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 else {
            let err = errno
            _ = systemClose(sock)
            close(with: TransportError.connectFailed(err))
            return
        }
        var one: Int32 = 1
        setsockopt(sock, Int32(IPPROTO_TCP), TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        lock.lock()
        if cancelled {
            lock.unlock()
            _ = systemClose(sock)
            return
        }
        fd = sock
        lock.unlock()
        let pin = self.pin
        queue.async { self.onReady?(pin) }
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let count = recv(sock, &buffer, buffer.count, 0)
            if count < 1 { break }
            let data = Data(buffer[0..<count])
            queue.async { self.onData?(data) }
        }
        close(with: nil)
    }

    public func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        writeQueue.async {
            self.lock.lock()
            let sock = self.fd
            self.lock.unlock()
            var error: Error?
            if sock < 0 {
                error = TransportError.closed
            } else {
                var offset = 0
                let bytes = [UInt8](data)
                while offset < bytes.count {
                    let sent = bytes[offset...].withUnsafeBufferPointer { ptr in
                        systemSend(sock, ptr.baseAddress, ptr.count)
                    }
                    if sent <= 0 {
                        error = TransportError.closed
                        break
                    }
                    offset += sent
                }
            }
            let result = error
            self.queue.async { completion(result) }
        }
    }

    public func cancel() {
        lock.lock()
        cancelled = true
        let sock = fd
        fd = -1
        lock.unlock()
        if sock >= 0 {
            _ = shutdown(sock, Int32(SHUT_RDWR))
            _ = systemClose(sock)
        }
    }

    private func close(with error: Error?) {
        lock.lock()
        let wasCancelled = cancelled
        lock.unlock()
        guard !wasCancelled else { return }
        cancel()
        queue.async { self.onClose?(error) }
    }
}

private func systemClose(_ fd: Int32) -> Int32 {
    #if canImport(Glibc)
    return Glibc.close(fd)
    #else
    return Darwin.close(fd)
    #endif
}

private func systemSend(_ fd: Int32, _ ptr: UnsafePointer<UInt8>?, _ count: Int) -> Int {
    #if canImport(Glibc)
    return Glibc.send(fd, ptr, count, Int32(MSG_NOSIGNAL))
    #else
    return Darwin.send(fd, ptr, count, 0)
    #endif
}

public struct PlainTCPTransportFactory: CarrierTransportFactory {
    public init() {}

    /// The TLS-terminating proxy in front picks the ALPN and server name; they are ignored here.
    public func makeTransport(profile: Profile, port: UInt16, queue: DispatchQueue) -> CarrierTransport {
        PlainTCPTransport(host: profile.host, port: port, pin: profile.pin, queue: queue)
    }
}
