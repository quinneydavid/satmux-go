#if canImport(Network)
import Foundation
import Network
import Security
import SatmuxProtocol

/// Carrier transport for iOS / macOS: Network.framework TCP + TLS 1.3, relay certificate pinned
/// by SHA-256 of its DER encoding (the relay uses a self-signed certificate; no CA is trusted).
public final class NWCarrierTransport: CarrierTransport {
    public var onReady: ((Data) -> Void)?
    public var onData: ((Data) -> Void)?
    public var onClose: ((Error?) -> Void)?

    private let connection: NWConnection
    private let queue: DispatchQueue
    private let observedBox: ObservedHash
    private var finished = false

    public init(host: String, port: UInt16, pin: Data, alpn: String = "http/1.1", serverName: String? = nil, queue: DispatchQueue) {
        self.queue = queue
        let observed = ObservedHash()
        self.observedBox = observed
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
        sec_protocol_options_add_tls_application_protocol(sec, alpn)
        if let name = serverName { sec_protocol_options_set_tls_server_name(sec, name) }
        sec_protocol_options_set_verify_block(sec, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate], let leaf = chain.first else {
                complete(false)
                return
            }
            let hash = SatmuxCrypto.sha256(SecCertificateCopyData(leaf) as Data)
            observed.hash = hash
            complete(SatmuxCrypto.equal(hash, pin))
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 30
        tcp.keepaliveInterval = 10
        tcp.keepaliveCount = 6
        tcp.connectionTimeout = 20
        let params = NWParameters(tls: tls, tcp: tcp)
        params.preferNoProxies = true
        connection = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port) ?? 8444, using: params)
    }

    public func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.onReady?(self.observedBox.hash ?? Data())
                self.receive()
            case .failed(let error):
                self.finish(error)
            case .waiting(let error):
                // No route right now: give up this attempt, the pool retries with backoff.
                self.finish(error)
            case .cancelled:
                self.finish(nil)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            if let data = data, !data.isEmpty { self.onData?(data) }
            if let error = error {
                self.finish(error)
            } else if isComplete {
                self.finish(TransportError.closed)
            } else {
                self.receive()
            }
        }
    }

    public func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        connection.send(content: data, completion: .contentProcessed { error in completion(error) })
    }

    public func cancel() {
        finished = true
        connection.cancel()
    }

    private func finish(_ error: Error?) {
        guard !finished else { return }
        finished = true
        connection.cancel()
        onClose?(error)
    }
}

/// Written by the TLS verify block, read on .ready; both run on the transport queue.
private final class ObservedHash {
    var hash: Data?
}

public struct NWCarrierTransportFactory: CarrierTransportFactory {
    public init() {}

    public func makeTransport(profile: Profile, port: UInt16, queue: DispatchQueue) -> CarrierTransport {
        NWCarrierTransport(host: profile.host, port: port, pin: profile.pin, alpn: profile.alpn,
                           serverName: profile.serverName, queue: queue)
    }
}
#endif
