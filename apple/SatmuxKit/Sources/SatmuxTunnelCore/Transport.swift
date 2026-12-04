import Foundation
import SatmuxProtocol

/// A byte pipe to the relay that has already done TLS and checked the certificate pin.
/// All callbacks arrive on the queue given to the factory.
public protocol CarrierTransport: AnyObject {
    /// Called once the connection is up; passes the SHA-256 of the relay's certificate (DER).
    var onReady: ((Data) -> Void)? { get set }
    var onData: ((Data) -> Void)? { get set }
    var onClose: ((Error?) -> Void)? { get set }
    func start()
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func cancel()
}

public protocol CarrierTransportFactory {
    /// A transport to `profile.host` on `port` (the profile port or a fallback), pinned to
    /// `profile.pin`, offering `profile.alpn` and sending `profile.serverName`.
    func makeTransport(profile: Profile, port: UInt16, queue: DispatchQueue) -> CarrierTransport
}

public enum TransportError: Error, Equatable {
    case resolveFailed(String)
    case connectFailed(Int32)
    case closed
    case timeout
}
