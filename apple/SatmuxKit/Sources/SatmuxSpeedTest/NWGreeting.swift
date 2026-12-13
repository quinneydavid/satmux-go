#if canImport(Network)
import Foundation
import Network

/// Time until a server's greeting arrives (SSH: "SSH-2.0-…"; IMAP over TLS: "* OK …"), direct or
/// through the local HTTPS proxy (HTTP CONNECT, as apps use it).
enum NWGreeting {
    static func measure(host: String, port: UInt16, tls: Bool, httpsProxyPort: UInt16?, timeout: TimeInterval) async -> Double? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let params: NWParameters = tls ? .tls : .tcp
        if let proxy = httpsProxyPort {
            guard #available(iOS 17.0, macOS 14.0, *), let proxyPort = NWEndpoint.Port(rawValue: proxy) else { return nil }
            let context = NWParameters.PrivacyContext(description: "speed test")
            context.proxyConfigurations = [ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: proxyPort))]
            params.setPrivacyContext(context)
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let queue = DispatchQueue(label: "satmux.speedtest.greeting")
        let start = Date()
        return await withCheckedContinuation { (continuation: CheckedContinuation<Double?, Never>) in
            var finished = false
            func finish(_ value: Double?) {
                guard !finished else { return }
                finished = true
                connection.cancel()
                continuation.resume(returning: value)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 256) { data, _, _, error in
                        queue.async {
                            finish(error == nil && !(data?.isEmpty ?? true) ? Date().timeIntervalSince(start) * 1000 : nil)
                        }
                    }
                case .failed, .cancelled:
                    queue.async { finish(nil) }
                default:
                    break
                }
            }
            queue.asyncAfter(deadline: .now() + timeout) { finish(nil) }
            connection.start(queue: queue)
        }
    }
}
#endif
