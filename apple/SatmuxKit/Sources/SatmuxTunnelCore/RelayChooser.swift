import Foundation
import SatmuxProtocol

/// How one relay answered a probe.
public struct RelayProbe: Equatable {
    public let endpoint: RelayEndpoint
    /// The single-relay profile to connect with (that relay's key; the port that answered first).
    public let profile: Profile
    /// Time for a full carrier handshake (TCP + TLS + pinned certificate + keyed hello) in ms;
    /// nil when the relay did not answer on any port, or refused the key or the pin.
    public let handshakeMs: Double?
    public let error: String?

    public var answered: Bool { handshakeMs != nil }
}

/// Picks the relay of a profile to use. The ground exit of a flight changes rarely (a satellite
/// gateway handover, or Starlink moving between regions over hours), so this runs at connect, on
/// reconnect, and as an occasional re-check; it does not chase small differences.
public final class RelayChooser {
    public let factory: CarrierTransportFactory
    public let queue: DispatchQueue
    public let timeout: TimeInterval
    /// Carriers being probed (nothing else holds them while their handshake runs). Queue only.
    private var inflight: [ObjectIdentifier: Carrier] = [:]

    public init(factory: CarrierTransportFactory, queue: DispatchQueue, timeout: TimeInterval = 8) {
        self.factory = factory
        self.queue = queue
        self.timeout = timeout
    }

    /// Probes every relay of `profile` at once (each tries its ports in turn). The completion runs
    /// on `queue` with the relays that answered first, fastest first, then the rest.
    public func probe(_ profile: Profile, completion: @escaping ([RelayProbe]) -> Void) {
        let endpoints = profile.endpoints
        let tally = Tally(count: endpoints.count)
        queue.async {
            for (index, endpoint) in endpoints.enumerated() {
                let single = profile.forRelay(endpoint)
                self.probe(single, endpoint: endpoint, ports: single.ports) { result in
                    tally.results[index] = result
                    tally.remaining -= 1
                    if tally.remaining == 0 {
                        completion(RelayChooser.rank(tally.results.compactMap { $0 }, ownHosts: profile.ownHosts))
                    }
                }
            }
        }
    }

    /// Results of one probe round; touched only on `queue`.
    private final class Tally {
        var results: [RelayProbe?]
        var remaining: Int
        init(count: Int) {
            results = Array(repeating: nil, count: count)
            remaining = count
        }
    }

    /// Fastest answering relay first; relays that did not answer keep their profile order after them.
    public static func rank(_ probes: [RelayProbe]) -> [RelayProbe] {
        let answered = probes.filter(\.answered).sorted { ($0.handshakeMs ?? 0) < ($1.handshakeMs ?? 0) }
        return answered + probes.filter { !$0.answered }
    }

    /// As `rank`, except that one of the user's own servers (`ownHosts`, lower-cased) goes first when
    /// it answered within `ExitChooser.ownMargin` of a faster Satmux region.
    public static func rank(_ probes: [RelayProbe], ownHosts: Set<String>) -> [RelayProbe] {
        var ranked = rank(probes)
        let candidates = ranked.map {
            ExitCandidate(host: $0.endpoint.host, kind: ownHosts.contains($0.endpoint.host.lowercased()) ? .own : .satmux,
                          ms: $0.handshakeMs)
        }
        guard let best = ExitChooser.best(candidates), let index = candidates.firstIndex(of: best), index > 0 else { return ranked }
        ranked.insert(ranked.remove(at: index), at: 0)
        return ranked
    }

    /// Switch only for a clear win: at least 30% and 40 ms faster than the relay in use.
    public static func shouldSwitch(currentMs: Double?, bestMs: Double?) -> Bool {
        guard let best = bestMs else { return false }
        guard let current = currentMs else { return true }
        return best < current * 0.7 && current - best >= 40
    }

    private func probe(_ relayProfile: Profile, endpoint: RelayEndpoint, ports: [UInt16],
                       completion: @escaping (RelayProbe) -> Void) {
        guard let port = ports.first else {
            completion(RelayProbe(endpoint: endpoint, profile: relayProfile, handshakeMs: nil, error: "no answer"))
            return
        }
        var single = relayProfile
        single.port = port
        single.altPorts = []
        let transport = factory.makeTransport(profile: single, port: port, queue: queue)
        let carrier = Carrier(index: 0, transport: transport, profile: single, sessionID: SatmuxCrypto.randomBytes(16),
                              flags: 0, queue: queue)
        let started = Date()
        var done = false
        let key = ObjectIdentifier(carrier)
        inflight[key] = carrier
        // The closures hold the chooser until the probe ends (callers need not keep it).
        carrier.onReady = { carrier in
            guard !done else { return }
            done = true
            self.inflight[key] = nil
            let elapsed = Date().timeIntervalSince(started) * 1000
            carrier.onClose = nil
            carrier.close()
            var chosen = relayProfile
            chosen.port = port
            chosen.altPorts = relayProfile.ports.filter { $0 != port }
            completion(RelayProbe(endpoint: endpoint, profile: chosen, handshakeMs: elapsed, error: nil))
        }
        carrier.onClose = { _, error in
            guard !done else { return }
            done = true
            self.inflight[key] = nil
            if ports.count > 1 {
                self.probe(relayProfile, endpoint: endpoint, ports: Array(ports.dropFirst()), completion: completion)
            } else {
                let why = error.map { String(describing: $0) } ?? "closed"
                completion(RelayProbe(endpoint: endpoint, profile: relayProfile, handshakeMs: nil, error: why))
            }
        }
        carrier.start(handshakeTimeout: timeout)
    }
}
