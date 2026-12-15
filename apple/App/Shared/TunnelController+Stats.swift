import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxTunnelCore

/// Statistics from the tunnel extension: polled every two seconds (every second while Home or
/// Details is visible), turned into the live samples, the tiles and the widgets' round trip.
extension TunnelController {
    /// The widgets show the round trip; they are redrawn only when it moved by a quarter or more.
    private func updateWidgetRoundTrip(_ rtt: Double?) {
        guard let rtt = rtt, var state = WidgetState.load(), state.connected else { return }
        let ms = Int(rtt.rounded())
        if let old = state.ms, abs(Double(ms - old)) < Double(max(old, 1)) * 0.25 { return }
        state.ms = ms
        state.save()
    }

    func beginFastPolling() {
        let wasFast = fastPolling
        fastPollingCount += 1
        if !wasFast && fastPolling { restartStatsTimerIfRunning() }
    }

    func endFastPolling() {
        let wasFast = fastPolling
        fastPollingCount = max(0, fastPollingCount - 1)
        if wasFast && !fastPolling { restartStatsTimerIfRunning() }
    }

    private func restartStatsTimerIfRunning() {
        guard statsTimer != nil else { return }
        statsTimer?.invalidate()
        statsTimer = nil
        startStatsTimer()
    }

    func startStatsTimer() {
        guard statsTimer == nil else { return }
        pollStats()
        statsTimer = Timer.scheduledTimer(withTimeInterval: fastPolling ? 1 : 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.pollStats() }
        }
    }

    private func pollStats() {
        try? connectionSession?.sendProviderMessage(Data("stats".utf8)) { [weak self] data in
            guard let data = data, let stats = try? JSONDecoder().decode(TunnelStats.self, from: data) else { return }
            Task { @MainActor in self?.received(stats) }
        }
    }

    private func received(_ new: TunnelStats) {
        let now = Date()
        var down = 0.0, up = 0.0
        if let old = stats, let last = live.last {
            let seconds = max(0.5, now.timeIntervalSince(last.time))
            down = Double(max(0, new.bytesDown - old.bytesDown)) * 8 / seconds
            up = Double(max(0, new.bytesUp - old.bytesUp)) * 8 / seconds
        }
        stats = new
        let retrying = cantConnectRetry.map { now.timeIntervalSince($0) < 20 } ?? false
        cantConnect = new.cantConnect == true && !retrying
        updateWidgetRoundTrip(new.rttMs)
        if new.carriersReady > 0 || isDirect || cantConnect {
            noCarriersSince = nil
            loginPageNeeded = false
        } else {
            let since = noCarriersSince ?? now
            noCarriersSince = since
            if now.timeIntervalSince(since) > 10, now.timeIntervalSince(loginChecked ?? .distantPast) > 20 {
                loginChecked = now
                checkForLoginPage()
            }
        }
        let sample = LiveSample(time: now, rttMs: new.rttMs, downBps: down, upBps: up)
        live = LiveSampleWindow.append(sample, to: live)
        if homePlace == nil, let url = new.statsURL { fetchHomePlace(statsURL: url) }
        if regions == nil, let url = new.statsURL, !regionsAsked {
            regionsAsked = true
            Task { await fetchRegions(statsURL: url) }
        }
        followRelayVPNs(new)
    }

    /// The relay knows where it is (its statistics name its city); asked once per launch.
    private func fetchHomePlace(statsURL: String) {
        guard !placeAsked, let url = RelayStats.endpoint(statsURL: statsURL, minutes: 5) else { return }
        placeAsked = true
        Task {
            guard let (data, _) = try? await URLSession.shared.data(from: url),
                  let relayStats = try? RelayStats.decode(data) else { return }
            homePlace = relayStats.places.relay?.city ?? relayStats.places.relay?.placeName()
        }
    }

    /// Jitter over the live samples: the mean change between consecutive latency readings.
    var jitterMs: Double? {
        let rtts = live.compactMap(\.rttMs)
        guard rtts.count > 2 else { return nil }
        let steps = zip(rtts, rtts.dropFirst()).map { abs($1 - $0) }
        return steps.reduce(0, +) / Double(steps.count)
    }

    /// Good, Fair or Poor, while connected through Satmux.
    var quality: ConnectionQuality? {
        guard isConnected, !cantConnect, let stats = stats else { return nil }
        if isDirect { return .good }
        return ConnectionQuality.grade(ready: stats.carriersReady, wanted: stats.carriersWanted, jitterMs: jitterMs)
    }
}
