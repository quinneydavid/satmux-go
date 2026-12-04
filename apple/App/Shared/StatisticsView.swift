import Charts
import SatmuxProtocol
import SatmuxTunnelCore
import SwiftUI

/// Latency, throughput, compression, carriers and session numbers. Live is this device's
/// per-second samples; Last Hour is the relay's per-minute history (fetched through the tunnel).
struct StatisticsView: View {
    enum Range: String, CaseIterable, Identifiable {
        case live = "Live", hour = "Last Hour"
        var id: String { rawValue }
    }

    @EnvironmentObject var controller: TunnelController
    @StateObject private var model = RelayStatsModel()
    @State private var range = Range.live

    var body: some View {
        ScrollView {
            VStack(spacing: 12) {
                Picker("Range", selection: $range) {
                    ForEach(Range.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .padding(.bottom, 8)

                if controller.isConnected {
                    if !controller.options.amneziaOnly {
                        latencyCard
                    }
                    tiles
                    throughputCard
                    if let window = model.stats?.window, window.payload > 0 {
                        compressionCard(window)
                    }
                    if let carriers = controller.stats?.carriers, !carriers.isEmpty, !controller.options.amneziaOnly {
                        CarrierList(carriers: carriers)
                    }
                    if let stats = controller.stats {
                        SessionList(stats: stats, homeNetwork: controller.options.homeNetwork)
                    }
                    if let relay = model.stats {
                        ServerList(stats: relay)
                    }
                    Text("Live updates every second from this device. Last Hour comes from the server’s history.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 16)
                } else {
                    Text("Connect to see statistics.")
                        .foregroundStyle(.secondary)
                        .padding(.top, 40)
                }
            }
            .padding(16)
            .frame(maxWidth: 640)
            .frame(maxWidth: .infinity)
        }
        .background(Self.groupedBackground)
        .navigationTitle("Statistics")
        .onAppear { controller.fastPolling = true }
        .onDisappear { controller.fastPolling = false }
        .task(id: controller.stats?.statsURL ?? "") {
            await model.poll(statsURL: controller.stats?.statsURL)
        }
    }

    // MARK: latency

    @ViewBuilder private var latencyCard: some View {
        Card {
            Text("Latency to Server").font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
            HeroNumber(value: controller.stats?.rttMs.map { "\(Int($0.rounded()))" } ?? "–", unit: "ms")
            Text(latencySummary).font(.subheadline).foregroundStyle(.secondary).monospacedDigit()
            switch range {
            case .live:
                Chart(controller.live.filter { $0.rttMs != nil }) { sample in
                    LineMark(x: .value("Time", sample.time), y: .value("Latency", sample.rttMs ?? 0))
                        .foregroundStyle(Color.accentColor)
                        .lineStyle(StrokeStyle(lineWidth: 2))
                }
                .liveXAxis()
                .msYAxis()
                .frame(height: 130)
                .accessibilityLabel("Latency over the last 60 seconds")
            case .hour:
                if let series = model.stats?.series {
                    Chart {
                        ForEach(Array(series.times.enumerated()), id: \.offset) { index, time in
                            if let low = series.rttP50[safe: index] ?? nil, let high = series.rttP90[safe: index] ?? nil {
                                AreaMark(x: .value("Time", time), yStart: .value("Low", low), yEnd: .value("High", high))
                                    .foregroundStyle(Color.accentColor.opacity(0.16))
                            }
                        }
                        ForEach(Array(series.times.enumerated()), id: \.offset) { index, time in
                            if let typical = series.rttP50[safe: index] ?? nil {
                                LineMark(x: .value("Time", time), y: .value("Typical", typical))
                                    .foregroundStyle(Color.accentColor)
                                    .lineStyle(StrokeStyle(lineWidth: 2))
                            }
                        }
                    }
                    .msYAxis()
                    .frame(height: 130)
                    .accessibilityLabel("Latency over the last hour")
                    Legend(items: [("Typical", Color.accentColor), ("Range", Color.accentColor.opacity(0.25))])
                } else {
                    Placeholder()
                }
            }
        }
    }

    /// "Usually 105–190 ms · jitter 14 ms"
    private var latencySummary: String {
        var parts: [String] = []
        switch range {
        case .live:
            let rtts = controller.live.compactMap(\.rttMs).sorted()
            if rtts.count >= 5 {
                let low = rtts[rtts.count / 10], high = rtts[rtts.count * 9 / 10]
                parts.append("Usually \(Int(low.rounded()))–\(Int(high.rounded())) ms")
            }
        case .hour:
            if let window = model.stats?.window, let low = window.rttP50, let high = window.rttP90 {
                parts.append("Usually \(Int(low.rounded()))–\(Int(high.rounded())) ms")
            }
        }
        if let jitter = controller.jitterMs { parts.append("jitter \(Int(jitter.rounded())) ms") }
        return parts.isEmpty ? "Measuring…" : parts.joined(separator: " · ")
    }

    // MARK: tiles

    private var tiles: some View {
        let window = model.stats?.window
        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
            Tile(title: "Compression",
                 value: window?.compressionSavedShare.map { "\(Int(($0 * 100).rounded()))" } ?? "–", unit: "%",
                 note: window.map { "\(StatsFormat.bytes(Double($0.compressionSaved))) saved" } ?? " ")
            Tile(title: "Round Trips Saved", value: window.map { $0.rttSaved.formatted() } ?? "–", unit: nil,
                 note: window?.waitingSaved.map { "≈ \(StatsFormat.duration($0)) saved" } ?? " ")
            Tile(title: "Site Connect", value: window?.connectP50.map { "\(Int($0.rounded()))" } ?? "–", unit: "ms",
                 note: "Server to websites")
            Tile(title: "Packet Loss", value: lossPercent, unit: "%", note: lossNote)
        }
    }

    private var lossPercent: String {
        guard let window = model.stats?.window, let share = window.dropShare else { return "–" }
        return share == 0 ? "0" : String(format: share < 0.001 ? "%.3f" : "%.2f", share * 100)
    }

    private var lossNote: String {
        guard let window = model.stats?.window else { return " " }
        let packets = window.tunPacketsUp + window.tunPacketsDown
        return "\(window.drops.formatted()) of \(packets.formatted()) dropped"
    }

    // MARK: throughput

    @ViewBuilder private var throughputCard: some View {
        Card {
            Text("Throughput").font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
            switch range {
            case .live:
                let last = controller.live.last
                Text("Now \(StatsFormat.mbps(last?.downBps ?? 0)) down · \(StatsFormat.mbps(last?.upBps ?? 0)) up")
                    .font(.subheadline).foregroundStyle(.secondary).monospacedDigit()
                Chart {
                    ForEach(controller.live) { sample in
                        BarMark(x: .value("Time", sample.time, unit: .second), y: .value("Mbit/s", sample.downBps / 1e6))
                            .foregroundStyle(by: .value("Direction", "Download"))
                        BarMark(x: .value("Time", sample.time, unit: .second), y: .value("Mbit/s", sample.upBps / 1e6))
                            .foregroundStyle(by: .value("Direction", "Upload"))
                    }
                }
                .chartForegroundStyleScale(["Download": Color.accentColor, "Upload": Color.orange])
                .chartLegend(.hidden)
                .liveXAxis()
                .frame(height: 130)
                .accessibilityLabel("Throughput over the last 60 seconds")
                Legend(items: [("Download", Color.accentColor), ("Upload", Color.orange)], unit: "Mbit/s")
            case .hour:
                if let series = model.stats?.series {
                    let perMinute = zip(series.tunBytes, series.wire).map { ($0 + $1) * 8 / 60 }
                    Text("Busiest minute \(StatsFormat.mbps(perMinute.max() ?? 0)) average")
                        .font(.subheadline).foregroundStyle(.secondary).monospacedDigit()
                    Chart {
                        ForEach(Array(zip(series.times, perMinute).enumerated()), id: \.offset) { _, point in
                            BarMark(x: .value("Time", point.0, unit: .minute), y: .value("Mbit/s", point.1 / 1e6))
                                .foregroundStyle(Color.accentColor)
                        }
                    }
                    .frame(height: 130)
                    .accessibilityLabel("Average throughput per minute over the last hour")
                    Legend(items: [("Download and upload", Color.accentColor)], unit: "Mbit/s")
                } else {
                    Placeholder()
                }
            }
        }
    }

    // MARK: compression

    private func compressionCard(_ window: RelayStats.Window) -> some View {
        let wire = Double(window.payloadOnWire), saved = Double(window.compressionSaved)
        let total = max(1, wire + saved)
        return Card {
            Text("Compression").font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
            GeometryReader { geometry in
                HStack(spacing: 2) {
                    Capsule().fill(Color.accentColor).frame(width: max(4, geometry.size.width * wire / total - 1))
                    Capsule().fill(Color.accentColor.opacity(0.35))
                }
            }
            .frame(height: 10)
            .padding(.vertical, 4)
            .accessibilityElement()
            .accessibilityLabel("\(Int((saved / total * 100).rounded())) percent saved by compression")
            Legend(items: [("On the wire \(StatsFormat.bytes(wire))", Color.accentColor),
                           ("Saved \(StatsFormat.bytes(saved))", Color.accentColor.opacity(0.35))])
            Text("\(StatsFormat.bytes(Double(window.payload))) of data before compression (zlib)")
                .font(.subheadline).foregroundStyle(.secondary)
        }
    }

    static var groupedBackground: Color {
        #if os(iOS)
        return Color(uiColor: .systemGroupedBackground)
        #else
        return Color(nsColor: .windowBackgroundColor)
        #endif
    }
}

// MARK: - Lists

private struct CarrierList: View {
    let carriers: [CarrierPool.CarrierSnapshot]

    var body: some View {
        GroupedList(header: "Carriers",
                    footer: "Parallel TLS connections to the server. Traffic is spread across them; a slow or lost one is replaced automatically.") {
            ForEach(Array(carriers.enumerated()), id: \.offset) { _, carrier in
                ListRow {
                    HStack(spacing: 8) {
                        Circle().fill(carrier.ready ? Color.green : Color.orange).frame(width: 8, height: 8)
                        Text(verbatim: carrier.port == 0 ? "–" : String(carrier.port)).font(.body.monospaced())
                    }
                } value: {
                    Text(carrier.ready ? carrier.rttMs.map(StatsFormat.ms) ?? "Connected" : "Reconnecting")
                }
            }
        }
    }
}

private struct SessionList: View {
    let stats: TunnelStats
    let homeNetwork: Bool

    var body: some View {
        GroupedList(header: "This Session", footer: nil) {
            if let since = stats.connectedSince {
                ListRow("Connected For", StatsFormat.duration(Date().timeIntervalSince1970 - since))
            }
            ListRow("Packets", "\(stats.packetsUp.formatted()) ↑ · \(stats.packetsDown.formatted()) ↓")
            if stats.streamsOpened > 0 {
                ListRow("0-RTT Streams", "\(stats.streamsActive) active · \(stats.streamsOpened.formatted()) total")
            }
            if homeNetwork {
                ListRow("Home Network", "\(stats.packetsDiverted.formatted()) packets")
            }
            ListRow("Reconnects", "\(stats.reconnects)")
            if let memory = stats.memoryMB {
                ListRow("Memory", String(format: "%.1f MB · peak %.1f MB", memory, stats.memoryPeakMB ?? memory))
            }
        }
    }
}

private struct ServerList: View {
    let stats: RelayStats

    var body: some View {
        GroupedList(header: "Server", footer: nil) {
            ListRow("Uptime", StatsFormat.duration(TimeInterval(stats.uptime)))
            ListRow("Handshakes", stats.window.handshakes.formatted())
            ListRow("Failed Logins", stats.window.authFailures.formatted())
            if let exit = stats.currentExit?.geo?.placeName() {
                ListRow("Exit", exit)
            }
        }
    }
}

// MARK: - Building blocks

private struct Card<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 4) { content() }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(RoundedRectangle(cornerRadius: 12).fill(CardColor.fill))
    }
}

private enum CardColor {
    static var fill: Color {
        #if os(iOS)
        return Color(uiColor: .secondarySystemGroupedBackground)
        #else
        return Color(nsColor: .controlBackgroundColor)
        #endif
    }
}

private struct HeroNumber: View {
    let value: String
    let unit: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 3) {
            Text(value).font(.system(size: 34, weight: .bold)).monospacedDigit()
            if let unit = unit { Text(unit).font(.headline).foregroundStyle(.secondary) }
        }
    }
}

private struct Tile: View {
    let title: String
    let value: String
    let unit: String?
    let note: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.subheadline.weight(.medium)).foregroundStyle(.secondary).lineLimit(1)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                Text(value).font(.system(size: 24, weight: .bold)).monospacedDigit()
                if let unit = unit, value != "–" { Text(unit).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary) }
            }
            Text(note).font(.footnote).foregroundStyle(.secondary).lineLimit(2)
        }
        .frame(maxWidth: .infinity, minHeight: 84, alignment: .topLeading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12).fill(CardColor.fill))
    }
}

private struct Legend: View {
    let items: [(String, Color)]
    var unit: String?

    var body: some View {
        HStack(spacing: 14) {
            ForEach(items.indices, id: \.self) { index in
                HStack(spacing: 5) {
                    RoundedRectangle(cornerRadius: 2).fill(items[index].1).frame(width: 10, height: 10)
                    Text(items[index].0)
                }
            }
            if let unit = unit { Text(unit).foregroundStyle(.secondary) }
        }
        .font(.caption)
        .padding(.top, 6)
    }
}

private struct Placeholder: View {
    var body: some View {
        Text("Loading…").font(.subheadline).foregroundStyle(.secondary).frame(height: 130)
    }
}

private struct GroupedList<Content: View>: View {
    let header: String
    let footer: String?
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(header.uppercased()).font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 16).padding(.top, 12)
            VStack(spacing: 0) { content() }
                .background(RoundedRectangle(cornerRadius: 12).fill(CardColor.fill))
            if let footer = footer {
                Text(footer).font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 16)
            }
        }
    }
}

private struct ListRow<Label: View, Value: View>: View {
    @ViewBuilder let label: () -> Label
    @ViewBuilder let value: () -> Value

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                label()
                Spacer(minLength: 12)
                value().foregroundStyle(.secondary).monospacedDigit().multilineTextAlignment(.trailing)
            }
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            Divider().padding(.leading, 16)
        }
    }
}

extension ListRow where Label == Text, Value == Text {
    init(_ title: String, _ value: String) {
        self.init(label: { Text(title) }, value: { Text(value) })
    }
}

private extension View {
    func liveXAxis() -> some View {
        chartXAxis {
            AxisMarks(values: .stride(by: .second, count: 15)) { _ in
                AxisGridLine()
            }
        }
    }

    func msYAxis() -> some View {
        chartYAxis {
            AxisMarks(values: .automatic(desiredCount: 3)) { value in
                AxisGridLine()
                AxisValueLabel {
                    if let number = value.as(Double.self) { Text("\(Int(number))") }
                }
            }
        }
    }
}

extension Array {
    subscript(safe index: Int) -> Element? { indices.contains(index) ? self[index] : nil }
}

// MARK: - Relay statistics

@MainActor
final class RelayStatsModel: ObservableObject {
    @Published private(set) var stats: RelayStats?
    @Published private(set) var error: String?

    /// The last hour from the relay, refreshed every 10 s until the view goes away.
    func poll(statsURL: String?) async {
        #if DEBUG
        if DemoMode.isOn {
            stats = DemoMode.relayStats
            return
        }
        #endif
        guard let base = statsURL, let url = RelayStats.endpoint(statsURL: base, minutes: 60) else { return }
        while !Task.isCancelled {
            await load(url)
            try? await Task.sleep(nanoseconds: 10_000_000_000)
        }
    }

    private func load(_ url: URL) async {
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                error = "The server answered \((response as? HTTPURLResponse)?.statusCode ?? 0)."
                return
            }
            stats = try RelayStats.decode(data)
            error = nil
        } catch is CancellationError {
            return
        } catch let urlError as URLError where urlError.code == .cancelled {
            return
        } catch {
            self.error = error.localizedDescription
        }
    }
}

enum StatsFormat {
    static func bytes(_ value: Double) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(value.rounded()), countStyle: .decimal)
    }

    static func ms(_ value: Double) -> String {
        value >= 1000 ? String(format: "%.2f s", value / 1000) : "\(Int(value.rounded())) ms"
    }

    static func mbps(_ bitsPerSecond: Double) -> String {
        bitsPerSecond >= 1e6 ? String(format: "%.1f Mbit/s", bitsPerSecond / 1e6) : String(format: "%.0f kbit/s", bitsPerSecond / 1e3)
    }

    static func duration(_ seconds: TimeInterval) -> String {
        if seconds < 1 { return "< 1 s" }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = seconds >= 3600 ? [.day, .hour, .minute] : [.minute, .second]
        formatter.unitsStyle = .abbreviated
        formatter.maximumUnitCount = 2
        return formatter.string(from: seconds) ?? "\(Int(seconds)) s"
    }
}
