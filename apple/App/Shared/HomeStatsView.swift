import Charts
import SatmuxProtocol
import SwiftUI

/// Live Download (blue) and Upload (orange) figures with a 60-second line chart underneath.
struct LiveStatsCard: View {
    let samples: [LiveThroughputSample]
    var compact = false

    private var last: LiveThroughputSample? { samples.last }
    private var downText: String { HomeStatsFormat.rate(last?.downBps ?? 0) }
    private var upText: String { HomeStatsFormat.rate(last?.upBps ?? 0) }

    var body: some View {
        let end = samples.last?.time ?? Date()
        let start = end.addingTimeInterval(-LiveSampleWindow.duration)
        let ceiling = LiveSampleWindow.yCeiling(for: samples)

        VStack(alignment: .leading, spacing: compact ? 8 : 12) {
            HStack(spacing: 12) {
                figure(title: "Download", value: downText, color: .accentColor)
                figure(title: "Upload", value: upText, color: .orange)
            }
            Chart {
                ForEach(samples) { sample in
                    LineMark(
                        x: .value("Time", sample.time),
                        y: .value("Throughput", sample.downBps / 1_000_000),
                        series: .value("Direction", "Download")
                    )
                    .foregroundStyle(Color.accentColor)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                    .interpolationMethod(.monotone)

                    LineMark(
                        x: .value("Time", sample.time),
                        y: .value("Throughput", sample.upBps / 1_000_000),
                        series: .value("Direction", "Upload")
                    )
                    .foregroundStyle(Color.orange)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                    .interpolationMethod(.monotone)
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .chartLegend(.hidden)
            .chartXScale(domain: start...end)
            .chartYScale(domain: 0...ceiling)
            .frame(height: compact ? 42 : 68)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(Color.secondary.opacity(0.25))
                    .frame(height: 1)
            }
            .accessibilityElement()
            .accessibilityLabel("Download \(downText), Upload \(upText)")
        }
        .padding(.vertical, compact ? 2 : 4)
    }

    private func figure(title: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(compact ? .title3.weight(.semibold) : .title2.weight(.bold))
                .foregroundStyle(color)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// Three equal-width tiles on Home while connected: Latency, Saved, Connected For.
struct HomeStatTiles: View {
    let latency: String?
    let saved: String?
    let connectedFor: String?
    var compact = false

    var body: some View {
        HStack(spacing: 0) {
            tile("Latency", latency)
            Divider()
            tile("Saved", saved)
            Divider()
            tile("Connected For", connectedFor)
        }
        .padding(.vertical, compact ? 2 : 4)
    }

    private func tile(_ title: String, _ value: String?) -> some View {
        VStack(spacing: 2) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(value ?? "–")
                .font(compact ? .subheadline.weight(.semibold) : .headline)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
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
        HomeStatsFormat.rate(bitsPerSecond)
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
