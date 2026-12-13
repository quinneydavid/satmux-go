import SatmuxSpeedTest
import SwiftUI

/// Page loads, connection setup and quality, direct and through Satmux: the latest result, Test
/// Again, previous tests. While a test runs: its progress and Stop.
struct SpeedTestView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        Form {
            if let status = controller.speedTestStatus, status.running {
                running(status.progress)
            } else if let latest = controller.speedTests.first {
                result(latest)
            } else {
                Section {
                    Button("Start Test") { controller.startSpeedTest() }
                        .disabled(!controller.isConnected)
                } footer: {
                    if !controller.isConnected { Text("Connect to run a speed test.") }
                }
            }
            if !controller.speedTestRunning, controller.speedTests.count > 1 {
                Section("Previous Tests") {
                    ForEach(Array(controller.speedTests.dropFirst().enumerated()), id: \.offset) { _, test in
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(test.network ?? "Speed Test")
                                Text(Self.when(test)).font(.footnote).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(SpeedTestFormat.factor(test.factor)).monospacedDigit().foregroundStyle(.secondary)
                        }
                    }
                }
            }
            MessageSection()
        }
        .formStyle(.grouped)
        .navigationTitle("Speed Test")
        .onAppear { controller.refreshSpeedTest() }
    }

    // MARK: running

    @ViewBuilder private func running(_ progress: SpeedTestProgress?) -> some View {
        let fraction = progress?.fraction ?? 0
        Section {
            VStack(spacing: 14) {
                ZStack {
                    Circle().stroke(Color.secondary.opacity(0.2), lineWidth: 6)
                    Circle().trim(from: 0, to: max(0.02, fraction))
                        .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 6, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .animation(.easeInOut, value: fraction)
                }
                .frame(width: 64, height: 64)
                .accessibilityLabel("\(Int(fraction * 100)) percent done")
                VStack(spacing: 2) {
                    Text(title(progress?.phase)).font(.headline)
                    Text("About 1 minute").font(.subheadline).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
        }
        Section {
            step("Page Loads", phase: .pages, progress: progress,
                 detail: progress.map { "\(min($0.pagesDone + 1, $0.pagesTotal)) of \($0.pagesTotal)" })
            step("Connect", phase: .connect, progress: progress, detail: nil)
            step("Quality", phase: .quality, progress: progress, detail: nil)
        }
        Section {
            Button("Stop", role: .destructive) { controller.stopSpeedTest() }
        }
    }

    private func title(_ phase: SpeedTestProgress.Phase?) -> String {
        switch phase ?? .pages {
        case .pages: return "Testing Page Loads…"
        case .connect: return "Testing Connections…"
        case .quality: return "Testing Latency…"
        }
    }

    private func step(_ name: String, phase: SpeedTestProgress.Phase, progress: SpeedTestProgress?, detail: String?) -> some View {
        let order: [SpeedTestProgress.Phase] = [.pages, .connect, .quality]
        let now = order.firstIndex(of: progress?.phase ?? .pages) ?? 0
        let mine = order.firstIndex(of: phase) ?? 0
        return HStack {
            Text(name).foregroundStyle(mine <= now ? .primary : .secondary)
            Spacer()
            if mine < now {
                Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(Color.accentColor)
                    .accessibilityLabel("Done")
            } else if mine == now, let detail = detail {
                Text(detail).foregroundStyle(.secondary).monospacedDigit()
            }
        }
    }

    // MARK: result

    @ViewBuilder private func result(_ test: SpeedTestResult) -> some View {
        Section {
            VStack(spacing: 4) {
                Text(SpeedTestFormat.factor(test.factor))
                    .font(.system(size: 56, weight: .bold)).monospacedDigit()
                Text(test.headlineIsPages ? "Faster Page Loads" : "Faster to Connect").font(.headline)
                if let saved = test.savedPerPage, saved >= 100 {
                    Text("\(SpeedTestFormat.time(saved)) sooner per page").font(.subheadline).foregroundStyle(.secondary)
                }
                Text([test.network, Self.when(test)].compactMap { $0 }.joined(separator: " · "))
                    .font(.footnote).foregroundStyle(.secondary).padding(.top, 6)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
        }
        let names = SpeedTestPlan.standard.pageNames.filter { test.direct.pages[$0] != nil || test.satmux.pages[$0] != nil }
        if !names.isEmpty {
            Section {
                ForEach(names, id: \.self) { name in
                    row(name, test.direct.pages[name], test.satmux.pages[name], .time)
                }
            } header: {
                header("Page Loads")
            }
        }
        Section {
            row("Websites", test.direct.web, test.satmux.web, .time)
            row("SSH", test.direct.ssh, test.satmux.ssh, .time)
            row("Email", test.direct.mail, test.satmux.mail, .time)
        } header: {
            header("Connect")
        }
        Section {
            row("Latency", test.direct.latency, test.satmux.latency, .time)
            row("Jitter", test.direct.jitter, test.satmux.jitter, .jitter)
            row("Packet Loss", test.direct.loss, test.satmux.loss, .loss)
        } header: {
            header("Quality")
        }
        Section {
            Button("Test Again") { controller.startSpeedTest() }
                .frame(maxWidth: .infinity)
                .disabled(!controller.isConnected)
        }
    }

    /// "Just now", "2 hours ago", "Yesterday".
    static func when(_ test: SpeedTestResult) -> String {
        let date = Date(timeIntervalSince1970: test.time)
        if Date().timeIntervalSince(date) < 60 { return "Just now" }
        return date.formatted(.relative(presentation: .named)).capitalizedFirst
    }

    private func header(_ title: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text("Direct").frame(width: 72, alignment: .trailing)
            Text("Satmux").frame(width: 72, alignment: .trailing)
        }
    }

    private func row(_ name: String, _ direct: Double?, _ satmux: Double?, _ metric: SpeedTestResult.Metric) -> some View {
        let format: (Double?) -> String = metric == .loss ? SpeedTestFormat.percent : SpeedTestFormat.time
        let better = SpeedTestResult.better(metric, direct: direct, satmux: satmux)
        return HStack {
            Text(name)
            Spacer()
            Text(format(direct)).foregroundStyle(.secondary).frame(width: 72, alignment: .trailing)
            Text(format(satmux))
                .fontWeight(better ? .semibold : .regular)
                .foregroundStyle(better ? Color.green : Color.primary)
                .frame(width: 72, alignment: .trailing)
        }
        .monospacedDigit()
        .accessibilityElement(children: .combine)
    }
}

private extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}
