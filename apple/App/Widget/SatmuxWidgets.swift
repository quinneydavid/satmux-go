import AppIntents
import SwiftUI
import WidgetKit

/// Home Screen and Lock Screen widgets, and (iOS 18) the Control Center control.
@main
struct SatmuxWidgets: WidgetBundle {
    var body: some Widget {
        StatusWidget()
        if #available(iOS 18.0, *) {
            SatmuxControl()
        }
    }
}

struct StatusEntry: TimelineEntry {
    let date: Date
    let state: WidgetState
}

struct StatusProvider: TimelineProvider {
    private static let sample = WidgetState(connected: true, place: "Tokyo", ms: 48)

    func placeholder(in context: Context) -> StatusEntry {
        StatusEntry(date: Date(), state: Self.sample)
    }

    func getSnapshot(in context: Context, completion: @escaping (StatusEntry) -> Void) {
        completion(StatusEntry(date: Date(), state: context.isPreview ? Self.sample : WidgetState.load() ?? .off))
    }

    /// The app and the tunnel ask for a redraw when something changes; the refresh after 15 minutes
    /// only catches anything missed.
    func getTimeline(in context: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        let entry = StatusEntry(date: Date(), state: WidgetState.load() ?? .off)
        completion(Timeline(entries: [entry], policy: .after(Date().addingTimeInterval(15 * 60))))
    }
}

struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "SatmuxStatus", provider: StatusProvider()) { entry in
            StatusWidgetView(state: entry.state)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Satmux")
        .description("Where you’re connected, with Connect and Disconnect.")
        .supportedFamilies([.systemSmall, .accessoryRectangular, .accessoryCircular])
    }
}

struct StatusWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let state: WidgetState

    private var symbol: String { state.connected ? "checkmark.shield.fill" : "shield" }

    private var detail: String {
        guard state.connected else { return "Not Connected" }
        return state.ms.map { "\(state.place) · \($0) ms" } ?? state.place
    }

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                Image(systemName: symbol).font(.title2)
            }
            .accessibilityLabel(state.connected ? "Satmux connected" : "Satmux not connected")
        case .accessoryRectangular:
            HStack(spacing: 8) {
                Image(systemName: symbol).font(.title3)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Satmux").font(.headline)
                    Text(detail).font(.subheadline)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        default:
            small
        }
    }

    private var small: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Image(systemName: "shield.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 30, height: 30)
                    .background(Circle().fill(state.connected ? Color.green : Color.gray))
                Spacer()
                if state.connected, let ms = state.ms {
                    Text("\(ms) ms").font(.footnote).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 6)
            Text(state.connected ? "Connected" : "Not Connected")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(state.connected ? Color.green : Color.secondary)
            Text(state.place)
                .font(.title3.weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Spacer(minLength: 6)
            Button(intent: ToggleSatmux(on: !state.connected)) {
                Text(state.connected ? "Disconnect" : "Connect")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(state.connected ? Color.gray.opacity(0.25) : Color.blue)
            .foregroundStyle(state.connected ? Color.primary : Color.white)
        }
    }
}

@available(iOS 18.0, *)
struct SatmuxControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "SatmuxToggle", provider: ControlProvider()) { state in
            ControlWidgetToggle("Satmux", isOn: state.connected, action: ToggleSatmux()) { isOn in
                Label(isOn ? state.place : "Off", systemImage: isOn ? "checkmark.shield.fill" : "shield")
            }
        }
        .displayName("Satmux")
        .description("Connect or disconnect.")
    }
}

@available(iOS 18.0, *)
struct ControlProvider: ControlValueProvider {
    var previewValue: WidgetState { .off }

    func currentValue() async throws -> WidgetState {
        WidgetState.load() ?? .off
    }
}
