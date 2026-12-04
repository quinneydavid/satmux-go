import AppIntents
import Foundation

/// Shortcuts, Siri and (on iPhone) the Action button: connect, disconnect, set the location.

struct ConnectSatmux: AppIntent {
    static var title: LocalizedStringResource = "Connect Satmux"
    static var description = IntentDescription("Connects to your Satmux server.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let controller = TunnelController.shared
        await controller.load()
        guard controller.profile != nil else { return .result(dialog: "Add a profile in Satmux first.") }
        controller.connect()
        return .result(dialog: "Connecting to \(controller.locationName).")
    }
}

struct DisconnectSatmux: AppIntent {
    static var title: LocalizedStringResource = "Disconnect Satmux"
    static var description = IntentDescription("Disconnects from your Satmux server.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let controller = TunnelController.shared
        await controller.load()
        controller.disconnect()
        return .result(dialog: "Disconnected.")
    }
}

struct SetSatmuxLocation: AppIntent {
    static var title: LocalizedStringResource = "Set Satmux Location"
    static var description = IntentDescription("Sets Location to Automatic, Home or a region, by name.")

    @Parameter(title: "Location", description: "Automatic, Home, or a region such as Tokyo")
    var location: String

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let controller = TunnelController.shared
        await controller.load()
        let wanted = location.trimmingCharacters(in: .whitespaces).lowercased()
        let key: String?
        switch wanted {
        case "automatic", "auto": key = "auto"
        case "home": key = "home"
        default: key = controller.regions?.regions.first { $0.city.lowercased() == wanted || $0.key == wanted }?.key
        }
        guard let key = key else { return .result(dialog: "Satmux has no location called \(location).") }
        controller.choose(location: key)
        return .result(dialog: "Location set to \(controller.locationName).")
    }
}

struct SatmuxShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ConnectSatmux(), phrases: ["Connect \(.applicationName)", "Turn on \(.applicationName)"])
        AppShortcut(intent: DisconnectSatmux(), phrases: ["Disconnect \(.applicationName)", "Turn off \(.applicationName)"])
        AppShortcut(intent: SetSatmuxLocation(), phrases: ["Set \(.applicationName) location"])
    }
}
