import AppIntents
import Foundation
import SatmuxProtocol

/// Shortcuts, Siri and (on iPhone) the Action button: connect, disconnect, set the exit.

struct ConnectSatmux: AppIntent {
    static var title: LocalizedStringResource = "Connect Satmux"
    static var description = IntentDescription("Connects to your Satmux server.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let controller = TunnelController.shared
        await controller.load()
        guard controller.profile != nil else { return .result(dialog: "Add a Satmux link first.") }
        controller.connect()
        return .result(dialog: "Connecting.")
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

enum SatmuxLocation: String, AppEnum {
    case automatic, home

    static var typeDisplayRepresentation: TypeDisplayRepresentation = "Exit"
    static var caseDisplayRepresentations: [SatmuxLocation: DisplayRepresentation] = [
        .automatic: "Automatic", .home: "Home"
    ]
}

struct SetSatmuxLocation: AppIntent {
    static var title: LocalizedStringResource = "Set Satmux Exit"
    static var description = IntentDescription("Sets Exit to Automatic or Home.")

    @Parameter(title: "Exit")
    var location: SatmuxLocation

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let controller = TunnelController.shared
        await controller.load()
        if location == .home, let home = controller.profile?.host {
            controller.choose(exit: .relay(home))
        } else {
            controller.choose(exit: .automatic)
        }
        return .result(dialog: "Exit set to \(controller.exitName).")
    }
}

struct SatmuxShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ConnectSatmux(), phrases: ["Connect \(.applicationName)", "Turn on \(.applicationName)"])
        AppShortcut(intent: DisconnectSatmux(), phrases: ["Disconnect \(.applicationName)", "Turn off \(.applicationName)"])
        AppShortcut(intent: SetSatmuxLocation(), phrases: ["Set \(.applicationName) exit"])
    }
}
