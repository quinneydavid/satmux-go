import AppIntents
import Foundation
import NetworkExtension

/// The widget's Connect / Disconnect button and the Control Center control. As a LiveActivityIntent
/// it runs in the app's process (started in the background when needed), where Connect and
/// Disconnect also handle Connect Automatically. Built into the app and the widget extension.
@available(iOS 17.0, *)
struct ToggleSatmux: SetValueIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Turn Satmux On or Off"
    static var isDiscoverable = false

    @Parameter(title: "On")
    var value: Bool

    init() {}

    init(on: Bool) {
        self.value = on
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        #if SATMUX_WIDGET
        await VPNSwitch.set(value)
        #else
        let controller = TunnelController.shared
        await controller.load()
        if value { controller.connect() } else { controller.disconnect() }
        #endif
        return .result()
    }
}

/// Used when the intent runs in the widget extension instead: the VPN configuration directly.
enum VPNSwitch {
    static func set(_ on: Bool) async {
        guard let manager = try? await NETunnelProviderManager.loadAllFromPreferences().first else { return }
        if on {
            if !manager.isEnabled {
                manager.isEnabled = true
                try? await manager.saveToPreferences()
                try? await manager.loadFromPreferences()
            }
            try? manager.connection.startVPNTunnel()
        } else {
            manager.connection.stopVPNTunnel()
        }
    }
}
