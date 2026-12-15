import SwiftUI

@main
struct SatmuxApp: App {
    @StateObject private var controller = TunnelController.shared

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(controller)
        }
    }
}

/// One navigation stack on iPhone and iPad: Home, Settings behind the gear.
private struct RootView: View {
    @EnvironmentObject var controller: TunnelController
    @Environment(\.scenePhase) private var scenePhase
    @State private var path: [Screen] = Self.startPath

    var body: some View {
        NavigationStack(path: $path) {
            ContentView { path.append($0) }
                .navigationDestination(for: Screen.self) { $0.destination }
        }
        .profileImporting()   // the import sheets and Can't Connect, for every screen on the stack
        .cantConnectSheet()
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                controller.appBecameActive()   // back from a Wi-Fi login page
                Task { await controller.checkNetworkChanged() }
            }
        }
    }

    /// `-satmuxDemo <screen>` in a DEBUG build opens that screen.
    private static var startPath: [Screen] {
        #if DEBUG
        switch DemoMode.screen {
        case "exit": return [.exit]
        case "regions": return [.exit, .allRegions]
        case "settings": return [.settings]
        case "vpn": return [.settings, .vpn(DemoMode.homeVPNID)]
        case "relayvpn": return [.settings, .relayVPN(DemoMode.relayVPNKey)]
        case "controlpage": return [.settings, .controlPage]
        case "diagnostics": return [.settings, .diagnostics]
        case "statistics", "details": return [.details]
        case "ondemand": return [.settings, .onDemand]
        case "speedtest": return [.settings, .diagnostics, .speedTest]
        default: return []
        }
        #else
        return []
        #endif
    }
}
