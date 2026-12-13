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

/// iPhone (and a narrow iPad window): one navigation stack. iPad: the main screen as a sidebar and
/// the chosen page beside it, Statistics first.
private struct RootView: View {
    @EnvironmentObject var controller: TunnelController
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.scenePhase) private var scenePhase
    @State private var path: [Screen] = Self.startPath
    @State private var selection: Screen? = Self.startSelection

    var body: some View {
        layout.onChange(of: scenePhase) { phase in
            if phase == .active { controller.appBecameActive() }   // back from a Wi-Fi login page
        }
    }

    @ViewBuilder private var layout: some View {
        if sizeClass == .regular, controller.profile != nil {
            NavigationSplitView {
                MainView(sidebarSelection: $selection)
            } detail: {
                NavigationStack {
                    (selection ?? .statistics).destination
                        .navigationDestination(for: Screen.self) { $0.destination }
                }
                .id(selection)
            }
            .profileImporting()
        } else {
            NavigationStack(path: $path) {
                ContentView()
            }
        }
    }

    private static var demoScreen: String? {
        #if DEBUG
        return DemoMode.screen   // `-satmuxDemo <screen>` in a DEBUG build opens that screen
        #else
        return nil
        #endif
    }

    private static var startPath: [Screen] {
        switch demoScreen {
        case "location": return [.location]
        case "profiles": return [.profiles]
        case "diagnostics": return [.diagnostics]
        case "statistics": return [.diagnostics, .statistics]
        case "autoconnect": return [.autoConnect]
        case "speedtest": return [.speedTest]
        default: return []
        }
    }

    private static var startSelection: Screen? {
        demoScreen.flatMap(Screen.init(rawValue:)) ?? .statistics
    }
}
