import SatmuxProtocol
import SwiftUI

/// The internet works here but no relay answers: nothing is sent until the user picks one of these.
struct CantConnectView: View {
    @EnvironmentObject var controller: TunnelController

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                Image(systemName: "exclamationmark.shield")
                    .font(.system(size: 52))
                    .foregroundStyle(.orange)
                    .padding(.top, 40)
                Text("Satmux Can’t Connect")
                    .font(.title2.weight(.bold))
                    .multilineTextAlignment(.center)
                    .padding(.top, 16)
                Text("This network blocks Satmux.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.top, 4)
                VStack(spacing: 10) {
                    ForEach(controller.vpns.filter(\.fullTunnel)) { vpn in
                        Button {
                            controller.useVPNAlone(vpn.id)
                        } label: {
                            Text("Use \(vpn.name)").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    Button {
                        controller.tryAgain()
                    } label: {
                        Text("Try Again").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.bordered)
                    Button(role: .destructive) {
                        controller.useWithoutSatmux()
                    } label: {
                        Text("Use Without Satmux").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    Text("Traffic won’t be protected.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 32)
            }
            .padding(.horizontal, 28)
            .padding(.bottom, 24)
            .frame(maxWidth: 480)
            .frame(maxWidth: .infinity)
        }
        .interactiveDismissDisabled()
        #if os(macOS)
        .frame(minWidth: 380, minHeight: 380)
        #endif
    }
}

extension View {
    /// Shows Can't Connect while the tunnel holds traffic.
    func cantConnectSheet() -> some View { modifier(CantConnectSheet()) }
}

private struct CantConnectSheet: ViewModifier {
    @EnvironmentObject var controller: TunnelController

    func body(content: Content) -> some View {
        content.sheet(isPresented: Binding(get: { controller.cantConnect }, set: { shown in
            if !shown { controller.cantConnect = false }
        })) {
            CantConnectView().environmentObject(controller)
        }
    }
}
