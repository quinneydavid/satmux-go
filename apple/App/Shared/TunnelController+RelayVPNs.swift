import Foundation
import NetworkExtension
import SatmuxProtocol
import SatmuxTunnelCore

/// VPNs the user's servers run (`vpn=` in the link; docs/PROTOCOL.md 3.5), through the gateway of
/// the server the tunnel runs through: `GET /vpn.json` for their state, `POST /vpn/select` for this
/// device's choice. The server keeps the choice in memory, so it is sent again for every new tunnel
/// session. DNS for them is the device's job: the rules go to the tunnel extension.
extension TunnelController {
    /// On every statistics poll: a new session (another relay, a new address, a reconnect) gets the
    /// choice again; otherwise the state is read every 30 s.
    func followRelayVPNs(_ new: TunnelStats) {
        guard let relay = new.relay?.lowercased(), new.statsURL != nil,
              relayVPNs.contains(where: { $0.server.lowercased() == relay }) else { return }
        let session = "\(relay)|\(new.address ?? "")|\(new.reconnects)|\(new.connectedSince ?? 0)"
        if session != relayVPNSession {
            relayVPNSession = session
            Task { await sendRelayVPNSelection() }
        } else if Date().timeIntervalSince(relayVPNChecked ?? .distantPast) > 30 {
            Task { await refreshRelayVPNs() }
        }
    }

    /// Tells the connected server which of its VPNs this device uses. Only that server's VPNs: the
    /// others need a tunnel through their own server.
    func sendRelayVPNSelection() async {
        guard let server = stats?.relay?.lowercased(), let statsURL = stats?.statsURL,
              let url = RelayVPNSelection.endpoint(statsURL: statsURL) else { return }
        let mine = relayVPNs.filter { $0.server.lowercased() == server }
        guard !mine.isEmpty else { return }
        var exitID: String?
        if case .relayVPN(let key) = options.exit { exitID = mine.first { $0.key == key && $0.exit }?.id }
        let selection = RelayVPNSelection(exit: exitID, on: mine.filter { !$0.exit && relayVPNIsOn($0) }.map(\.id))
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = selection.body
        await load(request, server: server)
    }

    /// Reads the connected server's VPNs and their state.
    func refreshRelayVPNs() async {
        guard let server = stats?.relay?.lowercased(), let statsURL = stats?.statsURL,
              let url = RelayVPNDocument.endpoint(statsURL: statsURL) else { return }
        await load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8), server: server)
    }

    /// Both answer with the same document; 404: the server doesn't run VPNs (shown as unavailable).
    private func load(_ request: URLRequest, server: String) async {
        relayVPNChecked = Date()
        let result = try? await URLSession.shared.data(for: request)
        let code = (result?.1 as? HTTPURLResponse)?.statusCode
        if let supported = RelayVPNSelection.supported(statusCode: code) { relayVPNSupport[server] = supported }
        if code == 404 {
            sendDNSRules(DNSRules())
            return
        }
        guard code == 200, let data = result?.0, let doc = try? JSONDecoder().decode(RelayVPNDocument.self, from: data) else { return }
        for vpn in relayVPNs where vpn.server.lowercased() == server {
            relayVPNStates[vpn.key] = doc.vpns.first { $0.id == vpn.id }?.state
        }
        if let overlap = doc.overlapMessage { message = overlap }
        sendDNSRules(doc.dnsRules)
    }

    /// Names under a chosen VPN's domains go to its resolvers; an exit's resolvers answer everything.
    private func sendDNSRules(_ rules: DNSRules) {
        guard let body = try? JSONEncoder().encode(rules) else { return }
        try? connectionSession?.sendProviderMessage(Data("dnsrules ".utf8) + body) { _ in }
    }

    /// "Connected", "Connecting…", "Not Reachable" from the server; "Unavailable" when it doesn't run
    /// VPNs; otherwise "On" or "Off".
    func statusText(of vpn: RelayVPN) -> String {
        if relayVPNSupport[vpn.server.lowercased()] == false { return "Unavailable" }
        let chosen = vpn.exit ? options.exit == .relayVPN(vpn.key) : relayVPNIsOn(vpn)
        if chosen, isConnected, let state = relayVPNStates[vpn.key] {
            switch state {
            case "up": return "Connected"
            case "error": return "Not Reachable"
            default: return "Connecting…"
            }
        }
        return chosen ? "On" : "Off"
    }
}
