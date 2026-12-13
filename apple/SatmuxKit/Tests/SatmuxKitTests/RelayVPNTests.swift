import Foundation
@testable import SatmuxProtocol
import XCTest

final class RelayVPNDocumentTests: XCTestCase {
    /// The example in docs/PROTOCOL.md 3.5.
    static let document = """
    {"vpns": [{"id": "3f9a1c2e", "label": "Office", "exit": false, "cidrs": ["198.51.100.0/24"],
               "dns": ["198.51.100.1"], "domains": ["corp.example.com"], "state": "up"},
              {"id": "77b0d4aa", "label": "Cabin Exit", "exit": true, "cidrs": ["0.0.0.0/0", "::/0"],
               "dns": ["203.0.113.1"], "domains": [], "state": "connecting"}],
     "exit": null, "on": ["3f9a1c2e"],
     "overlaps": [{"a": "3f9a1c2e", "b": "77b0d4aa", "cidr_a": "198.51.100.0/24", "cidr_b": "198.51.100.0/25"}]}
    """

    func testDecodesTheGatewayDocument() throws {
        let doc = try JSONDecoder().decode(RelayVPNDocument.self, from: Data(Self.document.utf8))
        XCTAssertEqual(doc.vpns.map(\.id), ["3f9a1c2e", "77b0d4aa"])
        XCTAssertEqual(doc.vpns[1].state, "connecting")
        XCTAssertNil(doc.exit)
        XCTAssertEqual(doc.on, ["3f9a1c2e"])
        XCTAssertEqual(doc.overlapMessage, "Office and Cabin Exit both use 198.51.100.0/25.")
        XCTAssertEqual(RelayVPNDocument.endpoint(statsURL: "http://192.0.2.1:8445/")?.absoluteString, "http://192.0.2.1:8445/vpn.json")
        let rules = doc.dnsRules
        XCTAssertEqual(rules.exitServers, [])
        XCTAssertEqual(rules.servers(for: "wiki.corp.example.com."), ["198.51.100.1"])
        XCTAssertEqual(rules.servers(for: "CORP.example.com"), ["198.51.100.1"])
        XCTAssertNil(rules.servers(for: "notcorp.example.com"))
        let minimal = try JSONDecoder().decode(RelayVPNDocument.self, from: Data(#"{"vpns": [{"id": "x"}]}"#.utf8))
        XCTAssertEqual(minimal.vpns[0].label, "x")
    }

    func testExitVPNsDNSIsForEverything() throws {
        var json = Self.document.replacingOccurrences(of: #""exit": null"#, with: #""exit": "77b0d4aa""#)
        json = json.replacingOccurrences(of: #""on": ["3f9a1c2e"]"#, with: #""on": []"#)
        let doc = try JSONDecoder().decode(RelayVPNDocument.self, from: Data(json.utf8))
        XCTAssertEqual(doc.dnsRules, DNSRules(exitServers: ["203.0.113.1"], rules: []))
    }

    func testLongestDomainWins() {
        let rules = DNSRules(rules: [.init(domains: ["example.com"], servers: ["192.0.2.1"]),
                                     .init(domains: ["eng.example.com"], servers: ["192.0.2.2"])])
        XCTAssertEqual(rules.servers(for: "a.eng.example.com"), ["192.0.2.2"])
        XCTAssertEqual(rules.servers(for: "b.example.com"), ["192.0.2.1"])
    }

    func testQueryName() throws {
        var query: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in ["wiki", "corp", "example", "com"] { query += [UInt8(label.count)] + Array(label.utf8) }
        query += [0, 0, 1, 0, 1]
        XCTAssertEqual(DNSMessage.queryName(Data(query)), "wiki.corp.example.com")
        XCTAssertEqual(DNSMessage.id(Data(query)), 0x1234)
        var answer = query
        answer[2] |= 0x80
        XCTAssertNil(DNSMessage.queryName(Data(answer)), "answers are not routed")
        XCTAssertNil(DNSMessage.queryName(Data(query.prefix(14))))
    }

    func testExitFlagFollowsTheRanges() {
        XCTAssertEqual(RelayVPN(parameter: "h.example~id~Cabin~0~0.0.0.0/0,::/0")?.exit, true)
        XCTAssertEqual(RelayVPN(parameter: "h.example~id~Office~0~198.51.100.0/24")?.exit, false)
        XCTAssertEqual(RelayVPN(parameter: "h.example~id~Cabin%20Exit~1~0.0.0.0/0")?.label, "Cabin Exit")
        XCTAssertNil(RelayVPNSelection.supported(statusCode: 400), "an unknown id: the server runs VPNs")
        XCTAssertNil(RelayVPNSelection.supported(statusCode: 403))
    }
}
