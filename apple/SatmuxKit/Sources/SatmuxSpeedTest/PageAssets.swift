import Foundation

/// The first scripts, stylesheets and images a page names, as absolute URLs in page order: what a
/// browser fetches right after the page itself. The same rule as the router's `page_assets`.
public enum PageAssets {
    private static let asset = try! NSRegularExpression(   // swiftlint:disable:this force_try
        pattern: #"<(?:script[^>]+src|link[^>]+href|img[^>]+src)=["']([^"'#]+)["']"#, options: [.caseInsensitive])
    private static let linkRel = try! NSRegularExpression(   // swiftlint:disable:this force_try
        pattern: #"rel=["']?(?:stylesheet|preload|icon)"#, options: [.caseInsensitive])

    /// `schemes`: which absolute URLs count (https only, as in a browser on the open internet; tests
    /// also allow http for a local server).
    public static func parse(_ html: String, base: URL, limit: Int = 12, schemes: Set<String> = ["https"]) -> [URL] {
        var out: [URL] = []
        let text = html as NSString
        for match in asset.matches(in: html, range: NSRange(location: 0, length: text.length)) {
            let tag = text.substring(with: match.range)
            if tag.prefix(5).lowercased() == "<link",
               linkRel.firstMatch(in: tag, range: NSRange(location: 0, length: (tag as NSString).length)) == nil {
                continue
            }
            let raw = text.substring(with: match.range(at: 1)).replacingOccurrences(of: "&amp;", with: "&")
            guard let url = URL(string: raw, relativeTo: base)?.absoluteURL,
                  let scheme = url.scheme?.lowercased(), schemes.contains(scheme), !out.contains(url) else { continue }
            out.append(url)
            if out.count >= limit { break }
        }
        return out
    }
}
