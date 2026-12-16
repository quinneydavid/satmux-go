//! Captive-portal recording reverse proxy, replay, payment refusal, redacted traces, and stable
//! Wi-Fi uplink MAC pinning — line for line with routerapi.py.

use crate::crypto;
use crate::http::unquote_plus;
use crate::json::{self, Obj, Value};
use crate::obj;
use crate::router::{
    check_ssid, err, err_at, mac_ok, Router, PLANE_DESKTOP_UA, PLANE_STATE, PORTAL_HOST,
    PORTAL_ORIGIN, PORTAL_PROXY_MAX_HOSTS, PORTAL_PROXY_PREFIX, PORTAL_PROXY_TTL, R, ROUTER_HOST,
    ROUTER_ORIGIN, SHARED_NET, SIGNIN_DIR, SIGNIN_PROBE_URL, SIGNIN_REPLAY_TRIES, SIGNIN_STATE,
    SIGNIN_TRACE, SIGNIN_TRACE_MAX, TMP, UPLINK_CACHE,
};
use crate::sys::{jload, jload_obj};
use std::net::{Ipv4Addr, Ipv6Addr};

const PAYMENT_HOSTS: &[&str] = &[
    "stripe.com",
    "paypal.com",
    "adyen.com",
    "braintreepayments.com",
    "braintreegateway.com",
    "checkout.com",
    "worldpay.com",
    "cybersource.com",
    "squareup.com",
    "authorize.net",
    "klarna.com",
    "alipay.com",
    "wechatpay.com",
    "pay.google.com",
    "pay.apple.com",
    "2checkout.com",
    "payu.com",
];
const CARD_AUTOCOMPLETE: &[&str] = &[
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-name",
    "cc-type",
];
const CARD_EXACT: &[&str] = &["exp", "cvc", "cvv", "cvv2", "csc", "pan", "card", "cc"];
const CARD_FLAT: &[&str] = &[
    "ccnumber",
    "cardnumber",
    "cardno",
    "cardnum",
    "creditcard",
    "debitcard",
    "cardholder",
    "cardcode",
    "securitycode",
    "cvc",
    "cvv",
    "ccexp",
    "cardexp",
    "expmonth",
    "expyear",
    "expdate",
    "expiry",
    "expiration",
    "billingzip",
];
const CARD_LABELS: &[&str] = &[
    "card number",
    "credit card",
    "debit card",
    "cvv",
    "cvc",
    "security code",
    "expiration date",
    "expiry date",
];
const SECRET_PARTS: &[&str] = &[
    "pass", "pwd", "secret", "pin", "otp", "token", "auth", "key", "csrf",
];
const TOKEN_PARTS: &[&str] = &[
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "nonce",
    "switch_token",
];
const CAPTIVE_CHECK_HOSTS: &[&str] = &[
    "captive.apple.com",
    "www.apple.com",
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
];
const CAPTIVE_CHECK_DOMAINS: &[&str] = &[
    "apple.com",
    "google.com",
    "gstatic.com",
    "microsoft.com",
    "msftconnecttest.com",
    "firefox.com",
    "mozilla.org",
];
const MULTI_TLDS: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "com.sg", "com.au", "net.au", "co.jp", "co.nz", "com.hk", "com.cn",
    "com.tw", "com.br", "co.kr", "com.my", "co.in",
];
const STRIP_RESP_HEADERS: &[&str] = &[
    "set-cookie",
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
    "transfer-encoding",
    "content-length",
    "content-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "alt-svc",
    "public-key-pins",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
];

fn sta_pair(uplink: &str) -> Option<(&'static str, &'static str)> {
    match uplink {
        "wifi" => Some(("satmux_sta", "wwan")),
        "wifi2" => Some(("satmux_sta2", "wwan2")),
        _ => None,
    }
}

pub fn signin_hash(ssid: &str) -> String {
    crypto::hex(&crypto::sha256(ssid.as_bytes()))[..16].to_string()
}

pub fn signin_path(ssid: &str) -> String {
    format!("{SIGNIN_DIR}/{}.json", signin_hash(ssid))
}

fn proxy_session_path(uplink: &str) -> String {
    format!("{TMP}/satmux-portal-proxy-{uplink}.json")
}

pub fn url_host(url: &str) -> String {
    let mut u = url.trim();
    if let Some((_, rest)) = u.split_once("://") {
        u = rest;
    }
    let auth = u
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, a)| a);
    if auth.starts_with('[') {
        auth.split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
            .to_ascii_lowercase()
    } else {
        auth.split(':').next().unwrap_or("").to_ascii_lowercase()
    }
}

/// Parse an http(s) URL into (scheme, host, port_str, path_and_query, fragment).
pub fn parse_url_parts(url: &str) -> Option<(String, String, String, String, String)> {
    let u = url.trim();
    if u.bytes().any(|b| b <= 32 || b == 127) {
        return None;
    }
    let (scheme_raw, rest) = u.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (base, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, format!("#{f}")),
        None => (rest, String::new()),
    };
    let mut cut = base.len();
    if let Some(i) = base.find('/') {
        cut = cut.min(i);
    }
    if let Some(i) = base.find('?') {
        cut = cut.min(i);
    }
    let auth = &base[..cut];
    let tail = &base[cut..];
    if auth.is_empty() || auth.contains('@') || auth.contains('\\') {
        return None;
    }
    let (host, port_str) = if auth.starts_with('[') {
        let end = auth.find(']')?;
        let h = auth[1..end].to_ascii_lowercase();
        let after = &auth[end + 1..];
        let p = if after.is_empty() {
            String::new()
        } else {
            let ps = after.strip_prefix(':')?;
            if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            ps.to_string()
        };
        (h, p)
    } else if let Some((h, ps)) = auth.rsplit_once(':') {
        if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        (h.to_ascii_lowercase(), ps.to_string())
    } else {
        (auth.to_ascii_lowercase(), String::new())
    };
    if host.is_empty() {
        return None;
    }
    if !port_str.is_empty() {
        let p: u32 = port_str.parse().ok()?;
        if p == 0 || p > 65535 {
            return None;
        }
    }
    let path_q = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Some((scheme, host, port_str, path_q, frag))
}

fn in_net24(ip: Ipv4Addr, net_ip: &str) -> bool {
    let Ok(n) = net_ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let a = ip.octets();
    let b = n.octets();
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
}

/// Private and non-global IPv4 ranges kept off the proxy (mirrors guard.sh's PRIVATE4 list).
const PRIVATE4: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8, 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4";

fn in_cidr4(ip: Ipv4Addr, cidr: &str) -> bool {
    let Some((addr_s, bits_s)) = cidr.trim().split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(bits)) = (addr_s.parse::<Ipv4Addr>(), bits_s.parse::<u32>()) else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn is_private_ipv4(ip: Ipv4Addr, lan_ip: &str) -> bool {
    if PRIVATE4.split(',').any(|c| in_cidr4(ip, c)) {
        return true;
    }
    if !lan_ip.is_empty() && in_net24(ip, lan_ip) {
        return true;
    }
    in_net24(ip, SHARED_NET)
}

pub fn is_private_host(host: &str, lan_ip: &str) -> bool {
    let h = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_string();
    if h.is_empty()
        || h.bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'@' | b'/' | b'\\'))
    {
        return true;
    }
    if h == "localhost"
        || h == ROUTER_HOST
        || h == PORTAL_HOST
        || h.ends_with(&format!(".{ROUTER_HOST}"))
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
    {
        return true;
    }
    if h.contains(':') {
        let Ok(v6) = h.parse::<Ipv6Addr>() else {
            return true;
        };
        if let Some(v4) = v6.to_ipv4_mapped() {
            return is_private_ipv4(v4, lan_ip);
        }
        let b = v6.octets();
        return v6.is_unspecified()
            || v6.is_loopback()
            || (b[0] & 0xfe) == 0xfc
            || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
            || b[0] == 0xff;
    }
    if let Ok(v4) = h.parse::<Ipv4Addr>() {
        return is_private_ipv4(v4, lan_ip);
    }
    let labels: Vec<&str> = h.split('.').collect();
    !labels.is_empty()
        && labels.iter().all(|l| {
            !l.is_empty() && (l.bytes().all(|b| b.is_ascii_digit()) || l.starts_with("0x"))
        })
}

pub fn registrable_domain(host: &str) -> String {
    let h = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_string();
    if h.is_empty() || h.contains(':') || h.parse::<Ipv4Addr>().is_ok() {
        return h;
    }
    let labels: Vec<&str> = h.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return h;
    }
    let tail2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_TLDS.contains(&tail2.as_str()) && labels.len() >= 3 {
        return format!("{}.{tail2}", labels[labels.len() - 3]);
    }
    tail2
}

fn str_list(obj: &Obj, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_list)
        .map(|l| {
            l.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn host_allowed(
    host: &str,
    allowed_hosts: &[String],
    allowed_domains: &[String],
    lan_ip: &str,
) -> bool {
    let low = host.trim().to_ascii_lowercase();
    let h = low
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if h.is_empty() || is_private_host(h, lan_ip) {
        return false;
    }
    if allowed_hosts.iter().any(|x| x == h) {
        return true;
    }
    let dom = registrable_domain(h);
    !dom.is_empty() && allowed_domains.iter().any(|x| x == &dom)
}

fn add_allowed_host(sess: &mut Obj, host: &str, lan_ip: &str) {
    let h = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_string();
    if h.is_empty() || is_private_host(&h, lan_ip) {
        return;
    }
    let mut hosts = str_list(sess, "allowed_hosts");
    if !hosts.contains(&h) && hosts.len() < PORTAL_PROXY_MAX_HOSTS {
        hosts.push(h.clone());
        sess.set(
            "allowed_hosts",
            Value::List(hosts.into_iter().map(Value::Str).collect()),
        );
    }
    if CAPTIVE_CHECK_HOSTS.contains(&h.as_str()) {
        return;
    }
    let dom = registrable_domain(&h);
    let mut doms = str_list(sess, "allowed_domains");
    if !dom.is_empty()
        && !CAPTIVE_CHECK_DOMAINS.contains(&dom.as_str())
        && !doms.contains(&dom)
        && doms.len() < PORTAL_PROXY_MAX_HOSTS
    {
        doms.push(dom);
        sess.set(
            "allowed_domains",
            Value::List(doms.into_iter().map(Value::Str).collect()),
        );
    }
}

pub fn is_payment_host(url: &str) -> bool {
    let h = url_host(url);
    if h.is_empty() {
        return false;
    }
    if PAYMENT_HOSTS
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
    {
        return true;
    }
    h.starts_with("pay.")
        || h.starts_with("payments.")
        || h.starts_with("checkout.")
        || h.starts_with("billing.")
}

pub fn is_card_field(name: &str, autocomplete: &str, label: &str) -> bool {
    let ac = autocomplete.to_ascii_lowercase();
    if ac
        .split_whitespace()
        .any(|t| CARD_AUTOCOMPLETE.contains(&t))
    {
        return true;
    }
    let n = name.to_ascii_lowercase();
    let n = n.trim();
    if CARD_EXACT.contains(&n) {
        return true;
    }
    let flat: String = n.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if CARD_FLAT.iter().any(|w| flat.contains(w)) {
        return true;
    }
    if n.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| matches!(t, "exp" | "cc" | "cvc" | "cvv" | "csc"))
    {
        return true;
    }
    let lbl = label.to_ascii_lowercase();
    CARD_LABELS.iter().any(|w| lbl.contains(w))
}

pub fn is_secret_field(name: &str, input_type: &str, autocomplete: &str) -> bool {
    if input_type.eq_ignore_ascii_case("password") {
        return true;
    }
    let ac = autocomplete.to_ascii_lowercase();
    if ac
        .split_whitespace()
        .any(|t| matches!(t, "current-password" | "new-password" | "one-time-code"))
    {
        return true;
    }
    if is_card_field(name, autocomplete, "") {
        return true;
    }
    let n = name.to_ascii_lowercase();
    SECRET_PARTS.iter().any(|w| n.contains(w))
}

fn is_token_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    TOKEN_PARTS.iter().any(|w| n.contains(w))
}

pub fn redact_url(url: &str) -> String {
    let Some((base, q)) = url.split_once('?') else {
        return url.to_string();
    };
    let out: Vec<String> = q
        .split('&')
        .map(|nv| match nv.split_once('=') {
            Some((k, _)) => {
                let kl = k.to_ascii_lowercase();
                if is_secret_field(k, "", "")
                    || ["session", "sid", "sig", "voucher", "code"]
                        .iter()
                        .any(|w| kl.contains(w))
                {
                    format!("{k}=REDACTED")
                } else {
                    nv.to_string()
                }
            }
            None => nv.to_string(),
        })
        .collect();
    format!("{base}?{}", out.join("&"))
}

pub fn resolve_url(base: &str, href: &str) -> String {
    let h = href.trim();
    if h.is_empty() {
        return base.to_string();
    }
    if h.starts_with("http://") || h.starts_with("https://") {
        return h.to_string();
    }
    let b = base.trim();
    let Some((scheme, rest)) = b.split_once("://") else {
        return h.to_string();
    };
    if h.starts_with("//") {
        return format!("{scheme}:{h}");
    }
    let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
    let origin = format!("{scheme}://{auth}");
    if h.starts_with('/') {
        return format!("{origin}{h}");
    }
    if h.starts_with('?') {
        let before_q = b.split('?').next().unwrap_or(b);
        return format!("{before_q}{h}");
    }
    let p = format!("/{path}");
    let p = p.split('?').next().unwrap_or(&p);
    let dir = p.rsplit_once('/').map_or("", |(d, _)| d);
    format!("{origin}{dir}/{h}")
}

fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&nbsp;", " ")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn strip_tags(s: &str) -> String {
    let mut plain = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => {
                in_tag = true;
                plain.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => plain.push(ch),
            _ => {}
        }
    }
    html_unescape(&plain)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_tag_attrs(s: &str) -> Vec<(String, String)> {
    let b = s.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut out = Vec::new();
    while i < n {
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let start = i;
        while i < n && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'/' | b'>') {
            i += 1;
        }
        let key = s[start..i].to_ascii_lowercase();
        if key.is_empty() {
            i += 1;
            continue;
        }
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let val = if i < n && b[i] == b'=' {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < n && b[i] != q {
                    i += 1;
                }
                let v = &s[vs..i];
                if i < n {
                    i += 1;
                }
                html_unescape(v)
            } else {
                let vs = i;
                while i < n && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'>') {
                    i += 1;
                }
                html_unescape(&s[vs..i])
            }
        } else {
            String::new()
        };
        if let Some(p) = out.iter_mut().find(|(k, _)| *k == key) {
            p.1 = val;
        } else {
            out.push((key, val));
        }
    }
    out
}

fn attr<'a>(attrs: &'a [(String, String)], key: &str) -> &'a str {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map_or("", |(_, v)| v.as_str())
}

fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn urlencode_pairs(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_qsl(s: &str) -> Vec<(String, String)> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in s.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        out.push((unquote_plus(k), unquote_plus(v)));
    }
    out
}

fn split_curl_reply(out: &str) -> (String, String, String) {
    let (rest, eff) = out.rsplit_once('\n').unwrap_or((out, ""));
    let (body, code) = rest.rsplit_once('\n').unwrap_or((rest, ""));
    (
        body.to_string(),
        code.trim().to_string(),
        eff.trim().to_string(),
    )
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_curl_http_response(raw: &[u8]) -> (u16, Vec<(String, String, String)>, Vec<u8>) {
    let mut data = raw;
    while data.starts_with(b"HTTP/") {
        let crlf = find_bytes(data, b"\r\n\r\n").map(|i| (i, 4));
        let lf = find_bytes(data, b"\n\n").map(|i| (i, 2));
        let sep = match (crlf, lf) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some((sep_idx, sep_len)) = sep else {
            return (0, Vec::new(), Vec::new());
        };
        let head = String::from_utf8_lossy(&data[..sep_idx]);
        data = &data[sep_idx + sep_len..];
        let mut lines = head.lines();
        let Some(status_line) = lines.next() else {
            return (0, Vec::new(), data.to_vec());
        };
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (100..200).contains(&code) {
            continue;
        }
        let mut hdrs = Vec::new();
        for ln in lines {
            if let Some((k, v)) = ln.split_once(':') {
                let kt = k.trim();
                hdrs.push((
                    kt.to_ascii_lowercase(),
                    kt.to_string(),
                    v.trim().to_string(),
                ));
            }
        }
        return (code, hdrs, data.to_vec());
    }
    (0, Vec::new(), data.to_vec())
}

pub fn proxy_url_for(
    raw_url: &str,
    base_url: &str,
    uplink: &str,
    cap: &str,
    allowed_hosts: &[String],
    allowed_domains: &[String],
    lan_ip: &str,
) -> String {
    let s = raw_url.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with(&format!("{PORTAL_PROXY_PREFIX}/")) {
        return raw_url.to_string();
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("javascript:")
        || low.starts_with("data:")
        || low.starts_with("mailto:")
        || low.starts_with("tel:")
        || low.starts_with("blob:")
        || low.starts_with("about:")
    {
        return raw_url.to_string();
    }
    let resolved = resolve_url(base_url, s);
    let Some((scheme, host, port_str, path_q, frag)) = parse_url_parts(&resolved) else {
        return raw_url.to_string();
    };
    if !host_allowed(&host, allowed_hosts, allowed_domains, lan_ip) {
        return raw_url.to_string();
    }
    let mut hostport = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    if !port_str.is_empty() {
        hostport.push(':');
        hostport.push_str(&port_str);
    }
    format!("{PORTAL_PROXY_PREFIX}/{uplink}/{cap}/{scheme}/{hostport}{path_q}{frag}")
}

fn decode_proxy_target(rest: &str, query: &str) -> Option<(String, String, String, String)> {
    let (scheme_raw, after) = rest.split_once('/')?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (hostport, has_slash, path_tail) = match after.split_once('/') {
        Some((hp, pt)) => (hp, true, pt),
        None => (after, false, ""),
    };
    if hostport.is_empty() {
        return None;
    }
    let (_, host, port_str, _, _) = parse_url_parts(&format!("{scheme}://{hostport}/"))?;
    let mut canon_hp = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    if !port_str.is_empty() {
        canon_hp.push(':');
        canon_hp.push_str(&port_str);
    }
    let path = if has_slash {
        format!("/{path_tail}")
    } else {
        "/".to_string()
    };
    let url = if query.is_empty() {
        format!("{scheme}://{canon_hp}{path}")
    } else {
        format!("{scheme}://{canon_hp}{path}?{query}")
    };
    Some((scheme, host, canon_hp, url))
}

fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || from + nb.len() > hb.len() {
        return None;
    }
    for i in from..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()]
            .iter()
            .zip(nb)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
    }
    None
}

fn find_tag_start(s: &str, tag: &str, mut from: usize) -> Option<usize> {
    let pat = format!("<{tag}");
    while let Some(i) = find_ci(s, &pat, from) {
        let after = i + pat.len();
        if after < s.len() {
            let b = s.as_bytes()[after];
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') {
                return Some(i);
            }
        }
        from = i + 1;
    }
    None
}

struct PageMeta {
    payment: bool,
    hidden: Vec<(String, String)>,
    meta_csrf: String,
    meta_csrf_name: String,
    form_actions: Vec<String>,
}

fn map_set(v: &mut Vec<(String, String)>, k: String, val: String) {
    if let Some(p) = v.iter_mut().find(|(ek, _)| *ek == k) {
        p.1 = val;
    } else {
        v.push((k, val));
    }
}

fn scan_page_meta(body: &str, base_url: &str) -> PageMeta {
    let mut payment = is_payment_host(base_url);
    let mut hidden: Vec<(String, String)> = Vec::new();
    let mut meta_csrf = String::new();
    let mut meta_csrf_name = String::new();
    let mut form_actions = Vec::new();

    let stripped = body.trim_start();
    if stripped.starts_with('{') {
        if let Ok(Value::Obj(doc)) = json::loads(stripped) {
            for (k, v) in doc.iter() {
                if is_card_field(k, "", "") {
                    payment = true;
                }
                if is_token_name(k) {
                    if let Some(s) = v.as_str() {
                        map_set(&mut hidden, k.clone(), s.to_string());
                    } else if let Some(n) = v.num() {
                        map_set(&mut hidden, k.clone(), format!("{}", n as i64));
                    }
                }
            }
            if let Some(hobj) = doc.get("hidden").and_then(Value::as_obj) {
                for (hk, hv) in hobj.iter() {
                    map_set(&mut hidden, hk.clone(), hv.py_str());
                }
            }
        }
        return PageMeta {
            payment,
            hidden,
            meta_csrf,
            meta_csrf_name,
            form_actions,
        };
    }

    // <meta> CSRF tokens
    let mut pos = 0;
    while let Some(ms) = find_tag_start(body, "meta", pos) {
        let Some(gt) = body[ms..].find('>') else {
            break;
        };
        let attrs = parse_tag_attrs(&body[ms + 5..ms + gt]);
        let mn = attr(&attrs, "name").to_ascii_lowercase();
        if matches!(
            mn.as_str(),
            "csrf-token" | "_csrf" | "x-csrf-token" | "csrf"
        ) {
            let content = attr(&attrs, "content");
            if !content.is_empty() && meta_csrf.is_empty() {
                meta_csrf = content.to_string();
                let orig = attr(&attrs, "name");
                meta_csrf_name = if orig.is_empty() {
                    "csrf_token".to_string()
                } else {
                    orig.to_string()
                };
            }
        }
        pos = ms + gt + 1;
    }

    // <form> actions
    pos = 0;
    while let Some(fs) = find_tag_start(body, "form", pos) {
        let Some(gt) = body[fs..].find('>') else {
            break;
        };
        let attrs = parse_tag_attrs(&body[fs + 5..fs + gt]);
        let act = resolve_url(base_url, attr(&attrs, "action"));
        if !act.is_empty() {
            if is_payment_host(&act) {
                payment = true;
            }
            form_actions.push(act);
        }
        pos = fs + gt + 1;
    }

    // <input> and <select>
    for tag in ["input", "select"] {
        pos = 0;
        let tlen = tag.len() + 1;
        while let Some(is) = find_tag_start(body, tag, pos) {
            let Some(gt) = body[is..].find('>') else {
                break;
            };
            let attrs = parse_tag_attrs(&body[is + tlen..is + gt]);
            let nm = attr(&attrs, "name");
            let ty = attr(&attrs, "type").to_ascii_lowercase();
            if is_card_field(
                nm,
                attr(&attrs, "autocomplete"),
                attr(&attrs, "placeholder"),
            ) {
                payment = true;
            }
            if tag == "input" && ty == "hidden" && !nm.is_empty() {
                map_set(
                    &mut hidden,
                    nm.to_string(),
                    attr(&attrs, "value").to_string(),
                );
            }
            pos = is + gt + 1;
        }
    }

    // <label>...</label>
    pos = 0;
    while let Some(ls) = find_tag_start(body, "label", pos) {
        let Some(gt) = body[ls..].find('>') else {
            break;
        };
        let inner_start = ls + gt + 1;
        let Some(le) = find_ci(body, "</label>", inner_start) else {
            break;
        };
        if is_card_field("", "", &strip_tags(&body[inner_start..le])) {
            payment = true;
        }
        pos = le + 8;
    }

    PageMeta {
        payment,
        hidden,
        meta_csrf,
        meta_csrf_name,
        form_actions,
    }
}

#[allow(clippy::type_complexity)]
fn extract_live_tokens(
    body: &str,
    base_url: &str,
    step: &Obj,
) -> Option<(Vec<(String, String)>, String, String)> {
    let meta = scan_page_meta(body, base_url);
    if meta.payment {
        return None;
    }
    let mut fresh: Vec<(String, String)> = Vec::new();
    let mut live_action = step.str("url").to_string();
    let hidden_names = str_list(step, "hidden_names");

    let stripped = body.trim_start();
    if stripped.starts_with('{') {
        if let Ok(Value::Obj(doc)) = json::loads(stripped) {
            for k in &hidden_names {
                if let Some(v) = doc.get(k) {
                    if let Some(s) = v.as_str() {
                        map_set(&mut fresh, k.clone(), s.to_string());
                    } else if let Some(n) = v.num() {
                        map_set(&mut fresh, k.clone(), format!("{}", n as i64));
                    }
                }
            }
            if let Some(hobj) = doc.get("hidden").and_then(Value::as_obj) {
                for (k, v) in hobj.iter() {
                    map_set(&mut fresh, k.clone(), v.py_str());
                }
            }
            if let Some(s) = doc.get("csrf_token").and_then(Value::as_str) {
                if !fresh.iter().any(|(k, _)| k == "csrf_token") {
                    fresh.push(("csrf_token".into(), s.to_string()));
                }
            }
        }
    }
    for (k, v) in meta.hidden {
        map_set(&mut fresh, k, v);
    }
    let live_base = live_action.split('?').next().unwrap_or("").to_string();
    let live_host = url_host(&live_action);
    for act in &meta.form_actions {
        if *act == live_action {
            break;
        }
        if url_host(act) == live_host && act.split('?').next().unwrap_or("") == live_base {
            live_action = act.clone();
            break;
        }
    }
    if !meta.meta_csrf.is_empty() {
        let mut matched = false;
        for k in &hidden_names {
            let kl = k.to_ascii_lowercase();
            if !fresh.iter().any(|(ek, _)| ek == k)
                && (kl.contains("csrf") || kl.contains("xsrf") || kl.contains("token"))
            {
                fresh.push((k.clone(), meta.meta_csrf.clone()));
                matched = true;
            }
        }
        if !matched
            && !fresh
                .iter()
                .any(|(k, _)| k.to_ascii_lowercase().contains("csrf"))
        {
            let mn = if meta.meta_csrf_name.is_empty() {
                "csrf_token".to_string()
            } else {
                meta.meta_csrf_name.clone()
            };
            fresh.push((mn, meta.meta_csrf.clone()));
        }
    }
    Some((fresh, live_action, meta.meta_csrf))
}

fn js_str(val: &Value) -> String {
    json::dumps(val)
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

const PROXY_BAR_CSS: &str = concat!(
    "<style id=\"_smx_css\">",
    "#_smx_bar{position:sticky;top:0;z-index:2147483647;height:44px;padding:0 14px;",
    "display:flex;align-items:center;justify-content:space-between;box-sizing:border-box;",
    "background:#f2f2f7;color:#000;border-bottom:.5px solid #d1d1d6;",
    "font:15px/1 -apple-system,BlinkMacSystemFont,\"SF Pro Text\",system-ui,sans-serif;}",
    "#_smx_l{display:flex;align-items:center;gap:10px;font-weight:500;}",
    "#_smx_sw{width:44px;height:26px;border-radius:13px;border:0;background:#d1d1d6;",
    "position:relative;padding:0;cursor:pointer;flex:none;transition:background .2s;}",
    "#_smx_sw::after{content:\"\";position:absolute;top:2px;left:2px;width:22px;height:22px;",
    "border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.22);transition:left .2s;}",
    "#_smx_sw[aria-pressed=true]{background:#2fb34d;}",
    "#_smx_sw[aria-pressed=true]::after{left:20px;}",
    "#_smx_done{border:0;background:none;color:#0a66d6;font:600 16px/1 inherit;padding:8px 0 8px 12px;cursor:pointer;}",
    "@media(prefers-color-scheme:dark){#_smx_bar{background:#1c1c1e;color:#fff;border-bottom-color:#38383a;}",
    "#_smx_sw{background:#39393d;}#_smx_sw[aria-pressed=true]{background:#30d158;}#_smx_done{color:#3d8bfd;}}",
    "</style>"
);

fn proxy_inject_script(
    base_url: &str,
    uplink: &str,
    cap: &str,
    allowed_hosts: &[String],
    allowed_domains: &[String],
) -> String {
    let prefix = format!("{PORTAL_PROXY_PREFIX}/{uplink}/{cap}");
    let hval = Value::List(allowed_hosts.iter().cloned().map(Value::Str).collect());
    let dval = Value::List(allowed_domains.iter().cloned().map(Value::Str).collect());
    let back_url = format!("{ROUTER_ORIGIN}/satmux/");
    format!(
        "<script data-satmux=\"1\">(function(){{\
var P={},B={},H={},D={};\
var rf=window.fetch?window.fetch.bind(window):null;\
function reg(h){{var p=h.split('.');if(p.length<=2)return h;var t=p.slice(-2).join('.');\
return /^(co\\.uk|org\\.uk|ac\\.uk|com\\.sg|com\\.au|net\\.au|co\\.jp|co\\.nz|\
com\\.hk|com\\.cn|com\\.tw|com\\.br|co\\.kr|com\\.my|co\\.in)$/.test(t)&&p.length>=3?p.slice(-3).join('.'):t;}}\
function ok(h){{h=(h||'').toLowerCase().replace(/\\.$/,'');return H.indexOf(h)>=0||D.indexOf(reg(h))>=0;}}\
function W(u){{if(u==null)return u;var s=String(u).trim();\
if(!s||s[0]=='#'||s.indexOf(P+'/')===0||\
/^(javascript|data|mailto|tel|blob|about):/i.test(s))return u;\
var o=location.origin;if(s.indexOf(o+P+'/')===0)return u;\
if(s.indexOf(o+'/')===0&&s.indexOf(o+'/satmux/')!==0)s=s.slice(o.length);\
try{{var x=new URL(s,B);if((x.protocol==='http:'||x.protocol==='https:')&&ok(x.hostname))\
return P+'/'+x.protocol.slice(0,-1)+'/'+x.host+x.pathname+x.search+x.hash;}}catch(e){{}}return u;}}\
window.__smxW=W;\
if(rf){{window.fetch=function(i,o){{if(typeof Request!=='undefined'&&i instanceof Request){{\
var nu=W(i.url);if(nu!==i.url)i=new Request(nu,i);}}else{{i=W(i);}}return rf(i,o);}};}}\
var xo=XMLHttpRequest.prototype.open;\
XMLHttpRequest.prototype.open=function(m,u){{var a=[].slice.call(arguments);a[1]=W(u);return xo.apply(this,a);}};\
var fd=Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,'action');\
if(fd&&fd.set){{Object.defineProperty(HTMLFormElement.prototype,'action',{{configurable:true,\
get:function(){{return fd.get.call(this);}},set:function(v){{fd.set.call(this,W(v));}}}});}}\
var fs=HTMLFormElement.prototype.submit;\
HTMLFormElement.prototype.submit=function(){{var a=this.getAttribute('action');\
this.setAttribute('action',W(a||B));return fs.call(this);}};\
document.addEventListener('submit',function(e){{var f=e.target;\
if(f&&f.tagName==='FORM'){{var a=f.getAttribute('action');f.setAttribute('action',W(a||B));}}}},true);\
document.addEventListener('click',function(e){{var a=e.target&&e.target.closest?\
e.target.closest('a[href]'):null;if(!a||a.closest('#_smx_bar'))return;\
var h=a.getAttribute('href'),n=W(h);if(n!==h)a.setAttribute('href',n);if(a.target==='_blank')a.target='_self';}},true);\
window.open=function(u){{if(u)location.assign(W(u));return window;}};\
try{{var la=Location.prototype.assign;if(la)Location.prototype.assign=function(u){{return la.call(this,W(u));}};\
var lr=Location.prototype.replace;if(lr)Location.prototype.replace=function(u){{return lr.call(this,W(u));}};}}catch(e){{}}\
document.addEventListener('DOMContentLoaded',function(){{var b=document.getElementById('_smx_bar');if(!b)return;\
if(window.self!==window.top){{b.remove();return;}}\
var sw=document.getElementById('_smx_sw'),dn=document.getElementById('_smx_done');\
if(sw)sw.onclick=function(){{var on=sw.getAttribute('aria-pressed')!=='true';\
sw.setAttribute('aria-pressed',on?'true':'false');\
if(rf)rf(P+'/_bar/remember',{{method:'POST',credentials:'omit',\
headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{remember:on}})}});}};\
if(dn)dn.onclick=function(){{dn.disabled=true;var go=function(){{location.href={};}};\
if(rf)rf(P+'/_bar/done',{{method:'POST',credentials:'omit',\
headers:{{'Content-Type':'application/json'}},body:'{{}}'}}).then(go,go);else go();}};\
}});}})();</script>",
        js_str(&Value::Str(prefix)),
        js_str(&Value::Str(base_url.to_string())),
        js_str(&hval),
        js_str(&dval),
        js_str(&Value::Str(back_url))
    )
}

fn proxy_bar_html(remember: bool) -> String {
    let pressed = if remember { "true" } else { "false" };
    format!(
        "<div id=\"_smx_bar\"><div id=\"_smx_l\"><span>Remember Sign-In</span>\
<button id=\"_smx_sw\" type=\"button\" aria-pressed=\"{pressed}\" aria-label=\"Remember Sign-In\"></button>\
</div><button id=\"_smx_done\" type=\"button\">Done</button></div>"
    )
}

fn find_meta_refresh_url(html: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(ms) = find_tag_start(html, "meta", pos) {
        let Some(gt) = html[ms..].find('>') else {
            break;
        };
        let attrs = parse_tag_attrs(&html[ms + 5..ms + gt]);
        if attr(&attrs, "http-equiv").eq_ignore_ascii_case("refresh") {
            let content = attr(&attrs, "content");
            if let Some(u_idx) = find_ci(content, "url=", 0) {
                let raw = content[u_idx + 4..]
                    .trim()
                    .trim_matches(|c| c == '\'' || c == '"');
                if !raw.is_empty() {
                    return Some(raw.to_string());
                }
            }
        }
        pos = ms + gt + 1;
    }
    None
}

fn rewrite_tag_attrs(
    tag: &str,
    base_url: &str,
    uplink: &str,
    cap: &str,
    allowed_hosts: &[String],
    allowed_domains: &[String],
    lan_ip: &str,
) -> String {
    if tag.starts_with("<!--") || tag.starts_with("</") {
        return tag.to_string();
    }
    // Strip <meta http-equiv="Content-Security-Policy"...>
    if tag.len() >= 5 && tag[..5].eq_ignore_ascii_case("<meta") {
        let inner = tag.trim_start_matches('<').trim_end_matches('>');
        let rest = inner.split_once(char::is_whitespace).map_or("", |(_, r)| r);
        let attrs = parse_tag_attrs(rest);
        let he = attr(&attrs, "http-equiv").to_ascii_lowercase();
        if he == "content-security-policy" || he == "content-security-policy-report-only" {
            return String::new();
        }
        if he == "refresh" {
            let content = attr(&attrs, "content");
            if let Some(u_idx) = find_ci(content, "url=", 0) {
                let raw_u = content[u_idx + 4..].trim();
                let nw = proxy_url_for(
                    raw_u,
                    base_url,
                    uplink,
                    cap,
                    allowed_hosts,
                    allowed_domains,
                    lan_ip,
                );
                if nw != raw_u {
                    let prefix = &content[..u_idx + 4];
                    return format!(
                        "<meta http-equiv=\"refresh\" content=\"{prefix}{}\">",
                        nw.replace('&', "&amp;").replace('"', "&quot;")
                    );
                }
            }
        }
        return tag.to_string();
    }

    let b = tag.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n + 32);
    let mut i = 0;
    // Copy tag name up to first whitespace
    while i < n && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'>') {
        out.push(b[i] as char);
        i += 1;
    }
    while i < n {
        let ws_start = i;
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>') {
            i += 1;
        }
        out.push_str(&tag[ws_start..i]);
        if i >= n {
            break;
        }
        let kstart = i;
        while i < n && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'/' | b'>') {
            i += 1;
        }
        let key_orig = &tag[kstart..i];
        let key_low = key_orig.to_ascii_lowercase();
        let after_key = i;
        while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i < n && b[i] == b'=' {
            i += 1;
            while i < n && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            let eq_prefix = &tag[kstart..i];
            let (raw_val, quote) = if i < n && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i] as char;
                i += 1;
                let vs = i;
                while i < n && b[i] != q as u8 {
                    i += 1;
                }
                let v = &tag[vs..i];
                if i < n {
                    i += 1;
                }
                (v, q)
            } else {
                let vs = i;
                while i < n && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b'>') {
                    i += 1;
                }
                (&tag[vs..i], '"')
            };
            if matches!(
                key_low.as_str(),
                "href" | "src" | "action" | "formaction" | "poster"
            ) {
                let unesc = html_unescape(raw_val);
                let nw = proxy_url_for(
                    &unesc,
                    base_url,
                    uplink,
                    cap,
                    allowed_hosts,
                    allowed_domains,
                    lan_ip,
                );
                let safe = if quote == '"' {
                    nw.replace('&', "&amp;").replace('"', "&quot;")
                } else {
                    nw.replace('&', "&amp;").replace('\'', "&#39;")
                };
                out.push_str(eq_prefix);
                out.push(quote);
                out.push_str(&safe);
                out.push(quote);
            } else if key_low == "target" && raw_val.eq_ignore_ascii_case("_blank") {
                out.push_str("target=\"_self\"");
            } else {
                out.push_str(eq_prefix);
                out.push(quote);
                out.push_str(raw_val);
                out.push(quote);
            }
        } else {
            out.push_str(&tag[kstart..after_key]);
            out.push_str(&tag[after_key..i]);
        }
    }
    out
}

pub fn rewrite_html(
    html: &str,
    base_url: &str,
    uplink: &str,
    cap: &str,
    sess: &Obj,
    lan_ip: &str,
) -> String {
    let allowed_hosts = str_list(sess, "allowed_hosts");
    let allowed_domains = str_list(sess, "allowed_domains");
    let mut out = String::with_capacity(html.len() + 2048);
    let mut pos = 0;
    while let Some(lt_off) = html[pos..].find('<') {
        let lt = pos + lt_off;
        out.push_str(&html[pos..lt]);
        if let Some(gt_off) = html[lt..].find('>') {
            let gt = lt + gt_off + 1;
            let tag = &html[lt..gt];
            out.push_str(&rewrite_tag_attrs(
                tag,
                base_url,
                uplink,
                cap,
                &allowed_hosts,
                &allowed_domains,
                lan_ip,
            ));
            pos = gt;
        } else {
            out.push_str(&html[lt..]);
            pos = html.len();
            break;
        }
    }
    out.push_str(&html[pos..]);

    let head_inject = format!(
        "{PROXY_BAR_CSS}{}",
        proxy_inject_script(base_url, uplink, cap, &allowed_hosts, &allowed_domains)
    );
    let remember = sess.get("remember").is_none_or(Value::truthy);
    let bar = proxy_bar_html(remember);

    if let Some(hs) = find_tag_start(&out, "head", 0) {
        if let Some(gt) = out[hs..].find('>') {
            let ins = hs + gt + 1;
            out.insert_str(ins, &head_inject);
        } else {
            out.insert_str(0, &head_inject);
        }
    } else {
        out.insert_str(0, &head_inject);
    }
    if let Some(bs) = find_tag_start(&out, "body", 0) {
        if let Some(gt) = out[bs..].find('>') {
            let ins = bs + gt + 1;
            out.insert_str(ins, &bar);
        } else {
            out.push_str(&bar);
        }
    } else {
        out.push_str(&bar);
    }
    out
}

fn rewrite_css(
    css: &str,
    base_url: &str,
    uplink: &str,
    cap: &str,
    sess: &Obj,
    lan_ip: &str,
) -> String {
    let allowed_hosts = str_list(sess, "allowed_hosts");
    let allowed_domains = str_list(sess, "allowed_domains");
    let mut out = String::with_capacity(css.len() + 64);
    let mut pos = 0;
    while let Some(u_idx) = find_ci(css, "url(", pos) {
        out.push_str(&css[pos..u_idx]);
        let start = u_idx + 4;
        if let Some(end_off) = css[start..].find(')') {
            let raw = css[start..start + end_off]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            let nw = proxy_url_for(
                raw,
                base_url,
                uplink,
                cap,
                &allowed_hosts,
                &allowed_domains,
                lan_ip,
            );
            out.push_str(&format!("url(\"{nw}\")"));
            pos = start + end_off + 1;
        } else {
            out.push_str(&css[u_idx..]);
            pos = css.len();
            break;
        }
    }
    out.push_str(&css[pos..]);
    out
}

impl<'a> Router<'a> {
    /// Stable locally-administered unicast MAC for `wifi` or `wifi2`.
    pub fn sta_mac(&self, uplink: &str) -> String {
        let sec = if uplink == "wifi2" {
            "satmux_sta2"
        } else {
            "satmux_sta"
        };
        let opt_key = if uplink == "wifi2" {
            "satmux.main.sta2_mac"
        } else {
            "satmux.main.sta_mac"
        };
        for candidate in [
            self.opt(&format!("wireless.{sec}.macaddr"), ""),
            self.opt(opt_key, ""),
        ] {
            let m = candidate.trim().to_ascii_lowercase();
            if mac_ok(&m) {
                return m;
            }
        }
        let seed = format!("satmux-mac:{}:{uplink}", self.serial());
        let mut digest = crypto::sha256(seed.as_bytes());
        digest[0] = (digest[0] & 0xfe) | 0x02;
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
        )
    }

    pub fn has_signin(&self, ssid: &str) -> bool {
        !ssid.is_empty() && self.s.read(&signin_path(ssid)).is_some()
    }

    pub fn load_signin(&self, ssid: &str) -> Option<Obj> {
        if ssid.is_empty() {
            return None;
        }
        let doc = jload_obj(self.s, &signin_path(ssid));
        if doc.str("ssid") == ssid && doc.get("steps").and_then(Value::as_list).is_some() {
            Some(doc)
        } else {
            None
        }
    }

    pub fn saved_signins(&self) -> Value {
        let mut out: Vec<(String, i64)> = Vec::new();
        for fn_name in self.s.list_dir(SIGNIN_DIR) {
            if !fn_name.ends_with(".json") {
                continue;
            }
            let doc = jload_obj(self.s, &format!("{SIGNIN_DIR}/{fn_name}"));
            let ssid = doc.str("ssid");
            if !ssid.is_empty() {
                let saved_at = doc.get("saved_at").and_then(Value::num).unwrap_or(0.0) as i64;
                out.push((ssid.to_string(), saved_at));
            }
        }
        out.sort_by_key(|a| a.0.to_ascii_lowercase());
        Value::List(
            out.into_iter()
                .map(|(ssid, saved_at)| Value::Obj(obj! {"ssid" => ssid, "saved_at" => saved_at}))
                .collect(),
        )
    }

    pub fn append_signin_trace(&self, mut entry: Obj) {
        let mut items = jload(self.s, SIGNIN_TRACE)
            .and_then(|v| v.as_list().cloned())
            .unwrap_or_default();
        entry.set("t", self.s.now() as i64);
        if let Some(u) = entry.get("url").and_then(Value::as_str) {
            let red = redact_url(u);
            entry.set("url", red);
        }
        items.push(Value::Obj(entry));
        if items.len() > SIGNIN_TRACE_MAX {
            let drain = items.len() - SIGNIN_TRACE_MAX;
            items.drain(0..drain);
        }
        let _ = self
            .s
            .write(SIGNIN_TRACE, &json::dumps(&Value::List(items)), 0o600);
    }

    pub fn signin_trace_json(&self) -> String {
        let Some(raw) = self.s.read(SIGNIN_TRACE) else {
            return "[]".into();
        };
        match json::loads(&raw) {
            Ok(v @ Value::List(_)) => json::dumps_indent(&v, 1),
            _ => "[]".into(),
        }
    }

    pub fn clear_all_signins(&self) {
        for fn_name in self.s.list_dir(SIGNIN_DIR) {
            self.s.remove(&format!("{SIGNIN_DIR}/{fn_name}"));
        }
        self.s.remove(SIGNIN_TRACE);
        self.s.remove(SIGNIN_STATE);
        self.s.remove(PLANE_STATE);
        for uid in ["wifi", "wifi2"] {
            self.portal_proxy_close(uid);
            self.s
                .remove(&format!("{TMP}/satmux-signin-replay-{uid}.txt"));
        }
    }

    fn signin_state_clear(&self, ssid: &str) {
        let mut st = jload_obj(self.s, SIGNIN_STATE);
        let suffix = format!(":{ssid}");
        let keys: Vec<String> = st
            .iter()
            .filter(|(k, _)| k.ends_with(&suffix))
            .map(|(k, _)| k.clone())
            .collect();
        if !keys.is_empty() {
            for k in keys {
                st.remove(&k);
            }
            let _ = self
                .s
                .write(SIGNIN_STATE, &json::dumps(&Value::Obj(st)), 0o600);
        }
    }

    fn signin_curl_get(
        &self,
        dev: &str,
        jar: &str,
        url: &str,
        ua: &str,
    ) -> (i32, String, String, String) {
        let mut args = vec![
            "curl",
            "-s",
            "-k",
            "-L",
            "--max-redirs",
            "8",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--interface",
            dev,
            "--max-time",
            "12",
            "-c",
            jar,
            "-b",
            jar,
        ];
        if !ua.is_empty() {
            args.push("-A");
            args.push(ua);
        }
        args.extend(["-w", "\n%{http_code}\n%{url_effective}", url]);
        let (rc, out) = self.s.run(&args, None, 15.0);
        let (body, code, eff) = split_curl_reply(&out);
        (
            rc,
            body,
            code,
            if eff.is_empty() { url.into() } else { eff },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn signin_curl_post(
        &self,
        dev: &str,
        jar: &str,
        url: &str,
        content_type: &str,
        payload: &str,
        csrf_header: &str,
        csrf_val: &str,
        method: &str,
        ua: &str,
    ) -> (i32, String, String, String) {
        let ct = if content_type == "json" {
            "Content-Type: application/json"
        } else {
            "Content-Type: application/x-www-form-urlencoded"
        };
        let csrf_line = if !csrf_header.is_empty() && !csrf_val.is_empty() {
            Some(format!("{csrf_header}: {csrf_val}"))
        } else {
            None
        };
        let mut args = vec![
            "curl",
            "-s",
            "-k",
            "-L",
            "--max-redirs",
            "8",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--interface",
            dev,
            "--max-time",
            "15",
            "-c",
            jar,
            "-b",
            jar,
            "-X",
            method,
            "-H",
            ct,
        ];
        if !ua.is_empty() {
            args.push("-A");
            args.push(ua);
        }
        if let Some(ref line) = csrf_line {
            args.push("-H");
            args.push(line.as_str());
        }
        args.extend([
            "--data-binary",
            "@-",
            "-w",
            "\n%{http_code}\n%{url_effective}",
            url,
        ]);
        let (rc, out) = self.s.run(&args, Some(payload), 18.0);
        let (body, code, eff) = split_curl_reply(&out);
        (
            rc,
            body,
            code,
            if eff.is_empty() { url.into() } else { eff },
        )
    }

    #[allow(clippy::type_complexity)]
    fn proxy_curl(
        &self,
        dev: &str,
        jar: &str,
        method: &str,
        url: &str,
        req_headers: &[(String, String)],
        body: Option<&str>,
    ) -> (i32, u16, Vec<(String, String, String)>, Vec<u8>) {
        let mut hdr_lines: Vec<String> = Vec::with_capacity(req_headers.len());
        for (hk, hv) in req_headers {
            hdr_lines.push(format!("{hk}: {hv}"));
        }
        let mut args: Vec<&str> = vec![
            "curl",
            "-s",
            "-k",
            "-i",
            "--proto",
            "=http,https",
            "--interface",
            dev,
            "--max-time",
            "15",
            "--max-filesize",
            "2097152",
            "-c",
            jar,
            "-b",
            jar,
            "-X",
            method,
            "-H",
            "Accept-Encoding: identity",
        ];
        for line in &hdr_lines {
            args.push("-H");
            args.push(line.as_str());
        }
        let send_body = body.filter(|_| matches!(method, "POST" | "PUT" | "PATCH"));
        if send_body.is_some() {
            args.push("--data-binary");
            args.push("@-");
        }
        args.push(url);
        let (rc, raw) = self.s.run_bytes(&args, send_body, 18.0);
        let (code, hdrs, resp_body) = parse_curl_http_response(&raw);
        (rc, code, hdrs, resp_body)
    }

    pub fn portal_proxy_close(&self, uplink: &str) {
        self.s.remove(&proxy_session_path(uplink));
        self.s
            .remove(&format!("{TMP}/satmux-signin-jar-{uplink}.txt"));
    }

    fn portal_proxy_load(&self, uplink: &str) -> Option<Obj> {
        let sess = jload_obj(self.s, &proxy_session_path(uplink));
        if !sess.get("active").is_some_and(Value::truthy) {
            return None;
        }
        let exp = sess.get("expires_at").and_then(Value::num).unwrap_or(0.0);
        if self.s.now() > exp {
            self.portal_proxy_close(uplink);
            return None;
        }
        Some(sess)
    }

    fn portal_proxy_maybe_save(&self, sess: &mut Obj) -> R<bool> {
        let ssid = sess.str("ssid").to_string();
        let uplink = {
            let u = sess.str("uplink");
            if u.is_empty() { "wifi" } else { u }.to_string()
        };
        let steps = sess
            .get("steps")
            .and_then(Value::as_list)
            .cloned()
            .unwrap_or_default();
        let mut saved = sess.get("saved").is_some_and(Value::truthy);
        let remember = sess.get("remember").is_some_and(Value::truthy);
        let payment = sess.get("payment").is_some_and(Value::truthy);
        if !saved && remember && !payment && !ssid.is_empty() && !steps.is_empty() {
            let entry_url = {
                let e = sess.str("entry_url");
                if e.is_empty() { SIGNIN_PROBE_URL } else { e }.to_string()
            };
            let mut rec = obj! {
                "version" => 1i64,
                "ssid" => ssid.clone(),
                "bssid" => sess.str("bssid").to_string(),
                "saved_at" => self.s.now() as i64,
                "entry_url" => entry_url,
                "steps" => Value::List(steps.clone())
            };
            let (rid, _, _) = self.plane_recipe(&ssid, "");
            if !rid.is_empty() {
                rec.set("recipe", rid);
            }
            self.s
                .write(&signin_path(&ssid), &json::dumps(&Value::Obj(rec)), 0o600)?;
            self.signin_state_clear(&ssid);
            saved = true;
            sess.set("saved", true);
        }
        if !sess.get("online").is_some_and(Value::truthy) {
            sess.set("online", true);
            self.s.write(UPLINK_CACHE, "{}", 0o644)?;
            self.sync_portal(true)?;
            if !ssid.is_empty() {
                let msg = format!("signed in to {ssid}");
                self.s.run(&["logger", "-t", "satmux", &msg], None, 20.0);
            }
            self.append_signin_trace(obj! {
                "kind" => "record",
                "ssid" => ssid,
                "uplink" => uplink,
                "steps" => steps.len() as i64,
                "saved" => saved,
                "payment" => payment
            });
        }
        Ok(saved)
    }

    pub fn a_portal_start(&self, b: &Obj) -> R<Value> {
        let uplink = b.get("uplink").and_then(Value::as_str).unwrap_or("wifi");
        let Some((sec, iface)) = sta_pair(uplink) else {
            return err("Unknown connection.");
        };
        let (dev_opt, up) = self.iface_device(iface);
        let Some(dev) = dev_opt.filter(|_| up) else {
            return err("Not connected.");
        };
        let ssid = self.opt(&format!("wireless.{sec}.ssid"), "");
        let bssid = self.opt(&format!("wireless.{sec}.bssid"), "");
        let lan_ip = self.lan_info()?.router_ip;
        self.clear_offline_dns()?;
        self.portal_proxy_close(uplink);
        let jar = format!("{TMP}/satmux-signin-jar-{uplink}.txt");
        let now = self.s.now() as i64;
        let cap = crypto::token_urlsafe(24);
        let mut sess = obj! {
            "active" => true,
            "uplink" => uplink,
            "cap" => cap.clone(),
            "dev" => dev.clone(),
            "ssid" => ssid.clone(),
            "bssid" => bssid,
            "entry_url" => SIGNIN_PROBE_URL,
            "allowed_hosts" => Value::List(Vec::new()),
            "allowed_domains" => Value::List(Vec::new()),
            "remember" => true,
            "payment" => false,
            "saved" => false,
            "online" => false,
            "started_at" => now,
            "expires_at" => now + PORTAL_PROXY_TTL,
            "jar" => jar.clone(),
            "last_page_url" => "",
            "last_hidden" => Value::Obj(Obj::new()),
            "steps" => Value::List(Vec::new())
        };
        let mut cur_url = SIGNIN_PROBE_URL.to_string();
        let mut entry_url = String::new();
        let (_, _, hint_host) = self.plane_recipe(&ssid, "");
        let hint_url = if !hint_host.is_empty() && !is_private_host(&hint_host, &lan_ip) {
            format!("http://{hint_host}/")
        } else {
            String::new()
        };
        let mut tried_hint = false;
        for _ in 0..6 {
            let (rc, code, hdrs, rbody) = self.proxy_curl(&dev, &jar, "GET", &cur_url, &[], None);
            if rc != 0 || code == 0 {
                if !hint_url.is_empty() && !tried_hint && cur_url == SIGNIN_PROBE_URL {
                    tried_hint = true;
                    cur_url = hint_url.clone();
                    continue;
                }
                self.portal_proxy_close(uplink);
                self.append_signin_trace(obj! {
                    "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
                    "method" => "GET", "url" => cur_url, "status" => 0i64, "result" => "unreachable"
                });
                return Ok(Value::Obj(obj! {
                    "online" => false, "ssid" => ssid, "error" => "Can't reach sign-in page."
                }));
            }
            let text = String::from_utf8_lossy(&rbody);
            if code == 200 && text.contains("Success") && url_host(&cur_url) == "captive.apple.com"
            {
                self.portal_proxy_close(uplink);
                self.s.write(UPLINK_CACHE, "{}", 0o644)?;
                self.sync_portal(true)?;
                return Ok(Value::Obj(obj! {"online" => true, "ssid" => ssid}));
            }
            let loc = hdrs
                .iter()
                .find(|(k, _, _)| k == "location")
                .map(|(_, _, v)| v.as_str())
                .unwrap_or("");
            if (300..400).contains(&code) && !loc.is_empty() {
                let resolved = resolve_url(&cur_url, loc);
                let Some((_, host, _, _, _)) = parse_url_parts(&resolved) else {
                    self.portal_proxy_close(uplink);
                    self.append_signin_trace(obj! {
                        "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
                        "method" => "GET", "url" => resolved, "status" => code as i64, "result" => "refused"
                    });
                    return Ok(Value::Obj(obj! {
                        "online" => false, "ssid" => ssid,
                        "error" => "Can't sign in here. Use Open in Browser."
                    }));
                };
                if is_private_host(&host, &lan_ip) {
                    self.portal_proxy_close(uplink);
                    self.append_signin_trace(obj! {
                        "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
                        "method" => "GET", "url" => resolved, "status" => code as i64, "result" => "refused"
                    });
                    return Ok(Value::Obj(obj! {
                        "online" => false, "ssid" => ssid,
                        "error" => "Can't sign in here. Use Open in Browser."
                    }));
                }
                add_allowed_host(&mut sess, &host, &lan_ip);
                if !CAPTIVE_CHECK_HOSTS.contains(&host.as_str()) {
                    entry_url = resolved;
                    break;
                }
                cur_url = resolved;
                continue;
            }
            if let Some(murl) = find_meta_refresh_url(&text) {
                let resolved = resolve_url(&cur_url, &murl);
                let Some((_, host, _, _, _)) = parse_url_parts(&resolved) else {
                    self.portal_proxy_close(uplink);
                    self.append_signin_trace(obj! {
                        "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
                        "method" => "GET", "url" => resolved, "status" => code as i64, "result" => "refused"
                    });
                    return Ok(Value::Obj(obj! {
                        "online" => false, "ssid" => ssid,
                        "error" => "Can't sign in here. Use Open in Browser."
                    }));
                };
                if is_private_host(&host, &lan_ip) {
                    self.portal_proxy_close(uplink);
                    self.append_signin_trace(obj! {
                        "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
                        "method" => "GET", "url" => resolved, "status" => code as i64, "result" => "refused"
                    });
                    return Ok(Value::Obj(obj! {
                        "online" => false, "ssid" => ssid,
                        "error" => "Can't sign in here. Use Open in Browser."
                    }));
                }
                add_allowed_host(&mut sess, &host, &lan_ip);
                entry_url = resolved;
                break;
            }
            let chost = url_host(&cur_url);
            if is_private_host(&chost, &lan_ip) {
                self.portal_proxy_close(uplink);
                return Ok(Value::Obj(obj! {
                    "online" => false, "ssid" => ssid,
                    "error" => "Can't sign in here. Use Open in Browser."
                }));
            }
            add_allowed_host(&mut sess, &chost, &lan_ip);
            let meta = scan_page_meta(&text, &cur_url);
            for act in &meta.form_actions {
                if let Some((_, host, _, _, _)) = parse_url_parts(act) {
                    if !is_private_host(&host, &lan_ip) {
                        add_allowed_host(&mut sess, &host, &lan_ip);
                    }
                }
            }
            entry_url = cur_url;
            break;
        }
        if entry_url.is_empty() {
            self.portal_proxy_close(uplink);
            return Ok(Value::Obj(obj! {
                "online" => false, "ssid" => ssid, "error" => "Can't reach sign-in page."
            }));
        }
        sess.set("entry_url", entry_url.clone());
        let hosts = str_list(&sess, "allowed_hosts");
        let doms = str_list(&sess, "allowed_domains");
        self.s.write(
            &proxy_session_path(uplink),
            &json::dumps(&Value::Obj(sess)),
            0o600,
        )?;
        self.append_signin_trace(obj! {
            "kind" => "probe", "ssid" => ssid.clone(), "uplink" => uplink,
            "method" => "GET", "url" => entry_url.clone(), "status" => 200i64, "result" => "proxy"
        });
        let p_url = format!(
            "{PORTAL_ORIGIN}{}",
            proxy_url_for(&entry_url, &entry_url, uplink, &cap, &hosts, &doms, &lan_ip)
        );
        Ok(Value::Obj(
            obj! {"online" => false, "ssid" => ssid, "url" => p_url},
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn portal_proxy_request(
        &self,
        uplink: &str,
        cap: &str,
        rest: &str,
        query: &str,
        method: &str,
        env: &Obj,
        body: &str,
    ) -> R<(u16, Vec<(String, String)>, Vec<u8>)> {
        let Some((sec, iface)) = sta_pair(uplink) else {
            return err_at("Not found.", 404);
        };
        let Some(mut sess) = self.portal_proxy_load(uplink) else {
            return err_at("Not in sign-in.", 403);
        };
        let expected_cap = sess.str("cap").to_string();
        if expected_cap.is_empty()
            || cap.is_empty()
            || !crypto::same(cap.as_bytes(), expected_cap.as_bytes())
        {
            return err_at("Not in sign-in.", 403);
        }
        let (dev_opt, up) = self.iface_device(iface);
        let Some(dev) = dev_opt.filter(|_| up) else {
            self.portal_proxy_close(uplink);
            return err_at("Not connected.", 403);
        };
        let lan_ip = self.lan_info()?.router_ip;
        let json_hdrs = || {
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ]
        };

        // Control endpoints from the thin top bar (capability-authorized, scoped to this uplink only)
        if rest == "_bar/remember" {
            if method != "POST" {
                return err_at("Method not allowed.", 405);
            }
            let data = json::loads(if body.is_empty() { "{}" } else { body })
                .map_err(|_| crate::router::bad())?;
            let Some(obj) = data.as_obj() else {
                return Err(crate::router::bad());
            };
            let rem = obj.get("remember").is_some_and(Value::truthy);
            sess.set("remember", rem);
            sess.set("expires_at", self.s.now() as i64 + PORTAL_PROXY_TTL);
            self.s.write(
                &proxy_session_path(uplink),
                &json::dumps(&Value::Obj(sess)),
                0o600,
            )?;
            let out = json::dumps(&Value::Obj(obj! {"ok" => true, "remember" => rem}));
            return Ok((200, json_hdrs(), out.into_bytes()));
        }
        if rest == "_bar/done" {
            if method != "POST" {
                return err_at("Method not allowed.", 405);
            }
            let mut online = sess.get("online").is_some_and(Value::truthy);
            if !online && self.captive(&dev) == "online" {
                online = true;
                self.portal_proxy_maybe_save(&mut sess)?;
            }
            let saved = sess.get("saved").is_some_and(Value::truthy);
            self.portal_proxy_close(uplink);
            self.s.write(UPLINK_CACHE, "{}", 0o644)?;
            self.sync_portal(true)?;
            let out = json::dumps(&Value::Obj(
                obj! {"ok" => true, "online" => online, "remembered" => saved},
            ));
            return Ok((200, json_hdrs(), out.into_bytes()));
        }
        if rest == "_bar" || rest.starts_with("_bar/") {
            return err_at("Not found.", 404);
        }

        // Entry redirect: /satmux/portal/<uplink>/<cap>/ -> proxied entry URL
        if rest.is_empty() && method == "GET" {
            let entry = {
                let e = sess.str("entry_url");
                if e.is_empty() { SIGNIN_PROBE_URL } else { e }.to_string()
            };
            let hosts = str_list(&sess, "allowed_hosts");
            let doms = str_list(&sess, "allowed_domains");
            let loc = proxy_url_for(&entry, &entry, uplink, cap, &hosts, &doms, &lan_ip);
            return Ok((
                302,
                vec![
                    ("Location".into(), loc),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                Vec::new(),
            ));
        }

        if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return err_at("Method not allowed.", 405);
        }

        let Some((scheme, host, hostport, target_url)) = decode_proxy_target(rest, query) else {
            return err_at("Host not allowed.", 403);
        };
        let hosts = str_list(&sess, "allowed_hosts");
        let doms = str_list(&sess, "allowed_domains");
        if is_private_host(&host, &lan_ip) || !host_allowed(&host, &hosts, &doms, &lan_ip) {
            return err_at("Host not allowed.", 403);
        }

        let req_ct = {
            let c1 = env.str("CONTENT_TYPE");
            if !c1.is_empty() {
                c1
            } else {
                env.str("HTTP_CONTENT_TYPE")
            }
        };
        let ctype = if req_ct.to_ascii_lowercase().contains("json") {
            "json"
        } else {
            "form"
        };
        let is_mutating = matches!(method, "POST" | "PUT" | "PATCH");
        let mut submitted = Obj::new();
        if is_mutating {
            if is_payment_host(&target_url) {
                sess.set("payment", true);
                sess.set("steps", Value::List(Vec::new()));
            }
            if ctype == "json" {
                if let Ok(Value::Obj(jdoc)) = json::loads(if body.is_empty() { "{}" } else { body })
                {
                    submitted = jdoc;
                }
            } else if req_ct.is_empty()
                || req_ct
                    .to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
            {
                for (k, v) in parse_qsl(body) {
                    submitted.set(k, v);
                }
            }
            if submitted.iter().any(|(k, _)| is_card_field(k, "", "")) {
                sess.set("payment", true);
                sess.set("steps", Value::List(Vec::new()));
            }
        }

        // Safe upstream request headers (never forward cookies, capability, or router tokens)
        let mut up_hdrs: Vec<(String, String)> = Vec::new();
        if !req_ct.is_empty() && is_mutating {
            up_hdrs.push(("Content-Type".into(), req_ct.to_string()));
        }
        let accept = env.str("HTTP_ACCEPT");
        if !accept.is_empty() {
            up_hdrs.push(("Accept".into(), accept.to_string()));
        }
        let mut csrf_hdr = String::new();
        for (ek, hn) in [
            ("HTTP_X_CSRF_TOKEN", "X-CSRF-Token"),
            ("HTTP_X_XSRF_TOKEN", "X-XSRF-Token"),
        ] {
            let v = env.str(ek);
            if !v.is_empty() {
                up_hdrs.push((hn.into(), v.to_string()));
                if csrf_hdr.is_empty() {
                    csrf_hdr = hn.to_string();
                }
            }
        }
        let xrw = env.str("HTTP_X_REQUESTED_WITH");
        if !xrw.is_empty() {
            up_hdrs.push(("X-Requested-With".into(), xrw.to_string()));
        }
        if is_mutating {
            up_hdrs.push(("Origin".into(), format!("{scheme}://{hostport}")));
        }
        let ref_hdr = env.str("HTTP_REFERER");
        let p_marker = format!("{PORTAL_PROXY_PREFIX}/{uplink}/{cap}/");
        if let Some(idx) = ref_hdr.find(&p_marker) {
            let ref_tail = &ref_hdr[idx + p_marker.len()..];
            let (rp, rq) = ref_tail.split_once('?').unwrap_or((ref_tail, ""));
            if let Some((_, _, _, rurl)) = decode_proxy_target(rp, rq) {
                up_hdrs.push(("Referer".into(), rurl));
            }
        } else if is_mutating {
            let lpu = sess.str("last_page_url");
            if !lpu.is_empty() {
                up_hdrs.push(("Referer".into(), lpu.to_string()));
            }
        }

        let jar = {
            let j = sess.str("jar");
            if j.is_empty() {
                format!("{TMP}/satmux-signin-jar-{uplink}.txt")
            } else {
                j.to_string()
            }
        };
        let (rc, code, resp_hdrs, resp_bytes) = self.proxy_curl(
            &dev,
            &jar,
            method,
            &target_url,
            &up_hdrs,
            if is_mutating { Some(body) } else { None },
        );
        if rc != 0 || code == 0 {
            let rem = sess.get("remember").is_none_or(Value::truthy);
            let err_html = format!(
                "<!doctype html><meta name=viewport content='width=device-width'>{PROXY_BAR_CSS}{}{}\
<div style='max-width:420px;margin:48px auto;padding:0 20px;\
font-family:-apple-system,system-ui,sans-serif;text-align:center'>\
<h2>Can’t Reach Sign-In Page</h2>\
<p><a href='{ROUTER_ORIGIN}/satmux/' style='color:#0a66d6;text-decoration:none;font-size:17px'>Back to Satmux Router</a></p></div>",
                proxy_inject_script(&target_url, uplink, cap, &hosts, &doms),
                proxy_bar_html(rem)
            );
            return Ok((
                502,
                vec![
                    ("Content-Type".into(), "text/html; charset=utf-8".into()),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                err_html.into_bytes(),
            ));
        }

        let resp_ct = resp_hdrs
            .iter()
            .find(|(k, _, _)| k == "content-type")
            .map(|(_, _, v)| v.clone())
            .unwrap_or_else(|| "text/html; charset=utf-8".into());
        let ct_low = resp_ct.to_ascii_lowercase();
        let is_html = ct_low.contains("text/html") || ct_low.contains("application/xhtml");
        let is_json = ct_low.contains("application/json") || ct_low.contains("+json");
        let is_css = ct_low.contains("text/css");
        let is_text = is_html
            || is_json
            || is_css
            || ct_low.starts_with("text/")
            || ct_low.contains("javascript")
            || ct_low.contains("xml")
            || ct_low.contains("svg");
        let resp_text = if is_text {
            String::from_utf8_lossy(&resp_bytes).into_owned()
        } else {
            String::new()
        };
        if is_text && resp_text.to_ascii_lowercase().contains(ROUTER_HOST) {
            return err_at("Host not allowed.", 403);
        }

        let meta = if is_html || is_json {
            Some(scan_page_meta(&resp_text, &target_url))
        } else {
            None
        };
        if let Some(ref m) = meta {
            if m.payment {
                sess.set("payment", true);
                sess.set("steps", Value::List(Vec::new()));
            }
        }

        let ssid = {
            let s = sess.str("ssid");
            if !s.is_empty() {
                s.to_string()
            } else {
                self.opt(&format!("wireless.{sec}.ssid"), "")
            }
        };

        if is_mutating {
            let remember = sess.get("remember").is_some_and(Value::truthy);
            let payment = sess.get("payment").is_some_and(Value::truthy);
            if remember && !payment {
                let last_hidden = sess
                    .get("last_hidden")
                    .and_then(Value::as_obj)
                    .cloned()
                    .unwrap_or_default();
                let last_vals: Vec<String> = last_hidden
                    .iter()
                    .map(|(_, v)| v.py_str())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut user_fields = Obj::new();
                let mut hidden_names: Vec<String> = Vec::new();
                for (k, v) in submitted.iter() {
                    let is_tok = last_hidden.contains(k)
                        || v.as_str()
                            .is_some_and(|sv| last_vals.iter().any(|x| x == sv))
                        || is_token_name(k);
                    if is_tok {
                        if !hidden_names.contains(k) {
                            hidden_names.push(k.clone());
                        }
                    } else {
                        user_fields.set(k.clone(), v.clone());
                    }
                }
                hidden_names.sort();
                let mut secret_names: Vec<String> = user_fields
                    .iter()
                    .filter(|(k, _)| is_secret_field(k, "", ""))
                    .map(|(k, _)| k.clone())
                    .collect();
                secret_names.sort();
                let refresh_url = {
                    let l = sess.str("last_page_url");
                    let e = sess.str("entry_url");
                    if !l.is_empty() {
                        l
                    } else if !e.is_empty() {
                        e
                    } else {
                        SIGNIN_PROBE_URL
                    }
                    .to_string()
                };
                let step_rec = obj! {
                    "method" => method,
                    "url" => target_url.clone(),
                    "refresh_url" => refresh_url,
                    "content_type" => ctype,
                    "csrf_header" => csrf_hdr,
                    "fields" => Value::Obj(user_fields.clone()),
                    "hidden_names" => Value::List(hidden_names.into_iter().map(Value::Str).collect()),
                    "secret_names" => Value::List(secret_names.into_iter().map(Value::Str).collect())
                };
                let mut steps = sess
                    .get("steps")
                    .and_then(Value::as_list)
                    .cloned()
                    .unwrap_or_default();
                let mut new_keys: Vec<String> =
                    user_fields.iter().map(|(k, _)| k.clone()).collect();
                new_keys.sort();
                let same_last = steps.last().and_then(Value::as_obj).is_some_and(|last| {
                    let mut lk: Vec<String> = last
                        .get("fields")
                        .and_then(Value::as_obj)
                        .map(|f| f.iter().map(|(k, _)| k.clone()).collect())
                        .unwrap_or_default();
                    lk.sort();
                    last.str("url") == target_url && lk == new_keys
                });
                if same_last {
                    if let Some(slot) = steps.last_mut() {
                        *slot = Value::Obj(step_rec);
                    }
                } else {
                    steps.push(Value::Obj(step_rec));
                }
                sess.set("steps", Value::List(steps));
            }
            let mut tr = obj! {
                "kind" => "proxy",
                "ssid" => ssid.clone(),
                "uplink" => uplink,
                "method" => method,
                "url" => target_url.clone(),
                "status" => code as i64,
                "content_type" => ctype
            };
            if sess.get("payment").is_some_and(Value::truthy) {
                tr.set("payment", true);
                tr.set("result", "refused");
            } else {
                let mut fnames: Vec<String> = submitted.iter().map(|(k, _)| k.clone()).collect();
                fnames.sort();
                tr.set(
                    "fields",
                    Value::List(fnames.into_iter().map(Value::Str).collect()),
                );
            }
            self.append_signin_trace(tr);
        }

        if let Some(ref m) = meta {
            let mut next_hidden = Obj::new();
            for (k, v) in &m.hidden {
                next_hidden.set(k.clone(), v.clone());
            }
            if !m.meta_csrf.is_empty() {
                let mn = if m.meta_csrf_name.is_empty() {
                    "csrf_token"
                } else {
                    &m.meta_csrf_name
                };
                if !next_hidden.contains(mn) {
                    next_hidden.set(mn, m.meta_csrf.clone());
                }
            }
            if is_html || !next_hidden.0.is_empty() {
                sess.set("last_page_url", target_url.clone());
                sess.set("last_hidden", Value::Obj(next_hidden));
            }
            let cur_h = str_list(&sess, "allowed_hosts");
            let cur_d = str_list(&sess, "allowed_domains");
            for act in &m.form_actions {
                if let Some((_, h, _, _, _)) = parse_url_parts(act) {
                    if host_allowed(&h, &cur_h, &cur_d, &lan_ip) {
                        add_allowed_host(&mut sess, &h, &lan_ip);
                    }
                }
            }
        }

        let mut checked_online = false;
        if (is_mutating
            || (method == "GET" && !query.is_empty() && (is_html || (300..400).contains(&code))))
            && (200..400).contains(&code)
            && self.captive(&dev) == "online"
        {
            checked_online = true;
            let no_steps = sess
                .get("steps")
                .and_then(Value::as_list)
                .is_none_or(Vec::is_empty);
            if method == "GET"
                && !query.is_empty()
                && no_steps
                && sess.get("remember").is_some_and(Value::truthy)
                && !sess.get("payment").is_some_and(Value::truthy)
            {
                let mut qfields = Obj::new();
                let mut has_card = false;
                for (k, v) in parse_qsl(query) {
                    if is_card_field(&k, "", "") {
                        has_card = true;
                    }
                    qfields.set(k, v);
                }
                if !has_card {
                    let mut secrets: Vec<String> = qfields
                        .iter()
                        .filter(|(k, _)| is_secret_field(k, "", ""))
                        .map(|(k, _)| k.clone())
                        .collect();
                    secrets.sort();
                    let entry = {
                        let e = sess.str("entry_url");
                        if e.is_empty() { SIGNIN_PROBE_URL } else { e }.to_string()
                    };
                    let step = obj! {
                        "method" => "GET",
                        "url" => target_url.split('?').next().unwrap_or(&target_url).to_string(),
                        "refresh_url" => entry,
                        "content_type" => "form",
                        "csrf_header" => "",
                        "fields" => Value::Obj(qfields),
                        "hidden_names" => Value::List(Vec::new()),
                        "secret_names" => Value::List(secrets.into_iter().map(Value::Str).collect())
                    };
                    sess.set("steps", Value::List(vec![Value::Obj(step)]));
                }
            }
            self.portal_proxy_maybe_save(&mut sess)?;
        }

        let mut out_hdrs: Vec<(String, String)> = vec![("Cache-Control".into(), "no-store".into())];
        if !resp_ct.is_empty() {
            out_hdrs.push(("Content-Type".into(), resp_ct));
        }
        for (lk, _, hv) in &resp_hdrs {
            if STRIP_RESP_HEADERS.contains(&lk.as_str()) || lk == "content-type" {
                continue;
            }
            if lk == "location" {
                let resolved = resolve_url(&target_url, hv);
                let Some((_, lhost, _, _, _)) = parse_url_parts(&resolved) else {
                    return err_at("Host not allowed.", 403);
                };
                if is_private_host(&lhost, &lan_ip) {
                    return err_at("Host not allowed.", 403);
                }
                let loc_out = if CAPTIVE_CHECK_HOSTS.contains(&lhost.as_str()) {
                    if !checked_online && self.captive(&dev) == "online" {
                        self.portal_proxy_maybe_save(&mut sess)?;
                    }
                    if sess.get("online").is_some_and(Value::truthy) {
                        format!("{ROUTER_ORIGIN}/satmux/")
                    } else {
                        let entry = {
                            let e = sess.str("entry_url");
                            if e.is_empty() { SIGNIN_PROBE_URL } else { e }.to_string()
                        };
                        let ch = str_list(&sess, "allowed_hosts");
                        let cd = str_list(&sess, "allowed_domains");
                        proxy_url_for(&entry, &target_url, uplink, cap, &ch, &cd, &lan_ip)
                    }
                } else {
                    add_allowed_host(&mut sess, &lhost, &lan_ip);
                    let ch = str_list(&sess, "allowed_hosts");
                    let cd = str_list(&sess, "allowed_domains");
                    proxy_url_for(&resolved, &target_url, uplink, cap, &ch, &cd, &lan_ip)
                };
                out_hdrs.push(("Location".into(), loc_out));
            } else if lk == "refresh" {
                if let Some(u_idx) = find_ci(hv, "url=", 0) {
                    let raw_u = hv[u_idx + 4..]
                        .trim()
                        .trim_matches(|c| c == '\'' || c == '"');
                    let resolved = resolve_url(&target_url, raw_u);
                    let Some((_, rhost, _, _, _)) = parse_url_parts(&resolved) else {
                        return err_at("Host not allowed.", 403);
                    };
                    if is_private_host(&rhost, &lan_ip) {
                        return err_at("Host not allowed.", 403);
                    }
                    let ch = str_list(&sess, "allowed_hosts");
                    let cd = str_list(&sess, "allowed_domains");
                    let nw = proxy_url_for(raw_u, &target_url, uplink, cap, &ch, &cd, &lan_ip);
                    out_hdrs.push(("Refresh".into(), format!("{}{nw}", &hv[..u_idx + 4])));
                }
            }
        }

        let now = self.s.now() as i64;
        sess.set("expires_at", now + PORTAL_PROXY_TTL);
        self.s.write(
            &proxy_session_path(uplink),
            &json::dumps(&Value::Obj(sess.clone())),
            0o600,
        )?;

        if is_html {
            let rewritten = rewrite_html(&resp_text, &target_url, uplink, cap, &sess, &lan_ip);
            return Ok((code, out_hdrs, rewritten.into_bytes()));
        }
        if is_css {
            let rewritten = rewrite_css(&resp_text, &target_url, uplink, cap, &sess, &lan_ip);
            return Ok((code, out_hdrs, rewritten.into_bytes()));
        }
        Ok((code, out_hdrs, resp_bytes))
    }

    pub fn a_forget_signin(&self, b: &Obj) -> R<()> {
        check_ssid(b.get("ssid"))?;
        let ssid = b.str("ssid");
        self.s.remove(&signin_path(ssid));
        self.signin_state_clear(ssid);
        Ok(())
    }

    pub fn replay_signin(&self, uid: &str, dev: &str, rec: &Obj) -> bool {
        let ssid = rec.str("ssid");
        let Some(steps) = rec.get("steps").and_then(Value::as_list) else {
            return false;
        };
        if steps.is_empty() {
            return false;
        }
        for st_val in steps {
            let Some(st) = st_val.as_obj() else {
                return false;
            };
            if is_payment_host(st.str("url")) {
                return false;
            }
            if let Some(fobj) = st.get("fields").and_then(Value::as_obj) {
                if fobj.iter().any(|(k, _)| is_card_field(k, "", "")) {
                    return false;
                }
            }
        }
        let (rid, rcfg, hint_host) = self.plane_recipe(ssid, rec.str("recipe"));
        let hint_url = if !hint_host.is_empty() {
            format!("http://{hint_host}/")
        } else {
            String::new()
        };
        let trim_fields = rcfg.trim;
        let prefer_hint = rcfg.prefer_hint && !hint_url.is_empty();
        let ua = if rcfg.desktop_ua {
            PLANE_DESKTOP_UA
        } else {
            ""
        };
        let jar = format!("{TMP}/satmux-signin-replay-{uid}.txt");
        self.s.remove(&jar);
        let entry_url = {
            let e = rec.str("entry_url");
            if e.is_empty() {
                SIGNIN_PROBE_URL
            } else {
                e
            }
        };
        let mut last_body = String::new();
        let mut last_url = String::new();
        let mut ok_steps = true;
        for (idx, st_val) in steps.iter().enumerate() {
            let Some(st) = st_val.as_obj() else {
                ok_steps = false;
                break;
            };
            let mut ref_url = {
                let r = st.str("refresh_url");
                if r.is_empty() {
                    entry_url
                } else {
                    r
                }
            }
            .to_string();
            if prefer_hint && ref_url == SIGNIN_PROBE_URL {
                ref_url = hint_url.clone();
            }
            let need_get =
                idx == 0 || (!ref_url.is_empty() && ref_url != last_url && last_body.is_empty());
            if need_get {
                let (mut rc, mut gbody, mut gcode, mut geff) =
                    self.signin_curl_get(dev, &jar, &ref_url, ua);
                if (rc != 0 || gcode.is_empty() || gcode == "000")
                    && !hint_url.is_empty()
                    && ref_url != hint_url
                {
                    (rc, gbody, gcode, geff) = self.signin_curl_get(dev, &jar, &hint_url, ua);
                }
                if (rc != 0 || gcode.is_empty() || gcode == "000") && ref_url != SIGNIN_PROBE_URL {
                    (rc, gbody, gcode, geff) =
                        self.signin_curl_get(dev, &jar, SIGNIN_PROBE_URL, ua);
                }
                if rc != 0 || gcode.is_empty() || gcode == "000" {
                    let mut tr = obj! {
                        "kind" => "replay", "ssid" => ssid, "uplink" => uid, "step" => (idx + 1) as i64,
                        "method" => "GET", "url" => ref_url, "status" => 0i64, "result" => "unreachable"
                    };
                    if !rid.is_empty() {
                        tr.set("recipe", rid.clone());
                    }
                    self.append_signin_trace(tr);
                    ok_steps = false;
                    break;
                }
                last_body = gbody;
                last_url = geff;
            }
            let Some((fresh_hidden, live_url, meta_csrf)) =
                extract_live_tokens(&last_body, &last_url, st)
            else {
                let mut tr = obj! {
                    "kind" => "replay", "ssid" => ssid, "uplink" => uid, "step" => (idx + 1) as i64,
                    "method" => "GET", "url" => last_url, "status" => 0i64, "payment" => true, "result" => "refused"
                };
                if !rid.is_empty() {
                    tr.set("recipe", rid.clone());
                }
                self.append_signin_trace(tr);
                ok_steps = false;
                break;
            };
            let method = {
                let m = st.str("method");
                if m.is_empty() {
                    "POST".to_string()
                } else {
                    m.to_ascii_uppercase()
                }
            };
            let ctype = {
                let c = st.str("content_type");
                if c.is_empty() {
                    "form"
                } else {
                    c
                }
            };
            let hidden_names = str_list(st, "hidden_names");
            let mut payload_obj = st
                .get("fields")
                .and_then(Value::as_obj)
                .cloned()
                .unwrap_or_default();
            if trim_fields {
                for (k, v) in payload_obj.0.iter_mut() {
                    if !is_secret_field(k, "", "") {
                        if let Value::Str(s) = v {
                            *s = s.trim().to_string();
                        }
                    }
                }
            }
            if ctype == "json" {
                for (k, v) in &fresh_hidden {
                    if hidden_names.contains(k) {
                        payload_obj.set(k.clone(), v.clone());
                    }
                }
            } else {
                for (k, v) in &fresh_hidden {
                    payload_obj.set(k.clone(), v.clone());
                }
            }
            let csrf_hdr = st.str("csrf_header");
            let csrf_val = if !meta_csrf.is_empty() {
                meta_csrf
            } else {
                fresh_hidden
                    .iter()
                    .find(|(k, v)| is_token_name(k) && !v.is_empty())
                    .or_else(|| fresh_hidden.first())
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let target = if !live_url.is_empty() {
                live_url
            } else if !st.str("url").is_empty() {
                st.str("url").to_string()
            } else {
                SIGNIN_PROBE_URL.to_string()
            };
            let pairs: Vec<(String, String)> = payload_obj
                .iter()
                .map(|(k, v)| (k.clone(), v.py_str()))
                .collect();
            let (rc, rbody, rcode, reff) = if method == "GET" {
                let q = urlencode_pairs(&pairs);
                let full = if q.is_empty() {
                    target.clone()
                } else if target.contains('?') {
                    format!("{target}&{q}")
                } else {
                    format!("{target}?{q}")
                };
                self.signin_curl_get(dev, &jar, &full, ua)
            } else {
                let body_str = if ctype == "json" {
                    json::dumps(&Value::Obj(payload_obj.clone()))
                } else {
                    urlencode_pairs(&pairs)
                };
                self.signin_curl_post(
                    dev, &jar, &target, ctype, &body_str, csrf_hdr, &csrf_val, &method, ua,
                )
            };
            let status_int: i64 = rcode.parse().unwrap_or(0);
            let mut fnames: Vec<String> = payload_obj.iter().map(|(k, _)| k.clone()).collect();
            fnames.sort();
            let mut tr = obj! {
                "kind" => "replay", "ssid" => ssid, "uplink" => uid, "step" => (idx + 1) as i64,
                "method" => method, "url" => target, "status" => status_int,
                "content_type" => ctype,
                "fields" => Value::List(fnames.into_iter().map(Value::Str).collect())
            };
            if !rid.is_empty() {
                tr.set("recipe", rid.clone());
            }
            self.append_signin_trace(tr);
            if rc != 0 || rcode.is_empty() || rcode == "000" {
                ok_steps = false;
                break;
            }
            last_body = rbody;
            last_url = reff;
        }
        let ok = ok_steps && self.captive(dev) == "online";
        if ok_steps {
            let mut tr = obj! {
                "kind" => "replay_result", "ssid" => ssid, "uplink" => uid,
                "result" => if ok { "online" } else { "failed" }
            };
            if !rid.is_empty() {
                tr.set("recipe", rid);
            }
            self.append_signin_trace(tr);
        }
        self.s.remove(&jar);
        ok
    }

    pub fn auto_signin(&self) -> R<()> {
        self.auto_signin_with(&[])
    }

    pub fn auto_signin_with(&self, probed: &[(String, &'static str)]) -> R<()> {
        if self.s.list_dir(SIGNIN_DIR).is_empty() {
            return Ok(());
        }
        let rstate = self.reach().str("state").to_string();
        if rstate == "blocked" || rstate == "direct" || self.login_status()?.is_some() {
            return Ok(());
        }
        let usb = self.usb_radio();
        let mut st_map = jload_obj(self.s, SIGNIN_STATE);
        let plane_st = self.plane_state();
        let now = self.s.now();
        let mut dirty = false;
        for (uid, sec, iface) in [
            ("wifi", "satmux_sta", "wwan"),
            ("wifi2", "satmux_sta2", "wwan2"),
        ] {
            if uid == "wifi2" && usb.is_none() {
                continue;
            }
            let ssid = self.opt(&format!("wireless.{sec}.ssid"), "");
            let plane = self.plane_wifi(&ssid);
            if plane
                .as_ref()
                .is_some_and(|p| p.str("kind") == "intranet-only")
            {
                continue;
            }
            let Some(rec) = self.load_signin(&ssid) else {
                continue;
            };
            let (dev_opt, up) = self.iface_device(iface);
            let Some(dev) = dev_opt.filter(|_| up) else {
                continue;
            };
            let cap = if let Some((_, s)) = probed.iter().find(|(u, _)| u == uid) {
                *s
            } else if plane.is_some() && crate::plane::in_plane_gap(&plane_st, uid, &ssid, now) {
                continue;
            } else {
                self.clear_offline_dns()?;
                self.captive(&dev)
            };
            let key = format!("{uid}:{ssid}");
            if cap == "online" {
                let prev = st_map
                    .get(&key)
                    .and_then(Value::as_obj)
                    .and_then(|o| o.get("fails"))
                    .and_then(Value::num)
                    .unwrap_or(0.0) as i64;
                if prev != 0 {
                    st_map.set(
                        key,
                        Value::Obj(obj! {"fails" => 0i64, "t" => self.s.now() as i64}),
                    );
                    dirty = true;
                }
                continue;
            }
            if cap != "portal" {
                continue;
            }
            let mut fails = st_map
                .get(&key)
                .and_then(Value::as_obj)
                .and_then(|o| o.get("fails"))
                .and_then(Value::num)
                .unwrap_or(0.0) as i64;
            if fails >= SIGNIN_REPLAY_TRIES {
                continue;
            }
            let mut ok = false;
            while fails < SIGNIN_REPLAY_TRIES {
                if self.replay_signin(uid, &dev, &rec) {
                    ok = true;
                    break;
                }
                fails += 1;
            }
            if ok {
                st_map.set(
                    key,
                    Value::Obj(obj! {"fails" => 0i64, "t" => self.s.now() as i64}),
                );
                dirty = true;
                self.s.write(UPLINK_CACHE, "{}", 0o644)?;
                let msg = format!("signed in to {ssid}");
                self.s.run(&["logger", "-t", "satmux", &msg], None, 20.0);
            } else {
                st_map.set(
                    key,
                    Value::Obj(obj! {"fails" => fails, "t" => self.s.now() as i64}),
                );
                dirty = true;
            }
        }
        if dirty {
            self.s
                .write(SIGNIN_STATE, &json::dumps(&Value::Obj(st_map)), 0o600)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_hosts_and_registrable_domains() {
        let lan = "192.0.2.1";
        assert!(is_private_host("127.0.0.1", lan));
        assert!(is_private_host(
            &Ipv4Addr::new(10, 0, 0, 1).to_string(),
            lan
        ));
        assert!(is_private_host(
            &Ipv4Addr::new(172, 16, 5, 1).to_string(),
            lan
        ));
        assert!(is_private_host(
            &Ipv4Addr::new(192, 168, 8, 1).to_string(),
            lan
        ));
        assert!(is_private_host("169.254.169.254", lan));
        assert!(is_private_host("100.64.0.1", lan));
        assert!(is_private_host("localhost", lan));
        assert!(is_private_host("satmux.router", lan));
        assert!(is_private_host("portal.satmux.router", lan));
        assert!(is_private_host("::1", lan));
        assert!(is_private_host("::ffff:127.0.0.1", lan));
        assert!(is_private_host("2130706433", lan));
        assert!(is_private_host("192.0.2.5", lan));
        assert!(!is_private_host("portal.example.com", lan));
        assert_eq!(registrable_domain("wifi.portal.example.com"), "example.com");
        assert_eq!(registrable_domain("wifi.air.com.sg"), "air.com.sg");
    }

    #[test]
    fn payment_detection_and_redaction() {
        assert!(is_payment_host("https://checkout.stripe.com/c/pay"));
        assert!(is_payment_host("https://pay.example.com/start"));
        assert!(!is_payment_host("https://wifi.example.com/login"));
        assert!(is_card_field("cardNumber", "", ""));
        assert!(is_card_field("x", "cc-csc", ""));
        assert!(is_card_field("x", "", "Credit Card"));
        assert!(!is_card_field("seat", "", "Seat Number"));
        assert_eq!(
            redact_url("https://portal.example.com/login?token=abc&seat=14A"),
            "https://portal.example.com/login?token=REDACTED&seat=14A"
        );
    }

    #[test]
    fn html_rewriting_and_injection() {
        let sess = obj! {
            "allowed_hosts" => Value::List(vec!["portal.example.com".into()]),
            "allowed_domains" => Value::List(vec!["example.com".into()]),
            "remember" => true
        };
        let html = "<!doctype html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"></head><body><form action=\"/auth\" method=\"post\"><a href=\"https://api.example.com/help\" target=\"_blank\">Help</a><a href=\"https://other.org/x\">Ext</a></form></body>";
        let out = rewrite_html(
            html,
            "https://portal.example.com/login",
            "wifi",
            "cap123",
            &sess,
            "192.0.2.1",
        );
        assert!(!out.contains("Content-Security-Policy"));
        assert!(out.contains("action=\"/satmux/portal/wifi/cap123/https/portal.example.com/auth\""));
        assert!(out.contains("href=\"/satmux/portal/wifi/cap123/https/api.example.com/help\""));
        assert!(out.contains("target=\"_self\""));
        assert!(out.contains("href=\"https://other.org/x\""));
        assert!(out.contains("Remember Sign-In"));
        assert!(out.contains("Done"));
        assert!(out.contains("/_bar/remember"));
        assert!(out.contains("/_bar/done"));
        assert!(out.contains("http://satmux.router/satmux/"));
        assert!(!out.contains("X-Satmux-Token"));
    }

    #[test]
    fn curl_response_parser_skips_100_continue() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a=1\r\n\r\n<h1>Hi</h1>";
        let (code, hdrs, body) = parse_curl_http_response(raw);
        assert_eq!(code, 200);
        assert_eq!(hdrs.len(), 2);
        assert_eq!(body, b"<h1>Hi</h1>");
    }
}
