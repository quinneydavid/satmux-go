//! Known plane Wi-Fi networks, auto-join, plane mode (keepalive + satellite-gap backoff),
//! and per-airline replay recipes — line for line with routerapi.py.

use crate::crypto;
use crate::json::{self, Obj, Value};
use crate::obj;
use crate::router::{
    Router, PLANE_GAP_BASE_BACKOFF, PLANE_GAP_MAX_BACKOFF, PLANE_KEEPALIVE_S, PLANE_KEEPALIVE_URL,
    PLANE_STATE, PLANE_WIFI, R, UPLINK_CACHE, WIFI_RELOAD,
};
use crate::sys::{jload, jload_obj};

#[derive(Debug, Clone, Copy)]
pub struct RecipeCfg {
    pub trim: bool,
    pub prefer_hint: bool,
    pub keepalive_s: i64,
    pub desktop_ua: bool,
}

impl Default for RecipeCfg {
    fn default() -> Self {
        Self {
            trim: false,
            prefer_hint: false,
            keepalive_s: PLANE_KEEPALIVE_S,
            desktop_ua: false,
        }
    }
}

pub fn plane_recipe_cfg(id: &str) -> Option<RecipeCfg> {
    let std = RecipeCfg {
        trim: true,
        prefer_hint: true,
        keepalive_s: 240,
        desktop_ua: false,
    };
    let fast_ka = RecipeCfg {
        trim: true,
        prefer_hint: true,
        keepalive_s: 180,
        desktop_ua: false,
    };
    match id {
        "sq-krisworld" | "tr-scoot" | "mh-connect" | "tg-skyconnect" | "ga-wifi" | "qf-free"
        | "va-inflight" | "nz-inflight" | "cx-wifi" | "br-evawifi" | "nh-wifi" | "jl-wifi"
        | "zg-zipair" | "ek-wifi" | "ek-onair" | "qr-oryx" | "ey-wifi" | "ay-nordicsky"
        | "aa-inflight" | "ac-wifi" => Some(std),
        "jx-galactic" => Some(RecipeCfg {
            trim: true,
            prefer_hint: false,
            keepalive_s: 240,
            desktop_ua: false,
        }),
        "lh-flynet" | "lx-connect" | "os-flynet" | "tk-wifi" => Some(fast_ka),
        "ua-united" => Some(RecipeCfg {
            trim: true,
            prefer_hint: true,
            keepalive_s: 240,
            desktop_ua: true,
        }),
        _ => None,
    }
}

/// Case-insensitive wildcard match supporting '*' (0+ chars) and '?' (1 char).
pub fn ssid_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut matched = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            matched = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            matched += 1;
            ti = matched;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn plane_num_i64(o: &Obj, k: &str) -> i64 {
    o.get(k).and_then(Value::num).unwrap_or(0.0) as i64
}

pub fn in_plane_gap(st_map: &Obj, uid: &str, ssid: &str, now: f64) -> bool {
    let key = format!("{uid}:{ssid}");
    let Some(cur) = st_map.get(&key).and_then(Value::as_obj) else {
        return false;
    };
    let fails = plane_num_i64(cur, "gap_fails");
    let next_probe = cur.get("next_probe_at").and_then(Value::num).unwrap_or(0.0);
    fails > 0 && now < next_probe
}

pub fn record_plane_gap(st_map: &mut Obj, uid: &str, ssid: &str, now: f64) {
    let key = format!("{uid}:{ssid}");
    let cur = st_map
        .get(&key)
        .and_then(Value::as_obj)
        .cloned()
        .unwrap_or_default();
    let fails = plane_num_i64(&cur, "gap_fails") + 1;
    let prev_since = plane_num_i64(&cur, "gap_since");
    let since = if prev_since != 0 {
        prev_since
    } else {
        now as i64
    };
    let shift = ((fails - 1).clamp(0, 10)) as u32;
    let delay = PLANE_GAP_MAX_BACKOFF.min(PLANE_GAP_BASE_BACKOFF << shift);
    let ka_at = plane_num_i64(&cur, "keepalive_at");
    st_map.set(
        key,
        Value::Obj(obj! {
            "keepalive_at" => ka_at,
            "gap_since" => since,
            "gap_fails" => fails,
            "next_probe_at" => (now as i64) + delay,
        }),
    );
}

impl Router<'_> {
    pub fn plane_wifi_entries(&self) -> Vec<Obj> {
        let Some(doc) = jload(self.s, PLANE_WIFI) else {
            return Vec::new();
        };
        let list = match doc {
            Value::List(l) => l,
            Value::Obj(o) => o
                .get("networks")
                .or_else(|| o.get("entries"))
                .and_then(Value::as_list)
                .cloned()
                .unwrap_or_default(),
            _ => return Vec::new(),
        };
        list.into_iter()
            .filter_map(|v| match v {
                Value::Obj(o) if !o.str("ssid").is_empty() => Some(o),
                _ => None,
            })
            .collect()
    }

    pub fn plane_wifi(&self, ssid: &str) -> Option<Obj> {
        if ssid.is_empty() {
            return None;
        }
        let entries = self.plane_wifi_entries();
        if entries.is_empty() {
            return None;
        }
        let low = ssid.to_lowercase();
        for e in &entries {
            let pat = e.str("ssid");
            if !pat.contains('*') && !pat.contains('?') && pat.to_lowercase() == low {
                return Some(e.clone());
            }
        }
        for e in &entries {
            let pat = e.str("ssid");
            if (pat.contains('*') || pat.contains('?')) && ssid_glob_match(pat, ssid) {
                return Some(e.clone());
            }
        }
        None
    }

    pub fn plane_recipe(&self, ssid: &str, fallback_id: &str) -> (String, RecipeCfg, String) {
        let entry = self.plane_wifi(ssid);
        let rid = entry
            .as_ref()
            .map(|e| e.str("recipe"))
            .filter(|s| !s.is_empty())
            .or_else(|| (!fallback_id.is_empty()).then_some(fallback_id))
            .unwrap_or("")
            .to_string();
        let cfg = if rid.is_empty() {
            RecipeCfg::default()
        } else {
            plane_recipe_cfg(&rid).unwrap_or_default()
        };
        let hint = entry
            .as_ref()
            .map(|e| e.str("portal").to_string())
            .unwrap_or_default();
        (rid, cfg, hint)
    }

    pub fn plane_state(&self) -> Obj {
        jload_obj(self.s, PLANE_STATE)
    }

    pub fn plane_state_clear(&self, uplink: Option<&str>, ssid: Option<&str>) {
        let mut st = self.plane_state();
        if st.0.is_empty() {
            return;
        }
        let before = st.0.len();
        st.0.retain(|(k, _)| {
            let drop_u = uplink.is_some_and(|u| k.starts_with(&format!("{u}:")));
            let drop_s = ssid.is_some_and(|s| k.ends_with(&format!(":{s}")));
            !(drop_u || drop_s)
        });
        if st.0.len() != before {
            let _ = self
                .s
                .write(PLANE_STATE, &json::dumps(&Value::Obj(st)), 0o644);
        }
    }

    pub fn known_network_entries(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (_, sec) in self.s.uci_show("satmux").iter() {
            let Some(sec) = sec.as_obj() else { continue };
            if sec.str(".type") == "network" && !sec.str("ssid").is_empty() {
                let ssid = sec.str("ssid").to_string();
                let key = sec.str("key").to_string();
                if let Some(slot) = out.iter_mut().find(|(s, _)| *s == ssid) {
                    slot.1 = key;
                } else {
                    out.push((ssid, key));
                }
            }
        }
        out
    }

    pub(crate) fn join_uplink_cfg(
        &self,
        uplink: &str,
        ssid: &str,
        pw: &str,
        radio: &str,
        save_known: bool,
    ) -> R<()> {
        let (sec, network) = match uplink {
            "wifi2" => ("satmux_sta2", "wwan2"),
            _ => ("satmux_sta", "wwan"),
        };
        let enc = if pw.is_empty() { "none" } else { "psk2" };
        let mac = self.sta_mac(uplink);
        let mac_opt = if uplink == "wifi2" {
            "sta2_mac"
        } else {
            "sta_mac"
        };
        for (k, v) in [
            ("", "wifi-iface"),
            ("device", radio),
            ("mode", "sta"),
            ("network", network),
            ("ssid", ssid),
            ("encryption", enc),
            ("macaddr", &mac),
            ("disabled", "0"),
        ] {
            self.s.uci(&[
                "set",
                &format!(
                    "wireless.{sec}{}={v}",
                    if k.is_empty() {
                        String::new()
                    } else {
                        format!(".{k}")
                    }
                ),
            ]);
        }
        self.s
            .uci(&["set", &format!("satmux.main.{mac_opt}={mac}")]);
        if !pw.is_empty() {
            self.s.uci(&["set", &format!("wireless.{sec}.key={pw}")]);
        } else {
            self.s.uci(&["delete", &format!("wireless.{sec}.key")]);
        }
        if uplink == "wifi2" {
            self.s
                .uci(&["set", &format!("wireless.{radio}.disabled=0")]);
        } else {
            self.place_aps(Some(radio));
        }
        if save_known
            && !self
                .known_networks()
                .iter()
                .any(|n| n.as_str() == Some(ssid))
        {
            let nsec = format!("net_{}", &crypto::hex(&crypto::sha1(ssid.as_bytes()))[..10]);
            self.s.uci(&["set", &format!("satmux.{nsec}=network")]);
            self.s.uci(&["set", &format!("satmux.{nsec}.ssid={ssid}")]);
            if !pw.is_empty() {
                self.s.uci(&["set", &format!("satmux.{nsec}.key={pw}")]);
            }
        }
        self.s.uci(&["commit", "wireless"]);
        self.s.uci(&["commit", "satmux"]);
        self.portal_proxy_close(uplink);
        self.plane_state_clear(Some(uplink), None);
        self.s.write(UPLINK_CACHE, "{}", 0o644)?;
        self.s.spawn(&[WIFI_RELOAD]);
        Ok(())
    }

    pub fn auto_join_plane(&self) -> R<Value> {
        if !self.flag("satmux.main.join_plane", true) {
            return Ok(Value::Null);
        }
        if self.plane_wifi_entries().is_empty() {
            return Ok(Value::Null);
        }
        let rstate = self.reach().str("state").to_string();
        if self.login_status()?.is_some() || rstate == "blocked" || rstate == "direct" {
            return Ok(Value::Null);
        }
        let usb = self.usb_radio();
        for (uid, iface) in [("wifi", "wwan"), ("wifi2", "wwan2")] {
            if uid == "wifi2" && usb.is_none() {
                continue;
            }
            let (dev, up) = self.iface_device(iface);
            if dev.as_deref().is_some_and(|d| !d.is_empty()) && up {
                return Ok(Value::Null);
            }
        }
        let known_map = self.known_network_entries();
        let join_known = self.flag("satmux.main.join_known", true);
        let mut uplink_order: Vec<&str> = Vec::new();
        if !self.radios().is_empty() {
            uplink_order.push("wifi");
        }
        if usb.is_some() {
            uplink_order.push("wifi2");
        }
        for uid in uplink_order {
            let sec = if uid == "wifi2" {
                "satmux_sta2"
            } else {
                "satmux_sta"
            };
            let cur_ssid = self.opt(&format!("wireless.{sec}.ssid"), "");
            let cur_disabled = self.opt(&format!("wireless.{sec}.disabled"), "0") == "1";
            let scanned = self.scan(uid);
            let nets: Vec<Obj> = scanned
                .as_obj()
                .and_then(|o| o.get("networks"))
                .and_then(Value::as_list)
                .map(|l| l.iter().filter_map(Value::as_obj).cloned().collect())
                .unwrap_or_default();
            if nets.is_empty() {
                continue;
            }
            // Existing user choice on this uplink still in range: keep it.
            if !cur_ssid.is_empty()
                && !cur_disabled
                && nets.iter().any(|n| n.str("ssid") == cur_ssid)
            {
                return Ok(Value::Null);
            }
            // User-joined known networks win when join_known is on.
            if join_known && !known_map.is_empty() {
                let mut best_k: Option<(&Obj, &str)> = None;
                for n in &nets {
                    let s = n.str("ssid");
                    let Some((_, k_pw)) = known_map.iter().find(|(ks, _)| ks == s) else {
                        continue;
                    };
                    let secure = n.get("secure").is_some_and(Value::truthy);
                    if secure && k_pw.is_empty() {
                        continue;
                    }
                    if self
                        .plane_wifi(s)
                        .is_some_and(|p| p.str("kind") == "intranet-only")
                    {
                        continue;
                    }
                    let sig = n.get("signal").and_then(Value::num).unwrap_or(0.0);
                    if best_k.is_none_or(|(b, _)| {
                        sig > b.get("signal").and_then(Value::num).unwrap_or(0.0)
                    }) {
                        best_k = Some((n, k_pw.as_str()));
                    }
                }
                if let Some((bk, k_pw)) = best_k {
                    let k_ssid = bk.str("ssid").to_string();
                    if cur_ssid == k_ssid && !cur_disabled {
                        return Ok(Value::Null);
                    }
                    let radio = if uid == "wifi2" {
                        usb.clone().unwrap_or_default()
                    } else {
                        let radios = self.radios();
                        let band = bk.get("band").and_then(Value::num).unwrap_or(2.0);
                        radios
                            .iter()
                            .find(|r| f64::from(self.radio_band(r)) == band)
                            .or(radios.first())
                            .cloned()
                            .unwrap_or_else(|| "radio0".into())
                    };
                    self.join_uplink_cfg(uid, &k_ssid, k_pw, &radio, false)?;
                    return Ok(Value::Obj(
                        obj! {"uplink" => uid, "ssid" => k_ssid, "known" => true},
                    ));
                }
            }
            // Pick strongest open known plane SSID with kind == "internet".
            let mut best_p: Option<(&Obj, Obj)> = None;
            for n in &nets {
                if n.get("secure").is_some_and(Value::truthy) {
                    continue;
                }
                let Some(p) = self.plane_wifi(n.str("ssid")) else {
                    continue;
                };
                if p.str("kind") != "internet" {
                    continue;
                }
                let sig = n.get("signal").and_then(Value::num).unwrap_or(0.0);
                if best_p
                    .as_ref()
                    .is_none_or(|(b, _)| sig > b.get("signal").and_then(Value::num).unwrap_or(0.0))
                {
                    best_p = Some((n, p));
                }
            }
            let Some((bn, bp)) = best_p else {
                continue;
            };
            let p_ssid = bn.str("ssid").to_string();
            if cur_ssid == p_ssid && !cur_disabled {
                return Ok(Value::Null);
            }
            let radio = if uid == "wifi2" {
                usb.clone().unwrap_or_default()
            } else {
                let radios = self.radios();
                let band = bn.get("band").and_then(Value::num).unwrap_or(2.0);
                radios
                    .iter()
                    .find(|r| f64::from(self.radio_band(r)) == band)
                    .or(radios.first())
                    .cloned()
                    .unwrap_or_else(|| "radio0".into())
            };
            self.join_uplink_cfg(uid, &p_ssid, "", &radio, false)?;
            let airline = bp.str("airline").to_string();
            let msg = format!("joined plane Wi-Fi {p_ssid} ({airline})");
            self.s.run(&["logger", "-t", "satmux", &msg], None, 20.0);
            return Ok(Value::Obj(
                obj! {"uplink" => uid, "ssid" => p_ssid, "airline" => airline},
            ));
        }
        Ok(Value::Null)
    }

    pub fn plane_maintain(&self) -> R<Vec<(String, &'static str)>> {
        if self.plane_wifi_entries().is_empty() {
            return Ok(Vec::new());
        }
        let now = self.s.now();
        let usb = self.usb_radio();
        let mut st_map = self.plane_state();
        let mut dirty = false;
        let mut probed: Vec<(String, &'static str)> = Vec::new();
        let in_login = self.login_status()?;
        for (uid, sec, iface) in [
            ("wifi", "satmux_sta", "wwan"),
            ("wifi2", "satmux_sta2", "wwan2"),
        ] {
            if uid == "wifi2" && usb.is_none() {
                continue;
            }
            let ssid = self.opt(&format!("wireless.{sec}.ssid"), "");
            let Some(plane) = self.plane_wifi(&ssid) else {
                continue;
            };
            let (dev_opt, up) = self.iface_device(iface);
            let Some(dev) = dev_opt.filter(|d| !d.is_empty() && up) else {
                continue;
            };
            if plane.str("kind") == "intranet-only" {
                probed.push((uid.to_string(), "intranet"));
                continue;
            }
            if let Some(ref l) = in_login {
                if l.dev == dev || l.uplink.as_deref() == Some(uid) {
                    continue;
                }
            }
            let key = format!("{uid}:{ssid}");
            let cur = st_map
                .get(&key)
                .and_then(Value::as_obj)
                .cloned()
                .unwrap_or_default();
            let gap_fails = plane_num_i64(&cur, "gap_fails");
            let next_probe = plane_num_i64(&cur, "next_probe_at");
            if gap_fails > 0 && now < next_probe as f64 {
                probed.push((uid.to_string(), "gap"));
                continue;
            }
            self.clear_offline_dns()?;
            let cap = self.captive(&dev);
            if cap == "down" {
                record_plane_gap(&mut st_map, uid, &ssid, now);
                dirty = true;
                probed.push((uid.to_string(), "gap"));
            } else if cap == "portal" {
                probed.push((uid.to_string(), "portal"));
                if gap_fails > 0 || plane_num_i64(&cur, "gap_since") != 0 || next_probe != 0 {
                    st_map.set(
                        key,
                        Value::Obj(obj! {
                            "keepalive_at" => plane_num_i64(&cur, "keepalive_at"),
                            "gap_since" => 0i64,
                            "gap_fails" => 0i64,
                            "next_probe_at" => 0i64,
                        }),
                    );
                    dirty = true;
                }
            } else {
                probed.push((uid.to_string(), "online"));
                let (_, rcfg, _) = self.plane_recipe(&ssid, "");
                let ka_interval = if rcfg.keepalive_s > 0 {
                    rcfg.keepalive_s
                } else {
                    PLANE_KEEPALIVE_S
                };
                let mut ka_at = plane_num_i64(&cur, "keepalive_at");
                let mut ka_changed = false;
                if ka_at == 0 {
                    ka_at = now as i64;
                    ka_changed = true;
                } else if (now - ka_at as f64) >= ka_interval as f64 {
                    self.s.run(
                        &[
                            "curl",
                            "-s",
                            "-I",
                            "-o",
                            "/dev/null",
                            "--interface",
                            &dev,
                            "--max-time",
                            "6",
                            PLANE_KEEPALIVE_URL,
                        ],
                        None,
                        8.0,
                    );
                    ka_at = now as i64;
                    ka_changed = true;
                }
                if gap_fails > 0
                    || plane_num_i64(&cur, "gap_since") != 0
                    || next_probe != 0
                    || ka_changed
                {
                    st_map.set(
                        key,
                        Value::Obj(obj! {
                            "keepalive_at" => ka_at,
                            "gap_since" => 0i64,
                            "gap_fails" => 0i64,
                            "next_probe_at" => 0i64,
                        }),
                    );
                    dirty = true;
                }
            }
        }
        if dirty {
            self.s
                .write(PLANE_STATE, &json::dumps(&Value::Obj(st_map)), 0o644)?;
        }
        Ok(probed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_case_insensitively() {
        assert!(ssid_glob_match("ANA-WiFi-Service*", "ANA-WiFi-Service2"));
        assert!(ssid_glob_match("ANA-WiFi-Service*", "ana-wifi-service"));
        assert!(ssid_glob_match("JSX*Starlink*", "JSX Free Starlink WiFi"));
        assert!(ssid_glob_match(
            "AirNZ_Inflight?WiFi",
            "AirNZ_Inflight_WiFi"
        ));
        assert!(!ssid_glob_match("JSX*Starlink*", "Hotel-Guest"));
    }

    #[test]
    fn gap_backoff_doubles_and_caps() {
        let mut st = Obj::new();
        let t0 = 1_800_000_000.0;
        let expected = [60, 120, 240, 480, 600, 600];
        for (i, want) in expected.iter().enumerate() {
            record_plane_gap(&mut st, "wifi", "KrisWorld", t0 + (i as f64) * 1000.0);
            let cur = st.get("wifi:KrisWorld").unwrap().as_obj().unwrap();
            assert_eq!(plane_num_i64(cur, "gap_fails"), (i + 1) as i64);
            assert_eq!(
                plane_num_i64(cur, "next_probe_at"),
                (t0 as i64) + (i as i64) * 1000 + *want
            );
            assert!(in_plane_gap(
                &st,
                "wifi",
                "KrisWorld",
                t0 + (i as f64) * 1000.0 + (*want as f64) - 1.0
            ));
            assert!(!in_plane_gap(
                &st,
                "wifi",
                "KrisWorld",
                t0 + (i as f64) * 1000.0 + (*want as f64)
            ));
        }
    }
}
