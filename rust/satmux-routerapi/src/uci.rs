//! `uci show` output, parsed the way routerapi.py's parse_uci_show does it.

use crate::json::{Obj, Value};

/// shlex.split (POSIX mode, no comments); None where Python raises ValueError.
pub fn shlex_split(s: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut tok = String::new();
    let mut in_tok = false;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if in_tok {
                    out.push(std::mem::take(&mut tok));
                    in_tok = false;
                }
            }
            '\\' => {
                tok.push(it.next()?);
                in_tok = true;
            }
            '\'' => {
                in_tok = true;
                loop {
                    match it.next()? {
                        '\'' => break,
                        n => tok.push(n),
                    }
                }
            }
            '"' => {
                in_tok = true;
                loop {
                    match it.next()? {
                        '"' => break,
                        '\\' => match it.next()? {
                            m @ ('"' | '\\') => tok.push(m),
                            m => {
                                tok.push('\\');
                                tok.push(m);
                            }
                        },
                        n => tok.push(n),
                    }
                }
            }
            c => {
                tok.push(c);
                in_tok = true;
            }
        }
    }
    if in_tok {
        out.push(tok);
    }
    Some(out)
}

fn word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// `^([\w-]+)\.([\w@\[\]-]+)(?:\.([\w-]+))?=(.*)$` -> (config, section, option, value)
fn split_line(line: &str) -> Option<(&str, &str, Option<&str>, &str)> {
    let a = line.find(|c: char| !word(c))?;
    if a == 0 || !line[a..].starts_with('.') {
        return None;
    }
    let cfg = &line[..a];
    let rest = &line[a + 1..];
    let b = rest.find(|c: char| !(word(c) || matches!(c, '@' | '[' | ']')))?;
    if b == 0 {
        return None;
    }
    let sec = &rest[..b];
    let rest = &rest[b..];
    if let Some(v) = rest.strip_prefix('=') {
        return Some((cfg, sec, None, v));
    }
    let rest = rest.strip_prefix('.')?;
    let c = rest.find(|c: char| !word(c))?;
    if c == 0 || !rest[c..].starts_with('=') {
        return None;
    }
    Some((cfg, sec, Some(&rest[..c]), &rest[c + 1..]))
}

/// `uci show` lines -> {"config.section": {".type": t, "option": "value" | [list]}}.
pub fn parse_uci_show(text: &str) -> Obj {
    let mut out = Obj::new();
    for line in text.lines() {
        let Some((cfg, sec, opt, val)) = split_line(line) else {
            continue;
        };
        let key = format!("{cfg}.{sec}");
        let mut vals: Vec<Value> = match shlex_split(val) {
            Some(v) if !v.is_empty() => v.into_iter().map(Value::Str).collect(),
            Some(_) => vec![Value::Str(String::new())],
            None => vec![Value::Str(val.to_string())],
        };
        if !out.contains(&key) {
            out.set(key.clone(), Obj::new());
        }
        let Some(Value::Obj(d)) = out.get_mut(&key) else {
            continue;
        };
        match opt {
            None => d.set(".type", vals.swap_remove(0)),
            Some(o) => d.set(
                o,
                if vals.len() > 1 {
                    Value::List(vals)
                } else {
                    vals.swap_remove(0)
                },
            ),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_quotes() {
        let text = "wireless.radio0=wifi-device\nwireless.radio0.channel='36'\n\
                    firewall.@zone[1].network='wan' 'wwan'\nsatmux.dev1.name='Alex'\\''s iPhone'\nbad line\n";
        let out = parse_uci_show(text);
        let r0 = out.get("wireless.radio0").unwrap().as_obj().unwrap();
        assert_eq!(r0.str(".type"), "wifi-device");
        assert_eq!(r0.str("channel"), "36");
        let z = out.get("firewall.@zone[1]").unwrap().as_obj().unwrap();
        assert_eq!(
            z.get("network"),
            Some(&Value::List(vec!["wan".into(), "wwan".into()]))
        );
        assert_eq!(
            out.get("satmux.dev1")
                .unwrap()
                .as_obj()
                .unwrap()
                .str("name"),
            "Alex's iPhone"
        );
        assert_eq!(out.0.len(), 3);
        assert_eq!(shlex_split("'open"), None);
        assert_eq!(
            shlex_split("a\\ b \"c\\d\""),
            Some(vec!["a b".to_string(), "c\\d".to_string()])
        );
    }
}
