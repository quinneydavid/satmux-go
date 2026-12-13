//! satmux.exe: the tray app. A menu with the state, Connect / Disconnect and Paste Link; the link
//! is kept in %APPDATA%\Satmux\link.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "satmux {}: the tray app runs on Windows (satmux-cli works anywhere)",
        satmux_windows::VERSION
    );
}

#[cfg(windows)]
fn main() {
    app::run();
}

#[cfg(windows)]
mod app {
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::Duration;

    use satmux_windows::win::{State, Tunnel};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MessageBoxW, PeekMessageW, TranslateMessage, MB_ICONWARNING, MB_OK, MSG,
        PM_REMOVE,
    };

    fn link_path() -> PathBuf {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("Satmux").join("link")
    }

    fn saved_link() -> Option<String> {
        std::fs::read_to_string(link_path())
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn alert(text: &str) {
        let (t, c) = (wide(text), wide("Satmux"));
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                t.as_ptr(),
                c.as_ptr(),
                MB_OK | MB_ICONWARNING,
            )
        };
    }

    /// The clipboard's text (CF_UNICODETEXT).
    fn clipboard() -> Option<String> {
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, OpenClipboard,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            let mut out = None;
            if !h.is_null() {
                let p = GlobalLock(h) as *const u16;
                if !p.is_null() {
                    let mut n = 0;
                    while *p.add(n) != 0 && n < 65_536 {
                        n += 1;
                    }
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                    GlobalUnlock(h);
                }
            }
            CloseClipboard();
            out
        }
    }

    /// A plain blue square, until the app has its real icon.
    fn icon(on: bool) -> Icon {
        let (r, g, b) = if on { (10, 132, 255) } else { (142, 142, 147) };
        let rgba: Vec<u8> = (0..32 * 32).flat_map(|_| [r, g, b, 255]).collect();
        Icon::from_rgba(rgba, 32, 32).expect("icon")
    }

    enum Done {
        Up(Result<Tunnel, String>),
    }

    pub fn run() {
        let status = MenuItem::new("Not Connected", false, None);
        let relay = MenuItem::new("", false, None);
        let toggle = MenuItem::new("Connect", saved_link().is_some(), None);
        let paste = MenuItem::new("Paste Link", true, None);
        let quit = MenuItem::new("Quit Satmux", true, None);
        let menu = Menu::new();
        let _ = menu.append_items(&[
            &status,
            &relay,
            &PredefinedMenuItem::separator(),
            &toggle,
            &paste,
            &PredefinedMenuItem::separator(),
            &quit,
        ]);
        relay.set_text(
            saved_link()
                .and_then(|l| satmux_windows::parse_link(&l).ok())
                .map(|l| l.name)
                .unwrap_or_default(),
        );
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Satmux")
            .with_icon(icon(false))
            .build()
            .expect("tray icon");

        let mut tunnel: Option<Tunnel> = None;
        let (tx, rx) = mpsc::channel::<Done>();
        let mut connecting = false;
        let events = MenuEvent::receiver();
        loop {
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            while let Ok(ev) = events.try_recv() {
                if ev.id == quit.id() {
                    if let Some(mut t) = tunnel.take() {
                        t.stop();
                    }
                    return;
                } else if ev.id == paste.id() {
                    match clipboard().map(|c| c.trim().to_string()) {
                        Some(c) if satmux_windows::parse_link(&c).is_ok() => {
                            let p = link_path();
                            let _ = std::fs::create_dir_all(p.parent().unwrap());
                            let _ = std::fs::write(&p, &c);
                            relay.set_text(
                                satmux_windows::parse_link(&c)
                                    .map(|l| l.name)
                                    .unwrap_or_default(),
                            );
                            toggle.set_enabled(true);
                        }
                        _ => alert("Not a satmux link."),
                    }
                } else if ev.id == toggle.id() {
                    if let Some(mut t) = tunnel.take() {
                        t.stop();
                        status.set_text("Not Connected");
                        toggle.set_text("Connect");
                        let _ = tray.set_icon(Some(icon(false)));
                    } else if !connecting {
                        if let Some(link) = saved_link() {
                            connecting = true;
                            status.set_text("Connecting…");
                            toggle.set_enabled(false);
                            let tx = tx.clone();
                            std::thread::spawn(move || {
                                let _ = tx.send(Done::Up(Tunnel::start(&link)));
                            });
                        }
                    }
                }
            }
            while let Ok(Done::Up(r)) = rx.try_recv() {
                connecting = false;
                toggle.set_enabled(true);
                match r {
                    Ok(t) => {
                        status.set_text("Connected");
                        relay.set_text(t.relay());
                        toggle.set_text("Disconnect");
                        let _ = tray.set_icon(Some(icon(true)));
                        tunnel = Some(t);
                    }
                    Err(e) => {
                        status.set_text("Not Connected");
                        alert(&e);
                    }
                }
            }
            if let Some(t) = &tunnel {
                if let State::Failed(_) | State::Off = t.state() {
                    status.set_text("Not Connected");
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
