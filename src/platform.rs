//! Small platform helpers: system theme, title bar colour, recycle bin.

/// Whether the desktop is set to light mode for applications.
pub fn system_prefers_light() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
            REG_DWORD,
        };
        let path: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
        let name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
        let mut key: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                KEY_READ,
                &mut key,
            )
        };
        if rc != 0 {
            return true;
        }
        let mut value: u32 = 1;
        let mut size: u32 = 4;
        let mut ty: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                &mut value as *mut u32 as *mut u8,
                &mut size,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != 0 || ty != REG_DWORD {
            return true;
        }
        value != 0
    }
    #[cfg(not(windows))]
    {
        use std::sync::atomic::Ordering;
        linux_theme::READ.call_once(|| {
            linux_theme::LIGHT.store(linux_theme::read().unwrap_or(true), Ordering::Relaxed);
        });
        linux_theme::LIGHT.load(Ordering::Relaxed)
    }
}

/// Repaint `ctx` when the desktop switches between light and dark. Windows
/// reports this through winit, so only other systems need a watcher.
pub fn watch_system_theme(ctx: &eframe::egui::Context) {
    #[cfg(not(windows))]
    linux_theme::watch(ctx.clone());
    #[cfg(windows)]
    let _ = ctx;
}

/// Check the theme again, for desktops whose changes the watcher never hears
/// about. Call when the window regains focus.
pub fn refresh_system_theme(ctx: &eframe::egui::Context) {
    #[cfg(not(windows))]
    linux_theme::refresh(ctx.clone());
    #[cfg(windows)]
    let _ = ctx;
}

/// Stop the watcher started by [`watch_system_theme`].
pub fn stop_watching_system_theme() {
    #[cfg(not(windows))]
    linux_theme::stop();
}

/// The colour scheme from the XDG settings portal, which GNOME, KDE and
/// others implement. winit does not report it on Linux.
#[cfg(not(windows))]
mod linux_theme {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, Once};

    pub static LIGHT: AtomicBool = AtomicBool::new(true);
    pub static READ: Once = Once::new();
    static MONITOR: Mutex<Option<Child>> = Mutex::new(None);

    const PORTAL: [&str; 5] = [
        "--session",
        "--dest",
        "org.freedesktop.portal.Desktop",
        "--object-path",
        "/org/freedesktop/portal/desktop",
    ];

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program).args(args).stderr(Stdio::null()).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// `<uint32 1>` is dark and 2 light. 0 is "no preference", which older
    /// and lighter desktops report even with a dark theme, so it says nothing.
    fn parse_portal(text: &str) -> Option<bool> {
        match text.split("uint32 ").nth(1)?.chars().next()? {
            '1' => Some(false),
            '2' => Some(true),
            _ => None,
        }
    }

    /// Dark themes say so in their name ("Adwaita-dark", "BreezeDark").
    fn light_by_name(theme: &str) -> Option<bool> {
        let theme = theme.trim().trim_matches('\'').to_ascii_lowercase();
        (!theme.is_empty()).then(|| !theme.contains("dark"))
    }

    /// The colour scheme name in KDE's `kdeglobals`.
    fn kde_scheme() -> Option<String> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".config")))?;
        let text = std::fs::read_to_string(config.join("kdeglobals")).ok()?;
        text.lines().find_map(|l| l.strip_prefix("ColorScheme=").map(str::to_string))
    }

    /// The theme name, for desktops without a colour scheme setting.
    fn theme_name() -> Option<String> {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_ascii_uppercase();
        if desktop.contains("KDE") {
            return kde_scheme();
        }
        if desktop.contains("XFCE") {
            return output("xfconf-query", &["-c", "xsettings", "-p", "/Net/ThemeName"]);
        }
        let schema = if desktop.contains("CINNAMON") {
            "org.cinnamon.desktop.interface"
        } else if desktop.contains("MATE") {
            "org.mate.interface"
        } else {
            "org.gnome.desktop.interface"
        };
        output("gsettings", &["get", schema, "gtk-theme"])
    }

    /// Whether light mode is wanted, if the desktop says: the portal (GNOME,
    /// KDE, COSMIC…), then GNOME's setting, then the theme's name.
    pub fn read() -> Option<bool> {
        let mut args = vec!["call"];
        args.extend(PORTAL);
        args.extend([
            "--method",
            "org.freedesktop.portal.Settings.Read",
            "org.freedesktop.appearance",
            "color-scheme",
        ]);
        output("gdbus", &args)
            .and_then(|t| parse_portal(&t))
            .or_else(|| {
                let scheme = output("gsettings", &["get", "org.gnome.desktop.interface", "color-scheme"])?;
                if scheme.contains("prefer-dark") {
                    Some(false)
                } else {
                    scheme.contains("prefer-light").then_some(true)
                }
            })
            .or_else(|| theme_name().and_then(|t| light_by_name(&t)))
    }

    /// Read again off the UI thread, for desktops that send no signal.
    pub fn refresh(ctx: eframe::egui::Context) {
        std::thread::spawn(move || {
            let light = read().unwrap_or(true);
            READ.call_once(|| {});
            if LIGHT.swap(light, Ordering::Relaxed) != light {
                ctx.request_repaint();
            }
        });
    }

    pub fn watch(ctx: eframe::egui::Context) {
        let mut monitor = MONITOR.lock().unwrap();
        if monitor.is_some() {
            return;
        }
        let spawned = Command::new("gdbus")
            .arg("monitor")
            .args(PORTAL)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = spawned else { return };
        let Some(out) = child.stdout.take() else { return };
        *monitor = Some(child);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if !(line.contains("SettingChanged") && line.contains("'color-scheme'")) {
                    continue;
                }
                if let Some(light) = parse_portal(&line) {
                    READ.call_once(|| {});
                    LIGHT.store(light, Ordering::Relaxed);
                    ctx.request_repaint();
                }
            }
        });
    }

    pub fn stop() {
        if let Some(mut child) = MONITOR.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{light_by_name, parse_portal};

        #[test]
        fn portal_replies() {
            assert_eq!(parse_portal("(<<uint32 1>>,)"), Some(false));
            assert_eq!(parse_portal("(<<uint32 2>>,)"), Some(true));
            assert_eq!(parse_portal("(<<uint32 0>>,)"), None);
            assert_eq!(parse_portal("Error: no portal"), None);
        }

        #[test]
        fn theme_names() {
            assert_eq!(light_by_name("'Yaru-dark'\n"), Some(false));
            assert_eq!(light_by_name("BreezeDark"), Some(false));
            assert_eq!(light_by_name("Adwaita"), Some(true));
            assert_eq!(light_by_name("''"), None);
        }
    }
}

/// Title-bar colours: dark mode flag, caption background, caption text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleBar {
    pub dark: bool,
    pub caption: (u8, u8, u8),
    pub text: (u8, u8, u8),
}

static MAIN_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
static LAST_TITLE_BAR: std::sync::Mutex<Option<TitleBar>> = std::sync::Mutex::new(None);

/// Remember the app window (from eframe), so the title bar can be styled
/// without searching for it.
pub fn set_main_window(hwnd: isize) {
    MAIN_HWND.store(hwnd, std::sync::atomic::Ordering::Relaxed);
}

/// The colours most recently requested for the title bar (tests use this;
/// the DWM itself can't be inspected headlessly).
pub fn last_title_bar() -> Option<TitleBar> {
    *LAST_TITLE_BAR.lock().unwrap()
}

/// Paint the native title bar to match the app theme: dark-mode frame,
/// caption colour and caption text colour (Windows 11; Windows 10 honours
/// the dark-mode flag only).
pub fn apply_title_bar(bar: TitleBar) {
    *LAST_TITLE_BAR.lock().unwrap() = Some(bar);
    #[cfg(windows)]
    {
        let Some(hwnd) = find_main_window() else { return };
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        let set = |attr: u32, value: u32| unsafe {
            DwmSetWindowAttribute(hwnd, attr, &value as *const u32 as *const core::ffi::c_void, 4);
        };
        // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (19 on builds before 20H1).
        for attr in [20u32, 19] {
            set(attr, bar.dark as u32);
        }
        // COLORREF is 0x00BBGGRR. 35 = DWMWA_CAPTION_COLOR, 36 = DWMWA_TEXT_COLOR.
        let rgb = |(r, g, b): (u8, u8, u8)| (r as u32) | ((g as u32) << 8) | ((b as u32) << 16);
        set(35, rgb(bar.caption));
        set(36, rgb(bar.text));
        // 33 = DWMWA_WINDOW_CORNER_PREFERENCE, 2 = round: the custom title
        // bar must not cost the window its Windows 11 corners.
        set(33, 2);
    }
}

/// SuperZip's main window (the first visible top-level window we own).
#[cfg(windows)]
pub fn main_window() -> Option<windows_sys::Win32::Foundation::HWND> {
    find_main_window()
}

#[cfg(windows)]
fn find_main_window() -> Option<windows_sys::Win32::Foundation::HWND> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    let known = MAIN_HWND.load(std::sync::atomic::Ordering::Relaxed);
    if known != 0 {
        return Some(known as HWND);
    }
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
    };

    struct Search {
        pid: u32,
        found: Option<HWND>,
    }

    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> i32 {
        let search = &mut *(lparam as *mut Search);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == search.pid {
            search.found = Some(hwnd);
            return 0;
        }
        1
    }

    let mut search = Search {
        pid: std::process::id(),
        found: None,
    };
    unsafe {
        EnumWindows(Some(callback), &mut search as *mut Search as LPARAM);
    }
    search.found
}

/// Open a web address in the default browser (or mail client for
/// `mailto:`). Only these schemes are accepted; anything else is refused.
pub fn open_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if !["http://", "https://", "ftp://", "mailto:"].iter().any(|s| lower.starts_with(s))
        || url.chars().any(|c| c.is_control())
    {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        rc as isize > 32
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn().is_ok()
    }
}

/// Move a file to the Recycle Bin. Returns `false` when unsupported.
pub fn move_to_recycle_bin(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::{
            SHFileOperationW, FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_SILENT,
            SHFILEOPSTRUCTW,
        };
        let mut from: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().collect();
        from.push(0);
        from.push(0);
        let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
        op.wFunc = FO_DELETE as u32;
        op.pFrom = from.as_ptr();
        op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT) as u16;
        let rc = unsafe { SHFileOperationW(&mut op) };
        rc == 0 && op.fAnyOperationsAborted == 0
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// False when Windows "Animation effects" is turned off (Settings >
/// Accessibility > Visual effects); SuperZip then drops movement.
pub fn system_animations_enabled() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION,
        };
        let mut on: i32 = 1;
        // SAFETY: SPI_GETCLIENTAREAANIMATION writes a BOOL into `on`.
        let ok = unsafe {
            SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &mut on as *mut i32 as *mut _, 0)
        };
        ok == 0 || on != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}
