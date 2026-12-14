//! Desktop GUI launcher.
//!
//! OpenSuite-rs keeps its single web UI; the "GUI version" simply opens that UI
//! in a dedicated **application window** instead of a browser tab. The window is
//! a Chromium-family browser (Edge, Chrome, Brave, Chromium) started in `--app`
//! mode with its own isolated profile, so it looks and behaves like a standalone
//! app — no tabs, no address bar, its own taskbar entry — while reusing the
//! exact same interface and local API. When no such browser is found it falls
//! back to opening the default browser.
//!
//! This needs no heavyweight native toolkit (no WebView2 SDK, no GTK/WebKit) and
//! works the same on Windows, macOS and Linux.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};

/// Result of trying to open the UI.
pub enum Opened {
    /// A dedicated application window (we own the child process; its exit means
    /// the window was closed).
    Window(Child),
    /// The default browser was opened instead; we cannot track its lifetime.
    Browser,
}

/// Locates a Chromium-family browser able to host an app window.
/// `OPENSUITE_BROWSER` overrides the search with an explicit path.
pub fn find_browser() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OPENSUITE_BROWSER") {
        if !p.trim().is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    browser_candidates().into_iter().find(|p| p.exists())
}

#[cfg(target_os = "windows")]
fn browser_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    let bases: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .collect();
    for base in &bases {
        let b = PathBuf::from(base);
        v.push(b.join(r"Microsoft\Edge\Application\msedge.exe"));
        v.push(b.join(r"Google\Chrome\Application\chrome.exe"));
        v.push(b.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
        v.push(b.join(r"Chromium\Application\chrome.exe"));
    }
    v
}

#[cfg(target_os = "macos")]
fn browser_candidates() -> Vec<PathBuf> {
    [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn browser_candidates() -> Vec<PathBuf> {
    [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "microsoft-edge-stable",
        "brave-browser",
        "vivaldi-stable",
    ]
    .iter()
    .filter_map(|n| which(n))
    .collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Builds the command line that opens `url` as a standalone app window with an
/// isolated profile under `profile`.
pub fn app_command(browser: &Path, url: &str, profile: &Path) -> (PathBuf, Vec<String>) {
    (
        browser.to_path_buf(),
        vec![
            format!("--app={url}"),
            format!("--user-data-dir={}", profile.display()),
            "--window-size=1440,900".to_string(),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
            "--disable-features=Translate,DefaultBrowserPromptRefresh".to_string(),
        ],
    )
}

/// Opens the UI at `url` in a dedicated window, falling back to the default
/// browser. `profile` is a private browser profile directory we own.
pub fn open(url: &str, profile: &Path) -> std::io::Result<Opened> {
    if let Some(browser) = find_browser() {
        let _ = std::fs::create_dir_all(profile);
        let (prog, args) = app_command(&browser, url, profile);
        if let Ok(child) = Command::new(&prog).args(&args).spawn() {
            return Ok(Opened::Window(child));
        }
    }
    open_default(url)?;
    Ok(Opened::Browser)
}

/// Opens `url` with the operating system's default handler.
pub fn open_default(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        // `start` is a cmd builtin; the empty "" is the window title argument.
        Command::new("cmd").args(["/C", "start", "", url]).spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_command_is_well_formed() {
        let (prog, args) = app_command(
            Path::new("/usr/bin/google-chrome"),
            "http://127.0.0.1:5001/#token=abc",
            Path::new("/tmp/prof"),
        );
        assert_eq!(prog, PathBuf::from("/usr/bin/google-chrome"));
        assert_eq!(args[0], "--app=http://127.0.0.1:5001/#token=abc");
        assert!(args.iter().any(|a| a == "--user-data-dir=/tmp/prof"));
        assert!(args.iter().any(|a| a.starts_with("--window-size=")));
    }

    #[test]
    fn env_override_wins() {
        std::env::set_var("OPENSUITE_BROWSER", "/opt/my/browser");
        assert_eq!(find_browser(), Some(PathBuf::from("/opt/my/browser")));
        std::env::remove_var("OPENSUITE_BROWSER");
    }
}
