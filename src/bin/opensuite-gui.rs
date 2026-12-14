//! GUI entry point for OpenSuite-rs (binary `opensuite-gui`).
//!
//! Identical to `opensuite` but, on Windows, built for the "windows" subsystem
//! so double-clicking the .exe opens the application window without a console.
//! With no arguments it launches the GUI; subcommands (run, scan, ca) still work.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    opensuite::cli_main().await
}
