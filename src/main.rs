//! Console entry point for OpenSuite-rs (binary `opensuite`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    opensuite::cli_main().await
}
