#[cfg(not(windows))]
mod background;
#[cfg(not(windows))]
#[path = "cli.rs"]
mod cli;
#[cfg(windows)]
#[path = "cli_windows.rs"]
mod cli;
mod connect;
#[cfg(not(windows))]
mod dashboard;
#[cfg(not(windows))]
mod diagnostics;
#[cfg(not(windows))]
mod disconnect;
#[cfg(not(windows))]
mod hip;
#[cfg(not(windows))]
mod launch_gui;
#[cfg(not(windows))]
mod profiles;
mod session;
#[cfg(windows)]
mod windows_service;

#[cfg(not(windows))]
pub(crate) const GP_CLIENT_LOCK_FILE: &str = "/var/run/gpclient.lock";

#[tokio::main]
async fn main() {
  cli::run().await;
}
