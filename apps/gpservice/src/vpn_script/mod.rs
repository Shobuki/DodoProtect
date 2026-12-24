#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
#[path = "privileged_unix.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "windows.rs"]
mod platform;
#[cfg(not(any(
  target_os = "linux",
  target_os = "freebsd",
  target_os = "openbsd",
  target_os = "macos",
  target_os = "windows"
)))]
#[path = "default.rs"]
mod platform;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd", test))]
mod selection;

mod host_routes;

pub(crate) use host_routes::{parse_hosts, HostRoutes};

pub(crate) struct NetworkHandler {
  pub builder: openconnect::VpnBuilder,
  pub host_routes: Option<std::sync::Arc<HostRoutes>>,
}

#[cfg(windows)]
pub(crate) fn builder(server: &str, cookie: &str, args: &gpapi::service::request::ConnectArgs) -> anyhow::Result<NetworkHandler> {
  let (builder, host_routes) = platform::builder(server, cookie, args)?;
  Ok(NetworkHandler { builder, host_routes })
}

#[cfg(not(windows))]
pub(crate) fn builder(server: &str, cookie: &str, args: &gpapi::service::request::ConnectArgs) -> anyhow::Result<NetworkHandler> {
  Ok(NetworkHandler {
    builder: platform::builder(server, cookie, args)?,
    host_routes: None,
  })
}
