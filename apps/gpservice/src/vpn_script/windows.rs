use std::sync::Arc;

use gpapi::service::request::ConnectArgs;
use openconnect::{Vpn, VpnBuilder};

use super::host_routes::{HostRoutes, parse_hosts};

pub(crate) fn builder(
  server: &str,
  cookie: &str,
  args: &ConnectArgs,
) -> anyhow::Result<(VpnBuilder, Option<Arc<HostRoutes>>)> {
  // Both host-only and portal routes/DNS use the same live controller. Keep
  // the optional wire/API handle for callers, but always provide it on Windows.
  let requested = args.windows_intermediate_hosts();
  let routes = HostRoutes::with_script(parse_hosts(requested)?, args.vpnc_script());
  let handler = routes.clone();
  let builder = Vpn::builder(server, cookie).network_configuration_handler(move |configuration| {
    match configuration.reason.as_str() {
      "connect" | "reconnect" => handler.apply(configuration),
      "disconnect" => handler.clear(),
      _ => Ok(()),
    }
  });
  Ok((builder, Some(routes)))
}
