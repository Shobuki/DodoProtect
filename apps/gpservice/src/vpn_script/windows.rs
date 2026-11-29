use std::{
  io,
  net::Ipv4Addr,
  path::PathBuf,
  process::Command,
  sync::{Arc, Mutex},
};

use gpapi::service::request::ConnectArgs;
use openconnect::{NetworkConfiguration, Vpn, VpnBuilder};

#[derive(Clone)]
struct HostRouteSession {
  host: Ipv4Addr,
  tunnel_address: Ipv4Addr,
  netmask: Ipv4Addr,
  interface_index: u32,
  route_added: bool,
  address_configured: bool,
}

pub(crate) fn builder(server: &str, cookie: &str, args: &ConnectArgs) -> anyhow::Result<VpnBuilder> {
  let Some(host) = args.windows_intermediate_host() else {
    return Ok(Vpn::builder(server, cookie).script_path(args.vpnc_script()));
  };
  let host = host.parse::<Ipv4Addr>()?;
  anyhow::ensure!(
    !host.is_unspecified() && !host.is_multicast(),
    "Intermediate host must be a unicast IPv4 address"
  );

  let session = Arc::new(Mutex::new(None::<HostRouteSession>));
  Ok(Vpn::builder(server, cookie).network_configuration_handler(
    move |configuration| match configuration.reason.as_str() {
      "connect" | "reconnect" => connect_host_route(configuration, host, &session),
      "disconnect" => disconnect_host_route(&session),
      _ => Ok(()),
    },
  ))
}

fn connect_host_route(
  configuration: &NetworkConfiguration,
  host: Ipv4Addr,
  session: &Mutex<Option<HostRouteSession>>,
) -> io::Result<()> {
  let mut current = session
    .lock()
    .map_err(|_| io::Error::other("Intermediate route state is unavailable"))?;

  let interface_index = value(configuration, "TUNIDX")?
    .parse::<u32>()
    .ok()
    .filter(|index| *index > 0)
    .ok_or_else(|| invalid_configuration("TUNIDX must be a positive interface index"))?;
  let tunnel_address = parse_ipv4(configuration, "INTERNAL_IP4_ADDRESS")?;
  let netmask = optional_value(configuration, "INTERNAL_IP4_NETMASK")
    .filter(|value| !value.is_empty())
    .unwrap_or("255.255.255.255")
    .parse::<Ipv4Addr>()
    .map_err(|_| invalid_configuration("INTERNAL_IP4_NETMASK is invalid"))?;

  if let Some(mtu) = optional_value(configuration, "INTERNAL_IP4_MTU").filter(|value| !value.is_empty()) {
    let mtu = mtu
      .parse::<u32>()
      .map_err(|_| invalid_configuration("INTERNAL_IP4_MTU is invalid"))?;
    if mtu != 0 {
      if !(576..=9000).contains(&mtu) {
        return Err(invalid_configuration("INTERNAL_IP4_MTU is outside the supported range"));
      }
      run_netsh(&[
        "interface".to_owned(),
        "ipv4".to_owned(),
        "set".to_owned(),
        "subinterface".to_owned(),
        interface_index.to_string(),
        format!("mtu={mtu}"),
        "store=active".to_owned(),
      ])?;
    }
  }

  let route = HostRouteSession {
    host,
    tunnel_address,
    netmask,
    interface_index,
    route_added: false,
    address_configured: false,
  };
  if let Some(previous) = current.as_ref() {
    if previous.interface_index != interface_index || previous.host != host {
      return Err(invalid_configuration(
        "The intermediate host or Wintun interface changed during rekey; reconnect the VPN session",
      ));
    }
    if previous.tunnel_address == tunnel_address && previous.netmask == netmask {
      return Ok(());
    }

    let previous = previous.clone();
    if previous.route_added {
      delete_host_route(&previous)?;
    }
    if previous.address_configured {
      if let Err(error) = delete_tunnel_address(&previous) {
        if previous.route_added {
          if let Err(restore_error) = add_host_route(&previous) {
            log::error!("Could not restore intermediate-host route after rekey setup failed: {restore_error}");
          }
        }
        return Err(error);
      }
    }

    if let Err(error) = configure_tunnel_address(&route) {
      restore_previous_route(&previous);
      return Err(error);
    }
    let mut updated = HostRouteSession {
      address_configured: true,
      ..route
    };
    if let Err(error) = add_host_route(&updated) {
      restore_previous_route(&previous);
      return Err(error);
    }
    updated.route_added = true;
    *current = Some(updated);
    log::info!(
      "Intermediate-host route rekeyed: updated Wintun address and kept only route {}/32 through interface {}",
      host,
      interface_index
    );
    return Ok(());
  }

  configure_tunnel_address(&route)?;
  let route = HostRouteSession {
    address_configured: true,
    ..route
  };
  if let Err(error) = add_host_route(&route) {
    if let Err(cleanup_error) = delete_tunnel_address(&route) {
      log::warn!("Could not roll back the Wintun address after route setup failed: {cleanup_error}");
    }
    return Err(error);
  }
  let route = HostRouteSession {
    route_added: true,
    ..route
  };

  log::info!(
    "Intermediate-host mode configured: Windows DNS and portal routes were left unchanged; added route {}/32 through Wintun interface {}",
    host,
    interface_index
  );
  *current = Some(route);
  Ok(())
}

fn configure_tunnel_address(route: &HostRouteSession) -> io::Result<()> {
  run_netsh(&[
    "interface".to_owned(),
    "ip".to_owned(),
    "set".to_owned(),
    "address".to_owned(),
    route.interface_index.to_string(),
    "static".to_owned(),
    route.tunnel_address.to_string(),
    route.netmask.to_string(),
    "store=active".to_owned(),
  ])
}

fn restore_previous_route(previous: &HostRouteSession) {
  if let Err(error) = configure_tunnel_address(previous) {
    log::error!("Could not restore previous Wintun address after rekey setup failed: {error}");
    return;
  }
  if previous.route_added {
    if let Err(error) = add_host_route(previous) {
      log::error!("Could not restore previous intermediate-host route after rekey setup failed: {error}");
    }
  }
}

fn disconnect_host_route(session: &Mutex<Option<HostRouteSession>>) -> io::Result<()> {
  let mut current = session
    .lock()
    .map_err(|_| io::Error::other("Intermediate route state is unavailable"))?;
  let Some(route) = current.as_mut() else {
    return Ok(());
  };

  let mut errors = Vec::new();
  if route.route_added {
    match delete_host_route(route) {
      Ok(()) => route.route_added = false,
      Err(error) => errors.push(format!("could not remove the intermediate-host route: {error}")),
    }
  }
  if route.address_configured {
    match delete_tunnel_address(route) {
      Ok(()) => route.address_configured = false,
      Err(error) => errors.push(format!("could not remove the Wintun IPv4 address: {error}")),
    }
  }
  if !route.route_added && !route.address_configured {
    *current = None;
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(io::Error::other(errors.join("; ")))
  }
}

fn add_host_route(route: &HostRouteSession) -> io::Result<()> {
  run_route(&[
    "add".to_owned(),
    route.host.to_string(),
    "mask".to_owned(),
    "255.255.255.255".to_owned(),
    route.tunnel_address.to_string(),
    "metric".to_owned(),
    "1".to_owned(),
    "if".to_owned(),
    route.interface_index.to_string(),
  ])
}

fn delete_host_route(route: &HostRouteSession) -> io::Result<()> {
  run_route(&[
    "delete".to_owned(),
    route.host.to_string(),
    "mask".to_owned(),
    "255.255.255.255".to_owned(),
    route.tunnel_address.to_string(),
    "if".to_owned(),
    route.interface_index.to_string(),
  ])
}

fn delete_tunnel_address(route: &HostRouteSession) -> io::Result<()> {
  run_netsh(&[
    "interface".to_owned(),
    "ipv4".to_owned(),
    "delete".to_owned(),
    "address".to_owned(),
    route.interface_index.to_string(),
    route.tunnel_address.to_string(),
    "gateway=all".to_owned(),
  ])
}

fn run_netsh(arguments: &[String]) -> io::Result<()> {
  run_system_command("netsh.exe", arguments)
}

fn run_route(arguments: &[String]) -> io::Result<()> {
  run_system_command("route.exe", arguments)
}

fn run_system_command(executable: &str, arguments: &[String]) -> io::Result<()> {
  let output = Command::new(system_executable(executable)).args(arguments).output()?;
  if output.status.success() {
    return Ok(());
  }

  let detail = if output.stderr.is_empty() {
    &output.stdout
  } else {
    &output.stderr
  };
  let detail = String::from_utf8_lossy(detail).trim().to_owned();
  Err(io::Error::other(if detail.is_empty() {
    format!("{executable} failed with {}", output.status)
  } else {
    format!("{executable} failed: {detail}")
  }))
}

fn system_executable(name: &str) -> PathBuf {
  std::env::var_os("SystemRoot")
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    .join("System32")
    .join(name)
}

fn value<'a>(configuration: &'a NetworkConfiguration, name: &str) -> io::Result<&'a str> {
  optional_value(configuration, name)
    .filter(|value| !value.is_empty())
    .ok_or_else(|| invalid_configuration(&format!("{name} is missing")))
}

fn optional_value<'a>(configuration: &'a NetworkConfiguration, name: &str) -> Option<&'a str> {
  configuration
    .environment
    .iter()
    .find(|(key, _)| key == name)
    .and_then(|(_, value)| value.as_deref())
}

fn parse_ipv4(configuration: &NetworkConfiguration, name: &str) -> io::Result<Ipv4Addr> {
  value(configuration, name)?
    .parse::<Ipv4Addr>()
    .map_err(|_| invalid_configuration(&format!("{name} is not a valid IPv4 address")))
}

fn invalid_configuration(message: &str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}
