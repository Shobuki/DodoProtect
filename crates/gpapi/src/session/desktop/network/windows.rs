use super::*;
use serde::Deserialize;
use std::os::windows::io::AsRawSocket;
use windows_sys::Win32::Networking::WinSock::{
  IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError, setsockopt,
};

pub(super) fn scope_resolver_socket(
  socket: &tokio::net::UdpSocket,
  interface: &Interface,
  endpoint: SocketAddr,
) -> anyhow::Result<()> {
  ensure!(interface.index != 0, "Resolver interface index is missing");
  let raw_socket = socket.as_raw_socket();
  let (level, option, interface_index) = if endpoint.is_ipv4() {
    (IPPROTO_IP, IP_UNICAST_IF, interface.index.to_be())
  } else {
    (IPPROTO_IPV6, IPV6_UNICAST_IF, interface.index)
  };
  // Windows requires the interface index in network byte order for IPv4 and
  // host byte order for IPv6.
  let result = unsafe {
    setsockopt(
      raw_socket as usize,
      level,
      option,
      (&interface_index as *const u32).cast(),
      std::mem::size_of::<u32>() as i32,
    )
  };
  if result == SOCKET_ERROR {
    let code = unsafe { WSAGetLastError() };
    return Err(std::io::Error::from_raw_os_error(code).into());
  }
  Ok(())
}

pub(super) fn routes(control: &dyn CollectionControl) -> anyhow::Result<Vec<RouteContext>> {
  #[derive(serde::Deserialize)]
  #[serde(rename_all = "PascalCase")]
  struct Route {
    destination_prefix: String,
    next_hop: String,
    interface_alias: String,
    policy_store: String,
    route_metric: u32,
  }

  let script = "ConvertTo-Json -InputObject @(Get-NetRoute -PolicyStore ActiveStore | Select-Object DestinationPrefix,NextHop,InterfaceAlias,PolicyStore,RouteMetric) -Compress";
  let routes: Vec<Route> = powershell_json(script, control)?;
  Ok(
    routes
      .into_iter()
      .map(|route| RouteContext {
        destination: route.destination_prefix,
        gateway: route.next_hop,
        interface: route.interface_alias,
        table: route.policy_store,
        metric: route.route_metric.to_string(),
      })
      .collect(),
  )
}

pub(super) fn resolvers(control: &dyn CollectionControl) -> anyhow::Result<Vec<ResolverContext>> {
  #[derive(serde::Deserialize)]
  #[serde(rename_all = "PascalCase")]
  struct Resolver {
    interface_alias: String,
    #[serde(default, deserialize_with = "string_or_array")]
    server_addresses: Vec<String>,
    #[serde(default, deserialize_with = "string_or_array")]
    connection_specific_suffix: Vec<String>,
  }

  let script = "$ErrorActionPreference='Stop'; $items=@(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object { $client=Get-DnsClient -InterfaceIndex $_.InterfaceIndex; [PSCustomObject]@{InterfaceAlias=$_.InterfaceAlias;ServerAddresses=@($_.ServerAddresses);ConnectionSpecificSuffix=@($client.ConnectionSpecificSuffix)} }); ConvertTo-Json -InputObject $items -Compress -Depth 4";
  let resolvers: Vec<Resolver> = powershell_json(script, control)?;
  Ok(
    resolvers
      .into_iter()
      .map(|resolver| ResolverContext {
        interface: Some(resolver.interface_alias),
        servers: resolver.server_addresses,
        domains: resolver.connection_specific_suffix,
      })
      .collect(),
  )
}

fn powershell_json<T: serde::de::DeserializeOwned>(script: &str, control: &dyn CollectionControl) -> anyhow::Result<T> {
  let commands = CollectorCommands::new(control);
  let output = commands
    .run("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", script])?
    .context("Windows PowerShell is unavailable for network inspection")?;
  ensure!(
    output.status.success(),
    "Windows network query failed: {}",
    output.status
  );
  let stdout = String::from_utf8(output.stdout).context("Windows network query was not UTF-8")?;
  serde_json::from_str(&stdout).context("Windows network query returned invalid JSON")
}

fn string_or_array<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum Value {
    One(String),
    Many(Vec<String>),
  }

  Ok(match Option::<Value>::deserialize(deserializer)? {
    Some(Value::One(value)) => vec![value],
    Some(Value::Many(values)) => values,
    None => Vec::new(),
  })
}
