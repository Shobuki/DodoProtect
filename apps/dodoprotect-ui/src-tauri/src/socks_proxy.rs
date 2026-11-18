use std::{
  io,
  net::{IpAddr, SocketAddr},
  os::windows::io::AsRawSocket,
  sync::{Arc, mpsc::sync_channel},
  thread,
};

use super::diagnostics::Diagnostics;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
  net::{TcpListener, TcpSocket, TcpStream},
  task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
  NetworkManagement::IpHelper::{GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2},
  Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6,
    IPV6_UNICAST_IF, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ERROR, WSAGetLastError, setsockopt,
  },
};

const SOCKS5_VERSION: u8 = 5;
const SOCKS5_NO_AUTH: u8 = 0;
const SOCKS5_NO_ACCEPTABLE_METHODS: u8 = 0xff;
const SOCKS5_CONNECT: u8 = 1;
const SOCKS5_ADDRESS_IPV4: u8 = 1;
const SOCKS5_ADDRESS_DOMAIN: u8 = 3;
const SOCKS5_ADDRESS_IPV6: u8 = 4;
const SOCKS5_SUCCEEDED: u8 = 0;
const SOCKS5_GENERAL_FAILURE: u8 = 1;
const SOCKS5_CONNECTION_REFUSED: u8 = 5;
const SOCKS5_TTL_EXPIRED: u8 = 6;
const SOCKS5_COMMAND_UNSUPPORTED: u8 = 7;
const SOCKS5_ADDRESS_UNSUPPORTED: u8 = 8;
const SOCKS5_NETWORK_UNREACHABLE: u8 = 3;
const SOCKS5_HOST_UNREACHABLE: u8 = 4;
const MAX_CLIENTS: usize = 64;
const LISTEN_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1080);

pub(crate) struct SocksProxy {
  address: SocketAddr,
  cancellation: CancellationToken,
}

impl SocksProxy {
  pub(crate) fn start(vpn_interface_alias: String, diagnostics: Diagnostics) -> io::Result<Self> {
    let listener = std::net::TcpListener::bind(LISTEN_ADDRESS)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let cancellation = CancellationToken::new();
    let worker_cancellation = cancellation.clone();
    let (ready_tx, ready_rx) = sync_channel(1);
    let worker = thread::Builder::new()
      .name("gpclient-socks5".to_owned())
      .spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
          Ok(runtime) => runtime,
          Err(error) => {
            let _ = ready_tx.send(Err(io::Error::other(error)));
            return;
          }
        };
        runtime.block_on(serve(
          listener,
          vpn_interface_alias,
          worker_cancellation,
          ready_tx,
          diagnostics,
        ));
      })?;
    match ready_rx.recv() {
      Ok(Ok(())) => drop(worker),
      Ok(Err(error)) => {
        cancellation.cancel();
        drop(worker);
        return Err(error);
      }
      Err(error) => {
        cancellation.cancel();
        drop(worker);
        return Err(io::Error::other(format!(
          "SOCKS5 listener failed to initialize: {error}"
        )));
      }
    }

    Ok(Self { address, cancellation })
  }

  pub(crate) fn address(&self) -> SocketAddr {
    self.address
  }
}

impl Drop for SocksProxy {
  fn drop(&mut self) {
    self.cancellation.cancel();
  }
}

async fn serve(
  listener: std::net::TcpListener,
  vpn_interface_alias: String,
  cancellation: CancellationToken,
  ready: std::sync::mpsc::SyncSender<io::Result<()>>,
  diagnostics: Diagnostics,
) {
  let listener = match TcpListener::from_std(listener) {
    Ok(listener) => listener,
    Err(error) => {
      let _ = ready.send(Err(error));
      return;
    }
  };
  let _ = ready.send(Ok(()));
  let vpn_interface_alias = Arc::new(vpn_interface_alias);
  let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
  let mut clients = JoinSet::new();

  loop {
    tokio::select! {
      _ = cancellation.cancelled() => break,
      Some(_) = clients.join_next(), if !clients.is_empty() => {},
      accepted = listener.accept() => {
        let (stream, peer) = match accepted {
          Ok(accepted) => accepted,
          Err(error) => {
            diagnostics.record(
              "proxy",
              "socks5_accept_failed",
              serde_json::json!({ "error": error.to_string() }),
            );
            break;
          }
        };
        diagnostics.record(
          "proxy",
          "socks5_client_accepted",
          serde_json::json!({ "peer": peer.to_string() }),
        );
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
          diagnostics.record(
            "proxy",
            "socks5_client_rejected",
            serde_json::json!({ "peer": peer.to_string(), "reason": "client_limit_reached" }),
          );
          drop(stream);
          continue;
        };
        let interface_alias = Arc::clone(&vpn_interface_alias);
        let client_diagnostics = diagnostics.clone();
        clients.spawn(async move {
          let _permit = permit;
          if let Err(error) = handle_client(stream, &interface_alias, &client_diagnostics).await {
            client_diagnostics.record(
              "proxy",
              "socks5_client_failed",
              serde_json::json!({ "peer": peer.to_string(), "error": error.to_string() }),
            );
          }
        });
      }
    }
  }

  clients.abort_all();
  while clients.join_next().await.is_some() {}
}

async fn handle_client(mut client: TcpStream, vpn_interface_alias: &str, diagnostics: &Diagnostics) -> io::Result<()> {
  let mut greeting = [0_u8; 2];
  client.read_exact(&mut greeting).await?;
  if greeting[0] != SOCKS5_VERSION || greeting[1] == 0 {
    diagnostics.record(
      "proxy",
      "socks5_handshake_rejected",
      serde_json::json!({ "reason": "unsupported_version_or_empty_methods" }),
    );
    return send_reply(&mut client, SOCKS5_GENERAL_FAILURE).await;
  }

  let mut methods = vec![0_u8; usize::from(greeting[1])];
  client.read_exact(&mut methods).await?;
  if !methods.contains(&SOCKS5_NO_AUTH) {
    diagnostics.record(
      "proxy",
      "socks5_handshake_rejected",
      serde_json::json!({ "reason": "no_supported_authentication_method" }),
    );
    client
      .write_all(&[SOCKS5_VERSION, SOCKS5_NO_ACCEPTABLE_METHODS])
      .await?;
    return Ok(());
  }
  client.write_all(&[SOCKS5_VERSION, SOCKS5_NO_AUTH]).await?;

  let mut request = [0_u8; 4];
  client.read_exact(&mut request).await?;
  if request[0] != SOCKS5_VERSION || request[2] != 0 {
    diagnostics.record(
      "proxy",
      "socks5_request_rejected",
      serde_json::json!({ "reason": "invalid_request_header" }),
    );
    return send_reply(&mut client, SOCKS5_GENERAL_FAILURE).await;
  }
  if request[1] != SOCKS5_CONNECT {
    diagnostics.record(
      "proxy",
      "socks5_request_rejected",
      serde_json::json!({ "reason": "unsupported_command", "command": request[1] }),
    );
    return send_reply(&mut client, SOCKS5_COMMAND_UNSUPPORTED).await;
  }

  let port = match read_destination(&mut client, request[3]).await {
    Ok(destination) => destination,
    Err(ReadDestinationError::UnsupportedAddress) => {
      diagnostics.record(
        "proxy",
        "socks5_request_rejected",
        serde_json::json!({ "reason": "unsupported_address_type", "address_type": request[3] }),
      );
      return send_reply(&mut client, SOCKS5_ADDRESS_UNSUPPORTED).await;
    }
    Err(ReadDestinationError::Io(error)) => return Err(error),
  };
  let (requested_host, requested_port) = match &port {
    Destination::Address(address) => (address.ip().to_string(), address.port()),
    Destination::Domain(host, port) => (host.clone(), *port),
  };
  diagnostics.record(
    "proxy",
    "socks5_destination_requested",
    serde_json::json!({ "host": requested_host.as_str(), "port": requested_port }),
  );
  let destinations = match port {
    Destination::Address(address) => vec![address],
    Destination::Domain(host, port) => match tokio::net::lookup_host((host.as_str(), port)).await {
      Ok(addresses) => {
        let addresses: Vec<_> = addresses.take(64).collect();
        diagnostics.record(
          "proxy",
          "socks5_destination_resolved",
          serde_json::json!({
            "host": host,
            "port": port,
            "addresses": addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
          }),
        );
        addresses
      }
      Err(error) => {
        diagnostics.record(
          "proxy",
          "socks5_dns_resolution_failed",
          serde_json::json!({ "host": host, "port": port, "error": error.to_string() }),
        );
        send_reply(&mut client, SOCKS5_HOST_UNREACHABLE).await?;
        return Ok(());
      }
    },
  };

  let mut reached_vpn_route = false;
  let mut last_reply = SOCKS5_HOST_UNREACHABLE;
  for destination in destinations {
    let interface_index = match best_wintun_route(destination.ip(), vpn_interface_alias) {
      Ok(Some(interface_index)) => interface_index,
      Ok(None) => {
        diagnostics.record(
          "proxy",
          "socks5_destination_blocked",
          serde_json::json!({
            "destination": destination.to_string(),
            "reason": "best_route_is_not_this_vpn_interface",
          }),
        );
        continue;
      }
      Err(error) => {
        diagnostics.record(
          "proxy",
          "socks5_route_lookup_failed",
          serde_json::json!({ "destination": destination.to_string(), "error": error.to_string() }),
        );
        continue;
      }
    };
    reached_vpn_route = true;
    let socket = if destination.is_ipv4() {
      TcpSocket::new_v4()
    } else {
      TcpSocket::new_v6()
    };
    let socket = match socket.and_then(|socket| {
      pin_socket_to_interface(&socket, interface_index, destination.is_ipv4())?;
      Ok(socket)
    }) {
      Ok(socket) => socket,
      Err(error) => {
        diagnostics.record(
          "proxy",
          "socks5_socket_setup_failed",
          serde_json::json!({
            "destination": destination.to_string(),
            "interface_index": interface_index,
            "error": error.to_string(),
          }),
        );
        continue;
      }
    };

    match socket.connect(destination).await {
      Ok(mut remote) => {
        diagnostics.record(
          "proxy",
          "socks5_connection_established",
          serde_json::json!({
            "destination": destination.to_string(),
            "interface_index": interface_index,
          }),
        );
        send_reply(&mut client, SOCKS5_SUCCEEDED).await?;
        match copy_bidirectional(&mut client, &mut remote).await {
          Ok((client_to_server_bytes, server_to_client_bytes)) => diagnostics.record(
            "proxy",
            "socks5_connection_closed",
            serde_json::json!({
              "destination": destination.to_string(),
              "client_to_server_bytes": client_to_server_bytes,
              "server_to_client_bytes": server_to_client_bytes,
            }),
          ),
          Err(error) => diagnostics.record(
            "proxy",
            "socks5_connection_transfer_failed",
            serde_json::json!({
              "destination": destination.to_string(),
              "error": error.to_string(),
            }),
          ),
        }
        return Ok(());
      }
      Err(error) => {
        diagnostics.record(
          "proxy",
          "socks5_connection_failed",
          serde_json::json!({ "destination": destination.to_string(), "error": error.to_string() }),
        );
        last_reply = match error.kind() {
          io::ErrorKind::ConnectionRefused => SOCKS5_CONNECTION_REFUSED,
          io::ErrorKind::TimedOut => SOCKS5_TTL_EXPIRED,
          _ => SOCKS5_HOST_UNREACHABLE,
        };
      }
    }
  }

  diagnostics.record(
    "proxy",
    "socks5_request_failed",
    serde_json::json!({
      "host": requested_host,
      "port": requested_port,
      "vpn_route_found": reached_vpn_route,
      "reply_code": if reached_vpn_route { last_reply } else { SOCKS5_NETWORK_UNREACHABLE },
    }),
  );
  send_reply(
    &mut client,
    if reached_vpn_route {
      last_reply
    } else {
      SOCKS5_NETWORK_UNREACHABLE
    },
  )
  .await?;
  Ok(())
}

enum ReadDestinationError {
  UnsupportedAddress,
  Io(io::Error),
}

enum Destination {
  Address(SocketAddr),
  Domain(String, u16),
}

async fn read_destination(client: &mut TcpStream, address_type: u8) -> Result<Destination, ReadDestinationError> {
  let address = match address_type {
    SOCKS5_ADDRESS_IPV4 => {
      let mut bytes = [0_u8; 4];
      client.read_exact(&mut bytes).await.map_err(ReadDestinationError::Io)?;
      IpAddr::V4(bytes.into())
    }
    SOCKS5_ADDRESS_IPV6 => {
      let mut bytes = [0_u8; 16];
      client.read_exact(&mut bytes).await.map_err(ReadDestinationError::Io)?;
      IpAddr::V6(bytes.into())
    }
    SOCKS5_ADDRESS_DOMAIN => {
      let mut size = [0_u8; 1];
      client.read_exact(&mut size).await.map_err(ReadDestinationError::Io)?;
      if size[0] == 0 {
        return Err(ReadDestinationError::UnsupportedAddress);
      }
      let mut bytes = vec![0_u8; usize::from(size[0])];
      client.read_exact(&mut bytes).await.map_err(ReadDestinationError::Io)?;
      let host = String::from_utf8(bytes).map_err(|_| ReadDestinationError::UnsupportedAddress)?;
      let port = read_port(client).await?;
      return Ok(Destination::Domain(host, port));
    }
    _ => return Err(ReadDestinationError::UnsupportedAddress),
  };
  let port = read_port(client).await?;
  Ok(Destination::Address(SocketAddr::new(address, port)))
}

async fn read_port(client: &mut TcpStream) -> Result<u16, ReadDestinationError> {
  let mut bytes = [0_u8; 2];
  client.read_exact(&mut bytes).await.map_err(ReadDestinationError::Io)?;
  Ok(u16::from_be_bytes(bytes))
}

async fn send_reply(client: &mut TcpStream, reply: u8) -> io::Result<()> {
  client
    .write_all(&[SOCKS5_VERSION, reply, 0, SOCKS5_ADDRESS_IPV4, 0, 0, 0, 0, 0, 0])
    .await
}

fn best_wintun_route(destination: IpAddr, expected_alias: &str) -> io::Result<Option<u32>> {
  let destination = match destination {
    IpAddr::V4(address) => SOCKADDR_INET {
      Ipv4: SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
          S_un: IN_ADDR_0 {
            S_addr: u32::from_ne_bytes(address.octets()),
          },
        },
        ..Default::default()
      },
    },
    IpAddr::V6(address) => SOCKADDR_INET {
      Ipv6: SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
          u: IN6_ADDR_0 { Byte: address.octets() },
        },
        ..Default::default()
      },
    },
  };
  let mut interface_index = 0_u32;
  let result = unsafe {
    GetBestInterfaceEx(
      (&destination as *const SOCKADDR_INET).cast::<SOCKADDR>(),
      &mut interface_index,
    )
  };
  if result != 0 {
    return Err(io::Error::from_raw_os_error(result as i32));
  }

  let mut row = MIB_IF_ROW2 {
    InterfaceIndex: interface_index,
    ..Default::default()
  };
  let result = unsafe { GetIfEntry2(&mut row) };
  if result != 0 {
    return Err(io::Error::from_raw_os_error(result as i32));
  }
  let alias_length = row.Alias.iter().position(|unit| *unit == 0).unwrap_or(row.Alias.len());
  let alias = String::from_utf16_lossy(&row.Alias[..alias_length]);
  Ok(alias.eq_ignore_ascii_case(expected_alias).then_some(interface_index))
}

fn pin_socket_to_interface(socket: &TcpSocket, interface_index: u32, ipv4: bool) -> io::Result<()> {
  let raw_socket = socket.as_raw_socket();
  // Winsock expects IPv4 interface indexes in network byte order and IPv6 indexes in host byte order.
  let (level, option, index) = if ipv4 {
    (IPPROTO_IP, IP_UNICAST_IF, interface_index.to_be())
  } else {
    (IPPROTO_IPV6, IPV6_UNICAST_IF, interface_index)
  };
  let result = unsafe {
    setsockopt(
      raw_socket as usize,
      level,
      option,
      (&index as *const u32).cast(),
      std::mem::size_of::<u32>() as i32,
    )
  };
  if result == SOCKET_ERROR {
    let error = unsafe { WSAGetLastError() };
    return Err(io::Error::from_raw_os_error(error));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn rejects_destinations_not_routed_through_the_vpn_interface() {
    assert_eq!(
      best_wintun_route(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), "not-a-vpn-interface").unwrap(),
      None
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      let (stream, _) = listener.accept().await?;
      handle_client(stream, "not-a-vpn-interface", &Diagnostics::default()).await
    });

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(&[SOCKS5_VERSION, 1, SOCKS5_NO_AUTH]).await.unwrap();
    let mut greeting = [0_u8; 2];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [SOCKS5_VERSION, SOCKS5_NO_AUTH]);

    client
      .write_all(&[
        SOCKS5_VERSION,
        SOCKS5_CONNECT,
        0,
        SOCKS5_ADDRESS_IPV4,
        127,
        0,
        0,
        1,
        0,
        80,
      ])
      .await
      .unwrap();
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], SOCKS5_VERSION);
    assert_eq!(reply[1], SOCKS5_NETWORK_UNREACHABLE);

    server.await.unwrap().unwrap();
  }
}
