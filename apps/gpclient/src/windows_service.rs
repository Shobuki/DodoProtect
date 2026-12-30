use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, bail};
use common::constants::gp_service_windows_credential_pipe;
use futures_util::{SinkExt, StreamExt};
use gpapi::service::{
  event::WsEvent,
  request::{DisconnectRequest, WsRequest},
  transport::{
    ClientMessage, ClientPrelude, MAX_CREDENTIAL_FRAME, MAX_WS_MESSAGE, NoiseInitiator, NoiseTransport, ServerMessage,
    ServerPrelude, ServiceResult, SessionCredential,
  },
  vpn_state::VpnState,
};
use gpapi::session::desktop::tunnel::{TunnelPhase, TunnelTransport};
use tokio::{
  io::AsyncReadExt,
  net::{TcpStream, windows::named_pipe::NamedPipeClient},
};
use tokio_tungstenite::{
  MaybeTlsStream, WebSocketStream, connect_async_with_config,
  tungstenite::{Message, protocol::WebSocketConfig},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const HOSTS_PREFIX: &str = "GPCLIENT_HOSTS:";

/// Outcome marker for a broker connection attempt. `established` lets a caller
/// distinguish an invalid resume cookie from a tunnel that actually connected
/// and later dropped, so a live session is never silently restarted.
#[derive(Debug)]
pub(crate) struct ServiceConnectError {
  request_started: bool,
  established: bool,
  error: anyhow::Error,
}

impl ServiceConnectError {
  /// A cached session may fall back to a fresh login only after the broker
  /// accepted the session and the tunnel never came up.
  pub(crate) fn should_fallback(&self) -> bool {
    self.request_started && !self.established
  }
}

impl std::fmt::Display for ServiceConnectError {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(formatter, "{}", self.error)
  }
}

impl std::error::Error for ServiceConnectError {}

pub(crate) async fn connect(
  request: gpapi::service::request::ConnectRequest,
  cancellation: CancellationToken,
) -> anyhow::Result<()> {
  let request_started = Arc::new(AtomicBool::new(false));
  let established = Arc::new(AtomicBool::new(false));
  let result = connect_inner(request, cancellation, &request_started, &established).await;
  match result {
    Ok(()) => Ok(()),
    Err(error) => Err(anyhow::Error::new(ServiceConnectError {
      request_started: request_started.load(Ordering::Acquire),
      established: established.load(Ordering::Acquire),
      error,
    })),
  }
}

async fn connect_inner(
  request: gpapi::service::request::ConnectRequest,
  cancellation: CancellationToken,
  request_started: &AtomicBool,
  established: &AtomicBool,
) -> anyhow::Result<()> {
  let (_pipe, credential) = read_credential().await?;
  anyhow::ensure!(
    credential.product_version() == env!("CARGO_PKG_VERSION"),
    "The Windows gpservice version does not match gpclient"
  );

  let endpoint = gpapi::utils::endpoint::ws_endpoint().await?;
  let config = WebSocketConfig::default()
    .max_message_size(Some(MAX_WS_MESSAGE))
    .max_frame_size(Some(MAX_WS_MESSAGE));
  let (mut socket, _) = connect_async_with_config(endpoint, Some(config), false)
    .await
    .context("Could not connect to the Windows gpservice WebSocket")?;
  let prelude = ClientPrelude {
    product_version: credential.product_version().to_owned(),
    hip_protocol_version: gpapi::service::transport::HIP_PROTOCOL_VERSION,
    service_instance_id: credential.service_instance_id(),
    session_id: credential.session_id(),
  };
  socket
    .send(Message::Binary(prelude.encode()?.into()))
    .await
    .context("Could not begin the Windows gpservice handshake")?;
  match ServerPrelude::decode(&receive_binary(&mut socket).await?)? {
    ServerPrelude::Ready => {}
    ServerPrelude::Rejected(reason) => bail!("Windows gpservice rejected the client: {reason:?}"),
  }

  let mut initiator = NoiseInitiator::new(
    credential.product_version(),
    credential.service_instance_id(),
    credential.session_id(),
    credential.secret(),
  )?;
  socket.send(Message::Binary(initiator.write_first()?.into())).await?;
  let mut noise = initiator.read_response(&receive_binary(&mut socket).await?)?;
  send_client_message(
    &mut socket,
    &mut noise,
    &ClientMessage::Attach {
      last_event_revision: None,
    },
  )
  .await?;
  if !matches!(
    receive_server_message(&mut socket, &mut noise).await?,
    ServerMessage::Attached { .. }
  ) {
    bail!("Windows gpservice did not attach the session");
  }

  let connect_id = Uuid::new_v4();
  send_client_message(
    &mut socket,
    &mut noise,
    &ClientMessage::Request {
      id: connect_id,
      request: WsRequest::Connect(Box::new(request)),
    },
  )
  .await?;
  request_started.store(true, Ordering::Release);
  println!("VPN request sent to Windows gpservice");

  let cancellation_token = cancellation;
  let mut cancellation = Box::pin(cancellation_token.cancelled());
  // Read stdin on a detached OS thread rather than tokio::io::stdin(). On Windows,
  // tokio::io::stdin() runs inside the runtime's blocking pool, and dropping the
  // runtime after VPN disconnect hangs indefinitely while the UI keeps the pipe open.
  let (host_updates_tx, mut host_updates) = tokio::sync::mpsc::unbounded_channel::<std::io::Result<String>>();
  let mut host_updates_tx = Some(host_updates_tx);
  let mut host_updates_open = false;
  let mut hosts_request_ids = std::collections::HashSet::new();
  let mut tunnel_observed = false;
  let mut last_tunnel_phase = None;
  let mut disconnect_id = None;
  let mut disconnect_acknowledged = false;
  let mut disconnected = false;
  loop {
    tokio::select! {
      _ = &mut cancellation, if disconnect_id.is_none() => {
        let id = Uuid::new_v4();
        send_client_message(
          &mut socket,
          &mut noise,
          &ClientMessage::Request {
            id,
            request: WsRequest::Disconnect(DisconnectRequest),
          },
        ).await?;
        disconnect_id = Some(id);
      }
      line = host_updates.recv(), if host_updates_open => {
        let Some(line) = line else {
          host_updates_open = false;
          continue;
        };
        let line = line.context("Could not read the host route update")?;
        let Some(payload) = line.trim_end().strip_prefix(HOSTS_PREFIX) else { continue };
        let hosts: Vec<String> = serde_json::from_str(payload).context("The host route update is invalid")?;
        let id = Uuid::new_v4();
        send_client_message(
          &mut socket,
          &mut noise,
          &ClientMessage::Request {
            id,
            request: WsRequest::SetTunnelHosts { hosts },
          },
        ).await?;
        hosts_request_ids.insert(id);
      }
      frame = socket.next() => {
        let Some(frame) = frame else {
          if disconnected {
            return Ok(());
          }
          bail!("Windows gpservice closed the connection unexpectedly");
        };
        match frame.context("Windows gpservice WebSocket failed")? {
          Message::Binary(data) => {
            let message: ServerMessage = noise.decrypt(&data)?;
            match message {
              ServerMessage::Reply { id, result } if id == connect_id => match result {
                ServiceResult::Accepted => println!("Windows gpservice accepted the VPN connection"),
                ServiceResult::Rejected(reason) => bail!("Windows gpservice rejected the VPN connection: {}", reason.message()),
                other => bail!("Windows gpservice returned an unexpected connection result: {other:?}"),
              },
              ServerMessage::Reply { id, result } if Some(id) == disconnect_id => match result {
                ServiceResult::Accepted => disconnect_acknowledged = true,
                ServiceResult::Rejected(reason) => bail!("Windows gpservice rejected disconnect: {}", reason.message()),
                other => bail!("Windows gpservice returned an unexpected disconnect result: {other:?}"),
              },
              ServerMessage::Reply { id, result } if hosts_request_ids.remove(&id) => match result {
                ServiceResult::TunnelHosts { hosts } => {
                  println!("GPCLIENT_HOSTS_APPLIED:{}", serde_json::to_string(&hosts).unwrap_or_else(|_| "[]".to_owned()));
                }
                ServiceResult::Rejected(reason) => println!("GPCLIENT_HOSTS_REJECTED:{}", reason.message()),
                other => println!("GPCLIENT_HOSTS_REJECTED:unexpected service result: {other:?}"),
              },
              ServerMessage::Event { event: WsEvent::TunnelState(Some(tunnel)), .. } => {
                tunnel_observed = true;
                if tunnel.phase == TunnelPhase::Connected {
                  established.store(true, Ordering::Release);
                  start_host_updates_reader(&mut host_updates_tx, &mut host_updates_open);
                }
                let phase = reported_tunnel_phase(tunnel.phase, tunnel.transport);
                if last_tunnel_phase != Some(phase) {
                  println!("GPCLIENT_TUNNEL_PHASE:{phase}");
                  last_tunnel_phase = Some(phase);
                }
                // Wait for gpservice's terminal VpnState after TunnelPhase::Ended.
                // The native worker can finish before the broker has joined it
                // and released admission for the next connection.
              }
              ServerMessage::Event { event: WsEvent::VpnState(state), .. } => {
                match state {
                  VpnState::Connecting(_) => println!("VPN is connecting"),
                  VpnState::Connected(info) => {
                    established.store(true, Ordering::Release);
                    start_host_updates_reader(&mut host_updates_tx, &mut host_updates_open);
                    if !tunnel_observed {
                      println!("VPN session info: connected to {} via {}", info.info().portal(), info.info().gateway());
                    }
                  }
                  VpnState::Disconnecting => println!("VPN is disconnecting"),
                  VpnState::Disconnected => {
                    disconnected = true;
                    if disconnect_id.is_none() {
                      println!("VPN disconnected");
                      return Ok(());
                    }
                  }
                  VpnState::Failed(reason) => bail!("VPN connection failed: {reason}"),
                  VpnState::ReconnectRequired(_) => bail!("The VPN session expired and must be reconnected"),
                }
              }
              ServerMessage::Event { .. } | ServerMessage::Snapshot { .. } | ServerMessage::TunnelStatistics { .. } => {}
              ServerMessage::Attached { .. } => bail!("Windows gpservice sent a duplicate session attachment"),
              ServerMessage::Reply { .. } => {}
            }
          }
          Message::Ping(data) => socket.send(Message::Pong(data)).await?,
          Message::Close(_) => {
            if disconnected {
              return Ok(());
            }
            bail!("Windows gpservice closed the connection unexpectedly");
          }
          _ => bail!("Windows gpservice sent an unexpected WebSocket frame"),
        }
      }
    }
    if disconnect_id.is_some() && disconnected && disconnect_acknowledged {
      return Ok(());
    }
  }
}

fn start_host_updates_reader(
  sender: &mut Option<tokio::sync::mpsc::UnboundedSender<std::io::Result<String>>>,
  open: &mut bool,
) {
  if *open {
    return;
  }
  let Some(sender) = sender.take() else {
    return;
  };
  *open = true;
  std::thread::spawn(move || {
    use std::io::BufRead;
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());
    loop {
      let mut line = String::new();
      match reader.read_line(&mut line) {
        Ok(0) => break,
        Ok(_) => {
          if sender.send(Ok(line)).is_err() {
            break;
          }
        }
        Err(error) => {
          let _ = sender.send(Err(error));
          break;
        }
      }
    }
  });
}

fn reported_tunnel_phase(phase: TunnelPhase, transport: TunnelTransport) -> &'static str {
  match phase {
    TunnelPhase::Establishing => "establishing",
    TunnelPhase::Connected if transport == TunnelTransport::Unavailable => "reconnecting",
    TunnelPhase::Connected => "connected",
    TunnelPhase::Reconnecting => "reconnecting",
    TunnelPhase::Ended => "ended",
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ended_transport_is_reported_even_before_lifecycle_disconnect() {
    assert_eq!(
      reported_tunnel_phase(TunnelPhase::Ended, TunnelTransport::Unavailable),
      "ended"
    );
  }

  #[test]
  fn unavailable_transport_never_reports_connected() {
    assert_eq!(
      reported_tunnel_phase(TunnelPhase::Connected, TunnelTransport::Unavailable),
      "reconnecting"
    );
  }

  #[test]
  fn recovered_transport_reports_connected() {
    for transport in [TunnelTransport::SslTls, TunnelTransport::IpsecEsp] {
      assert_eq!(reported_tunnel_phase(TunnelPhase::Connected, transport), "connected");
    }
  }

  #[test]
  fn fallback_requires_a_started_request_that_never_connected() {
    let error = |request_started, established| ServiceConnectError {
      request_started,
      established,
      error: anyhow::anyhow!("boom"),
    };

    assert!(error(true, false).should_fallback());
    assert!(!error(false, false).should_fallback());
    assert!(!error(true, true).should_fallback());
  }
}

async fn read_credential() -> anyhow::Result<(NamedPipeClient, SessionCredential)> {
  let credential_pipe = gp_service_windows_credential_pipe();
  let mut pipe = tokio::net::windows::named_pipe::ClientOptions::new()
    .open(&credential_pipe)
    .context("Could not open the Windows gpservice credential pipe; start gpservice --windows-brokered first")?;
  let mut header = [0_u8; 2];
  pipe
    .read_exact(&mut header)
    .await
    .context("Could not read the Windows gpservice credential header")?;
  let payload_len = u16::from_be_bytes(header) as usize;
  anyhow::ensure!(
    payload_len > 0 && payload_len + header.len() <= MAX_CREDENTIAL_FRAME,
    "Windows gpservice returned an invalid credential length"
  );
  let mut frame = Zeroizing::new(Vec::with_capacity(payload_len + header.len()));
  frame.extend_from_slice(&header);
  frame.resize(payload_len + header.len(), 0);
  pipe
    .read_exact(&mut frame[header.len()..])
    .await
    .context("Could not read the Windows gpservice credential")?;
  let credential =
    SessionCredential::decode_frame(&frame).context("Windows gpservice returned an invalid credential")?;
  Ok((pipe, credential))
}

async fn send_client_message(
  socket: &mut Socket,
  noise: &mut NoiseTransport,
  message: &ClientMessage,
) -> anyhow::Result<()> {
  socket.send(Message::Binary(noise.encrypt(message)?.into())).await?;
  Ok(())
}

async fn receive_server_message(socket: &mut Socket, noise: &mut NoiseTransport) -> anyhow::Result<ServerMessage> {
  Ok(noise.decrypt(&receive_binary(socket).await?)?)
}

async fn receive_binary(socket: &mut Socket) -> anyhow::Result<Vec<u8>> {
  loop {
    match socket.next().await {
      Some(Ok(Message::Binary(data))) => return Ok(data.to_vec()),
      Some(Ok(Message::Ping(data))) => socket.send(Message::Pong(data)).await?,
      Some(Ok(_)) => bail!("Windows gpservice sent an unexpected handshake frame"),
      Some(Err(error)) => return Err(error.into()),
      None => bail!("Windows gpservice closed during the handshake"),
    }
  }
}
