//! Windows does not yet have the privilege-separated script-tun bridge.

use std::{fmt, sync::Arc};

use anyhow::bail;
use gpapi::script_tun::ScriptTunRequest;
use openconnect::{Vpn, VpnBuilder};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{hip_source::HipApproval, session_registry::SessionRegistry, vpn_task::LifecycleHandle};

pub(super) struct PreparedScriptTun;

#[derive(Debug)]
pub(super) struct NetworkChanged;

impl fmt::Display for NetworkChanged {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("VPN network configuration changed")
  }
}

impl std::error::Error for NetworkChanged {}

pub(super) fn builder(
  _server: &str,
  _cookie: &str,
  _request: &ScriptTunRequest,
  _uid: u32,
) -> anyhow::Result<(VpnBuilder, PreparedScriptTun)> {
  bail!("The Windows script-tun bridge is not implemented")
}

pub(super) async fn run(
  _identity: gpapi::script_tun::Identity,
  _vpn: Arc<Vpn>,
  _prepared: PreparedScriptTun,
  _approval: &HipApproval,
  _lifecycle: &LifecycleHandle,
  _cancellation: CancellationToken,
  _events: mpsc::Sender<super::LifecycleEvent>,
  _session_id: uuid::Uuid,
  _registry: Arc<SessionRegistry>,
  _sessions: &mut gpapi::session::desktop::GatewaySessions,
) -> anyhow::Result<()> {
  bail!("The Windows script-tun bridge is not implemented")
}
