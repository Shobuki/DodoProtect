use std::{
  os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
  ptr,
  sync::Arc,
};

use anyhow::{Context, anyhow, bail};
use log::{info, warn};
use tokio::{
  net::windows::named_pipe::{NamedPipeServer, ServerOptions},
  sync::Semaphore,
  task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
  Foundation::HANDLE,
  Security::{GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
  System::{
    Pipes::{GetNamedPipeClientProcessId, GetNamedPipeClientSessionId},
    RemoteDesktop::ProcessIdToSessionId,
    Threading::{
      GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    },
  },
};

use crate::{credential_lease, session_registry::SessionRegistry};
const MAX_CLIENTS: usize = 8;
// At capacity, allow eight leased clients plus the just-accepted instance and
// the replacement listener created before that client is rejected.
const MAX_PIPE_INSTANCES: usize = MAX_CLIENTS + 2;

pub(crate) struct CredentialServer {
  registry: Arc<SessionRegistry>,
}

impl CredentialServer {
  pub(crate) fn new(registry: Arc<SessionRegistry>) -> Self {
    Self { registry }
  }

  pub(crate) async fn start(
    self,
    cancel: CancellationToken,
    ready: tokio::sync::oneshot::Sender<()>,
  ) -> anyhow::Result<()> {
    if !gpapi::process::users::is_elevated() {
      bail!("Windows brokered mode requires an elevated process");
    }

    let credential_pipe = common::constants::gp_service_windows_credential_pipe();
    let mut listener = create_pipe(true, &credential_pipe)?;
    info!("Windows broker credential pipe listening at {credential_pipe}");
    let _ = ready.send(());

    let permits = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut clients = JoinSet::new();
    loop {
      tokio::select! {
        _ = cancel.cancelled() => break,
        Some(result) = clients.join_next(), if !clients.is_empty() => {
          if let Err(err) = result {
            warn!("Windows broker credential client task failed: {err}");
          }
        }
        connected = listener.connect() => {
          connected.context("Failed to accept a Windows broker client")?;
          let pipe = listener;
          listener = create_pipe(false, &credential_pipe)?;

          match is_same_user_and_session(&pipe) {
            Ok(true) => {}
            Ok(false) => {
              warn!("Rejected Windows broker client from another user or session");
              continue;
            }
            Err(err) => {
              warn!("Could not validate Windows broker client identity: {err:#}");
              continue;
            }
          }

          let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            warn!("Rejected Windows broker client because all credential leases are in use");
            continue;
          };
          let registry = Arc::clone(&self.registry);
          clients.spawn(async move {
            let _permit = permit;
            if let Err(err) = credential_lease::serve(pipe, registry, None).await {
              warn!("Windows broker credential lease ended: {err}");
            }
          });
        }
      }
    }

    clients.abort_all();
    while clients.join_next().await.is_some() {}
    Ok(())
  }
}

fn create_pipe(first_instance: bool, credential_pipe: &str) -> anyhow::Result<NamedPipeServer> {
  let mut options = ServerOptions::new();
  options
    .first_pipe_instance(first_instance)
    .reject_remote_clients(true)
    .max_instances(MAX_PIPE_INSTANCES);
  options
    .create(credential_pipe)
    .with_context(|| format!("Failed to create Windows broker credential pipe {credential_pipe}"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pipe_instance_limit_is_supported_by_tokio() {
    let mut options = ServerOptions::new();
    options.max_instances(MAX_PIPE_INSTANCES);
  }
}

fn is_same_user_and_session(pipe: &NamedPipeServer) -> anyhow::Result<bool> {
  let handle = pipe.as_raw_handle() as HANDLE;
  let mut client_pid = 0_u32;
  if unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) } == 0 || client_pid == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not identify Windows broker pipe client");
  }

  let mut client_session = 0_u32;
  if unsafe { GetNamedPipeClientSessionId(handle, &mut client_session) } == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not identify Windows broker client session");
  }
  let mut service_session = 0_u32;
  if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut service_session) } == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not identify Windows broker service session");
  }
  if client_session != service_session {
    return Ok(false);
  }

  let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
  if process.is_null() {
    return Err(std::io::Error::last_os_error()).context("Could not open Windows broker client process");
  }
  let process = unsafe { OwnedHandle::from_raw_handle(process as _) };
  let client_sid = token_user_sid(process.as_raw_handle() as HANDLE)?;
  let service_sid = token_user_sid(unsafe { GetCurrentProcess() })?;
  Ok(client_sid == service_sid)
}

fn token_user_sid(process: HANDLE) -> anyhow::Result<Vec<u8>> {
  let mut token = ptr::null_mut();
  if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not open Windows process token");
  }
  let token = unsafe { OwnedHandle::from_raw_handle(token as _) };

  let mut required = 0_u32;
  unsafe {
    GetTokenInformation(
      token.as_raw_handle() as HANDLE,
      TokenUser,
      ptr::null_mut(),
      0,
      &mut required,
    );
  }
  if required == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not size Windows user token information");
  }
  let word_size = std::mem::size_of::<usize>();
  let mut storage = vec![0_usize; (required as usize + word_size - 1) / word_size];
  let buffer = unsafe { std::slice::from_raw_parts_mut(storage.as_mut_ptr().cast::<u8>(), required as usize) };
  if unsafe {
    GetTokenInformation(
      token.as_raw_handle() as HANDLE,
      TokenUser,
      buffer.as_mut_ptr().cast(),
      required,
      &mut required,
    )
  } == 0
  {
    return Err(std::io::Error::last_os_error()).context("Could not read Windows user token information");
  }

  let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
  if user.User.Sid.is_null() {
    return Err(anyhow!("Windows process token has no user SID"));
  }
  let sid_length = unsafe { GetLengthSid(user.User.Sid) } as usize;
  if sid_length == 0 {
    return Err(std::io::Error::last_os_error()).context("Could not read Windows user SID length");
  }
  let sid = unsafe { std::slice::from_raw_parts(user.User.Sid.cast::<u8>(), sid_length) };
  Ok(sid.to_vec())
}
