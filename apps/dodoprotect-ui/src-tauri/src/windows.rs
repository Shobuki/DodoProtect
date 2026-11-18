use std::{
  ffi::OsStr,
  io::{BufRead, BufReader, Read, Write},
  net::{SocketAddr, TcpStream},
  os::windows::{ffi::OsStrExt, process::CommandExt},
  path::PathBuf,
  process::{Child, Command, Stdio},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
  },
  thread,
  time::Duration,
};

use super::callback_protocol::{CallbackRelay, ProtocolRegistration, forward_callback_argument};
use super::diagnostics::Diagnostics;
use super::socks_proxy::SocksProxy;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use windows_sys::Win32::{
  System::{
    Console::{AllocConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleWindow},
    Registry::{
      HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW,
      RegQueryValueExW,
    },
  },
  UI::{
    Shell::{IsUserAnAdmin, ShellExecuteW},
    WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_HIDE, SW_SHOWNORMAL, ShowWindow},
  },
};
use zeroize::Zeroizing;

const MAX_OUTPUT_LINE: usize = 8 * 1024;
const GP_SERVICE_READY: &str = "GP_CONNECT_SERVICE_READY";
const WEBVIEW2_CLIENT_KEY: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const FIREWALL_RULE_NAME: &str = "DodoProtect (app-managed) - gpclient HTTPS";
static NEXT_INTERFACE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Default)]
struct ClientState {
  process: Arc<Mutex<Option<Arc<Mutex<Child>>>>>,
  broker_process: Arc<Mutex<Option<Arc<Mutex<Child>>>>>,
  pending_password: Arc<Mutex<Option<Zeroizing<String>>>>,
  connected: Arc<AtomicBool>,
  network_setup_warning: Arc<AtomicBool>,
  vpn_interface_alias: Arc<Mutex<Option<String>>>,
  socks_proxy: Arc<Mutex<Option<SocksProxy>>>,
  callback_relay: Arc<Mutex<Option<CallbackRelay>>>,
  protocol_registration: Arc<Mutex<Option<ProtocolRegistration>>>,
  callback_mode: Arc<Mutex<String>>,
  gateway_choices: Arc<Mutex<Vec<GatewayChoice>>>,
  diagnostics: Diagnostics,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct GatewayChoice {
  index: usize,
  label: String,
}

#[derive(Clone, Serialize)]
struct OutputEvent {
  stream: &'static str,
  line: String,
}

#[tauri::command(rename_all = "camelCase")]
fn start_vpn(
  app: AppHandle,
  state: State<'_, ClientState>,
  portal: String,
  username: String,
  password: String,
  hip_report: bool,
  gateway_mode: String,
  route_mode: String,
  intermediate_host: String,
) -> Result<(), String> {
  state.diagnostics.record("ui", "connect_clicked", serde_json::json!({}));
  if let Err(error) = validate_start_fields(&portal, &username, &password) {
    state.diagnostics.record(
      "ui",
      "connection_attempt_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  if !matches!(gateway_mode.as_str(), "manual" | "auto") {
    let error = "Choose either manual or automatic gateway selection.".to_owned();
    state.diagnostics.record(
      "ui",
      "connection_attempt_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  let intermediate_host = match validate_route_mode(&route_mode, &intermediate_host) {
    Ok(host) => host,
    Err(error) => {
      state.diagnostics.record(
        "ui",
        "connection_attempt_rejected",
        serde_json::json!({ "reason": error.as_str() }),
      );
      return Err(error);
    }
  };
  state.diagnostics.record(
    "ui",
    "connection_attempt_started",
    serde_json::json!({
      "portal_supplied": true,
      "username_supplied": true,
      "gateway_mode": gateway_mode.as_str(),
      "route_mode": route_mode.as_str(),
      "intermediate_host": intermediate_host.map(|host| host.to_string()),
      "hip_report": hip_report,
    }),
  );
  let mut running = state.process.lock().map_err(|_| "VPN process state is unavailable")?;
  if let Some(child) = running.as_ref() {
    let exited = child
      .lock()
      .map_err(|_| "VPN process state is unavailable")?
      .try_wait()
      .map_err(|error| error.to_string())?
      .is_some();
    if !exited {
      return Err("A VPN connection is already running".to_owned());
    }
    *running = None;
  }

  if let Err(error) = ensure_gpservice_running(state.inner(), app.clone()) {
    state.diagnostics.record(
      "ui",
      "connection_attempt_failed",
      serde_json::json!({ "stage": "broker_start", "reason": error.as_str() }),
    );
    return Err(error);
  }
  let executable = match gpclient_path() {
    Some(executable) => executable,
    None => {
      let error = "gpclient.exe was not found beside this window".to_owned();
      state.diagnostics.record(
        "ui",
        "connection_attempt_failed",
        serde_json::json!({ "stage": "locate_gpclient", "reason": error.as_str() }),
      );
      return Err(error);
    }
  };
  stop_socks_proxy_state(state.inner());
  state
    .gateway_choices
    .lock()
    .map_err(|_| "Gateway selection state is unavailable")?
    .clear();
  state.connected.store(false, Ordering::Release);
  state.network_setup_warning.store(false, Ordering::Release);
  let interface_alias = format!(
    "GPOC-{}-{}",
    std::process::id(),
    NEXT_INTERFACE_ID.fetch_add(1, Ordering::Relaxed)
  );
  *state
    .vpn_interface_alias
    .lock()
    .map_err(|_| "VPN interface state is unavailable")? = Some(interface_alias.clone());
  let working_directory = executable
    .parent()
    .ok_or_else(|| "gpclient.exe has no parent directory".to_owned())?;
  let mut command = Command::new(&executable);
  command.args([
    "connect",
    portal.as_str(),
    "--user",
    username.as_str(),
    "--browser",
    "manual",
    "--service",
    "--interface",
    interface_alias.as_str(),
    "--passwd-on-stdin",
  ]);
  if gateway_mode == "manual" {
    command.arg("--windows-gateway-selection");
  } else {
    command.arg("--auto-gateway");
  }
  if hip_report {
    command.arg("--hip");
  }
  if let Some(host) = intermediate_host {
    command.arg("--windows-intermediate-host").arg(host.to_string());
  }
  command
    .current_dir(working_directory)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP);

  let mut child = command.spawn().map_err(|error| {
    state.diagnostics.record(
      "ui",
      "gpclient_start_failed",
      serde_json::json!({ "error": error.to_string() }),
    );
    format!("Could not start gpclient.exe: {error}")
  })?;
  state.diagnostics.record(
    "ui",
    "gpclient_started",
    serde_json::json!({
      "process_id": child.id(),
      "working_directory": working_directory.display().to_string(),
    }),
  );
  let stdout = child.stdout.take().ok_or("Could not capture gpclient output")?;
  let stderr = child.stderr.take().ok_or("Could not capture gpclient errors")?;
  let child = Arc::new(Mutex::new(child));
  let pending_password = Arc::clone(&state.pending_password);
  *pending_password
    .lock()
    .map_err(|_| "VPN password state is unavailable")? = Some(Zeroizing::new(password));
  *running = Some(Arc::clone(&child));
  drop(running);

  emit_status(&app, &state.diagnostics, "connecting");
  spawn_output_reader(
    stdout,
    "stdout",
    Arc::clone(&child),
    Arc::clone(&pending_password),
    Arc::clone(&state.connected),
    Arc::clone(&state.network_setup_warning),
    Arc::clone(&state.gateway_choices),
    state.diagnostics.clone(),
    app.clone(),
  );
  spawn_output_reader(
    stderr,
    "stderr",
    Arc::clone(&child),
    Arc::clone(&pending_password),
    Arc::clone(&state.connected),
    Arc::clone(&state.network_setup_warning),
    Arc::clone(&state.gateway_choices),
    state.diagnostics.clone(),
    app.clone(),
  );
  spawn_process_monitor(child, state.inner().clone(), app.clone());
  Ok(())
}

fn ensure_gpservice_running(state: &ClientState, app: AppHandle) -> Result<(), String> {
  let mut running = state
    .broker_process
    .lock()
    .map_err(|_| "Windows service process state is unavailable")?;
  if let Some(child) = running.as_ref() {
    let exited = child
      .lock()
      .map_err(|_| "Windows service process state is unavailable")?
      .try_wait()
      .map_err(|error| error.to_string())?
      .is_some();
    if !exited {
      state
        .diagnostics
        .record("gpservice", "existing_broker_reused", serde_json::json!({}));
      return Ok(());
    }
    *running = None;
  }

  if gpservice_health_check() {
    state
      .diagnostics
      .record("gpservice", "existing_broker_health_check_ok", serde_json::json!({}));
    return Ok(());
  }

  let executable = gpservice_path().ok_or_else(|| "gpservice.exe was not found beside this window".to_owned())?;
  let working_directory = executable
    .parent()
    .ok_or_else(|| "gpservice.exe has no parent directory".to_owned())?;
  state.diagnostics.record(
    "gpservice",
    "broker_start_requested",
    serde_json::json!({ "working_directory": working_directory.display().to_string() }),
  );
  let mut child = Command::new(&executable);
  child
    .arg("--windows-brokered")
    .current_dir(working_directory)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(
      windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP
        | windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
    );
  let mut child = child.spawn().map_err(|error| {
    state.diagnostics.record(
      "gpservice",
      "broker_start_failed",
      serde_json::json!({ "error": error.to_string() }),
    );
    format!("Could not start gpservice.exe: {error}")
  })?;
  state.diagnostics.record(
    "gpservice",
    "broker_process_started",
    serde_json::json!({ "process_id": child.id() }),
  );
  let stdout = child
    .stdout
    .take()
    .ok_or("Could not capture gpservice startup status")?;
  let stderr = child.stderr.take().ok_or("Could not capture gpservice errors")?;
  let child = Arc::new(Mutex::new(child));
  spawn_service_output_reader(stderr, "stderr", app.clone(), state.diagnostics.clone());

  let (ready_tx, ready_rx) = mpsc::sync_channel(1);
  let diagnostics = state.diagnostics.clone();
  thread::spawn(move || wait_for_gpservice_ready(stdout, ready_tx, app, diagnostics));
  match ready_rx.recv_timeout(Duration::from_secs(15)) {
    Ok(Ok(())) => {
      *running = Some(child);
      state
        .diagnostics
        .record("gpservice", "broker_ready", serde_json::json!({}));
      Ok(())
    }
    Ok(Err(error)) => {
      state.diagnostics.record(
        "gpservice",
        "broker_start_failed",
        serde_json::json!({ "error": error.as_str() }),
      );
      stop_child(&child);
      Err(error)
    }
    Err(mpsc::RecvTimeoutError::Timeout) => {
      state.diagnostics.record(
        "gpservice",
        "broker_start_timeout",
        serde_json::json!({ "timeout_seconds": 15 }),
      );
      stop_child(&child);
      Err("gpservice.exe did not become ready within 15 seconds".to_owned())
    }
    Err(mpsc::RecvTimeoutError::Disconnected) => {
      state
        .diagnostics
        .record("gpservice", "broker_monitor_disconnected", serde_json::json!({}));
      stop_child(&child);
      Err("Could not monitor gpservice startup".to_owned())
    }
  }
}

fn wait_for_gpservice_ready<R: Read + Send + 'static>(
  stdout: R,
  ready: mpsc::SyncSender<Result<(), String>>,
  app: AppHandle,
  diagnostics: Diagnostics,
) {
  let mut reader = BufReader::new(stdout);
  match read_service_ready_observed(&mut reader, |line| {
    emit_service_line(&app, "stdout", line.as_bytes(), false, &diagnostics);
  }) {
    Ok(()) => {
      diagnostics.record("gpservice", "broker_ready_marker_received", serde_json::json!({}));
      // Keep the pipe's reader alive after READY. The broker gives its stdout
      // handle to OpenConnect's vpnc-script child, so dropping it here causes
      // Windows Script Host output to hit a broken pipe during VPN setup.
      spawn_service_output_reader(reader, "stdout", app, diagnostics);
      let _ = ready.send(Ok(()));
    }
    Err(error) => {
      let _ = ready.send(Err(error));
    }
  }
}

#[cfg(test)]
fn read_service_ready(reader: &mut impl BufRead) -> Result<(), String> {
  read_service_ready_observed(reader, |_| {})
}

fn read_service_ready_observed(reader: &mut impl BufRead, mut observe: impl FnMut(&str)) -> Result<(), String> {
  let mut line = String::new();
  loop {
    line.clear();
    match reader.read_line(&mut line) {
      Ok(0) => return Err("gpservice.exe exited before its broker was ready".to_owned()),
      Ok(_) if line.trim() == GP_SERVICE_READY => return Ok(()),
      Ok(_) => observe(line.trim_end()),
      Err(error) => return Err(format!("Could not read gpservice startup status: {error}")),
    }
  }
}

fn spawn_service_output_reader<R: Read + Send + 'static>(
  reader: R,
  stream: &'static str,
  app: AppHandle,
  diagnostics: Diagnostics,
) {
  thread::spawn(move || {
    let mut source = reader;
    let mut bytes = [0_u8; 4096];
    let mut line = Vec::with_capacity(1024);
    let mut truncated = false;
    loop {
      let count = match source.read(&mut bytes) {
        Ok(0) => {
          if !line.is_empty() {
            emit_service_line(&app, stream, &line, truncated, &diagnostics);
          }
          break;
        }
        Ok(count) => count,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
        Err(error) => {
          diagnostics.record(
            "gpservice",
            "output_read_failed",
            serde_json::json!({ "stream": stream, "error": error.to_string() }),
          );
          break;
        }
      };
      for byte in &bytes[..count] {
        if *byte == b'\n' {
          emit_service_line(&app, stream, &line, truncated, &diagnostics);
          line.clear();
          truncated = false;
        } else if line.len() < MAX_OUTPUT_LINE {
          line.push(*byte);
        } else {
          truncated = true;
        }
      }
    }
  });
}

fn emit_service_line(app: &AppHandle, stream: &'static str, bytes: &[u8], truncated: bool, diagnostics: &Diagnostics) {
  let mut line = String::from_utf8_lossy(bytes).trim_end().to_owned();
  if truncated {
    line.push_str(" … [line truncated]");
  }
  diagnostics.output_line("gpservice", stream, &line);
  let _ = app.emit(
    "gpclient-output",
    OutputEvent {
      stream,
      line: diagnostics.redact_line(&line),
    },
  );
}

fn stop_child(child: &Arc<Mutex<Child>>) {
  if let Ok(mut child) = child.lock() {
    let _ = child.kill();
    let _ = child.wait();
  }
}

fn gpservice_health_check() -> bool {
  let path = gpservice_lock_file_path();
  let Ok(content) = std::fs::read_to_string(path) else {
    return false;
  };
  let Some((pid, port)) = content.trim().split_once(':') else {
    return false;
  };
  if pid.parse::<u32>().is_err() {
    return false;
  }
  let Ok(port) = port.parse::<u16>() else {
    return false;
  };
  let Ok(mut stream) =
    TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(200))
  else {
    return false;
  };
  let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
  if stream
    .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    .is_err()
  {
    return false;
  }
  let mut response = [0_u8; 32];
  let Ok(read) = stream.read(&mut response) else {
    return false;
  };
  response[..read].starts_with(b"HTTP/1.1 200") || response[..read].starts_with(b"HTTP/1.0 200")
}

fn gpservice_lock_file_path() -> PathBuf {
  std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir)
    .join("DodoProtect")
    .join("gpservice.lock")
}

#[tauri::command]
fn submit_callback(app: AppHandle, state: State<'_, ClientState>, callback: String) -> Result<(), String> {
  let callback = callback.trim();
  if let Err(error) = validate_callback_url(callback) {
    state.diagnostics.record(
      "auth",
      "browser_callback_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  if let Err(error) = submit_callback_to_process(&state.process, callback) {
    state.diagnostics.record(
      "auth",
      "browser_callback_submission_failed",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  state.diagnostics.record(
    "auth",
    "browser_callback_submitted",
    serde_json::json!({ "callback_value_redacted": true }),
  );
  let _ = app.emit("gpclient-auth-callback", "received");
  Ok(())
}

#[tauri::command]
fn submit_gateway_choice(app: AppHandle, state: State<'_, ClientState>, index: usize) -> Result<(), String> {
  let choice_label = state
    .gateway_choices
    .lock()
    .map_err(|_| "Gateway selection state is unavailable")?
    .iter()
    .find(|choice| choice.index == index)
    .map(|choice| choice.label.clone())
    .ok_or_else(|| "That gateway is no longer available. Start a new connection attempt.".to_owned())?;

  let child = state
    .process
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .clone()
    .ok_or_else(|| "No VPN connection is waiting for a gateway choice".to_owned())?;
  let mut child = child
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    return Err("The VPN process has already exited".to_owned());
  }
  let input = child
    .stdin
    .as_mut()
    .ok_or_else(|| "The VPN gateway selection input is unavailable".to_owned())?;
  input
    .write_all(index.to_string().as_bytes())
    .and_then(|_| input.write_all(b"\n"))
    .and_then(|_| input.flush())
    .map_err(|error| format!("Could not send the gateway choice: {error}"))?;

  state.diagnostics.record(
    "ui",
    "gateway_choice_submitted",
    serde_json::json!({ "index": index, "gateway": choice_label }),
  );
  if let Ok(mut choices) = state.gateway_choices.lock() {
    choices.clear();
  }
  emit_status(&app, &state.diagnostics, "connecting");
  Ok(())
}

#[tauri::command]
fn callback_mode(state: State<'_, ClientState>) -> String {
  state
    .callback_mode
    .lock()
    .map(|mode| mode.clone())
    .unwrap_or_else(|_| "manual".to_owned())
}

#[tauri::command]
fn diagnostic_log_path(state: State<'_, ClientState>) -> Result<String, String> {
  state
    .diagnostics
    .path()
    .map(|path| path.display().to_string())
    .ok_or_else(|| "The diagnostic log could not be created for this UI session".to_owned())
}

#[tauri::command]
fn open_diagnostic_log_folder(state: State<'_, ClientState>) -> Result<(), String> {
  let path = state
    .diagnostics
    .path()
    .and_then(|path| path.parent().map(PathBuf::from))
    .ok_or_else(|| "The diagnostic log folder is unavailable".to_owned())?;
  Command::new("explorer.exe")
    .arg(path)
    .spawn()
    .map(|_| ())
    .map_err(|error| format!("Could not open the diagnostic log folder: {error}"))
}

fn validate_callback_url(callback: &str) -> Result<(), String> {
  if !callback
    .get(.."globalprotectcallback:".len())
    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("globalprotectcallback:"))
    || callback.len() > 8192
    || callback.chars().any(char::is_control)
  {
    return Err("Paste the complete globalprotectcallback:// value".to_owned());
  }
  Ok(())
}

fn submit_callback_to_process(process: &Arc<Mutex<Option<Arc<Mutex<Child>>>>>, callback: &str) -> Result<(), String> {
  let child = process
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?
    .clone()
    .ok_or_else(|| "No VPN connection is waiting for a callback".to_owned())?;
  let mut child = child
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    return Err("The VPN process has already exited".to_owned());
  }
  let input = child
    .stdin
    .as_mut()
    .ok_or_else(|| "The VPN authentication input is unavailable".to_owned())?;
  input
    .write_all(callback.as_bytes())
    .and_then(|_| input.write_all(b"\n"))
    .and_then(|_| input.flush())
    .map_err(|error| format!("Could not submit the SAML callback: {error}"))
}

#[tauri::command]
fn stop_vpn(app: AppHandle, state: State<'_, ClientState>) -> Result<(), String> {
  let child = state
    .process
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .clone()
    .ok_or_else(|| "No VPN connection is running".to_owned())?;
  let mut child = child.lock().map_err(|_| "VPN process state is unavailable")?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    state.diagnostics.record(
      "ui",
      "disconnect_ignored",
      serde_json::json!({ "reason": "gpclient_already_exited" }),
    );
    return Ok(());
  }
  state.diagnostics.record(
    "ui",
    "disconnect_requested",
    serde_json::json!({ "process_id": child.id() }),
  );
  if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) } == 0 {
    let error = format!(
      "Could not request a graceful disconnect: {}",
      std::io::Error::last_os_error()
    );
    state.diagnostics.record(
      "ui",
      "disconnect_request_failed",
      serde_json::json!({ "error": error.as_str() }),
    );
    return Err(error);
  }
  state.diagnostics.record(
    "ui",
    "disconnect_signal_sent",
    serde_json::json!({ "process_id": child.id() }),
  );
  state.connected.store(false, Ordering::Release);
  stop_socks_proxy_state(state.inner());
  let _ = app.emit("gpclient-proxy-status", "stopped");
  let _ = state.pending_password.lock().map(|mut value| value.take());
  Ok(())
}

#[tauri::command]
fn start_socks_proxy(app: AppHandle, state: State<'_, ClientState>) -> Result<String, String> {
  if !state.connected.load(Ordering::Acquire) {
    state.diagnostics.record(
      "proxy",
      "socks5_start_rejected",
      serde_json::json!({ "reason": "vpn_not_connected" }),
    );
    return Err("Connect the VPN before starting the SOCKS5 proxy".to_owned());
  }
  let interface_alias = state
    .vpn_interface_alias
    .lock()
    .map_err(|_| "VPN interface state is unavailable")?
    .clone()
    .ok_or_else(|| "The VPN interface is not available".to_owned())?;
  let mut proxy_slot = state
    .socks_proxy
    .lock()
    .map_err(|_| "SOCKS5 proxy state is unavailable")?;
  if let Some(proxy) = proxy_slot.as_ref() {
    return Ok(proxy.address().to_string());
  }
  let proxy = match SocksProxy::start(interface_alias.clone(), state.diagnostics.clone()) {
    Ok(proxy) => proxy,
    Err(error) => {
      state.diagnostics.record(
        "proxy",
        "socks5_start_failed",
        serde_json::json!({ "interface": interface_alias, "error": error.to_string() }),
      );
      return Err(format!(
        "Could not start the local SOCKS5 proxy on 127.0.0.1:1080: {error}"
      ));
    }
  };
  let address = proxy.address().to_string();
  *proxy_slot = Some(proxy);
  state.diagnostics.record(
    "proxy",
    "socks5_started",
    serde_json::json!({ "listen_address": address.as_str() }),
  );
  let _ = app.emit("gpclient-proxy-status", address.clone());
  Ok(address)
}

#[tauri::command]
fn stop_socks_proxy(app: AppHandle, state: State<'_, ClientState>) {
  state
    .diagnostics
    .record("proxy", "socks5_stop_requested", serde_json::json!({}));
  stop_socks_proxy_state(state.inner());
  let _ = app.emit("gpclient-proxy-status", "stopped");
}

fn stop_socks_proxy_state(state: &ClientState) {
  if let Ok(mut proxy) = state.socks_proxy.lock() {
    if proxy.take().is_some() {
      state
        .diagnostics
        .record("proxy", "socks5_stopped", serde_json::json!({}));
    }
  }
}

#[tauri::command]
fn open_auth_url(url: String, state: State<'_, ClientState>) -> Result<(), String> {
  let url = url.trim();
  if !(url.starts_with("https://") || url.starts_with("http://")) || url.chars().any(char::is_control) {
    state.diagnostics.record(
      "auth",
      "signin_page_open_rejected",
      serde_json::json!({ "reason": "invalid_http_url" }),
    );
    return Err("The authentication link is not a valid HTTP or HTTPS URL".to_owned());
  }
  match open_url(url) {
    Ok(()) => {
      state
        .diagnostics
        .record("auth", "signin_page_reopened", serde_json::json!({}));
      Ok(())
    }
    Err(error) => {
      state.diagnostics.record(
        "auth",
        "signin_page_open_failed",
        serde_json::json!({ "error": error.to_string() }),
      );
      Err(format!("Could not open the authentication page: {error}"))
    }
  }
}

fn cleanup_callback_integration(state: &ClientState) {
  if let Ok(mut registration) = state.protocol_registration.lock() {
    registration.take();
  }
  if let Ok(mut relay) = state.callback_relay.lock() {
    relay.take();
  }
  if let Ok(mut mode) = state.callback_mode.lock() {
    *mode = "manual".to_owned();
  }
}

fn validate_start_fields(portal: &str, username: &str, password: &str) -> Result<(), String> {
  if portal.trim().is_empty() || portal.len() > 2048 || portal.chars().any(char::is_control) {
    return Err("Enter a valid portal address".to_owned());
  }
  if username.trim().is_empty() || username.len() > 1024 || username.chars().any(char::is_control) {
    return Err("Enter your GlobalProtect username".to_owned());
  }
  if password.len() > 4096
    || password
      .chars()
      .any(|character| character == '\n' || character == '\r' || character == '\0')
  {
    return Err("The password cannot contain a line break".to_owned());
  }
  Ok(())
}

fn validate_route_mode(route_mode: &str, intermediate_host: &str) -> Result<Option<std::net::Ipv4Addr>, String> {
  match route_mode {
    "portal" => Ok(None),
    "intermediate-host" => {
      let host = intermediate_host
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| "Enter the intermediate server's IPv4 address".to_owned())?;
      if host.is_unspecified() || host.is_multicast() {
        return Err("The intermediate server address must be a unicast IPv4 address".to_owned());
      }
      Ok(Some(host))
    }
    _ => Err("Choose a valid VPN network mode".to_owned()),
  }
}

fn gpclient_path() -> Option<PathBuf> {
  std::env::current_exe()
    .ok()?
    .parent()
    .map(|directory| directory.join("gpclient.exe"))
    .filter(|path| path.is_file())
}

fn gpservice_path() -> Option<PathBuf> {
  std::env::current_exe()
    .ok()?
    .parent()
    .map(|directory| directory.join("gpservice.exe"))
    .filter(|path| path.is_file())
}

#[tauri::command]
fn request_firewall_access(state: State<'_, ClientState>) -> Result<String, String> {
  state
    .diagnostics
    .record("firewall", "app_rule_add_requested", serde_json::json!({}));
  let result = request_firewall_access_impl();
  state.diagnostics.record(
    "firewall",
    if result.is_ok() { "app_rule_added" } else { "app_rule_add_failed" },
    serde_json::json!({ "result": result.as_ref().map(|message| message.as_str()).unwrap_or_else(|error| error.as_str()) }),
  );
  result
}

fn request_firewall_access_impl() -> Result<String, String> {
  let executable = gpclient_path().ok_or_else(|| "gpclient.exe was not found beside this window".to_owned())?;
  let netsh = std::env::var_os("SystemRoot")
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    .join("System32")
    .join("netsh.exe");

  // Replace only this app-managed rule so repeated clicks do not accumulate duplicates.
  let delete_rule = format!("name={FIREWALL_RULE_NAME}");
  let _ = Command::new(&netsh)
    .args(["advfirewall", "firewall", "delete", "rule"])
    .arg(&delete_rule)
    .output();

  let program = format!("program={}", executable.display());
  let output = Command::new(&netsh)
    .args([
      "advfirewall",
      "firewall",
      "add",
      "rule",
      "name=DodoProtect (app-managed) - gpclient HTTPS",
      "dir=out",
      "action=allow",
    ])
    .arg(program)
    .args(["protocol=TCP", "remoteport=443", "profile=any", "enable=yes"])
    .output()
    .map_err(|error| format!("Could not start Windows Firewall configuration: {error}"))?;

  if !output.status.success() {
    let details = if output.stderr.is_empty() {
      &output.stdout
    } else {
      &output.stderr
    };
    let detail = String::from_utf8_lossy(details).trim().to_owned();
    return Err(if detail.is_empty() {
      format!("Windows Firewall rejected the rule (exit code {}).", output.status)
    } else {
      format!("Windows Firewall rejected the rule: {detail}")
    });
  }

  Ok("Added an outbound TCP 443 allow rule for gpclient.exe. It remains until removed here or in Windows Defender Firewall.".to_owned())
}

#[tauri::command]
fn remove_firewall_access(state: State<'_, ClientState>) -> Result<String, String> {
  state
    .diagnostics
    .record("firewall", "app_rule_remove_requested", serde_json::json!({}));
  let result = remove_firewall_access_impl();
  state.diagnostics.record(
    "firewall",
    if result.is_ok() { "app_rule_removed" } else { "app_rule_remove_failed" },
    serde_json::json!({ "result": result.as_ref().map(|message| message.as_str()).unwrap_or_else(|error| error.as_str()) }),
  );
  result
}

fn remove_firewall_access_impl() -> Result<String, String> {
  let netsh = std::env::var_os("SystemRoot")
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    .join("System32")
    .join("netsh.exe");
  let rule = format!("name={FIREWALL_RULE_NAME}");
  let output = Command::new(&netsh)
    .args(["advfirewall", "firewall", "delete", "rule"])
    .arg(rule)
    .output()
    .map_err(|error| format!("Could not start Windows Firewall configuration: {error}"))?;

  if !output.status.success() {
    let details = if output.stderr.is_empty() {
      &output.stdout
    } else {
      &output.stderr
    };
    let detail = String::from_utf8_lossy(details).trim().to_owned();
    return Err(if detail.is_empty() {
      format!(
        "Windows Firewall could not remove the app-managed rule (exit code {}).",
        output.status
      )
    } else {
      format!("Windows Firewall could not remove the app-managed rule: {detail}")
    });
  }

  Ok("Removed the app-managed Windows Firewall rule.".to_owned())
}

fn spawn_output_reader<R: Read + Send + 'static>(
  reader: R,
  stream: &'static str,
  child: Arc<Mutex<Child>>,
  pending_password: Arc<Mutex<Option<Zeroizing<String>>>>,
  connected: Arc<AtomicBool>,
  network_setup_warning: Arc<AtomicBool>,
  gateway_choices: Arc<Mutex<Vec<GatewayChoice>>>,
  diagnostics: Diagnostics,
  app: AppHandle,
) {
  thread::spawn(move || {
    let mut source = reader;
    let mut bytes = [0_u8; 4096];
    let mut line = Vec::with_capacity(1024);
    let mut truncated = false;
    loop {
      let count = match source.read(&mut bytes) {
        Ok(0) => {
          if !line.is_empty() {
            process_output_line(
              &line,
              truncated,
              stream,
              &child,
              &pending_password,
              &connected,
              &network_setup_warning,
              &gateway_choices,
              &diagnostics,
              &app,
            );
          }
          break;
        }
        Ok(count) => count,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
        Err(error) => {
          diagnostics.record(
            "gpclient",
            "output_read_failed",
            serde_json::json!({ "stream": stream, "error": error.to_string() }),
          );
          break;
        }
      };
      for byte in &bytes[..count] {
        if *byte == b'\n' {
          process_output_line(
            &line,
            truncated,
            stream,
            &child,
            &pending_password,
            &connected,
            &network_setup_warning,
            &gateway_choices,
            &diagnostics,
            &app,
          );
          line.clear();
          truncated = false;
        } else if line.len() < MAX_OUTPUT_LINE {
          line.push(*byte);
        } else {
          truncated = true;
        }
      }
    }
  });
}

fn process_output_line(
  bytes: &[u8],
  truncated: bool,
  stream: &'static str,
  child: &Arc<Mutex<Child>>,
  pending_password: &Arc<Mutex<Option<Zeroizing<String>>>>,
  connected: &AtomicBool,
  network_setup_warning: &AtomicBool,
  gateway_choices: &Arc<Mutex<Vec<GatewayChoice>>>,
  diagnostics: &Diagnostics,
  app: &AppHandle,
) {
  let mut line = String::from_utf8_lossy(bytes).trim_end().to_owned();
  if truncated {
    line.push_str(" … [line truncated]");
  }
  diagnostics.output_line("gpclient", stream, &line);
  if let Some(payload) = line.strip_prefix("GPCLIENT_GATEWAY_CHOICES:")
    && let Ok(choices) = serde_json::from_str::<Vec<GatewayChoice>>(payload)
    && !choices.is_empty()
  {
    diagnostics.record(
      "gpclient",
      "gateway_choices_received",
      serde_json::json!({ "choices": &choices }),
    );
    if let Ok(mut available) = gateway_choices.lock() {
      *available = choices.clone();
    }
    let _ = app.emit("gpclient-gateways", choices);
    emit_status(app, diagnostics, "waiting-for-gateway-selection");
    return;
  }
  if line.contains("Reading password from standard input") {
    diagnostics.record("auth", "password_input_requested", serde_json::json!({}));
    if let Ok(mut password) = pending_password.lock()
      && let Some(password) = password.take()
      && let Ok(mut child) = child.lock()
      && let Some(input) = child.stdin.as_mut()
    {
      if input
        .write_all(password.as_bytes())
        .and_then(|_| input.write_all(b"\n"))
        .is_ok()
      {
        let _ = input.flush();
        diagnostics.record("auth", "password_input_supplied", serde_json::json!({}));
      } else {
        diagnostics.record("auth", "password_input_write_failed", serde_json::json!({}));
      }
    }
  }

  if let Some(url) = extract_http_url(&line) {
    diagnostics.record(
      "auth",
      "browser_signin_url_opened",
      serde_json::json!({ "local_callback_listener": url.contains("127.0.0.1") || url.contains("localhost") }),
    );
    let _ = app.emit("gpclient-auth-url", url.clone());
    match open_url(&url) {
      Ok(()) => diagnostics.record("auth", "browser_signin_browser_opened", serde_json::json!({})),
      Err(error) => diagnostics.record(
        "auth",
        "browser_signin_browser_open_failed",
        serde_json::json!({ "error": error.to_string() }),
      ),
    }
    emit_status(app, diagnostics, "waiting-for-saml");
  }
  if is_network_script_failure_line(&line) {
    diagnostics.record(
      "network",
      "network_script_warning",
      serde_json::json!({ "message": diagnostics.redact_line(&line) }),
    );
    network_setup_warning.store(true, Ordering::Release);
    if connected.load(Ordering::Acquire) {
      emit_status(app, diagnostics, "connected-with-warning");
    }
  }
  if is_tunnel_ready_line(&line) {
    diagnostics.record("vpn", "tunnel_ready", serde_json::json!({}));
    connected.store(true, Ordering::Release);
    let status = if network_setup_warning.load(Ordering::Acquire) {
      "connected-with-warning"
    } else {
      "connected"
    };
    emit_status(app, diagnostics, status);
  }
  let _ = app.emit(
    "gpclient-output",
    OutputEvent {
      stream,
      line: diagnostics.redact_line(&line),
    },
  );
}

fn is_network_script_failure_line(line: &str) -> bool {
  line.contains("Script '") && line.contains("returned error")
}

fn is_tunnel_ready_line(line: &str) -> bool {
  line.contains("Connected to VPN, pipe_fd:") || line.starts_with("VPN session info: connected to ")
}

fn emit_status(app: &AppHandle, diagnostics: &Diagnostics, status: &'static str) {
  diagnostics.record(
    "ui",
    "connection_status_changed",
    serde_json::json!({ "status": status }),
  );
  let _ = app.emit("gpclient-status", status);
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::io::Cursor;

  #[test]
  fn readiness_reader_preserves_the_pipe_after_ready_marker() {
    let output = format!("{GP_SERVICE_READY}\r\nVPN script output follows\n");
    let mut reader = BufReader::new(Cursor::new(output));

    read_service_ready(&mut reader).unwrap();

    let mut remaining = String::new();
    reader.read_to_string(&mut remaining).unwrap();
    assert_eq!(remaining, "VPN script output follows\n");
  }

  #[test]
  fn readiness_reader_reports_eof_before_ready_marker() {
    let mut reader = BufReader::new(Cursor::new("broker failed\n"));
    assert_eq!(
      read_service_ready(&mut reader).unwrap_err(),
      "gpservice.exe exited before its broker was ready"
    );
  }

  #[test]
  fn session_info_marks_tunnel_ready() {
    assert!(is_tunnel_ready_line("VPN session info: connected to gateway"));
    assert!(is_tunnel_ready_line("[INFO] Connected to VPN, pipe_fd: 12"));
  }

  #[test]
  fn reports_vpn_script_errors_as_network_setup_warnings() {
    assert!(is_network_script_failure_line(
      "[WARN] Script 'vpnc-script-win.js' returned error 1"
    ));
    assert!(!is_network_script_failure_line("VPN session info: connected"));
  }
}

fn extract_http_url(line: &str) -> Option<String> {
  let start = line.find("https://").or_else(|| line.find("http://"))?;
  let rest = &line[start..];
  let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
  let url = rest[..end].trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
  (!url.is_empty()).then(|| url.to_owned())
}

fn spawn_process_monitor(child: Arc<Mutex<Child>>, state: ClientState, app: AppHandle) {
  thread::spawn(move || {
    loop {
      let result = child.lock().map(|mut child| child.try_wait());
      match result {
        Ok(Ok(Some(status))) => {
          state.diagnostics.record(
            "gpclient",
            "process_exited",
            serde_json::json!({ "exit_code": status.code(), "success": status.success() }),
          );
          if let Ok(mut running) = state.process.lock()
            && running.as_ref().is_some_and(|candidate| Arc::ptr_eq(candidate, &child))
          {
            *running = None;
          }
          clear_connection_state(&state, &app);
          emit_status(
            &app,
            &state.diagnostics,
            if status.success() { "disconnected" } else { "failed" },
          );
          let _ = app.emit("gpclient-exit", status.code());
          break;
        }
        Ok(Ok(None)) => thread::sleep(Duration::from_millis(300)),
        Ok(Err(error)) => {
          state.diagnostics.record(
            "gpclient",
            "process_monitor_failed",
            serde_json::json!({ "error": error.to_string() }),
          );
          clear_connection_state(&state, &app);
          emit_status(&app, &state.diagnostics, "failed");
          let _ = app.emit(
            "gpclient-output",
            OutputEvent {
              stream: "stderr",
              line: format!("Could not monitor gpclient: {error}"),
            },
          );
          break;
        }
        Err(_) => {
          state
            .diagnostics
            .record("gpclient", "process_state_lock_failed", serde_json::json!({}));
          clear_connection_state(&state, &app);
          emit_status(&app, &state.diagnostics, "failed");
          break;
        }
      }
    }
  });
}

fn clear_connection_state(state: &ClientState, app: &AppHandle) {
  state.connected.store(false, Ordering::Release);
  if let Ok(mut password) = state.pending_password.lock() {
    password.take();
  }
  stop_socks_proxy_state(state);
  if let Ok(mut alias) = state.vpn_interface_alias.lock() {
    alias.take();
  }
  let _ = app.emit("gpclient-proxy-status", "stopped");
}

fn open_url(url: &str) -> std::io::Result<()> {
  let verb = wide("open");
  let url = wide(url);
  let result = unsafe {
    ShellExecuteW(
      std::ptr::null_mut(),
      verb.as_ptr(),
      url.as_ptr(),
      std::ptr::null(),
      std::ptr::null(),
      SW_SHOWNORMAL,
    )
  };
  if result as isize <= 32 {
    return Err(std::io::Error::last_os_error());
  }
  Ok(())
}

fn wide(value: &str) -> Vec<u16> {
  OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

struct RegistryKey(HKEY);

impl Drop for RegistryKey {
  fn drop(&mut self) {
    unsafe {
      RegCloseKey(self.0);
    }
  }
}

fn webview2_runtime_installed() -> bool {
  let machine_key = format!(r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_KEY}");
  let user_key = format!(r"Software\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_KEY}");
  [
    (HKEY_LOCAL_MACHINE, machine_key.as_str()),
    (HKEY_CURRENT_USER, user_key.as_str()),
  ]
  .into_iter()
  .filter_map(|(root, key)| registry_string(root, key, "pv"))
  .any(|version| {
    version
      .split('.')
      .map(str::parse::<u32>)
      .collect::<Result<Vec<_>, _>>()
      .is_ok_and(|parts| parts.len() == 4 && parts.iter().any(|part| *part != 0))
  })
}

fn registry_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
  let subkey = wide(subkey);
  let value_name = wide(value_name);
  let mut key = std::ptr::null_mut();
  if unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) } != 0 {
    return None;
  }
  let key = RegistryKey(key);

  let mut value_type = 0;
  let mut byte_length = 0;
  if unsafe {
    RegQueryValueExW(
      key.0,
      value_name.as_ptr(),
      std::ptr::null(),
      &mut value_type,
      std::ptr::null_mut(),
      &mut byte_length,
    )
  } != 0
    || value_type != REG_SZ
    || byte_length < 2
    || byte_length > 1024
  {
    return None;
  }

  let mut buffer = vec![0_u16; (byte_length as usize).div_ceil(std::mem::size_of::<u16>())];
  let mut read_length = (buffer.len() * std::mem::size_of::<u16>()) as u32;
  if unsafe {
    RegQueryValueExW(
      key.0,
      value_name.as_ptr(),
      std::ptr::null(),
      &mut value_type,
      buffer.as_mut_ptr().cast(),
      &mut read_length,
    )
  } != 0
    || value_type != REG_SZ
  {
    return None;
  }

  let units = (read_length as usize / std::mem::size_of::<u16>()).min(buffer.len());
  let end = buffer[..units].iter().position(|unit| *unit == 0).unwrap_or(units);
  Some(String::from_utf16_lossy(&buffer[..end]))
}

fn show_missing_webview2_message() {
  let message = wide(
    "Microsoft Edge WebView2 Runtime is required to open this connection window.\n\nInstall the Evergreen Runtime from:\nhttps://developer.microsoft.com/microsoft-edge/webview2/",
  );
  show_error_message("WebView2 Runtime is required", &message);
}

fn show_error_message(title: &str, message: &[u16]) {
  let title = wide(title);
  unsafe {
    MessageBoxW(
      std::ptr::null_mut(),
      message.as_ptr(),
      title.as_ptr(),
      MB_OK | MB_ICONERROR,
    );
  }
}

enum ElevationResult {
  Elevated,
  Relaunched,
}

fn ensure_elevated() -> Result<ElevationResult, String> {
  if unsafe { IsUserAnAdmin() } != 0 {
    return Ok(ElevationResult::Elevated);
  }
  let executable = std::env::current_exe().map_err(|error| format!("Could not locate this app: {error}"))?;
  let verb = wide("runas");
  let path = wide(&executable.to_string_lossy());
  let result = unsafe {
    ShellExecuteW(
      std::ptr::null_mut(),
      verb.as_ptr(),
      path.as_ptr(),
      std::ptr::null(),
      std::ptr::null(),
      SW_SHOWNORMAL,
    )
  };
  if result as isize > 32 {
    return Ok(ElevationResult::Relaunched);
  }
  let error = std::io::Error::last_os_error();
  if error.raw_os_error() == Some(1223) {
    return Err(String::new());
  }
  Err(format!(
    "Windows could not request administrator access (ShellExecuteW returned {}; {error}).",
    result as isize
  ))
}

fn allocate_hidden_console() {
  unsafe {
    if AllocConsole() != 0 {
      let console = GetConsoleWindow();
      if !console.is_null() {
        ShowWindow(console, SW_HIDE);
      }
    }
  }
}

pub fn run() {
  if handle_auth_callback_invocation() {
    return;
  }
  if !webview2_runtime_installed() {
    show_missing_webview2_message();
    return;
  }
  match ensure_elevated() {
    Ok(ElevationResult::Elevated) => {}
    Ok(ElevationResult::Relaunched) => return,
    Err(error) => {
      if !error.is_empty() {
        let message = wide(&error);
        show_error_message("Administrator access is unavailable", &message);
      }
      return;
    }
  }
  allocate_hidden_console();
  let state = ClientState::default();
  let app_state = state.clone();
  let integration_state = state.clone();

  let result = tauri::Builder::default()
    .manage(state)
    .setup(move |app| {
      if let Err(error) = integration_state.diagnostics.start() {
        let _ = app.emit(
          "gpclient-output",
          OutputEvent {
            stream: "diagnostics",
            line: format!("Could not create the diagnostic log: {error}"),
          },
        );
      } else {
        integration_state.diagnostics.record(
          "ui",
          "application_started",
          serde_json::json!({ "process_id": std::process::id() }),
        );
      }
      let mode = match setup_callback_integration(&integration_state, app.handle().clone()) {
        Ok(()) => "automatic".to_owned(),
        Err(error) => format!("manual: {error}"),
      };
      integration_state.diagnostics.record(
        "auth",
        "callback_integration_configured",
        serde_json::json!({ "mode": mode.as_str() }),
      );
      if let Ok(mut callback_mode) = integration_state.callback_mode.lock() {
        *callback_mode = mode;
      }
      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      start_vpn,
      submit_callback,
      submit_gateway_choice,
      callback_mode,
      stop_vpn,
      start_socks_proxy,
      stop_socks_proxy,
      open_auth_url,
      diagnostic_log_path,
      open_diagnostic_log_folder,
      request_firewall_access,
      remove_firewall_access
    ])
    .on_window_event(move |_window, event| {
      if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
        app_state
          .diagnostics
          .record("ui", "application_close_requested", serde_json::json!({}));
        cleanup_callback_integration(&app_state);
        stop_socks_proxy_state(&app_state);
        if let Ok(process) = app_state.process.lock()
          && let Some(child) = process.as_ref()
          && let Ok(child) = child.lock()
        {
          let _ = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
        }
      }
    })
    .run(tauri::generate_context!());

  unsafe {
    FreeConsole();
  }
  if let Err(error) = result {
    let message = wide(&format!("The Windows connection window could not start:\n\n{error}"));
    show_error_message("Windows preview UI failed", &message);
  }
}

fn setup_callback_integration(state: &ClientState, app: AppHandle) -> Result<(), String> {
  let relay = CallbackRelay::start(Arc::clone(&state.process), app, state.diagnostics.clone())?;
  let executable = std::env::current_exe().map_err(|error| format!("Could not locate this app: {error}"))?;
  let registration = ProtocolRegistration::install(&executable)?;
  *state
    .callback_relay
    .lock()
    .map_err(|_| "Browser callback state is unavailable".to_owned())? = Some(relay);
  *state
    .protocol_registration
    .lock()
    .map_err(|_| "Browser callback state is unavailable".to_owned())? = Some(registration);
  Ok(())
}

fn handle_auth_callback_invocation() -> bool {
  let mut arguments = std::env::args().skip(1);
  if arguments.next().as_deref() != Some("--auth-callback") {
    return false;
  }
  let result = arguments
    .next()
    .ok_or_else(|| "Windows did not provide the browser callback URL".to_owned())
    .and_then(|callback| forward_callback_argument(&callback));
  if let Err(error) = result {
    let message = wide(&error);
    show_error_message("DodoProtect browser sign-in", &message);
  }
  true
}
