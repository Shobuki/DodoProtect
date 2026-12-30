use std::{
  collections::HashSet,
  ffi::{OsStr, OsString},
  fs,
  io::{BufRead, BufReader, Read, Write},
  net::{SocketAddr, TcpStream},
  os::windows::{ffi::OsStrExt, process::CommandExt},
  path::{Path, PathBuf},
  process::{Child, Command, Stdio},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
  },
  thread,
  time::Duration,
};

use super::diagnostics::Diagnostics;
use super::saved_profiles::{self, SavedProfile};
use super::socks_proxy::SocksProxy;
use common::constants::GP_SERVICE_INSTANCE_ID_ENV;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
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
const STARTUP_PROFILE_ID_ENV: &str = "DODOPROTECT_STARTUP_PROFILE_ID";
const SECONDARY_CONNECTION_ENV: &str = "DODOPROTECT_SECONDARY_CONNECTION";
const WEBVIEW2_CLIENT_KEY: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const FIREWALL_RULE_NAME: &str = "DodoProtect (app-managed) - gpclient HTTPS";
static NEXT_INTERFACE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CONNECTION_WINDOW_ID: AtomicU64 = AtomicU64::new(2);

#[derive(Clone)]
struct ClientState {
  process: Arc<Mutex<Option<Arc<Mutex<Child>>>>>,
  broker_process: Arc<Mutex<Option<Arc<Mutex<Child>>>>>,
  pending_password: Arc<Mutex<Option<Zeroizing<String>>>>,
  reconnect_config: Arc<Mutex<Option<ReconnectConfig>>>,
  auto_reconnect_pending: Arc<AtomicBool>,
  reconnect_loop_active: Arc<AtomicBool>,
  reconnect_attempts: Arc<AtomicU64>,
  broker_failure_detected: Arc<AtomicBool>,
  local_socket_block_detected: Arc<AtomicBool>,
  gateway_auth_rejected: Arc<AtomicBool>,
  connected: Arc<AtomicBool>,
  network_setup_warning: Arc<AtomicBool>,
  vpn_interface_alias: Arc<Mutex<Option<String>>>,
  socks_proxy: Arc<Mutex<Option<SocksProxy>>>,
  gateway_choices: Arc<Mutex<Vec<GatewayChoice>>>,
  expected_exit_processes: Arc<Mutex<HashSet<u32>>>,
  broker_instance_id: String,
  secondary_connection: bool,
  connection_number: u64,
  suggested_profile_id: Option<String>,
  secondary_window_process: Arc<Mutex<Vec<Child>>>,
  diagnostics: Diagnostics,
}

impl Default for ClientState {
  fn default() -> Self {
    Self {
      process: Arc::default(),
      broker_process: Arc::default(),
      pending_password: Arc::default(),
      reconnect_config: Arc::default(),
      auto_reconnect_pending: Arc::default(),
      reconnect_loop_active: Arc::default(),
      reconnect_attempts: Arc::default(),
      broker_failure_detected: Arc::default(),
      local_socket_block_detected: Arc::default(),
      gateway_auth_rejected: Arc::default(),
      connected: Arc::default(),
      network_setup_warning: Arc::default(),
      vpn_interface_alias: Arc::default(),
      socks_proxy: Arc::default(),
      gateway_choices: Arc::default(),
      expected_exit_processes: Arc::default(),
      broker_instance_id: Uuid::new_v4().simple().to_string(),
      secondary_connection: std::env::var_os(SECONDARY_CONNECTION_ENV).is_some(),
      connection_number: std::env::var(SECONDARY_CONNECTION_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1),
      suggested_profile_id: std::env::var(STARTUP_PROFILE_ID_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty()),
      secondary_window_process: Arc::default(),
      diagnostics: Diagnostics::default(),
    }
  }
}

#[derive(Clone)]
struct ReconnectConfig {
  portal: String,
  username: String,
  password: Zeroizing<String>,
  hip_report: bool,
  gateway_mode: String,
  route_mode: String,
  intermediate_hosts: Vec<String>,
  isolated_sign_in: bool,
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionWindowInfo {
  secondary_connection: bool,
  connection_number: u64,
  suggested_profile_id: Option<String>,
  proxy_port: u16,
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
  intermediate_hosts: Vec<String>,
  isolated_sign_in: bool,
) -> Result<(), String> {
  let password = Zeroizing::new(password);
  state.diagnostics.record("ui", "connect_clicked", serde_json::json!({}));
  state.reconnect_loop_active.store(true, Ordering::Release);
  state.auto_reconnect_pending.store(false, Ordering::Release);
  state.reconnect_attempts.store(0, Ordering::Release);
  state.broker_failure_detected.store(false, Ordering::Release);
  state.gateway_auth_rejected.store(false, Ordering::Release);
  let result = start_vpn_with_config(
    app,
    state.inner().clone(),
    ReconnectConfig {
      portal,
      username,
      password,
      hip_report,
      gateway_mode,
      route_mode,
      intermediate_hosts,
      isolated_sign_in,
    },
    false,
  );
  if result.is_err() {
    state.reconnect_loop_active.store(false, Ordering::Release);
  }
  result
}

fn start_vpn_with_config(
  app: AppHandle,
  state: ClientState,
  config: ReconnectConfig,
  automatic_reconnect: bool,
) -> Result<(), String> {
  if !state.reconnect_loop_active.load(Ordering::Acquire) {
    return Ok(());
  }
  if automatic_reconnect
    && (!state.reconnect_loop_active.load(Ordering::Acquire) || !state.auto_reconnect_pending.load(Ordering::Acquire))
  {
    return Ok(());
  }
  if let Err(error) = validate_start_fields(&config.portal, &config.username, config.password.as_str()) {
    state.diagnostics.record(
      "ui",
      "connection_attempt_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  if !matches!(config.gateway_mode.as_str(), "manual" | "auto") {
    let error = "Choose either manual or automatic gateway selection.".to_owned();
    state.diagnostics.record(
      "ui",
      "connection_attempt_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    return Err(error);
  }
  let intermediate_hosts = validate_route_mode(&config.route_mode, &config.intermediate_hosts).map_err(|error| {
    state.diagnostics.record(
      "ui",
      "connection_attempt_rejected",
      serde_json::json!({ "reason": error.as_str() }),
    );
    error
  })?;
  state.diagnostics.record(
    "ui",
    "connection_attempt_started",
    serde_json::json!({
      "automatic_reconnect": automatic_reconnect,
      "portal_supplied": true,
      "username_supplied": true,
      "gateway_mode": config.gateway_mode.as_str(),
      "route_mode": config.route_mode.as_str(),
      "intermediate_hosts": intermediate_hosts,
      "hip_report": config.hip_report,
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

  if let Err(error) = ensure_gpservice_running(&state, app.clone()) {
    state.diagnostics.record(
      "ui",
      "connection_attempt_failed",
      serde_json::json!({ "stage": "broker_start", "reason": error.as_str() }),
    );
    return Err(error);
  }
  if automatic_reconnect
    && (!state.reconnect_loop_active.load(Ordering::Acquire) || !state.auto_reconnect_pending.load(Ordering::Acquire))
  {
    state
      .diagnostics
      .record("vpn", "automatic_reconnect_cancelled", serde_json::json!({}));
    return Ok(());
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
  stop_socks_proxy_state(&state);
  state
    .gateway_choices
    .lock()
    .map_err(|_| "Gateway selection state is unavailable")?
    .clear();
  state.connected.store(false, Ordering::Release);
  state.network_setup_warning.store(false, Ordering::Release);
  state.local_socket_block_detected.store(false, Ordering::Release);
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
  let lock_file = gpclient_lock_file_path(&state.broker_instance_id, state.connection_number);
  let cookie_cache = gpclient_cookie_cache_path(
    config.portal.as_str(),
    config.username.as_str(),
    state.connection_number,
  );
  command.arg("--lock-file").arg(&lock_file);
  command.args([
    "connect",
    config.portal.as_str(),
    "--user",
    config.username.as_str(),
    "--browser",
    "manual",
    "--service",
    "--interface",
    interface_alias.as_str(),
    "--passwd-on-stdin",
  ]);
  command.arg("--cookie-cache").arg(&cookie_cache);
  if config.gateway_mode == "manual" {
    command.arg("--windows-gateway-selection");
  } else {
    command.arg("--auto-gateway");
  }
  if config.hip_report {
    command.arg("--hip");
  }
  for host in &intermediate_hosts {
    command.arg("--windows-intermediate-host").arg(host.to_string());
  }
  if !state.reconnect_loop_active.load(Ordering::Acquire)
    || (automatic_reconnect && !state.auto_reconnect_pending.load(Ordering::Acquire))
  {
    state
      .diagnostics
      .record("vpn", "connection_start_cancelled", serde_json::json!({}));
    return Ok(());
  }
  command
    .current_dir(working_directory)
    .env(GP_SERVICE_INSTANCE_ID_ENV, &state.broker_instance_id)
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
  if !state.reconnect_loop_active.load(Ordering::Acquire)
    || (automatic_reconnect && !state.auto_reconnect_pending.load(Ordering::Acquire))
  {
    let _ = child.kill();
    state
      .diagnostics
      .record("vpn", "connection_start_cancelled", serde_json::json!({}));
    return Ok(());
  }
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
    .map_err(|_| "VPN password state is unavailable")? = Some(config.password.clone());
  *state
    .reconnect_config
    .lock()
    .map_err(|_| "VPN reconnect state is unavailable")? = Some(config);
  state.reconnect_loop_active.store(true, Ordering::Release);
  state.auto_reconnect_pending.store(false, Ordering::Release);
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
    Arc::clone(&state.reconnect_config),
    Arc::clone(&state.local_socket_block_detected),
    Arc::clone(&state.gateway_auth_rejected),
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
    Arc::clone(&state.reconnect_config),
    Arc::clone(&state.local_socket_block_detected),
    Arc::clone(&state.gateway_auth_rejected),
    state.diagnostics.clone(),
    app.clone(),
  );
  spawn_process_monitor(child, state, app.clone());
  Ok(())
}

#[tauri::command(rename_all = "camelCase")]
fn list_saved_profiles(state: State<'_, ClientState>) -> Result<Vec<SavedProfile>, String> {
  state
    .diagnostics
    .record("profile", "list_requested", serde_json::json!({}));
  let profiles = saved_profiles::list_profiles()?;
  state
    .diagnostics
    .record("profile", "list_loaded", serde_json::json!({ "count": profiles.len() }));
  Ok(profiles)
}

#[tauri::command(rename_all = "camelCase")]
fn save_saved_profile(
  state: State<'_, ClientState>,
  name: String,
  portal: String,
  username: String,
  password: String,
) -> Result<SavedProfile, String> {
  state
    .diagnostics
    .record("profile", "save_requested", serde_json::json!({}));
  let profile = saved_profiles::save_profile(name, portal, username, Zeroizing::new(password))?;
  state
    .diagnostics
    .record("profile", "saved", serde_json::json!({ "profile_id": profile.id }));
  Ok(profile)
}

#[tauri::command(rename_all = "camelCase")]
fn delete_saved_profile(state: State<'_, ClientState>, profile_id: String) -> Result<(), String> {
  let profile = saved_profiles::find_profile(&profile_id)?;
  if active_connection_matches(&state, &profile.portal, &profile.username) {
    return Err("Disconnect this account in this window before deleting it.".to_owned());
  }
  clear_account_sessions(&profile.portal, &profile.username)?;
  let _ = clear_account_browser_profile(&profile.portal, &profile.username);
  saved_profiles::delete_profile(&profile_id)?;
  state
    .diagnostics
    .record("profile", "deleted", serde_json::json!({ "profile_id": profile_id }));
  Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedProfileSession {
  profile_id: String,
  has_session: bool,
}

#[tauri::command]
fn list_saved_profile_sessions() -> Result<Vec<SavedProfileSession>, String> {
  Ok(
    saved_profiles::list_profiles()?
      .into_iter()
      .map(|profile| SavedProfileSession {
        has_session: account_session_files(&profile.portal, &profile.username)
          .map(|files| !files.is_empty())
          .unwrap_or(false),
        profile_id: profile.id,
      })
      .collect(),
  )
}

fn active_connection_matches(state: &ClientState, portal: &str, username: &str) -> bool {
  state
    .reconnect_config
    .lock()
    .ok()
    .and_then(|config| config.as_ref().cloned())
    .is_some_and(|config| {
      config.portal.trim().eq_ignore_ascii_case(portal.trim())
        && config.username.trim().eq_ignore_ascii_case(username.trim())
    })
}

#[tauri::command(rename_all = "camelCase")]
fn sign_out_profile(app: AppHandle, state: State<'_, ClientState>, profile_id: String) -> Result<String, String> {
  let profile = saved_profiles::find_profile(&profile_id)?;
  if active_connection_matches(&state, &profile.portal, &profile.username) {
    if let Err(error) = stop_vpn_inner(&app, state.inner())
      && error != "No VPN connection is running"
    {
      return Err(error);
    }
  }

  let removed = clear_account_sessions(&profile.portal, &profile.username)?;
  let browser_note = match clear_account_browser_profile(&profile.portal, &profile.username) {
    Ok(true) => " The isolated sign-in browser profile was removed.",
    Ok(false) => "",
    Err(error) => {
      let message = format!("{}{}", signed_out_message(&profile.name, removed), error);
      state.diagnostics.record(
        "profile",
        "signed_out",
        serde_json::json!({ "profile_id": profile.id, "removed_sessions": removed }),
      );
      return Ok(message);
    }
  };
  let message = format!("{}{}", signed_out_message(&profile.name, removed), browser_note);
  state.diagnostics.record(
    "profile",
    "signed_out",
    serde_json::json!({ "profile_id": profile.id, "removed_sessions": removed }),
  );
  Ok(message)
}

fn signed_out_message(name: &str, removed: usize) -> String {
  if removed == 0 {
    format!("“{name}” had no stored session on this PC.")
  } else {
    format!("Signed out of “{name}”. {removed} stored session file(s) cleared.")
  }
}

#[tauri::command]
fn sign_out_all_profiles(app: AppHandle, state: State<'_, ClientState>) -> Result<String, String> {
  let has_active_connection = state
    .reconnect_config
    .lock()
    .map_err(|_| "VPN reconnect state is unavailable")?
    .is_some();
  if has_active_connection
    && let Err(error) = stop_vpn_inner(&app, state.inner())
    && error != "No VPN connection is running"
  {
    return Err(error);
  }

  let files = match fs::read_dir(sessions_directory()) {
    Ok(entries) => entries
      .filter_map(Result::ok)
      .map(|entry| entry.path())
      .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
      .filter(|path| {
        path
          .file_name()
          .and_then(OsStr::to_str)
          .is_some_and(|name| name.ends_with(".cookie.json"))
      })
      .collect::<Vec<_>>(),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
    Err(_) => return Err("Could not read the stored VPN sessions".to_owned()),
  };
  let removed = clear_session_files(&files)?;

  let mut browser_warnings = Vec::new();
  if let Ok(entries) = fs::read_dir(browser_profiles_directory()) {
    for entry in entries.filter_map(Result::ok) {
      let path = entry.path();
      if path.is_dir() && fs::remove_dir_all(&path).is_err() {
        browser_warnings.push(
          path
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("browser profile")
            .to_owned(),
        );
      }
    }
  }

  state.diagnostics.record(
    "profile",
    "all_signed_out",
    serde_json::json!({ "removed_sessions": removed }),
  );
  let mut message = format!("Signed out of all saved accounts. {removed} stored session file(s) cleared.");
  if !browser_warnings.is_empty() {
    message.push_str(&format!(
      " Close these isolated browser windows and sign out again to clear them: {}.",
      browser_warnings.join(", ")
    ));
  }
  Ok(message)
}

#[tauri::command(rename_all = "camelCase")]
fn open_sign_in_url(state: State<'_, ClientState>, url: String) -> Result<String, String> {
  let url = validate_sign_in_url(&url)?;
  let config = state
    .reconnect_config
    .lock()
    .map_err(|_| "VPN reconnect state is unavailable")?
    .clone()
    .ok_or_else(|| "There is no active sign-in to open".to_owned())?;
  if let Ok(mut saved) = state.reconnect_config.lock()
    && let Some(saved) = saved.as_mut()
  {
    saved.isolated_sign_in = true;
  }
  if open_url_isolated(&url, &config.portal, &config.username).unwrap_or(false) {
    state
      .diagnostics
      .record("auth", "browser_signin_isolated_browser_opened", serde_json::json!({}));
    return Ok("Opened the sign-in link in an isolated browser profile.".to_owned());
  }
  open_url(&url).map_err(|error| format!("Could not open the sign-in link: {error}"))?;
  state
    .diagnostics
    .record("auth", "browser_signin_browser_opened", serde_json::json!({}));
  Ok(
    "No supported browser was found for the isolated profile; opened the link in the default browser. Use a private window for a different account."
      .to_owned(),
  )
}

#[tauri::command(rename_all = "camelCase")]
fn start_saved_vpn(
  app: AppHandle,
  state: State<'_, ClientState>,
  profile_id: String,
  hip_report: bool,
  gateway_mode: String,
  route_mode: String,
  intermediate_hosts: Vec<String>,
  isolated_sign_in: bool,
) -> Result<(), String> {
  let (profile, password) = saved_profiles::load_profile(&profile_id)?;
  state.diagnostics.record(
    "profile",
    "connection_started_from_saved_profile",
    serde_json::json!({ "profile_id": profile.id }),
  );
  start_vpn(
    app,
    state,
    profile.portal,
    profile.username,
    password.to_string(),
    hip_report,
    gateway_mode,
    route_mode,
    intermediate_hosts,
    isolated_sign_in,
  )
}

#[tauri::command(rename_all = "camelCase")]
fn update_tunnel_routing(state: State<'_, ClientState>, route_mode: String, hosts: Vec<String>) -> Result<(), String> {
  let hosts = validate_route_mode(&route_mode, &hosts)?;
  if !state.connected.load(Ordering::Acquire) {
    return Err("Wait for the VPN to connect before changing its routing".to_owned());
  }
  let payload = serde_json::to_string(&hosts.iter().map(std::string::ToString::to_string).collect::<Vec<_>>())
    .map_err(|error| format!("Could not prepare the routing update: {error}"))?;
  write_process_input(&state.process, &format!("GPCLIENT_HOSTS:{payload}"))?;
  state.diagnostics.record(
    "ui",
    "tunnel_routing_update_requested",
    serde_json::json!({ "route_mode": route_mode, "count": hosts.len() }),
  );
  Ok(())
}

fn write_process_input(process: &Arc<Mutex<Option<Arc<Mutex<Child>>>>>, line: &str) -> Result<(), String> {
  let child = process
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?
    .clone()
    .ok_or_else(|| "The VPN process is no longer running".to_owned())?;
  let mut child = child
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    return Err("The VPN process has already exited".to_owned());
  }
  let input = child
    .stdin
    .as_mut()
    .ok_or_else(|| "The VPN process input is unavailable".to_owned())?;
  input
    .write_all(line.as_bytes())
    .and_then(|_| input.write_all(b"\n"))
    .and_then(|_| input.flush())
    .map_err(|error| format!("Could not send the host list: {error}"))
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

  if gpservice_health_check(&state.broker_instance_id) {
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
    .env(GP_SERVICE_INSTANCE_ID_ENV, &state.broker_instance_id)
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
  spawn_service_output_reader(
    stderr,
    "stderr",
    app.clone(),
    Arc::clone(&state.local_socket_block_detected),
    Arc::clone(&state.gateway_auth_rejected),
    state.diagnostics.clone(),
  );

  let (ready_tx, ready_rx) = mpsc::sync_channel(1);
  let diagnostics = state.diagnostics.clone();
  let local_socket_block_detected = Arc::clone(&state.local_socket_block_detected);
  let gateway_auth_rejected = Arc::clone(&state.gateway_auth_rejected);
  let ready_app = app.clone();
  thread::spawn(move || {
    wait_for_gpservice_ready(
      stdout,
      ready_tx,
      ready_app,
      local_socket_block_detected,
      gateway_auth_rejected,
      diagnostics,
    )
  });
  match ready_rx.recv_timeout(Duration::from_secs(15)) {
    Ok(Ok(())) => {
      *running = Some(Arc::clone(&child));
      state
        .diagnostics
        .record("gpservice", "broker_ready", serde_json::json!({}));
      spawn_broker_monitor(child, state.clone(), app);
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
  local_socket_block_detected: Arc<AtomicBool>,
  gateway_auth_rejected: Arc<AtomicBool>,
  diagnostics: Diagnostics,
) {
  let mut reader = BufReader::new(stdout);
  match read_service_ready_observed(&mut reader, |line| {
    emit_service_line(
      &app,
      "stdout",
      line.as_bytes(),
      false,
      &local_socket_block_detected,
      &gateway_auth_rejected,
      &diagnostics,
    );
  }) {
    Ok(()) => {
      diagnostics.record("gpservice", "broker_ready_marker_received", serde_json::json!({}));
      // Keep the pipe's reader alive after READY. The broker gives its stdout
      // handle to OpenConnect's vpnc-script child, so dropping it here causes
      // Windows Script Host output to hit a broken pipe during VPN setup.
      spawn_service_output_reader(
        reader,
        "stdout",
        app,
        local_socket_block_detected,
        gateway_auth_rejected,
        diagnostics,
      );
      let _ = ready.send(Ok(()));
    }
    Err(error) => {
      let _ = ready.send(Err(error));
    }
  }
}

fn spawn_broker_monitor(child: Arc<Mutex<Child>>, state: ClientState, app: AppHandle) {
  let process_id = child.lock().map(|child| child.id()).unwrap_or_default();
  thread::spawn(move || {
    loop {
      let result = child.lock().map(|mut child| child.try_wait());
      match result {
        Ok(Ok(Some(status))) => {
          state.diagnostics.record(
            "gpservice",
            "broker_process_exited",
            serde_json::json!({ "process_id": process_id, "exit_code": status.code(), "success": status.success() }),
          );
          let is_current_broker = if let Ok(mut running) = state.broker_process.lock() {
            if running.as_ref().is_some_and(|candidate| Arc::ptr_eq(candidate, &child)) {
              *running = None;
              true
            } else {
              false
            }
          } else {
            false
          };
          if !is_current_broker {
            break;
          }

          if !state.connected.swap(false, Ordering::AcqRel) || !state.reconnect_loop_active.load(Ordering::Acquire) {
            break;
          }
          state.broker_failure_detected.store(true, Ordering::Release);

          state.diagnostics.record(
            "vpn",
            "broker_exit_triggered_reconnect",
            serde_json::json!({ "broker_process_id": process_id }),
          );
          emit_status(&app, &state.diagnostics, "reconnecting");
          let _ = app.emit(
          "gpclient-output",
          OutputEvent {
            stream: "stderr",
            line: "The DodoProtect service stopped during the VPN session. Reconnecting automatically; retries continue until you disconnect.".to_owned(),
          },
        );

          let vpn_child = state.process.lock().ok().and_then(|running| running.clone());
          if let Some(vpn_child) = vpn_child {
            let vpn_process_id = vpn_child.lock().map(|child| child.id()).unwrap_or_default();
            let signalled =
              vpn_process_id != 0 && unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, vpn_process_id) } != 0;
            if !signalled {
              if let Ok(mut child) = vpn_child.lock() {
                let _ = child.kill();
              }
            } else {
              thread::spawn(move || {
                for _ in 0..30 {
                  thread::sleep(Duration::from_millis(500));
                  if vpn_child
                    .lock()
                    .ok()
                    .and_then(|mut child| child.try_wait().ok().flatten())
                    .is_some()
                  {
                    return;
                  }
                }
                if let Ok(mut child) = vpn_child.lock()
                  && child.try_wait().ok().flatten().is_none()
                {
                  let _ = child.kill();
                }
              });
            }
          } else if let Some(config) = state.reconnect_config.lock().ok().and_then(|config| config.clone()) {
            clear_connection_state(&state, &app);
            schedule_automatic_reconnect(state.clone(), app.clone(), config, "gpservice_exited");
          }
          break;
        }
        Ok(Ok(None)) => thread::sleep(Duration::from_millis(500)),
        Ok(Err(error)) => {
          state.diagnostics.record(
            "gpservice",
            "broker_process_monitor_failed",
            serde_json::json!({ "process_id": process_id, "error": error.to_string() }),
          );
          break;
        }
        Err(_) => {
          state.diagnostics.record(
            "gpservice",
            "broker_process_state_lock_failed",
            serde_json::json!({ "process_id": process_id }),
          );
          break;
        }
      }
    }
  });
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
  local_socket_block_detected: Arc<AtomicBool>,
  gateway_auth_rejected: Arc<AtomicBool>,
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
            emit_service_line(
              &app,
              stream,
              &line,
              truncated,
              &local_socket_block_detected,
              &gateway_auth_rejected,
              &diagnostics,
            );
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
          emit_service_line(
            &app,
            stream,
            &line,
            truncated,
            &local_socket_block_detected,
            &gateway_auth_rejected,
            &diagnostics,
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

fn emit_service_line(
  app: &AppHandle,
  stream: &'static str,
  bytes: &[u8],
  truncated: bool,
  local_socket_block_detected: &AtomicBool,
  gateway_auth_rejected: &AtomicBool,
  diagnostics: &Diagnostics,
) {
  let mut line = String::from_utf8_lossy(bytes).trim_end().to_owned();
  if truncated {
    line.push_str(" … [line truncated]");
  }
  if is_windows_socket_block_line(&line) {
    local_socket_block_detected.store(true, Ordering::Release);
    diagnostics.record(
      "network",
      "windows_socket_block_detected",
      serde_json::json!({ "process": "gpservice" }),
    );
  }
  if is_auth_cookie_rejection_line(&line) && !gateway_auth_rejected.swap(true, Ordering::AcqRel) {
    diagnostics.record("auth", "gateway_auth_cookie_rejected", serde_json::json!({ "source": "gpservice" }));
  }
  diagnostics.output_line("gpservice", stream, &line);
  record_service_diagnostic_line(diagnostics, &line);
  let _ = app.emit(
    "gpclient-output",
    OutputEvent {
      stream,
      line: diagnostics.redact_line(&line),
    },
  );
}

fn record_service_diagnostic_line(diagnostics: &Diagnostics, line: &str) {
  if let Some((_, phase)) = line.split_once("VPN tunnel phase: ") {
    let phase = phase.trim();
    diagnostics.record("vpn", "tunnel_phase_changed", serde_json::json!({ "phase": phase }));
  }
  if let Some(dns) = line.strip_prefix("VPN DNS: ") {
    diagnostics.record("network", "vpn_dns_negotiated", serde_json::json!({ "servers": dns }));
  } else if let Some(suffix) = line.strip_prefix("VPN search domains: ") {
    diagnostics.record(
      "network",
      "vpn_dns_search_domains_negotiated",
      serde_json::json!({ "domains": suffix }),
    );
  } else if let Some(summary) = line
    .strip_prefix("Configured ")
    .filter(|value| value.contains(" DNS servers:"))
  {
    diagnostics.record(
      "network",
      "vpn_dns_apply_reported",
      serde_json::json!({ "summary": summary }),
    );
  } else if line.contains("DNS") && (line.contains("returned error") || line.contains("non-zero exit status")) {
    diagnostics.record(
      "network",
      "vpn_dns_apply_failed",
      serde_json::json!({ "message": diagnostics.redact_line(line) }),
    );
  }
}

fn is_windows_socket_block_line(line: &str) -> bool {
  let line = line.to_ascii_lowercase();
  line.contains("os error 10013")
    || line.contains("code: 10013")
    || line.contains("operation not permitted")
    || line.contains("permission denied")
    || line.contains("forbidden by its access permissions")
}

fn is_auth_cookie_rejection_line(line: &str) -> bool {
  let line = line.to_ascii_lowercase();
  line.contains("invalid authentication cookie") || line.contains("auth-failed-invalid-cookie")
}

fn stop_child(child: &Arc<Mutex<Child>>) {
  if let Ok(mut child) = child.lock() {
    let _ = child.kill();
    let _ = child.wait();
  }
}

fn gpservice_health_check(instance_id: &str) -> bool {
  let path = gpservice_lock_file_path(instance_id);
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

fn gpservice_lock_file_path(instance_id: &str) -> PathBuf {
  std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir)
    .join("DodoProtect")
    .join("instances")
    .join(instance_id)
    .join("gpservice.lock")
}

fn gpclient_lock_file_path(instance_id: &str, connection_number: u64) -> PathBuf {
  std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir)
    .join("DodoProtect")
    .join("instances")
    .join(instance_id)
    .join(format!("gpclient-{connection_number}.lock"))
}

fn local_app_data_directory() -> PathBuf {
  std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir)
    .join("DodoProtect")
}

fn sessions_directory() -> PathBuf {
  local_app_data_directory().join("sessions")
}

fn browser_profiles_directory() -> PathBuf {
  local_app_data_directory().join("browser-profiles")
}

fn account_session_identity(portal: &str, username: &str) -> String {
  format!(
    "{}-{:016x}",
    cache_identity_component(portal),
    stable_identity_hash(username.trim().to_ascii_lowercase().as_str())
  )
}

fn account_session_prefix(portal: &str, username: &str) -> String {
  format!("{}-", account_session_identity(portal, username))
}

fn gpclient_cookie_cache_path(portal: &str, username: &str, connection_number: u64) -> PathBuf {
  sessions_directory().join(format!(
    "{}-{connection_number}.cookie.json",
    account_session_identity(portal, username)
  ))
}

fn account_browser_profile_path(portal: &str, username: &str) -> PathBuf {
  browser_profiles_directory().join(account_session_identity(portal, username))
}

fn account_session_files(portal: &str, username: &str) -> Result<Vec<PathBuf>, String> {
  account_session_files_in(&sessions_directory(), &account_session_prefix(portal, username))
}

fn account_session_files_in(directory: &Path, prefix: &str) -> Result<Vec<PathBuf>, String> {
  let entries = match fs::read_dir(directory) {
    Ok(entries) => entries,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
    Err(_) => return Err("Could not read the stored VPN sessions".to_owned()),
  };
  let mut files = Vec::new();
  for entry in entries {
    let entry = entry.map_err(|_| "Could not read the stored VPN sessions".to_owned())?;
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
      continue;
    };
    if name.starts_with(prefix) && name.ends_with(".cookie.json") {
      files.push(entry.path());
    }
  }
  files.sort();
  Ok(files)
}

fn clear_account_sessions(portal: &str, username: &str) -> Result<usize, String> {
  let files = account_session_files(portal, username)?;
  clear_session_files(&files)
}

fn clear_session_files(files: &[PathBuf]) -> Result<usize, String> {
  let mut removed = 0;
  let mut failures = Vec::new();
  for path in files {
    match fs::remove_file(path) {
      Ok(()) => removed += 1,
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
      Err(_) => failures.push(path.file_name().and_then(OsStr::to_str).unwrap_or("session").to_owned()),
    }
  }
  if failures.is_empty() {
    Ok(removed)
  } else {
    Err(format!(
      "Could not remove {} stored session file(s): {}",
      failures.len(),
      failures.join(", ")
    ))
  }
}

fn clear_account_browser_profile(portal: &str, username: &str) -> Result<bool, String> {
  let path = account_browser_profile_path(portal, username);
  match fs::remove_dir_all(&path) {
    Ok(()) => Ok(true),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
    Err(_) => Err(
      "The isolated sign-in browser profile is still in use. Close that browser window and sign out again.".to_owned(),
    ),
  }
}

fn cache_identity_component(value: &str) -> String {
  let component: String = value
    .chars()
    .take(64)
    .map(|character| {
      if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
        character.to_ascii_lowercase()
      } else {
        '_'
      }
    })
    .collect();
  if component.is_empty() {
    "portal".to_owned()
  } else {
    component
  }
}

fn stable_identity_hash(value: &str) -> u64 {
  let mut hash = 0xcbf2_9ce4_8422_2325_u64;
  for byte in value.as_bytes() {
    hash ^= u64::from(*byte);
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
  }
  hash
}

fn connection_proxy_port(number: u64) -> u16 {
  u16::try_from(number)
    .ok()
    .and_then(|number| number.checked_add(1079))
    .unwrap_or(0)
}

#[tauri::command]
fn connection_window_info(state: State<'_, ClientState>) -> ConnectionWindowInfo {
  ConnectionWindowInfo {
    secondary_connection: state.secondary_connection,
    connection_number: state.connection_number,
    suggested_profile_id: state.suggested_profile_id.clone(),
    proxy_port: connection_proxy_port(state.connection_number),
  }
}

#[tauri::command(rename_all = "camelCase")]
fn open_second_connection_window(
  state: State<'_, ClientState>,
  source_profile_id: Option<String>,
) -> Result<(), String> {
  if state.secondary_connection {
    return Err("Use the primary VPN window to open another connection.".to_owned());
  }

  let mut child_slot = state
    .secondary_window_process
    .lock()
    .map_err(|_| "Additional VPN window state is unavailable")?;
  child_slot.retain_mut(|child| child.try_wait().ok().flatten().is_none());
  let connection_number = NEXT_CONNECTION_WINDOW_ID.fetch_add(1, Ordering::Relaxed);

  let executable = std::env::current_exe().map_err(|error| format!("Could not find DodoProtect: {error}"))?;
  let working_directory = executable
    .parent()
    .ok_or_else(|| "DodoProtect executable has no parent directory".to_owned())?
    .to_path_buf();
  let mut command = Command::new(executable);
  command
    .current_dir(working_directory)
    .env_remove(STARTUP_PROFILE_ID_ENV)
    .creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP);
  command.env(SECONDARY_CONNECTION_ENV, connection_number.to_string());
  if let Some(profile_id) = source_profile_id.filter(|value| !value.trim().is_empty()) {
    command.env(STARTUP_PROFILE_ID_ENV, profile_id);
  }
  let child = command
    .spawn()
    .map_err(|error| format!("Could not open the second VPN window: {error}"))?;
  state.diagnostics.record(
    "ui",
    "second_connection_window_opened",
    serde_json::json!({ "process_id": child.id() }),
  );
  child_slot.push(child);
  Ok(())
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
  stop_vpn_inner(&app, state.inner())
}

fn stop_vpn_inner(app: &AppHandle, state: &ClientState) -> Result<(), String> {
  let child = state
    .process
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .clone();
  let Some(child) = child else {
    let pending = state.auto_reconnect_pending.swap(false, Ordering::AcqRel);
    let loop_active = state.reconnect_loop_active.swap(false, Ordering::AcqRel);
    if pending || loop_active {
      state
        .diagnostics
        .record("ui", "automatic_reconnect_cancelled", serde_json::json!({}));
      state.reconnect_attempts.store(0, Ordering::Release);
      if let Ok(mut config) = state.reconnect_config.lock() {
        config.take();
      }
      if let Ok(mut password) = state.pending_password.lock() {
        password.take();
      }
      emit_status(app, &state.diagnostics, "disconnected");
      return Ok(());
    }
    return Err("No VPN connection is running".to_owned());
  };
  let mut child = child.lock().map_err(|_| "VPN process state is unavailable")?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    state.diagnostics.record(
      "ui",
      "disconnect_ignored",
      serde_json::json!({ "reason": "gpclient_already_exited" }),
    );
    state.auto_reconnect_pending.store(false, Ordering::Release);
    state.reconnect_loop_active.store(false, Ordering::Release);
    state.reconnect_attempts.store(0, Ordering::Release);
    if let Ok(mut config) = state.reconnect_config.lock() {
      config.take();
    }
    return Ok(());
  }
  state.diagnostics.record(
    "ui",
    "disconnect_requested",
    serde_json::json!({ "process_id": child.id() }),
  );
  let process_id = child.id();
  state
    .expected_exit_processes
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .insert(process_id);
  if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) } == 0 {
    if let Ok(mut expected) = state.expected_exit_processes.lock() {
      expected.remove(&process_id);
    }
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
  state.auto_reconnect_pending.store(false, Ordering::Release);
  state.reconnect_loop_active.store(false, Ordering::Release);
  state.reconnect_attempts.store(0, Ordering::Release);
  state.connected.store(false, Ordering::Release);
  if let Ok(mut config) = state.reconnect_config.lock() {
    config.take();
  }
  stop_socks_proxy_state(state);
  let _ = app.emit("gpclient-proxy-status", "stopped");
  let _ = state.pending_password.lock().map(|mut value| value.take());
  Ok(())
}

#[tauri::command]
fn cancel_sign_in(app: AppHandle, state: State<'_, ClientState>) -> Result<(), String> {
  if state.connected.load(Ordering::Acquire) {
    return Err("The VPN is connected; use Disconnect to close the session safely".to_owned());
  }
  state.reconnect_loop_active.store(false, Ordering::Release);
  state.auto_reconnect_pending.store(false, Ordering::Release);
  state.reconnect_attempts.store(0, Ordering::Release);
  if let Ok(mut config) = state.reconnect_config.lock() {
    config.take();
  }
  let process = state
    .process
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .clone();
  let Some(process) = process else {
    state
      .diagnostics
      .record("ui", "browser_signin_cancel_no_process", serde_json::json!({}));
    finish_sign_in_cancel(&app, state.inner(), None);
    return Ok(());
  };
  let mut child = process.lock().map_err(|_| "VPN process state is unavailable")?;
  if child.try_wait().map_err(|error| error.to_string())?.is_some() {
    drop(child);
    if let Ok(mut running) = state.process.lock()
      && running
        .as_ref()
        .is_some_and(|candidate| Arc::ptr_eq(candidate, &process))
    {
      *running = None;
    }
    finish_sign_in_cancel(&app, state.inner(), None);
    return Ok(());
  }
  let process_id = child.id();
  state.diagnostics.record(
    "ui",
    "browser_signin_cancel_requested",
    serde_json::json!({ "process_id": process_id }),
  );
  state
    .expected_exit_processes
    .lock()
    .map_err(|_| "VPN process state is unavailable")?
    .insert(process_id);
  if let Err(kill_error) = child.kill() {
    if child.try_wait().ok().flatten().is_none() {
      if let Ok(mut expected) = state.expected_exit_processes.lock() {
        expected.remove(&process_id);
      }
      state.diagnostics.record(
        "ui",
        "browser_signin_cancel_failed",
        serde_json::json!({ "error": kill_error.to_string() }),
      );
      return Err(format!("Could not cancel browser sign-in: {kill_error}"));
    }
  }
  child
    .wait()
    .map_err(|error| format!("Sign-in was stopped but its process did not close cleanly: {error}"))?;
  drop(child);
  if let Ok(mut running) = state.process.lock()
    && running
      .as_ref()
      .is_some_and(|candidate| Arc::ptr_eq(candidate, &process))
  {
    *running = None;
  }
  finish_sign_in_cancel(&app, state.inner(), Some(process_id));
  Ok(())
}

fn finish_sign_in_cancel(app: &AppHandle, state: &ClientState, process_id: Option<u32>) {
  clear_connection_state(state, app);
  if let Ok(mut choices) = state.gateway_choices.lock() {
    choices.clear();
  }
  state.diagnostics.record(
    "ui",
    "browser_signin_cancelled",
    serde_json::json!({ "process_id": process_id }),
  );
  emit_status(app, &state.diagnostics, "disconnected");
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
  let proxy_port = connection_proxy_port(state.connection_number);
  let proxy = match SocksProxy::start(interface_alias.clone(), proxy_port, state.diagnostics.clone()) {
    Ok(proxy) => proxy,
    Err(error) => {
      state.diagnostics.record(
        "proxy",
        "socks5_start_failed",
        serde_json::json!({ "interface": interface_alias, "error": error.to_string() }),
      );
      return Err(format!(
        "Could not start the local SOCKS5 proxy on 127.0.0.1:{proxy_port}: {error}"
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

#[tauri::command(rename_all = "camelCase")]
fn launch_chrome_proxy(state: State<'_, ClientState>, url: Option<String>) -> Result<String, String> {
  if !state.connected.load(Ordering::Acquire) {
    state.diagnostics.record(
      "proxy",
      "chrome_intranet_launch_rejected",
      serde_json::json!({ "reason": "vpn_not_connected" }),
    );
    return Err("Connect the VPN before opening Chrome".to_owned());
  }
  let proxy_address = state
    .socks_proxy
    .lock()
    .map_err(|_| "SOCKS5 proxy state is unavailable")?
    .as_ref()
    .map(|proxy| proxy.address().to_string())
    .ok_or_else(|| "Start Chrome's VPN route before opening Chrome".to_owned())?;
  let target_url = match url.as_deref().map(str::trim) {
    None | Some("") => None,
    Some(value) => Some(validate_sign_in_url(value).map_err(|_| "Start URL must begin with http:// or https://")?),
  };
  let chrome_path = program_file_candidates(&[r"Google\Chrome\Application\chrome.exe"])
    .into_iter()
    .next()
    .ok_or_else(|| "Google Chrome was not found on this computer".to_owned())?;
  let profile = browser_profiles_directory().join(format!("chrome-intranet-{}", state.connection_number));
  fs::create_dir_all(&profile)
    .map_err(|error| format!("Could not create the dedicated Chrome profile: {error}"))?;
  let mut arguments = vec![
    OsString::from(format!("--user-data-dir={}", profile.display())),
    OsString::from(format!("--proxy-server=socks5://{proxy_address}")),
    OsString::from("--no-first-run"),
    OsString::from("--no-default-browser-check"),
    OsString::from("--new-window"),
  ];
  if let Some(target_url) = target_url.as_ref() {
    arguments.push(OsString::from(target_url));
  }
  Command::new(&chrome_path)
    .args(arguments)
    .spawn()
    .map_err(|error| format!("Could not launch Chrome: {error}"))?;
  state.diagnostics.record(
    "proxy",
    "chrome_intranet_launched",
    serde_json::json!({
      "proxy": proxy_address,
      "profile": profile.display().to_string(),
      "has_start_url": target_url.is_some(),
    }),
  );
  Ok(format!(
    "Opened dedicated Chrome using socks5://{proxy_address}."
  ))
}

#[tauri::command]
fn refresh_sign_in(app: AppHandle, state: State<'_, ClientState>) -> Result<(), String> {
  if state.connected.load(Ordering::Acquire) {
    return Err("The VPN is connected; disconnect before requesting a new sign-in link".to_owned());
  }
  let config = state
    .reconnect_config
    .lock()
    .map_err(|_| "VPN reconnect state is unavailable".to_owned())?
    .clone()
    .ok_or_else(|| "There is no active sign-in to refresh".to_owned())?;
  state
    .diagnostics
    .record("auth", "fresh_signin_link_requested", serde_json::json!({}));

  if let Err(error) = cancel_sign_in(app.clone(), state.clone()) {
    if let Ok(mut saved) = state.reconnect_config.lock() {
      *saved = Some(config);
    }
    state.reconnect_loop_active.store(true, Ordering::Release);
    return Err(error);
  }

  state.auto_reconnect_pending.store(false, Ordering::Release);
  state.reconnect_attempts.store(0, Ordering::Release);
  state.reconnect_loop_active.store(true, Ordering::Release);
  start_vpn_with_config(app, state.inner().clone(), config, false)
}

#[tauri::command]
fn refresh_sign_in_isolated(app: AppHandle, state: State<'_, ClientState>) -> Result<(), String> {
  let account = {
    let mut config = state
      .reconnect_config
      .lock()
      .map_err(|_| "VPN reconnect state is unavailable".to_owned())?;
    let config = config
      .as_mut()
      .ok_or_else(|| "There is no active sign-in to refresh".to_owned())?;
    config.isolated_sign_in = true;
    (config.portal.clone(), config.username.clone())
  };
  if let Err(error) = clear_account_browser_profile(&account.0, &account.1) {
    return Err(format!(
      "{error} Close the isolated sign-in browser window, then try again."
    ));
  }
  state
    .diagnostics
    .record("auth", "fresh_isolated_signin_link_requested", serde_json::json!({}));
  refresh_sign_in(app, state)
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

const MAX_ROUTE_HOSTS: usize = 64;

fn validate_route_mode(route_mode: &str, intermediate_hosts: &[String]) -> Result<Vec<std::net::Ipv4Addr>, String> {
  match route_mode {
    "portal" => Ok(Vec::new()),
    "intermediate-host" => {
      let mut hosts = Vec::new();
      for entry in intermediate_hosts {
        let host = entry
          .parse::<std::net::Ipv4Addr>()
          .map_err(|_| "Each routed host must be an IPv4 address".to_owned())?;
        if host.is_unspecified() || host.is_multicast() {
          return Err("Each routed host must be a unicast IPv4 address".to_owned());
        }
        if !hosts.contains(&host) {
          hosts.push(host);
        }
      }
      if hosts.is_empty() {
        return Err("Add at least one host to route through the VPN".to_owned());
      }
      if hosts.len() > MAX_ROUTE_HOSTS {
        return Err(format!("Route at most {MAX_ROUTE_HOSTS} hosts through the VPN"));
      }
      Ok(hosts)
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

fn cloudflare_warp_cli_path() -> Result<PathBuf, String> {
  let mut candidates = Vec::new();
  for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
    if let Some(root) = std::env::var_os(variable) {
      candidates.push(
        PathBuf::from(root)
          .join("Cloudflare")
          .join("Cloudflare WARP")
          .join("warp-cli.exe"),
      );
    }
  }
  candidates
    .into_iter()
    .find(|path| path.is_file())
    .ok_or_else(|| "Cloudflare WARP CLI was not found in its standard Windows install location.".to_owned())
}

fn run_cloudflare_warp_cli(arguments: &[&str]) -> Result<String, String> {
  let executable = cloudflare_warp_cli_path()?;
  let output = Command::new(executable)
    .args(arguments)
    .output()
    .map_err(|error| format!("Could not start Cloudflare WARP CLI: {error}"))?;
  let text = if output.stdout.is_empty() {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
  } else {
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
  };
  if !output.status.success() {
    return Err(if text.is_empty() {
      format!("Cloudflare WARP rejected the request (exit code {}).", output.status)
    } else {
      format!("Cloudflare WARP rejected the request: {text}")
    });
  }
  Ok(text)
}

fn parse_cloudflare_warp_status(output: &str) -> &'static str {
  let output = output.to_ascii_lowercase();
  if output.contains("disconnected") || output.contains("not connected") {
    "Disconnected"
  } else if output.contains("connecting") {
    "Connecting"
  } else if output.contains("connected") {
    "Connected"
  } else {
    "Unknown"
  }
}

#[tauri::command]
fn cloudflare_warp_status(state: State<'_, ClientState>) -> Result<String, String> {
  let result = run_cloudflare_warp_cli(&["status"]).map(|output| parse_cloudflare_warp_status(&output).to_owned());
  state.diagnostics.record(
    "network",
    "cloudflare_warp_status_checked",
    serde_json::json!({ "status": result.as_deref().unwrap_or("unavailable") }),
  );
  result
}

#[tauri::command]
fn disconnect_cloudflare_warp(state: State<'_, ClientState>) -> Result<String, String> {
  state
    .diagnostics
    .record("network", "cloudflare_warp_disconnect_requested", serde_json::json!({}));
  let result = run_cloudflare_warp_cli(&["disconnect"]).map(|_| {
    "Disconnect request sent to Cloudflare WARP. Check its status below; a managed Always On policy may reconnect it."
      .to_owned()
  });
  state.diagnostics.record(
    "network",
    if result.is_ok() { "cloudflare_warp_disconnect_accepted" } else { "cloudflare_warp_disconnect_failed" },
    serde_json::json!({ "result": result.as_ref().map(|message| message.as_str()).unwrap_or_else(|error| error.as_str()) }),
  );
  result
}

fn spawn_output_reader<R: Read + Send + 'static>(
  reader: R,
  stream: &'static str,
  child: Arc<Mutex<Child>>,
  pending_password: Arc<Mutex<Option<Zeroizing<String>>>>,
  connected: Arc<AtomicBool>,
  network_setup_warning: Arc<AtomicBool>,
  gateway_choices: Arc<Mutex<Vec<GatewayChoice>>>,
  reconnect_config: Arc<Mutex<Option<ReconnectConfig>>>,
  local_socket_block_detected: Arc<AtomicBool>,
  gateway_auth_rejected: Arc<AtomicBool>,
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
              &reconnect_config,
              &local_socket_block_detected,
              &gateway_auth_rejected,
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
            &reconnect_config,
            &local_socket_block_detected,
            &gateway_auth_rejected,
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
  reconnect_config: &Arc<Mutex<Option<ReconnectConfig>>>,
  local_socket_block_detected: &AtomicBool,
  gateway_auth_rejected: &AtomicBool,
  diagnostics: &Diagnostics,
  app: &AppHandle,
) {
  let mut line = String::from_utf8_lossy(bytes).trim_end().to_owned();
  if truncated {
    line.push_str(" … [line truncated]");
  }
  diagnostics.output_line("gpclient", stream, &line);
  if is_auth_cookie_rejection_line(&line) && !gateway_auth_rejected.swap(true, Ordering::AcqRel) {
    diagnostics.record("auth", "gateway_auth_cookie_rejected", serde_json::json!({ "source": "gpclient" }));
  }
  if is_windows_socket_block_line(&line) {
    local_socket_block_detected.store(true, Ordering::Release);
    diagnostics.record(
      "network",
      "windows_socket_block_detected",
      serde_json::json!({ "process": "gpclient" }),
    );
  }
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
  if let Some(payload) = line.strip_prefix("GPCLIENT_HOSTS_APPLIED:")
    && let Ok(hosts) = serde_json::from_str::<Vec<String>>(payload)
  {
    if let Ok(mut reconnect) = reconnect_config.lock()
      && let Some(config) = reconnect.as_mut()
    {
      config.route_mode = if hosts.is_empty() {
        "portal"
      } else {
        "intermediate-host"
      }
      .to_owned();
      config.intermediate_hosts = hosts.clone();
    }
    diagnostics.record("vpn", "tunnel_hosts_applied", serde_json::json!({ "hosts": &hosts }));
    let _ = app.emit("gpclient-tunnel-hosts", hosts);
    return;
  }
  if let Some(reason) = line.strip_prefix("GPCLIENT_HOSTS_REJECTED:") {
    diagnostics.record(
      "ui",
      "tunnel_hosts_update_rejected",
      serde_json::json!({ "reason": reason }),
    );
    let _ = app.emit("gpclient-tunnel-hosts-error", reason.to_owned());
    return;
  }
  if let Some(phase) = line.strip_prefix("GPCLIENT_TUNNEL_PHASE:")
    && let Some(status) = tunnel_phase_status(phase.trim())
  {
    connected.store(status == "connected", Ordering::Release);
    if status == "connected" {
      gateway_auth_rejected.store(false, Ordering::Release);
    }
    let status = if status == "connected" && network_setup_warning.load(Ordering::Acquire) {
      "connected-with-warning"
    } else {
      status
    };
    emit_status(app, diagnostics, status);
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

  if let Some(url) = extract_auth_url(&line) {
    diagnostics.record(
      "auth",
      "browser_signin_url_opened",
      serde_json::json!({ "local_callback_listener": url.contains("127.0.0.1") || url.contains("localhost") }),
    );
    let _ = app.emit("gpclient-auth-url", url.clone());
    let active = reconnect_config.lock().ok().and_then(|config| config.as_ref().cloned());
    let isolated = active.as_ref().is_some_and(|config| config.isolated_sign_in);
    let isolated_opened = isolated
      && active
        .as_ref()
        .is_some_and(|config| open_url_isolated(&url, &config.portal, &config.username).unwrap_or(false));
    if isolated_opened {
      diagnostics.record("auth", "browser_signin_isolated_browser_opened", serde_json::json!({}));
    } else if isolated {
      diagnostics.record(
        "auth",
        "browser_signin_isolated_browser_unavailable",
        serde_json::json!({}),
      );
    }
    if !isolated_opened {
      match open_url(&url) {
        Ok(()) => diagnostics.record("auth", "browser_signin_browser_opened", serde_json::json!({})),
        Err(error) => diagnostics.record(
          "auth",
          "browser_signin_browser_open_failed",
          serde_json::json!({ "error": error.to_string() }),
        ),
      }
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
    gateway_auth_rejected.store(false, Ordering::Release);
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

fn tunnel_phase_status(phase: &str) -> Option<&'static str> {
  match phase {
    "reconnecting" | "ended" => Some("reconnecting"),
    "reconnected" | "connected" => Some("connected"),
    "establishing" => Some("connecting"),
    _ => None,
  }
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
  fn tunnel_phase_ended_clears_connected_before_client_exit() {
    assert_eq!(tunnel_phase_status("ended"), Some("reconnecting"));
  }

  #[test]
  fn tunnel_phase_connected_recovers_after_transport_loss() {
    assert_eq!(tunnel_phase_status("connected"), Some("connected"));
  }

  #[test]
  fn independent_windows_receive_distinct_proxy_ports() {
    assert_eq!(connection_proxy_port(1), 1080);
    assert_eq!(connection_proxy_port(2), 1081);
    assert_eq!(connection_proxy_port(3), 1082);
    assert_eq!(connection_proxy_port(u64::MAX), 0);
  }

  #[test]
  fn cookie_cache_paths_are_stable_and_scoped_by_account_and_window() {
    let baseline = gpclient_cookie_cache_path("sasa.telkomsel.co.id", "alice", 1);
    assert_eq!(baseline, gpclient_cookie_cache_path("sasa.telkomsel.co.id", "ALICE", 1));
    assert_ne!(baseline, gpclient_cookie_cache_path("sasa.telkomsel.co.id", "bob", 1));
    assert_ne!(baseline, gpclient_cookie_cache_path("sasa.telkomsel.co.id", "alice", 2));
    assert_ne!(baseline, gpclient_cookie_cache_path("other.example.com", "alice", 1));
    let baseline = baseline.to_string_lossy();
    assert!(baseline.contains("sasa.telkomsel.co.id-"));
    assert!(baseline.ends_with("-1.cookie.json"));
  }

  #[test]
  fn cookie_cache_identity_is_sanitized() {
    assert_eq!(cache_identity_component("VPN.Example.com:443"), "vpn.example.com_443");
    assert_eq!(cache_identity_component(""), "portal");
  }

  #[test]
  fn session_cleanup_only_removes_matching_account_files() {
    let directory = std::env::temp_dir().join(format!("dodoprotect-session-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&directory).unwrap();
    let prefix = account_session_prefix("vpn.example.com", "alice");
    let matching = directory.join(format!("{prefix}1.cookie.json"));
    let other = directory.join(format!(
      "{}-1.cookie.json",
      account_session_prefix("vpn.example.com", "bob")
    ));
    fs::write(&matching, b"{}").unwrap();
    fs::write(&other, b"{}").unwrap();

    let files = account_session_files_in(&directory, &prefix).unwrap();
    assert_eq!(files, vec![matching.clone()]);
    assert_eq!(clear_session_files(&files).unwrap(), 1);
    assert!(!matching.exists());
    assert!(other.exists());

    fs::remove_dir_all(&directory).unwrap();
  }

  #[test]
  fn sign_in_url_validation_accepts_only_http_links() {
    assert_eq!(
      validate_sign_in_url(" https://portal.example.com/auth?token=1 ").unwrap(),
      "https://portal.example.com/auth?token=1"
    );
    assert!(validate_sign_in_url("http://127.0.0.1:4443/auth").is_ok());
    assert!(validate_sign_in_url("file:///C:/Windows/System32/calc.exe").is_err());
    assert!(validate_sign_in_url("https://portal.example.com/\nmalformed").is_err());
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

fn extract_auth_url(line: &str) -> Option<String> {
  if !line.contains("auth server started at:") {
    return None;
  }
  let start = line.find("https://").or_else(|| line.find("http://"))?;
  let rest = &line[start..];
  let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
  let url = rest[..end].trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
  (!url.is_empty()).then(|| url.to_owned())
}

fn spawn_process_monitor(child: Arc<Mutex<Child>>, state: ClientState, app: AppHandle) {
  let process_id = child.lock().map(|child| child.id()).unwrap_or_default();
  thread::spawn(move || {
    loop {
      let result = child.lock().map(|mut child| child.try_wait());
      match result {
        Ok(Ok(Some(status))) => {
          thread::sleep(Duration::from_millis(250));
          let was_connected = state.connected.swap(false, Ordering::AcqRel);
          let local_socket_blocked = state.local_socket_block_detected.load(Ordering::Acquire);
          let broker_failed = state.broker_failure_detected.swap(false, Ordering::AcqRel);
          state.diagnostics.record(
            "gpclient",
            "process_exited",
            serde_json::json!({ "exit_code": status.code(), "success": status.success() }),
          );
          let is_current_process = if let Ok(mut running) = state.process.lock() {
            if running.as_ref().is_some_and(|candidate| Arc::ptr_eq(candidate, &child)) {
              *running = None;
              true
            } else {
              false
            }
          } else {
            false
          };
          let expected_exit = state
            .expected_exit_processes
            .lock()
            .map(|mut expected| expected.remove(&process_id))
            .unwrap_or(false);
          if !is_current_process {
            state.diagnostics.record(
              "gpclient",
              "stale_process_exit_ignored",
              serde_json::json!({ "process_id": process_id }),
            );
            break;
          }
          let gateway_auth_rejected = state.gateway_auth_rejected.swap(false, Ordering::AcqRel);
          let refresh_failed_after_gateway_rejection = gateway_auth_rejected && !was_connected && !expected_exit;
          if refresh_failed_after_gateway_rejection {
            state.diagnostics.record(
              "vpn",
              "automatic_reconnect_stopped_after_auth_rejection",
              serde_json::json!({ "reason": "gateway_auth_cookie_rejected_and_refresh_failed" }),
            );
          }
          let reconnect_config = if state.reconnect_loop_active.load(Ordering::Acquire)
            && !expected_exit
            && !refresh_failed_after_gateway_rejection
          {
            state.reconnect_config.lock().ok().and_then(|config| config.clone())
          } else {
            None
          };
          clear_connection_state(&state, &app);
          if let Some(config) = reconnect_config {
            let reason = if broker_failed {
              "gpservice_exited"
            } else if local_socket_blocked {
              "windows_socket_permission_denied"
            } else if was_connected {
              "unexpected_vpn_process_exit"
            } else {
              "vpn_process_exit_before_connected"
            };
            schedule_automatic_reconnect(state.clone(), app.clone(), config, reason);
          } else {
            state.reconnect_loop_active.store(false, Ordering::Release);
            state.reconnect_attempts.store(0, Ordering::Release);
            state.auto_reconnect_pending.store(false, Ordering::Release);
            if refresh_failed_after_gateway_rejection {
              emit_status(&app, &state.diagnostics, "failed");
              let _ = app.emit(
                "gpclient-output",
                OutputEvent {
                  stream: "stderr",
                  line: "The gateway rejected the saved authentication cookie and refresh failed. Automatic reconnect stopped; sign in again to reconnect.".to_owned(),
                },
              );
            } else {
              emit_status(
                &app,
                &state.diagnostics,
                if status.success() || expected_exit {
                  "disconnected"
                } else {
                  "failed"
                },
              );
            }
          }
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

fn schedule_automatic_reconnect(state: ClientState, app: AppHandle, config: ReconnectConfig, reason: &str) {
  if !state.reconnect_loop_active.load(Ordering::Acquire) {
    return;
  }
  let attempt = state
    .reconnect_attempts
    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
      Some(current.saturating_add(1))
    })
    .unwrap_or(0)
    .saturating_add(1);
  let delay_seconds = reconnect_delay_seconds(attempt);
  state.auto_reconnect_pending.store(true, Ordering::Release);
  state.diagnostics.record(
    "vpn",
    "automatic_reconnect_scheduled",
    serde_json::json!({
      "attempt": attempt,
      "delay_seconds": delay_seconds,
      "retry_limit": "unlimited",
      "reason": reason,
    }),
  );
  emit_status(&app, &state.diagnostics, "reconnecting");
  let block_detail = if reason == "windows_socket_permission_denied" {
    " Windows denied access to a VPN socket; a local network filter or endpoint security policy may keep blocking the connection."
  } else {
    ""
  };
  let _ = app.emit(
    "gpclient-output",
    OutputEvent {
      stream: "stderr",
      line: format!(
        "VPN connection ended. Retry {attempt} in {delay_seconds} seconds; retries continue until you disconnect or close DodoProtect. Browser sign-in may be required again.{block_detail}"
      ),
    },
  );

  thread::spawn(move || {
    thread::sleep(Duration::from_secs(delay_seconds));
    if !state.reconnect_loop_active.load(Ordering::Acquire) || !state.auto_reconnect_pending.load(Ordering::Acquire) {
      return;
    }
    state.diagnostics.record(
      "vpn",
      "automatic_reconnect_started",
      serde_json::json!({ "attempt": attempt }),
    );
    if let Err(error) = start_vpn_with_config(app.clone(), state.clone(), config.clone(), true) {
      if !state.reconnect_loop_active.load(Ordering::Acquire) {
        return;
      }
      state.auto_reconnect_pending.store(false, Ordering::Release);
      state.diagnostics.record(
        "vpn",
        "automatic_reconnect_attempt_failed",
        serde_json::json!({ "attempt": attempt, "reason": error.as_str() }),
      );
      let _ = app.emit(
        "gpclient-output",
        OutputEvent {
          stream: "stderr",
          line: format!("Reconnect attempt {attempt} could not start: {error}. Trying again automatically."),
        },
      );
      schedule_automatic_reconnect(state, app, config, "reconnect_start_failed");
    }
  });
}

fn reconnect_delay_seconds(attempt: u64) -> u64 {
  let exponent = attempt.saturating_sub(1).min(5) as u32;
  (3_u64 << exponent).min(60)
}

fn clear_connection_state(state: &ClientState, app: &AppHandle) {
  state.connected.store(false, Ordering::Release);
  state.auto_reconnect_pending.store(false, Ordering::Release);
  if let Ok(mut password) = state.pending_password.lock() {
    password.take();
  }
  if let Ok(mut config) = state.reconnect_config.lock() {
    config.take();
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

fn validate_sign_in_url(url: &str) -> Result<String, String> {
  let url = url.trim();
  if url.len() > 8192
    || url.chars().any(char::is_control)
    || !(url.starts_with("https://") || url.starts_with("http://"))
  {
    return Err("The sign-in link is invalid".to_owned());
  }
  Ok(url.to_owned())
}

fn open_url_isolated(url: &str, portal: &str, username: &str) -> Result<bool, String> {
  let profile = account_browser_profile_path(portal, username);
  fs::create_dir_all(&profile).map_err(|error| format!("Could not create the isolated browser profile: {error}"))?;
  for (executable, arguments) in isolated_browser_launches(url, &profile) {
    if Command::new(&executable).args(arguments).spawn().is_ok() {
      return Ok(true);
    }
  }
  Ok(false)
}

fn isolated_browser_launches(url: &str, profile: &Path) -> Vec<(PathBuf, Vec<OsString>)> {
  let mut launches = Vec::new();
  let user_data = OsString::from(format!("--user-data-dir={}", profile.display()));
  let chromium_arguments = |url: &str| {
    vec![
      user_data.clone(),
      OsString::from("--no-first-run"),
      OsString::from("--no-default-browser-check"),
      OsString::from("--new-window"),
      OsString::from(url),
    ]
  };
  for executable in program_file_candidates(&[r"Microsoft\Edge\Application\msedge.exe"]) {
    launches.push((executable, chromium_arguments(url)));
  }
  for executable in program_file_candidates(&[r"Google\Chrome\Application\chrome.exe"]) {
    launches.push((executable, chromium_arguments(url)));
  }
  for executable in program_file_candidates(&[r"Mozilla Firefox\firefox.exe"]) {
    launches.push((executable, vec![OsString::from("-private-window"), OsString::from(url)]));
  }
  launches
}

fn program_file_candidates(relative_paths: &[&str]) -> Vec<PathBuf> {
  let mut candidates = Vec::new();
  for variable in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
    let Some(base) = std::env::var_os(variable).map(PathBuf::from) else {
      continue;
    };
    for relative_path in relative_paths {
      let path = base.join(relative_path);
      if path.is_file() {
        candidates.push(path);
      }
    }
  }
  candidates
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
      if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_title(&format!("DodoProtect — VPN {}", integration_state.connection_number));
      }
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
          serde_json::json!({
            "process_id": std::process::id(),
            "connection_window": integration_state.connection_number,
            "broker_instance_id": integration_state.broker_instance_id.as_str(),
          }),
        );
      }
      integration_state.diagnostics.record(
        "auth",
        "callback_integration_configured",
        serde_json::json!({
          "mode": "manual",
          "reason": "The globalprotectcallback URL handler is reserved for the installed GlobalProtect app",
        }),
      );
      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      connection_window_info,
      open_second_connection_window,
      start_vpn,
      start_saved_vpn,
      list_saved_profiles,
      save_saved_profile,
      delete_saved_profile,
      list_saved_profile_sessions,
      sign_out_profile,
      sign_out_all_profiles,
      open_sign_in_url,
      submit_callback,
      submit_gateway_choice,
      update_tunnel_routing,
      stop_vpn,
      cancel_sign_in,
      start_socks_proxy,
      stop_socks_proxy,
      launch_chrome_proxy,
      refresh_sign_in,
      refresh_sign_in_isolated,
      diagnostic_log_path,
      open_diagnostic_log_folder,
      request_firewall_access,
      remove_firewall_access,
      cloudflare_warp_status,
      disconnect_cloudflare_warp
    ])
    .on_window_event(move |_window, event| {
      if matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
        app_state
          .diagnostics
          .record("ui", "application_close_requested", serde_json::json!({}));
        app_state.auto_reconnect_pending.store(false, Ordering::Release);
        app_state.reconnect_loop_active.store(false, Ordering::Release);
        app_state.reconnect_attempts.store(0, Ordering::Release);
        app_state.connected.store(false, Ordering::Release);
        if let Ok(mut config) = app_state.reconnect_config.lock() {
          config.take();
        }
        if let Ok(mut password) = app_state.pending_password.lock() {
          password.take();
        }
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
