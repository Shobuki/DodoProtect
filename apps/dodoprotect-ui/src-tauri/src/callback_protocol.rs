use std::{
  io::{Read, Write},
  net::{TcpListener, TcpStream},
  os::windows::ffi::OsStrExt,
  path::{Path, PathBuf},
  process::Child,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  thread::{self, JoinHandle},
  time::Duration,
};

use super::diagnostics::Diagnostics;
use tauri::{AppHandle, Emitter};
use windows_sys::Win32::System::Registry::{
  HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegCreateKeyExW,
  RegDeleteKeyW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

const PROTOCOL_ROOT: &str = r"Software\Classes\globalprotectcallback";
const PROTOCOL_COMMAND: &str = r"Software\Classes\globalprotectcallback\shell\open\command";
const PROTOCOL_USER_CHOICE: &str =
  r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\globalprotectcallback\UserChoice";
const PROTOCOL_DESCRIPTION: &str = "URL:DodoProtect Authentication Callback";
const RELAY_DIRECTORY: &str = "DodoProtect";
const RELAY_FILE: &str = "ui-callback-relay";
const MAX_CALLBACK_SIZE: usize = 8 * 1024;
const MAGIC: &[u8; 4] = b"GPC1";
const NONCE_SIZE: usize = 36;

type RunningProcess = Arc<Mutex<Option<Arc<Mutex<Child>>>>>;

pub struct CallbackRelay {
  stop: Arc<AtomicBool>,
  worker: Option<JoinHandle<()>>,
  config_path: PathBuf,
  config: String,
  diagnostics: Diagnostics,
}

impl CallbackRelay {
  pub fn start(process: RunningProcess, app: AppHandle, diagnostics: Diagnostics) -> Result<Self, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
      .map_err(|error| format!("Could not start the browser callback listener: {error}"))?;
    listener
      .set_nonblocking(true)
      .map_err(|error| format!("Could not configure the browser callback listener: {error}"))?;
    let port = listener
      .local_addr()
      .map_err(|error| format!("Could not read the browser callback listener address: {error}"))?
      .port();
    let nonce = uuid::Uuid::new_v4().to_string();
    let config = format!("{port}\n{nonce}");
    let config_path = relay_config_path();
    if let Some(parent) = config_path.parent() {
      std::fs::create_dir_all(parent)
        .map_err(|error| format!("Could not create the browser callback settings folder: {error}"))?;
    }
    if let Ok(existing) = std::fs::read_to_string(&config_path)
      && let Ok((existing_port, _)) = parse_config(&existing)
      && TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], existing_port)),
        Duration::from_millis(200),
      )
      .is_ok()
    {
      return Err("Another GlobalProtect connection window is already running".to_owned());
    }
    std::fs::write(&config_path, &config)
      .map_err(|error| format!("Could not save the browser callback settings: {error}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    diagnostics.record(
      "auth",
      "callback_relay_started",
      serde_json::json!({ "port": port, "bind_address": "127.0.0.1" }),
    );
    let worker_diagnostics = diagnostics.clone();
    let worker = thread::spawn(move || serve_callbacks(listener, worker_stop, process, nonce, app, worker_diagnostics));
    Ok(Self {
      stop,
      worker: Some(worker),
      config_path,
      config,
      diagnostics,
    })
  }
}

impl Drop for CallbackRelay {
  fn drop(&mut self) {
    self
      .diagnostics
      .record("auth", "callback_relay_stopped", serde_json::json!({}));
    self.stop.store(true, Ordering::Release);
    if let Some(worker) = self.worker.take() {
      let _ = worker.join();
    }
    if std::fs::read_to_string(&self.config_path).is_ok_and(|value| value == self.config) {
      let _ = std::fs::remove_file(&self.config_path);
    }
  }
}

pub struct ProtocolRegistration {
  command: String,
  owned: bool,
}

impl ProtocolRegistration {
  pub fn install(executable: &Path) -> Result<Self, String> {
    let executable = executable
      .to_str()
      .ok_or_else(|| "The application path cannot be represented in Windows Registry".to_owned())?;
    let command = format!("\"{executable}\" --auth-callback \"%1\"");

    if let Some(existing) = registry_string(HKEY_CURRENT_USER, PROTOCOL_COMMAND, "") {
      if existing == command {
        let owned = registry_string(HKEY_CURRENT_USER, PROTOCOL_ROOT, "").as_deref() == Some(PROTOCOL_DESCRIPTION);
        return Ok(Self { command, owned });
      }
      return Err("Another application already handles GlobalProtect sign-in callbacks".to_owned());
    }
    if registry_key_exists(HKEY_CURRENT_USER, PROTOCOL_ROOT) {
      return Err("Another application has a per-user GlobalProtect callback registration".to_owned());
    }
    if registry_string(HKEY_CURRENT_USER, PROTOCOL_USER_CHOICE, "ProgId").is_some() {
      return Err("Windows has a per-user default for GlobalProtect callbacks; choose this app in Windows default-app settings to enable automatic handoff".to_owned());
    }
    if registry_string(HKEY_LOCAL_MACHINE, PROTOCOL_COMMAND, "").as_deref() == Some(command.as_str()) {
      return Ok(Self { command, owned: false });
    }

    // A machine-wide protocol handler can be shadowed for this user by the
    // temporary HKCU registration below. The machine-wide key is left intact.
    set_registry_string(PROTOCOL_ROOT, "", PROTOCOL_DESCRIPTION)?;
    if let Err(error) = set_registry_string(PROTOCOL_ROOT, "URL Protocol", "") {
      remove_our_registration(&command);
      return Err(error);
    }
    if let Err(error) = set_registry_string(PROTOCOL_COMMAND, "", &command) {
      remove_our_registration(&command);
      return Err(error);
    }

    notify_shell_associations_changed();
    Ok(Self { command, owned: true })
  }
}

impl Drop for ProtocolRegistration {
  fn drop(&mut self) {
    if self.owned {
      remove_our_registration(&self.command);
    }
  }
}

pub fn forward_callback_argument(callback: &str) -> Result<(), String> {
  validate_callback(callback)?;
  let config = std::fs::read_to_string(relay_config_path())
    .map_err(|_| "The GlobalProtect connection window is not waiting for a browser callback".to_owned())?;
  let (port, nonce) = parse_config(&config)?;
  let mut stream = TcpStream::connect_timeout(
    &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
    Duration::from_secs(2),
  )
  .map_err(|_| "The GlobalProtect connection window is not available to receive the callback".to_owned())?;
  stream
    .set_read_timeout(Some(Duration::from_secs(3)))
    .map_err(|error| format!("Could not configure the callback connection: {error}"))?;
  stream
    .write_all(MAGIC)
    .and_then(|_| stream.write_all(nonce.as_bytes()))
    .and_then(|_| stream.write_all(&(callback.len() as u32).to_be_bytes()))
    .and_then(|_| stream.write_all(callback.as_bytes()))
    .and_then(|_| stream.flush())
    .map_err(|error| format!("Could not forward the browser callback: {error}"))?;

  let mut status = [0_u8; 1];
  stream
    .read_exact(&mut status)
    .map_err(|_| "The connection window could not accept this sign-in callback".to_owned())?;
  match status[0] {
    0 => Ok(()),
    _ => Err("No VPN sign-in is waiting for this browser callback".to_owned()),
  }
}

fn serve_callbacks(
  listener: TcpListener,
  stop: Arc<AtomicBool>,
  process: RunningProcess,
  nonce: String,
  app: AppHandle,
  diagnostics: Diagnostics,
) {
  while !stop.load(Ordering::Acquire) {
    match listener.accept() {
      Ok((mut stream, address)) => {
        let result = address
          .ip()
          .is_loopback()
          .then_some(())
          .ok_or_else(|| "Callback request did not come from loopback".to_owned())
          .and_then(|()| {
            stream
              .set_read_timeout(Some(Duration::from_secs(3)))
              .map_err(|error| error.to_string())
          })
          .and_then(|()| receive_and_submit(&mut stream, &nonce, &process));
        match &result {
          Ok(()) => {
            diagnostics.record("auth", "browser_callback_relayed", serde_json::json!({}));
            let _ = app.emit("gpclient-auth-callback", "received");
          }
          Err(error) => diagnostics.record(
            "auth",
            "browser_callback_relay_rejected",
            serde_json::json!({ "reason": error.as_str() }),
          ),
        }
        let accepted = result.is_ok();
        let _ = stream.write_all(&[u8::from(!accepted)]);
      }
      Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
        thread::sleep(Duration::from_millis(50));
      }
      Err(_) => thread::sleep(Duration::from_millis(100)),
    }
  }
}

fn receive_and_submit(stream: &mut TcpStream, nonce: &str, process: &RunningProcess) -> Result<(), String> {
  let mut magic = [0_u8; MAGIC.len()];
  let mut received_nonce = [0_u8; NONCE_SIZE];
  let mut length = [0_u8; 4];
  stream
    .read_exact(&mut magic)
    .and_then(|_| stream.read_exact(&mut received_nonce))
    .and_then(|_| stream.read_exact(&mut length))
    .map_err(|_| "Incomplete callback request".to_owned())?;
  if &magic != MAGIC || !constant_time_equal(&received_nonce, nonce.as_bytes()) {
    return Err("Invalid callback request".to_owned());
  }
  let size = u32::from_be_bytes(length) as usize;
  if size == 0 || size > MAX_CALLBACK_SIZE {
    return Err("Invalid callback size".to_owned());
  }
  let mut callback = vec![0_u8; size];
  stream
    .read_exact(&mut callback)
    .map_err(|_| "Incomplete callback request".to_owned())?;
  let callback = String::from_utf8(callback).map_err(|_| "The callback is not valid text".to_owned())?;
  validate_callback(&callback)?;
  submit_to_process(process, &callback)
}

fn submit_to_process(process: &RunningProcess, callback: &str) -> Result<(), String> {
  let child = process
    .lock()
    .map_err(|_| "VPN process state is unavailable".to_owned())?
    .clone()
    .ok_or_else(|| "No VPN sign-in is waiting for a callback".to_owned())?;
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

fn validate_callback(callback: &str) -> Result<(), String> {
  if !callback
    .get(.."globalprotectcallback:".len())
    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("globalprotectcallback:"))
    || callback.len() > MAX_CALLBACK_SIZE
    || callback.chars().any(char::is_control)
  {
    return Err("The browser did not provide a valid GlobalProtect callback".to_owned());
  }
  Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
  if left.len() != right.len() {
    return false;
  }
  left
    .iter()
    .zip(right)
    .fold(0_u8, |difference, (left, right)| difference | (left ^ right))
    == 0
}

fn relay_config_path() -> PathBuf {
  std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir)
    .join(RELAY_DIRECTORY)
    .join(RELAY_FILE)
}

fn parse_config(config: &str) -> Result<(u16, String), String> {
  let mut lines = config.lines();
  let port = lines
    .next()
    .and_then(|value| value.parse::<u16>().ok())
    .filter(|port| *port != 0)
    .ok_or_else(|| "The browser callback listener settings are invalid".to_owned())?;
  let nonce = lines
    .next()
    .filter(|value| value.len() == NONCE_SIZE)
    .ok_or_else(|| "The browser callback listener settings are invalid".to_owned())?
    .to_owned();
  Ok((port, nonce))
}

fn set_registry_string(subkey: &str, value_name: &str, value: &str) -> Result<(), String> {
  let subkey = wide(subkey);
  let value_name = wide(value_name);
  let value = wide(value);
  let mut key = std::ptr::null_mut();
  let status = unsafe {
    RegCreateKeyExW(
      HKEY_CURRENT_USER,
      subkey.as_ptr(),
      0,
      std::ptr::null(),
      0,
      KEY_SET_VALUE,
      std::ptr::null(),
      &mut key,
      std::ptr::null_mut(),
    )
  };
  if status != 0 {
    return Err(format!(
      "Could not register browser sign-in callbacks (Windows error {status})"
    ));
  }
  let key = RegistryKey(key);
  let status = unsafe {
    RegSetValueExW(
      key.0,
      value_name.as_ptr(),
      0,
      REG_SZ,
      value.as_ptr().cast(),
      (value.len() * std::mem::size_of::<u16>()) as u32,
    )
  };
  if status != 0 {
    return Err(format!(
      "Could not register browser sign-in callbacks (Windows error {status})"
    ));
  }
  Ok(())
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
    || byte_length > 4096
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

fn registry_key_exists(root: HKEY, subkey: &str) -> bool {
  let subkey = wide(subkey);
  let mut key = std::ptr::null_mut();
  let status = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) };
  if status != 0 {
    return false;
  }
  drop(RegistryKey(key));
  true
}

fn remove_our_registration(command: &str) {
  if registry_string(HKEY_CURRENT_USER, PROTOCOL_COMMAND, "").as_deref() != Some(command) {
    return;
  }
  let root = wide(PROTOCOL_ROOT);
  unsafe {
    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, root.as_ptr());
    let _ = RegDeleteKeyW(HKEY_CURRENT_USER, root.as_ptr());
  }
  notify_shell_associations_changed();
}

fn notify_shell_associations_changed() {
  unsafe {
    SHChangeNotify(
      SHCNE_ASSOCCHANGED as i32,
      SHCNF_IDLIST,
      std::ptr::null(),
      std::ptr::null(),
    );
  }
}

fn wide(value: &str) -> Vec<u16> {
  std::ffi::OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

struct RegistryKey(HKEY);

impl Drop for RegistryKey {
  fn drop(&mut self) {
    unsafe {
      RegCloseKey(self.0);
    }
  }
}
