use std::{
  collections::HashSet,
  fs::{File, OpenOptions},
  io,
  net::Ipv4Addr,
  path::{Path, PathBuf},
  process::Command,
  sync::{Arc, Mutex, MutexGuard},
};

use openconnect::NetworkConfiguration;

#[derive(Clone)]
struct Applied {
  configuration: NetworkConfiguration,
  hosts: Vec<Ipv4Addr>,
}

#[derive(Default)]
struct HostRoutesState {
  desired: Vec<Ipv4Addr>,
  latest: Option<NetworkConfiguration>,
  active: Option<Applied>,
  // A failed rollback may leave both configurations partially installed.
  pending_cleanup: Vec<Applied>,
  full_lease: Option<Box<dyn Lease>>,
  rejected: Option<String>,
}

trait Lease: Send {}
impl Lease for File {}

trait LeaseProvider: Send + Sync {
  fn acquire(&self) -> io::Result<Box<dyn Lease>>;
}

struct FileLeaseProvider;

impl LeaseProvider for FileLeaseProvider {
  fn acquire(&self) -> io::Result<Box<dyn Lease>> {
    #[cfg(windows)]
    {
      let root = std::env::var_os("LOCALAPPDATA")
        .ok_or_else(|| io::Error::other("LOCALAPPDATA is required for the portal-routing lease"))?;
      let directory = PathBuf::from(root).join("DodoProtect").join("routing");
      std::fs::create_dir_all(&directory)?;
      return open_exclusive(&directory.join("portal-routes.lock")).map(|file| Box::new(file) as Box<dyn Lease>);
    }
    #[cfg(not(windows))]
    Err(io::Error::new(
      io::ErrorKind::Unsupported,
      "Windows routing is unavailable",
    ))
  }
}

#[cfg(windows)]
fn open_exclusive(path: &Path) -> io::Result<File> {
  use std::os::windows::fs::OpenOptionsExt;
  // Never unlink this file: sharing is enforced by the kernel for the lifetime
  // of the handle, including across processes and callback threads.
  OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .truncate(false)
    .share_mode(0)
    .open(path)
    .map_err(|error| {
      io::Error::new(
        error.kind(),
        format!("Portal routes/DNS are already owned or unavailable: {error}"),
      )
    })
}

trait CommandRunner: Send + Sync {
  fn run(&self, executable: &Path, arguments: &[String], environment: &[(String, Option<String>)]) -> io::Result<()>;
}

struct SystemRunner;

impl CommandRunner for SystemRunner {
  fn run(&self, executable: &Path, arguments: &[String], environment: &[(String, Option<String>)]) -> io::Result<()> {
    // In particular, do not mutate the process-wide OpenConnect environment.
    let mut command = Command::new(executable);
    command.args(arguments);
    if environment.iter().any(|(name, _)| name == "DODOPROTECT_MANAGED") {
      // A snapshot that omits a key must not pick up another tunnel's stale
      // route/DNS inputs from the gpservice process's inherited environment.
      for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy();
        if key.starts_with("INTERNAL_IP")
          || key.starts_with("CISCO_")
          || matches!(key.as_ref(), "VPNGATEWAY" | "TUNIDX" | "TUNDEV" | "reason")
        {
          command.env_remove(name);
        }
      }
    }
    for (name, value) in environment {
      if let Some(value) = value {
        command.env(name, value);
      } else {
        command.env_remove(name);
      }
    }
    let output = command.output()?;
    if output.status.success() {
      return Ok(());
    }
    let detail = if output.stderr.is_empty() {
      &output.stdout
    } else {
      &output.stderr
    };
    Err(io::Error::other(format!(
      "{} failed ({}): {}",
      executable.display(),
      output.status,
      String::from_utf8_lossy(detail).trim()
    )))
  }
}

/// One session's desired mode, latest portal snapshot, installed configuration,
/// and (when necessary) exclusive cross-process portal-routes/DNS ownership.
/// Empty hosts means portal routing, never an unconfigured host-only tunnel.
pub(crate) struct HostRoutes {
  state: Mutex<HostRoutesState>,
  script: PathBuf,
  runner: Arc<dyn CommandRunner>,
  leases: Arc<dyn LeaseProvider>,
}

impl HostRoutes {
  pub(crate) fn new(hosts: Vec<Ipv4Addr>) -> Arc<Self> {
    Self::with_script(hosts, None)
  }

  pub(super) fn with_script(hosts: Vec<Ipv4Addr>, script: Option<String>) -> Arc<Self> {
    let script = script.map(PathBuf::from).unwrap_or_else(|| {
      std::env::current_exe()
        .unwrap_or_default()
        .with_file_name("vpnc-script-win.js")
    });
    Self::with_dependencies(hosts, script, Arc::new(SystemRunner), Arc::new(FileLeaseProvider))
  }

  fn with_dependencies(
    hosts: Vec<Ipv4Addr>,
    script: PathBuf,
    runner: Arc<dyn CommandRunner>,
    leases: Arc<dyn LeaseProvider>,
  ) -> Arc<Self> {
    Arc::new(Self {
      state: Mutex::new(HostRoutesState {
        desired: dedupe(hosts),
        ..Default::default()
      }),
      script,
      runner,
      leases,
    })
  }

  pub(crate) fn set_hosts(&self, hosts: Vec<Ipv4Addr>) -> io::Result<Vec<Ipv4Addr>> {
    let desired = dedupe(hosts);
    let mut state = lock(&self.state)?;
    if !state.pending_cleanup.is_empty() {
      return Err(io::Error::other(
        "Routing rollback failed; disconnect and clean up this session first",
      ));
    }
    if let Some(configuration) = state.latest.clone() {
      self.transition(
        &mut state,
        Applied {
          configuration,
          hosts: desired.clone(),
        },
      )?;
    }
    state.desired = desired.clone();
    state.rejected = None;
    Ok(desired)
  }

  pub(super) fn apply(&self, configuration: &NetworkConfiguration) -> io::Result<()> {
    validate(configuration)?;
    let mut state = lock(&self.state)?;
    state.latest = Some(configuration.clone());
    if let Some(error) = &state.rejected {
      return Err(io::Error::other(error.clone()));
    }
    if !state.pending_cleanup.is_empty() {
      return Err(io::Error::other("Routing is awaiting successful cleanup"));
    }
    let target = Applied {
      configuration: configuration.clone(),
      hosts: state.desired.clone(),
    };
    let initial = state.active.is_none();
    let result = self.transition(&mut state, target);
    if initial && let Err(error) = &result {
      // A subsequent rekey callback must not turn a rejected initial setup into
      // a silently successful connection. Only an explicit request may retry.
      state.rejected = Some(error.to_string());
    }
    result
  }

  fn transition(&self, state: &mut HostRoutesState, target: Applied) -> io::Result<()> {
    validate(&target.configuration)?;
    if let Some(gateway) =
      optional_value(&target.configuration, "VPNGATEWAY").and_then(|gateway| gateway.parse::<Ipv4Addr>().ok())
      && target.hosts.contains(&gateway)
    {
      return Err(io::Error::other(
        "The VPN gateway cannot be routed through its own tunnel",
      ));
    }
    if let Some(previous) = &state.active {
      if value(&previous.configuration, "TUNIDX")? != value(&target.configuration, "TUNIDX")? {
        return Err(invalid_configuration(
          "The Wintun interface changed; reconnect this session",
        ));
      }
      if previous.configuration.environment == target.configuration.environment {
        if previous.hosts == target.hosts {
          return Ok(());
        }
        if !previous.hosts.is_empty() && !target.hosts.is_empty() {
          let previous = previous.clone();
          self.update_selected_hosts(state, &previous, &target)?;
          state.active = Some(target);
          return Ok(());
        }
      }
    }

    // Preflight ownership BEFORE deleting any current host routes or DNS.
    let acquired = target.hosts.is_empty() && state.full_lease.is_none();
    if acquired {
      state.full_lease = Some(self.leases.acquire()?);
    }
    let previous = state.active.clone();
    if let Some(previous) = &previous {
      if let Err(error) = self.cleanup(previous) {
        // Cleanup may have partially succeeded. Restore idempotently, and
        // report the deletion failure even if the restore succeeds.
        if let Err(rollback) = self.configure(previous) {
          state.pending_cleanup.push(previous.clone());
          return Err(io::Error::other(format!(
            "Cleanup failed: {error}; rollback failed: {rollback}"
          )));
        }
        if acquired {
          state.full_lease = None; // target full mode has not touched the network
        }
        return Err(error);
      }
    }
    if let Err(error) = self.configure(&target) {
      if previous.is_none() {
        // Even a partially configured initial full mode keeps ownership until
        // clear() proves cleanup succeeded. Never drop it on an init error.
        state.pending_cleanup.push(target);
        return Err(error);
      }
      if let Err(cleanup) = self.cleanup(&target) {
        state.pending_cleanup.push(target);
        state.pending_cleanup.push(previous.clone().unwrap());
        return Err(io::Error::other(format!(
          "Setup failed: {error}; cleanup failed: {cleanup}"
        )));
      }
      if let Some(previous) = &previous
        && let Err(rollback) = self.configure(previous)
      {
        state.pending_cleanup.push(previous.clone());
        return Err(io::Error::other(format!(
          "Setup failed: {error}; rollback failed: {rollback}"
        )));
      }
      if acquired {
        state.full_lease = None;
      }
      return Err(error);
    }
    state.active = Some(target);
    if !state.active.as_ref().unwrap().hosts.is_empty() {
      // All old full routes, DNS, suffix and addresses were cleaned successfully.
      state.full_lease = None;
    }
    Ok(())
  }

  fn update_selected_hosts(&self, state: &mut HostRoutesState, previous: &Applied, target: &Applied) -> io::Result<()> {
    let result = (|| {
      for host in target.hosts.iter().filter(|host| !previous.hosts.contains(host)) {
        self.host_route(target, *host, false)?;
      }
      for host in previous.hosts.iter().filter(|host| !target.hosts.contains(host)) {
        self.host_route(previous, *host, true)?;
      }
      Ok::<_, io::Error>(())
    })();
    if let Err(error) = result {
      let rollback = (|| {
        for host in &previous.hosts {
          self.host_route(previous, *host, false)?;
        }
        for host in target.hosts.iter().filter(|host| !previous.hosts.contains(host)) {
          self.host_route(target, *host, true)?;
        }
        Ok::<_, io::Error>(())
      })();
      if let Err(rollback) = rollback {
        state.pending_cleanup.extend([previous.clone(), target.clone()]);
        return Err(io::Error::other(format!(
          "Host update failed: {error}; rollback failed: {rollback}"
        )));
      }
      return Err(error);
    }
    Ok(())
  }

  pub(super) fn clear(&self) -> io::Result<()> {
    let mut state = lock(&self.state)?;
    let mut errors = Vec::new();
    let pending = std::mem::take(&mut state.pending_cleanup);
    for applied in pending {
      if let Err(error) = self.cleanup(&applied) {
        errors.push(error.to_string());
        state.pending_cleanup.push(applied);
      }
    }
    if let Some(active) = state.active.clone() {
      if let Err(error) = self.cleanup(&active) {
        errors.push(error.to_string());
      } else {
        state.active = None;
      }
    }
    if errors.is_empty() {
      state.full_lease = None;
      state.latest = None;
      state.rejected = None;
      Ok(())
    } else {
      Err(io::Error::other(errors.join("; ")))
    }
  }

  fn script(&self, applied: &Applied, reason: &str) -> io::Result<()> {
    let mut environment = applied.configuration.environment.clone();
    environment.retain(|(key, _)| key != "reason" && key != "DODOPROTECT_MANAGED");
    environment.push(("reason".into(), Some(reason.into())));
    environment.push(("DODOPROTECT_MANAGED".into(), Some("1".into())));
    // Remove script logging redirection inherited from unrelated sessions.
    environment.push(("LOG2FILE".into(), None));
    self.runner.run(
      &system_executable("cscript.exe"),
      &["//Nologo".into(), self.script.to_string_lossy().into_owned()],
      &environment,
    )
  }

  fn configure(&self, applied: &Applied) -> io::Result<()> {
    if applied.hosts.is_empty() {
      return self.script(applied, "connect");
    }
    // Endpoint reachability must also be protected if a selected host is the
    // endpoint, or another session currently owns a default tunnel route.
    self.script(applied, "bypass")?;
    let configuration = &applied.configuration;
    let index = value(configuration, "TUNIDX")?;
    if let Some(mtu) = optional_value(configuration, "INTERNAL_IP4_MTU").filter(|mtu| *mtu != "0" && !mtu.is_empty()) {
      self.command(
        "netsh.exe",
        &[
          "interface",
          "ipv4",
          "set",
          "subinterface",
          index,
          &format!("mtu={mtu}"),
          "store=active",
        ],
      )?;
    }
    let address = value(configuration, "INTERNAL_IP4_ADDRESS")?;
    let mask = optional_value(configuration, "INTERNAL_IP4_NETMASK")
      .filter(|mask| !mask.is_empty())
      .unwrap_or("255.255.255.255");
    self.command(
      "netsh.exe",
      &[
        "interface",
        "ip",
        "set",
        "address",
        index,
        "static",
        address,
        mask,
        "store=active",
      ],
    )?;
    for host in &applied.hosts {
      self.host_route(applied, *host, false)?;
    }
    Ok(())
  }

  fn cleanup(&self, applied: &Applied) -> io::Result<()> {
    if applied.hosts.is_empty() {
      return self.script(applied, "disconnect");
    }
    // Stop on failed deletion: never report success or delete an address with
    // a host route still installed. All removals are exact, interface-scoped,
    // and idempotent so a later cleanup/rollback can safely retry.
    for host in &applied.hosts {
      self.host_route(applied, *host, true)?;
    }
    self.script(applied, "host-disconnect")
  }

  fn host_route(&self, applied: &Applied, host: Ipv4Addr, delete: bool) -> io::Result<()> {
    let index = value(&applied.configuration, "TUNIDX")?;
    let address = value(&applied.configuration, "INTERNAL_IP4_ADDRESS")?;
    let selector = format!(
      "Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {{ $_.InterfaceIndex -eq {index} -and $_.DestinationPrefix -eq '{host}/32' -and $_.NextHop -eq '{address}' }}"
    );
    if delete {
      self.powershell(&format!(
        "{selector} | Remove-NetRoute -Confirm:$false -ErrorAction Stop"
      ))
    } else {
      self.powershell(&format!(
        "if (-not @({selector}).Count) {{ New-NetRoute -PolicyStore ActiveStore -InterfaceIndex {index} -DestinationPrefix '{host}/32' -NextHop '{address}' -RouteMetric 1 -ErrorAction Stop | Out-Null }}"
      ))
    }
  }

  fn powershell(&self, script: &str) -> io::Result<()> {
    self.command(
      "powershell.exe",
      &[
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!("$ErrorActionPreference='Stop'; {script}"),
      ],
    )
  }

  fn command(&self, name: &str, arguments: &[&str]) -> io::Result<()> {
    self.runner.run(
      &system_executable(name),
      &arguments.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
      &[],
    )
  }
}

impl Drop for HostRoutes {
  fn drop(&mut self) {
    if let Err(error) = self.clear() {
      log::error!("Routing controller cleanup failed: {error}");
      // Do not release ownership while this process still has dirty full
      // routes/DNS. Windows closes the leaked handle on process termination.
      let state = self.state.get_mut().unwrap_or_else(|poison| poison.into_inner());
      if let Some(lease) = state.full_lease.take() {
        std::mem::forget(lease);
      }
    }
  }
}

fn lock(state: &Mutex<HostRoutesState>) -> io::Result<MutexGuard<'_, HostRoutesState>> {
  state
    .lock()
    .map_err(|_| io::Error::other("Routing state is unavailable"))
}

fn dedupe(hosts: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
  let mut seen = HashSet::new();
  hosts.into_iter().filter(|host| seen.insert(*host)).collect()
}

fn validate(configuration: &NetworkConfiguration) -> io::Result<()> {
  let index = value(configuration, "TUNIDX")?
    .parse::<u32>()
    .ok()
    .filter(|index| *index > 0);
  if index.is_none() {
    return Err(invalid_configuration("TUNIDX must be a positive interface index"));
  }
  value(configuration, "INTERNAL_IP4_ADDRESS")?
    .parse::<Ipv4Addr>()
    .map_err(|_| invalid_configuration("Invalid tunnel IPv4 address"))?;
  if let Some(mask) = optional_value(configuration, "INTERNAL_IP4_NETMASK").filter(|mask| !mask.is_empty()) {
    mask
      .parse::<Ipv4Addr>()
      .map_err(|_| invalid_configuration("Invalid tunnel IPv4 netmask"))?;
  }
  if let Some(mtu) = optional_value(configuration, "INTERNAL_IP4_MTU").filter(|mtu| !mtu.is_empty()) {
    let mtu = mtu
      .parse::<u32>()
      .map_err(|_| invalid_configuration("Invalid tunnel MTU"))?;
    if mtu != 0 && !(576..=9000).contains(&mtu) {
      return Err(invalid_configuration("Tunnel MTU is outside the supported range"));
    }
  }
  Ok(())
}

fn system_executable(name: &str) -> PathBuf {
  let system = std::env::var_os("SystemRoot")
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    .join("System32");
  if name == "powershell.exe" {
    system.join("WindowsPowerShell").join("v1.0").join(name)
  } else {
    system.join(name)
  }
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

fn invalid_configuration(message: &str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

pub(crate) fn parse_hosts(hosts: &[String]) -> anyhow::Result<Vec<Ipv4Addr>> {
  let mut parsed = Vec::with_capacity(hosts.len());
  for host in hosts {
    let host = host
      .parse::<Ipv4Addr>()
      .map_err(|_| anyhow::anyhow!("Intermediate hosts must be IPv4 addresses"))?;
    anyhow::ensure!(
      !host.is_unspecified() && !host.is_multicast() && !host.is_broadcast(),
      "Intermediate hosts must be unicast IPv4 addresses"
    );
    parsed.push(host);
  }
  Ok(parsed)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
  };

  #[derive(Default)]
  struct FakeNetwork {
    full: bool,
    dns: bool,
    address: Option<String>,
    hosts: HashSet<String>,
  }

  #[derive(Default)]
  struct FakeRunner {
    calls: Mutex<Vec<String>>,
    failures: Mutex<VecDeque<String>>,
    environments: Mutex<Vec<Vec<(String, Option<String>)>>>,
    network: Mutex<FakeNetwork>,
  }

  impl CommandRunner for FakeRunner {
    fn run(&self, executable: &Path, arguments: &[String], environment: &[(String, Option<String>)]) -> io::Result<()> {
      let reason = environment
        .iter()
        .find(|(key, _)| key == "reason")
        .and_then(|(_, value)| value.as_deref())
        .unwrap_or("");
      let call = format!(
        "{} {} {reason}",
        executable.file_name().unwrap().to_string_lossy(),
        arguments.join(" ")
      );
      self.calls.lock().unwrap().push(call.clone());
      self.environments.lock().unwrap().push(environment.to_vec());
      let mut failures = self.failures.lock().unwrap();
      let failed = failures.front().is_some_and(|needle| call.contains(needle));
      if failed {
        failures.pop_front();
      }
      let mut network = self.network.lock().unwrap();
      if reason == "connect" {
        // Script failures can occur AFTER address/routes/DNS were changed.
        network.full = true;
        network.dns = true;
        network.address = environment
          .iter()
          .find(|(key, _)| key == "INTERNAL_IP4_ADDRESS")
          .and_then(|(_, value)| value.clone());
      } else if (reason == "disconnect" || reason == "host-disconnect") && !failed {
        if reason == "disconnect" {
          network.full = false;
        }
        network.dns = false;
        network.address = None;
      } else if call.contains(" set address ") && !failed {
        network.address = arguments.get(6).cloned();
      } else if !failed && let Some((_, rest)) = call.split_once("DestinationPrefix -eq '") {
        let prefix = rest.split('\'').next().unwrap().to_owned();
        if call.contains("New-NetRoute") {
          network.hosts.insert(prefix);
        } else if call.contains("Remove-NetRoute") {
          network.hosts.remove(&prefix);
        }
      }
      if failed {
        Err(io::Error::other(format!("Injected failure: {call}")))
      } else {
        Ok(())
      }
    }
  }

  struct FakeLease(Arc<AtomicBool>);
  impl Lease for FakeLease {}
  impl Drop for FakeLease {
    fn drop(&mut self) {
      self.0.store(false, Ordering::SeqCst);
    }
  }
  #[derive(Default)]
  struct FakeLeases(Arc<AtomicBool>);
  impl LeaseProvider for FakeLeases {
    fn acquire(&self) -> io::Result<Box<dyn Lease>> {
      if self.0.swap(true, Ordering::SeqCst) {
        return Err(io::Error::other("Portal routes/DNS already owned"));
      }
      Ok(Box::new(FakeLease(self.0.clone())))
    }
  }

  fn configuration(address: &str) -> NetworkConfiguration {
    NetworkConfiguration {
      reason: "connect".into(),
      environment: [
        ("TUNIDX", "42"),
        ("INTERNAL_IP4_ADDRESS", address),
        ("VPNGATEWAY", "203.0.113.1"),
        ("CISCO_SPLIT_INC", "1"),
      ]
      .into_iter()
      .map(|(key, value)| (key.into(), Some(value.into())))
      .collect(),
    }
  }
  fn hosts() -> Vec<Ipv4Addr> {
    vec!["10.0.0.1".parse().unwrap()]
  }
  fn controller(hosts: Vec<Ipv4Addr>, runner: Arc<FakeRunner>, leases: Arc<FakeLeases>) -> Arc<HostRoutes> {
    HostRoutes::with_dependencies(hosts, "test script.js".into(), runner, leases)
  }

  #[test]
  fn desired_hosts_are_deduplicated_and_kept_in_order() {
    let a = "10.0.0.2".parse().unwrap();
    let b = "10.0.0.1".parse().unwrap();
    assert_eq!(dedupe(vec![a, b, a]), vec![a, b]);
  }
  #[test]
  fn hosts_change_while_no_tunnel_is_up_without_touching_windows() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(hosts(), runner.clone(), Arc::new(FakeLeases::default()));
    assert!(routes.set_hosts(Vec::new()).unwrap().is_empty());
    assert!(runner.calls.lock().unwrap().is_empty());
  }
  #[test]
  fn hosts_must_be_unicast_ipv4_addresses() {
    assert!(parse_hosts(&["10.0.0.1".into()]).is_ok());
    for host in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "host.example"] {
      assert!(parse_hosts(&[host.into()]).is_err());
    }
  }
  #[test]
  fn both_modes_switch_and_rekey_without_reconnect() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let routes = controller(hosts(), runner.clone(), leases.clone());
    routes.apply(&configuration("10.9.0.1")).unwrap();
    routes.apply(&configuration("10.9.0.2")).unwrap();
    assert!(routes.set_hosts(vec![]).unwrap().is_empty());
    assert!(leases.0.load(Ordering::SeqCst));
    assert_eq!(routes.set_hosts(hosts()).unwrap(), hosts());
    assert!(!leases.0.load(Ordering::SeqCst));
    let calls = runner.calls.lock().unwrap();
    let connect = calls.iter().position(|call| call.ends_with(" connect")).unwrap();
    let disconnect = calls.iter().position(|call| call.ends_with(" disconnect")).unwrap();
    assert!(connect < disconnect);
    assert!(calls[..connect].iter().any(|call| call.contains("Remove-NetRoute")));
    assert!(calls[disconnect + 1..].iter().any(|call| call.contains("New-NetRoute")));
    let network = runner.network.lock().unwrap();
    assert!(!network.full && !network.dns);
    assert_eq!(network.address.as_deref(), Some("10.9.0.2"));
    assert_eq!(network.hosts, HashSet::from(["10.0.0.1/32".into()]));
  }
  #[test]
  fn host_list_updates_preserve_the_interface_and_unchanged_routes() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(hosts(), runner.clone(), Arc::new(FakeLeases::default()));
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner.calls.lock().unwrap().clear();
    let second = "10.0.0.2".parse().unwrap();
    routes.set_hosts(vec![hosts()[0], second]).unwrap();
    let calls = runner.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains("New-NetRoute") && calls[0].contains("10.0.0.2/32"));
    drop(calls);
    runner.calls.lock().unwrap().clear();
    routes.set_hosts(vec![second]).unwrap();
    let calls = runner.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains("Remove-NetRoute") && calls[0].contains("10.0.0.1/32"));
    assert_eq!(runner.network.lock().unwrap().address.as_deref(), Some("10.9.0.1"));
  }

  #[test]
  fn failed_host_list_update_restores_previous_routes() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(hosts(), runner.clone(), Arc::new(FakeLeases::default()));
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner.failures.lock().unwrap().push_back("Remove-NetRoute".into());
    assert!(routes.set_hosts(vec!["10.0.0.2".parse().unwrap()]).is_err());
    assert_eq!(lock(&routes.state).unwrap().desired, hosts());
    let network = runner.network.lock().unwrap();
    assert_eq!(network.hosts, HashSet::from(["10.0.0.1/32".into()]));
    assert_eq!(network.address.as_deref(), Some("10.9.0.1"));
  }

  #[test]
  fn the_vpn_endpoint_is_rejected_before_any_routes_change() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(hosts(), runner.clone(), Arc::new(FakeLeases::default()));
    routes.apply(&configuration("10.9.0.1")).unwrap();
    let count = runner.calls.lock().unwrap().len();
    assert!(routes.set_hosts(vec!["203.0.113.1".parse().unwrap()]).is_err());
    assert_eq!(runner.calls.lock().unwrap().len(), count);
    assert_eq!(lock(&routes.state).unwrap().desired, hosts());
  }

  #[test]
  fn ownership_conflict_leaves_current_hosts_untouched() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let owner = controller(vec![], runner.clone(), leases.clone());
    let other = controller(hosts(), runner.clone(), leases);
    owner.apply(&configuration("10.9.0.1")).unwrap();
    other.apply(&configuration("10.9.0.2")).unwrap();
    let count = runner.calls.lock().unwrap().len();
    assert!(other.set_hosts(vec![]).is_err());
    assert_eq!(runner.calls.lock().unwrap().len(), count);
    assert_eq!(lock(&other.state).unwrap().desired, hosts());
    owner.clear().unwrap();
    other.set_hosts(vec![]).unwrap();
  }
  #[test]
  fn rejected_initial_full_mode_is_not_retried_by_callbacks() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let owner = controller(vec![], runner.clone(), leases.clone());
    let other = controller(vec![], runner.clone(), leases);
    owner.apply(&configuration("10.9.0.1")).unwrap();
    assert!(other.apply(&configuration("10.9.0.2")).is_err());
    owner.clear().unwrap();
    let count = runner.calls.lock().unwrap().len();
    assert!(other.apply(&configuration("10.9.0.2")).is_err());
    assert_eq!(runner.calls.lock().unwrap().len(), count);
    other.set_hosts(vec![]).unwrap();
  }
  #[test]
  fn failed_setup_rolls_back_configuration_and_desired_hosts() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let routes = controller(hosts(), runner.clone(), leases.clone());
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner.failures.lock().unwrap().push_back(" connect".into());
    assert!(routes.set_hosts(vec![]).is_err());
    let state = lock(&routes.state).unwrap();
    assert_eq!(state.desired, hosts());
    assert_eq!(state.active.as_ref().unwrap().hosts, hosts());
    assert!(state.pending_cleanup.is_empty());
    assert!(!leases.0.load(Ordering::SeqCst));
    assert!(runner.calls.lock().unwrap().last().unwrap().contains("New-NetRoute"));
    let network = runner.network.lock().unwrap();
    assert!(!network.full && !network.dns);
    assert_eq!(network.address.as_deref(), Some("10.9.0.1"));
    assert_eq!(network.hosts, HashSet::from(["10.0.0.1/32".into()]));
  }
  #[test]
  fn failed_deletion_is_reported_and_previous_mode_restored() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(hosts(), runner.clone(), Arc::new(FakeLeases::default()));
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner.failures.lock().unwrap().push_back("Remove-NetRoute".into());
    assert!(routes.set_hosts(vec![]).is_err());
    assert_eq!(lock(&routes.state).unwrap().desired, hosts());
    assert!(runner.calls.lock().unwrap().last().unwrap().contains("New-NetRoute"));
  }
  #[test]
  fn failed_downgrade_restores_portal_routes_dns_and_ownership() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let routes = controller(vec![], runner.clone(), leases.clone());
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner.failures.lock().unwrap().push_back("New-NetRoute".into());
    assert!(routes.set_hosts(hosts()).is_err());
    assert!(lock(&routes.state).unwrap().desired.is_empty());
    assert!(leases.0.load(Ordering::SeqCst));
    let network = runner.network.lock().unwrap();
    assert!(network.full && network.dns);
    assert!(network.hosts.is_empty());
    assert_eq!(network.address.as_deref(), Some("10.9.0.1"));
  }

  #[test]
  fn script_receives_child_local_snapshot_unsets_and_explicit_reason() {
    let runner = Arc::new(FakeRunner::default());
    let routes = controller(vec![], runner.clone(), Arc::new(FakeLeases::default()));
    let mut configuration = configuration("10.9.0.1");
    configuration.environment.extend([
      ("reason".into(), Some("wrong".into())),
      ("INTERNAL_IP4_DNS".into(), None),
    ]);
    routes.apply(&configuration).unwrap();
    routes.clear().unwrap();
    let environments = runner.environments.lock().unwrap();
    assert_eq!(environments.len(), 2);
    for (environment, reason) in environments.iter().zip(["connect", "disconnect"]) {
      assert_eq!(environment.iter().filter(|(key, _)| key == "reason").count(), 1);
      assert!(environment.contains(&("reason".into(), Some(reason.into()))));
      assert!(environment.contains(&("INTERNAL_IP4_DNS".into(), None)));
      assert!(environment.contains(&("DODOPROTECT_MANAGED".into(), Some("1".into()))));
    }
    assert_eq!(optional_value(&configuration, "reason"), Some("wrong"));
  }

  #[test]
  fn initial_failure_and_failed_cleanup_keep_full_lease() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let routes = controller(vec![], runner.clone(), leases.clone());
    runner.failures.lock().unwrap().push_back(" connect".into());
    assert!(routes.apply(&configuration("10.9.0.1")).is_err());
    assert!(leases.0.load(Ordering::SeqCst));
    runner.failures.lock().unwrap().push_back(" disconnect".into());
    assert!(routes.clear().is_err());
    assert!(leases.0.load(Ordering::SeqCst));
    routes.clear().unwrap();
    assert!(!leases.0.load(Ordering::SeqCst));
  }
  #[test]
  fn failed_rollback_blocks_callbacks_and_retains_cleanup_records() {
    let runner = Arc::new(FakeRunner::default());
    let leases = Arc::new(FakeLeases::default());
    let routes = controller(hosts(), runner.clone(), leases.clone());
    routes.apply(&configuration("10.9.0.1")).unwrap();
    runner
      .failures
      .lock()
      .unwrap()
      .extend([" connect".into(), " disconnect".into()]);
    assert!(routes.set_hosts(vec![]).is_err());
    assert!(leases.0.load(Ordering::SeqCst));
    assert!(routes.apply(&configuration("10.9.0.2")).is_err());
    assert!(routes.set_hosts(hosts()).is_err());
    routes.clear().unwrap();
    assert!(!leases.0.load(Ordering::SeqCst));
  }

  #[test]
  fn script_routes_dns_and_failures_with_only_mocked_windows_commands() {
    // Run the shipped ES3 source in a VM with a fake WScript.Shell. There is
    // deliberately no child_process, real Exec, or actual Windows networking.
    let harness = r#"
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = process.argv[1];
function invoke(reason, extra = {}, fail = '') {
  const commands = [];
  let exit;
  const values = { reason, TUNIDX: '42', VPNGATEWAY: '203.0.113.1',
    INTERNAL_IP4_ADDRESS: '10.9.0.1', CISCO_SPLIT_INC: '1',
    CISCO_SPLIT_INC_0_ADDR: '10.0.0.0', CISCO_SPLIT_INC_0_MASK: '255.255.255.0',
    INTERNAL_IP4_DNS: '10.0.0.53 2001:db8::53', CISCO_DEF_DOMAIN: 'vpn.example',
    CISCO_SPLIT_EXC: '1', CISCO_SPLIT_EXC_0_ADDR: '192.0.2.0',
    CISCO_SPLIT_EXC_0_MASK: '255.255.255.0', ...extra };
  const shell = { Environment: () => name => values[name] || '',
    ExpandEnvironmentStrings: () => 'cmd.exe', Exec: cmd => {
      commands.push(cmd);
      return { StdIn: { Close() {} }, StdOut: { ReadAll: () => '' },
        ExitCode: fail && cmd.includes(fail) ? 1 : 0 };
    } };
  const context = { WScript: { CreateObject: () => shell, Echo() {}, Quit: code => { exit = code; } } };
  vm.runInNewContext(source, context);
  return { commands, exit };
}
let result = invoke('connect');
assert.equal(result.exit, 0);
assert.ok(result.commands[0].includes("DestinationPrefix '203.0.113.1/32'"));
assert.ok(result.commands.some(c => c.includes("DestinationPrefix '10.0.0.0/24'")));
assert.ok(!result.commands.some(c => c.includes("DestinationPrefix '0.0.0.0/0'")));
assert.ok(!result.commands.some(c => c.includes('gwmetric=')));
assert.ok(result.commands.some(c => c.includes('ipv4 add dnsservers 42 10.0.0.53')));
assert.ok(result.commands.some(c => c.includes('ipv6 add dnsservers 42 2001:db8::53')));
result = invoke('disconnect');
assert.equal(result.exit, 0);
assert.ok(result.commands.some(c => c.includes('Remove-NetRoute') && c.includes("DestinationPrefix -eq '10.0.0.0/24'")));
assert.ok(result.commands.some(c => c.includes('Set-DnsClientServerAddress -InterfaceIndex 42 -ResetServerAddresses')));
assert.ok(result.commands.some(c => c.includes('set winsservers 42 source=static address=none')));
assert.ok(result.commands.some(c => c.includes("ConnectionSpecificSuffix ''")));
assert.ok(!result.commands.some(c => c.includes('route delete') || c.includes('192.0.2.0') || c.includes('203.0.113.1')));
for (const c of result.commands) {
  if (c.includes('Remove-NetRoute') || c.includes('Remove-NetIPAddress')) assert.ok(c.includes('InterfaceIndex -eq 42'));
}
result = invoke('disconnect', { INTERNAL_IP6_ADDRESS: '2001:db8::1',
  CISCO_IPV6_SPLIT_INC: '1', CISCO_IPV6_SPLIT_INC_0_ADDR: '2001:db8:1::', CISCO_IPV6_SPLIT_INC_0_MASKLEN: '64' });
assert.equal(result.exit, 0);
assert.ok(result.commands.some(c => c.includes("DestinationPrefix -eq '2001:db8:1::/64'")));
assert.ok(!result.commands.some(c => c.includes('2000::/3')));
result = invoke('host-disconnect');
assert.equal(result.exit, 0);
assert.ok(result.commands.some(c => c.includes("ConnectionSpecificSuffix ''")));
assert.ok(!result.commands.some(c => c.includes('Remove-NetRoute')));
assert.equal(invoke('connect', {}, 'add dnsservers').exit, 1);
assert.equal(invoke('disconnect', {}, 'Remove-NetRoute').exit, 1);
assert.equal(invoke('disconnect', {}, 'ConnectionSpecificSuffix').exit, 1);
assert.equal(invoke('connect', { CISCO_DEF_DOMAIN: 'bad;Remove-NetRoute' }).exit, 1);
assert.equal(invoke('connect', { TUNIDX: '42;bad' }).commands.length, 0);
result = invoke('connect', { CISCO_SPLIT_INC: '0' });
assert.equal(result.exit, 0);
assert.ok(result.commands.some(c => c.includes("DestinationPrefix '0.0.0.0/0'")));
console.log('mocked vpnc-script regression checks passed');
"#;
    let output = Command::new("node")
      .args([
        "-e",
        harness,
        include_str!("../../../../crates/openconnect/assets/vpnc-script-win.js"),
      ])
      .output()
      .expect("Node is required for the mocked Windows script tests");
    assert!(
      output.status.success(),
      "{}{}",
      String::from_utf8_lossy(&output.stdout),
      String::from_utf8_lossy(&output.stderr)
    );
  }

  #[cfg(windows)]
  #[test]
  fn persistent_file_lease_is_exclusive_across_threads_and_processes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("lease.lock");
    let lease = open_exclusive(&path).unwrap();
    let other_path = path.clone();
    assert!(
      std::thread::spawn(move || open_exclusive(&other_path).is_err())
        .join()
        .unwrap()
    );
    let status = Command::new(std::env::current_exe().unwrap())
      .args([
        "--exact",
        "vpn_script::host_routes::tests::file_lease_child",
        "--nocapture",
      ])
      .env("DODOPROTECT_TEST_LEASE", &path)
      .status()
      .unwrap();
    assert!(status.success());
    drop(lease);
    assert!(path.exists());
    assert!(open_exclusive(&path).is_ok());
  }
  #[cfg(windows)]
  #[test]
  fn file_lease_child() {
    if let Some(path) = std::env::var_os("DODOPROTECT_TEST_LEASE") {
      assert!(open_exclusive(Path::new(&path)).is_err());
    }
  }
}
