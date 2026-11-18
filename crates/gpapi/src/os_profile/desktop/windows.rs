use super::{ClientOs, NativeHostIdentitySnapshot, fallback_hostname, primary_mac_colon, resolve_host_id};
use crate::{collection::CollectionControl, process::collection::CollectorCommands};

pub(super) struct RuntimeNativeHostIdentity;

impl RuntimeNativeHostIdentity {
  pub(super) fn runtime_os() -> ClientOs {
    ClientOs::Windows
  }

  pub(super) fn collect_with_control(
    host_id_override: Option<&str>,
    control: &dyn super::CollectionControl,
  ) -> super::io::Result<NativeHostIdentitySnapshot> {
    control.check()?;
    let identity = Self::collect(host_id_override, control);
    control.check()?;
    Ok(identity)
  }

  fn collect(host_id_override: Option<&str>, control: &dyn CollectionControl) -> NativeHostIdentitySnapshot {
    let host_id = resolve_host_id(host_id_override, || Self::host_id(control));
    NativeHostIdentitySnapshot {
      host_id,
      computer: fallback_hostname(),
      serial_number: collect_windows_serial_number(control),
      mac_address: primary_mac_colon(),
    }
  }

  fn host_id(control: &dyn CollectionControl) -> String {
    windows_machine_seed(control).unwrap_or_else(fallback_hostname)
  }
}

fn collect_windows_serial_number(control: &dyn CollectionControl) -> Option<String> {
  run_powershell("(Get-CimInstance Win32_BIOS).SerialNumber", control)
}

fn windows_machine_seed(control: &dyn CollectionControl) -> Option<String> {
  collect_windows_csproduct_uuid(control).or_else(|| collect_windows_machine_guid(control))
}

fn collect_windows_csproduct_uuid(control: &dyn CollectionControl) -> Option<String> {
  run_powershell("(Get-CimInstance Win32_ComputerSystemProduct).UUID", control)
}

fn collect_windows_machine_guid(control: &dyn CollectionControl) -> Option<String> {
  let output = CollectorCommands::new(control)
    .run(
      "reg.exe",
      &["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"],
    )
    .ok()??;
  if !output.status.success() {
    return None;
  }
  let stdout = String::from_utf8(output.stdout).ok()?;

  stdout.lines().find_map(|line| {
    let mut parts = line.split_whitespace();
    if parts.next()? != "MachineGuid" {
      return None;
    }

    parts.last().map(str::to_string)
  })
}

fn run_powershell(script: &str, control: &dyn CollectionControl) -> Option<String> {
  let output = CollectorCommands::new(control)
    .run("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", script])
    .ok()??;
  if !output.status.success() {
    return None;
  }
  String::from_utf8(output.stdout)
    .ok()?
    .lines()
    .map(str::trim)
    .find(|line| !line.is_empty())
    .map(str::to_owned)
}

impl RuntimeNativeHostIdentity {
  pub(super) fn versions(control: &dyn super::CollectionControl) -> super::io::Result<(String, String)> {
    control.check()?;
    Ok(Self::fallback_versions())
  }
  pub(super) fn fallback_versions() -> (String, String) {
    {
      let info = os_info::get();
      let edition = info
        .edition()
        .map(str::to_owned)
        .unwrap_or_else(|| whoami::distro().unwrap_or_else(|_| super::DEFAULT_WINDOWS_DISTRO.into()));
      let version = match info.version() {
        os_info::Version::Unknown => super::DEFAULT_WINDOWS_VERSION.into(),
        version => format!("{}.0", version),
      };
      (format!("Microsoft {} , 64-bit", edition), version)
    }
  }
}
