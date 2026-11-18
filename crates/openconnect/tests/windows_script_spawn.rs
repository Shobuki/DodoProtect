#![cfg(windows)]

use std::{
  fs,
  os::windows::process::CommandExt,
  path::PathBuf,
  process::{Command, Stdio},
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[test]
fn windows_script_launcher_forwards_output_and_dry_runs_connect() {
  let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let build = PathBuf::from(env!("OPENCONNECT_PROTOCOL_BUILD"));
  let source = PathBuf::from(env!("OPENCONNECT_PROTOCOL_SOURCE"));
  let pinned_script = fs::read(manifest.join("assets/vpnc-script-win.js")).unwrap();
  assert_eq!(
    fs::read(env!("OPENCONNECT_VPNC_SCRIPT")).unwrap(),
    pinned_script,
    "the build must install the reviewed, pinned Windows script verbatim"
  );
  let directory = tempfile::Builder::new().prefix("gp script spawn ").tempdir().unwrap();
  let executable = directory.path().join("windows-script-spawn.exe");
  let script = directory.path().join("diagnostic fixture.js");
  fs::write(
    &script,
    "WScript.StdOut.WriteLine('GP_SCRIPT_STDOUT_PROBE');\nWScript.StdErr.WriteLine('GP_SCRIPT_STDERR_PROBE');\nWScript.Quit(1);\n",
  )
  .unwrap();

  let flags = Command::new("pkg-config")
    .args([
      "--cflags",
      "--libs",
      "libxml-2.0",
      "gnutls",
      "p11-kit-1",
      "hogweed",
      "nettle",
      "gmp",
      "liblz4",
      "zlib",
    ])
    .output()
    .unwrap();
  assert!(flags.status.success(), "{}", String::from_utf8_lossy(&flags.stderr));

  let output = Command::new("gcc")
    .arg(manifest.join("tests/windows_script_spawn.c"))
    .arg("-I")
    .arg(&build)
    .arg("-I")
    .arg(&source)
    .arg("-I")
    .arg(source.join("json"))
    .arg(build.join("../lib/libopenconnect.a"))
    .args(String::from_utf8(flags.stdout).unwrap().split_whitespace())
    .args(["-lws2_32", "-lshlwapi", "-lsecur32", "-liphlpapi"])
    .arg("-o")
    .arg(&executable)
    .output()
    .unwrap();
  assert!(
    output.status.success(),
    "{}: {}",
    output.status,
    String::from_utf8_lossy(&output.stderr)
  );

  let output = Command::new(&executable)
    .arg(&script)
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{}: {stdout}{stderr}", output.status);
  assert!(stdout.contains("GP_SCRIPT_STDOUT_PROBE"), "{stdout}");
  assert!(stderr.contains("GP_SCRIPT_STDERR_PROBE"), "{stderr}");
  assert!(stderr.contains("returned error 1"), "{stderr}");
  assert!(!stderr.contains("Failed to spawn script"), "{stderr}");

  let output = Command::new(&executable)
    .arg(env!("OPENCONNECT_VPNC_SCRIPT"))
    .arg("pre-init")
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{}: {stdout}{stderr}", output.status);
  assert!(!stderr.contains("returned error"), "{stderr}");
  assert!(!stderr.contains("Failed to spawn script"), "{stderr}");

  let mut child = Command::new(&executable)
    .arg(env!("OPENCONNECT_VPNC_SCRIPT"))
    .arg("pre-init")
    .creation_flags(CREATE_NO_WINDOW)
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
  drop(child.stdout.take());
  let output = child.wait_with_output().unwrap();
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{}: {stderr}", output.status);
  assert!(!stderr.contains("returned error"), "{stderr}");

  // Run the real Windows network script with a fake COMSPEC so every route and
  // netsh command is simulated instead of changing the host's network state.
  let fake_shell_dir = tempfile::Builder::new().prefix("gpscriptcmd").tempdir().unwrap();
  let fake_shell = fake_shell_dir.path().join("fake-comspec.exe");
  let output = Command::new("gcc")
    .arg(manifest.join("tests/fake_comspec.c"))
    .arg("-o")
    .arg(&fake_shell)
    .output()
    .unwrap();
  assert!(
    output.status.success(),
    "{}: {}",
    output.status,
    String::from_utf8_lossy(&output.stderr)
  );

  let output = Command::new(&executable)
    .arg(env!("OPENCONNECT_VPNC_SCRIPT"))
    .arg("connect")
    .env("ComSpec", &fake_shell)
    .env("VPNGATEWAY", "198.51.100.2")
    .env("TUNDEV", "GPOC-test")
    .env("TUNIDX", "39")
    .env("INTERNAL_IP4_ADDRESS", "10.10.0.1")
    .env("INTERNAL_IP4_NETMASK", "255.255.255.255")
    .env("INTERNAL_IP4_MTU", "1235")
    .env("INTERNAL_IP4_DNS", "10.10.0.53")
    .env("CISCO_SPLIT_INC", "1")
    .env("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0")
    .env("CISCO_SPLIT_INC_0_MASK", "255.255.0.0")
    .env("CISCO_SPLIT_INC_0_MASKLEN", "16")
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  let diagnostics = format!("{stdout}{stderr}");
  assert_eq!(output.status.code(), Some(5), "{diagnostics}");
  assert!(
    diagnostics.contains("netsh interface ipv4 add dnsservers"),
    "{diagnostics}"
  );
  assert!(diagnostics.contains("SIMULATED_DNS_COMMAND_FAILURE"), "{diagnostics}");
  assert!(diagnostics.contains("returned error 1"), "{diagnostics}");
  assert!(!diagnostics.contains("Failed to spawn script"), "{diagnostics}");

  let command_log = directory.path().join("windows-network-commands.log");
  let script_environment = |command: &mut Command, reason: &str| {
    command
      .arg(env!("OPENCONNECT_VPNC_SCRIPT"))
      .arg(reason)
      .env("ComSpec", &fake_shell)
      .env("GPOC_SCRIPT_COMMAND_LOG", &command_log)
      .env("VPNGATEWAY", "198.51.100.2")
      .env("TUNDEV", "GPOC-test")
      .env("TUNIDX", "39")
      .env("INTERNAL_IP4_ADDRESS", "10.10.0.1")
      .env("INTERNAL_IP4_NETMASK", "255.255.255.255")
      .env("CISCO_DEF_DOMAIN", "corp.example")
      .env("INTERNAL_IP6_ADDRESS", "2001:db8::2")
      .env("INTERNAL_IP6_NETMASK", "2001:db8::/64")
      .env("CISCO_SPLIT_INC", "1")
      .env("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0")
      .env("CISCO_SPLIT_INC_0_MASK", "255.255.0.0")
      .env("CISCO_SPLIT_INC_0_MASKLEN", "16")
      .env("CISCO_IPV6_SPLIT_INC", "1")
      .env("CISCO_IPV6_SPLIT_INC_0_ADDR", "2001:db8:1000::")
      .env("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "48")
      .env("CISCO_IPV6_SPLIT_EXC", "1")
      .env("CISCO_IPV6_SPLIT_EXC_0_ADDR", "2001:db8:ffff::")
      .env("CISCO_IPV6_SPLIT_EXC_0_MASKLEN", "48")
      .creation_flags(CREATE_NO_WINDOW);
  };

  let mut connect = Command::new(&executable);
  script_environment(&mut connect, "connect");
  let output = connect.output().unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{}: {stdout}{stderr}", output.status);
  let commands = fs::read_to_string(&command_log).unwrap();
  assert!(
    commands.contains("netsh interface ipv6 add route 2001:db8:1000::/48 39 store=active"),
    "{commands}"
  );
  assert!(
    commands.contains("netsh interface ipv6 add route 2001:db8:ffff::/48 12 fe80::1 store=active"),
    "{commands}"
  );
  assert!(
    commands.contains("powershell.exe -NoLogo -NoProfile -NonInteractive -Command Set-DnsClient -InterfaceIndex 39 -ConnectionSpecificSuffix corp.example -ErrorAction Stop"),
    "{commands}"
  );

  fs::write(&command_log, "").unwrap();
  let mut disconnect = Command::new(&executable);
  script_environment(&mut disconnect, "disconnect");
  let output = disconnect.output().unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(output.status.success(), "{}: {stdout}{stderr}", output.status);
  let commands = fs::read_to_string(&command_log).unwrap();
  assert!(
    commands.contains("netsh interface ipv6 delete route 2001:db8::/64 39 store=active"),
    "{commands}"
  );
  assert!(
    commands.contains("netsh interface ipv6 delete route 2001:db8:1000::/48 39 store=active"),
    "{commands}"
  );
  assert!(
    commands.contains("netsh interface ipv6 delete route 2001:db8:ffff::/48 12 fe80::1 store=active"),
    "{commands}"
  );
  assert!(
    commands.contains("powershell.exe -NoLogo -NoProfile -NonInteractive -Command Set-DnsClient -InterfaceIndex 39 -ResetConnectionSpecificSuffix -ErrorAction Stop"),
    "{commands}"
  );

  fs::write(&command_log, "").unwrap();
  let mut invalid_suffix = Command::new(&executable);
  script_environment(&mut invalid_suffix, "connect");
  let output = invalid_suffix
    .env("CISCO_DEF_DOMAIN", "corp.example & whoami")
    .output()
    .unwrap();
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert_eq!(output.status.code(), Some(5), "{stdout}{stderr}");
  let commands = fs::read_to_string(&command_log).unwrap();
  assert!(!commands.contains("-ConnectionSpecificSuffix"), "{commands}");
  assert!(
    format!("{stdout}{stderr}").contains("VPN DNS suffix contains unsupported characters"),
    "{stdout}{stderr}"
  );
}
