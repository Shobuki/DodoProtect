use std::{
  fs::{self, OpenOptions},
  io::Write,
  os::unix::fs::{OpenOptionsExt, PermissionsExt},
  path::{Path, PathBuf},
  process::{Command, Stdio},
  time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use directories::BaseDirs;
use inquire::Select;
use serde::{Deserialize, Serialize};

const STORE_VERSION: u32 = 1;

#[derive(Subcommand)]
pub(crate) enum ProfileCommand {
  #[command(about = "Save a portal connection profile")]
  Add(ProfileAddArgs),
  #[command(about = "List saved connection profiles")]
  List,
  #[command(about = "Connect using a saved profile")]
  Connect(ProfileConnectArgs),
  #[command(about = "Remove a saved profile and its cached portal cookie")]
  Remove(ProfileRemoveArgs),
}

#[derive(Args)]
pub(crate) struct ProfileAddArgs {
  /// Short name used to select this profile
  name: String,
  /// Portal hostname, for example sasa.telkomsel.co.id
  portal: String,
  /// Username to use for this portal
  #[arg(long)]
  username: String,
  /// Always use this gateway instead of prompting
  #[arg(long, conflicts_with = "auto_gateway")]
  gateway: Option<String>,
  /// Let the portal's priority order choose a gateway
  #[arg(long)]
  auto_gateway: bool,
  /// Send a generated HIP report when the gateway requests one
  #[arg(long)]
  hip: bool,
}

#[derive(Args)]
pub(crate) struct ProfileConnectArgs {
  /// Saved profile name; omit to choose from a list
  name: Option<String>,
  /// Keep the connection running in the background
  #[arg(long)]
  background: bool,
}

#[derive(Args)]
pub(crate) struct ProfileRemoveArgs {
  /// Saved profile name
  name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileStore {
  version: u32,
  profiles: Vec<SavedProfile>,
}

impl Default for ProfileStore {
  fn default() -> Self {
    Self {
      version: STORE_VERSION,
      profiles: Vec::new(),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedProfile {
  name: String,
  portal: String,
  username: String,
  gateway: GatewayPreference,
  send_hip: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", content = "gateway", rename_all = "snake_case")]
enum GatewayPreference {
  Prompt,
  Automatic,
  Specific(String),
}

pub(crate) async fn run(command: &ProfileCommand) -> anyhow::Result<()> {
  match command {
    ProfileCommand::Add(args) => add_profile(args),
    ProfileCommand::List => list_profiles(),
    ProfileCommand::Connect(args) => connect_profile(args),
    ProfileCommand::Remove(args) => remove_profile(args),
  }
}

fn add_profile(args: &ProfileAddArgs) -> anyhow::Result<()> {
  validate_profile_name(&args.name)?;
  anyhow::ensure!(
    !args.portal.trim().is_empty(),
    "Portal address cannot be empty"
  );
  anyhow::ensure!(
    !args.username.trim().is_empty(),
    "Username cannot be empty"
  );

  let path = profile_store_path()?;
  let mut store = load_store(&path)?;
  anyhow::ensure!(
    !store
      .profiles
      .iter()
      .any(|profile| profile.name.eq_ignore_ascii_case(&args.name)),
    "A profile named '{}' already exists",
    args.name
  );

  let gateway = match (&args.gateway, args.auto_gateway) {
    (Some(gateway), false) => GatewayPreference::Specific(gateway.clone()),
    (None, true) => GatewayPreference::Automatic,
    (None, false) => GatewayPreference::Prompt,
    (Some(_), true) => unreachable!("clap prevents --gateway and --auto-gateway together"),
  };

  store.profiles.push(SavedProfile {
    name: args.name.clone(),
    portal: args.portal.clone(),
    username: args.username.clone(),
    gateway,
    send_hip: args.hip,
  });
  store.profiles.sort_by_key(|profile| profile.name.to_ascii_lowercase());
  save_store(&path, &store)?;
  println!(
    "Saved profile '{}' for {}. Passwords are not stored; a private cookie cache is used after sign-in.",
    args.name, args.portal
  );
  Ok(())
}

fn list_profiles() -> anyhow::Result<()> {
  let store = load_store(&profile_store_path()?)?;
  if store.profiles.is_empty() {
    println!(
      "No saved profiles. Add one with: gpclient profile add <name> <portal> --username <username>"
    );
    return Ok(());
  }

  println!("NAME\tPORTAL\tUSERNAME\tGATEWAY\tHIP");
  for profile in store.profiles {
    println!(
      "{}\t{}\t{}\t{}\t{}",
      profile.name,
      profile.portal,
      profile.username,
      profile.gateway.label(),
      if profile.send_hip { "on" } else { "off" }
    );
  }
  Ok(())
}

fn connect_profile(args: &ProfileConnectArgs) -> anyhow::Result<()> {
  let store = load_store(&profile_store_path()?)?;
  let profile = match args.name.as_deref() {
    Some(name) => store
      .profiles
      .iter()
      .find(|profile| profile.name.eq_ignore_ascii_case(name))
      .cloned()
      .with_context(|| format!("No saved profile named '{name}'"))?,
    None => {
      anyhow::ensure!(
        !store.profiles.is_empty(),
        "No saved profiles. Add one with `gpclient profile add`"
      );
      let names = store.profiles.iter().map(|profile| profile.name.clone()).collect();
      let selected = Select::new("Choose a saved connection", names).prompt()?;
      store
        .profiles
        .into_iter()
        .find(|profile| profile.name == selected)
        .context("The selected profile is no longer available")?
    }
  };

  let executable = std::env::current_exe().context("Could not locate gpclient executable")?;
  let mut command = Command::new(executable);
  command
    .arg("connect")
    .arg(&profile.portal)
    .arg("--user")
    .arg(&profile.username)
    .arg("--browser")
    .arg("manual")
    .arg("--cookie-cache")
    .arg(cookie_cache_path(&profile)?);

  match &profile.gateway {
    GatewayPreference::Prompt => {
      command.arg("--choose-gateway");
    }
    GatewayPreference::Automatic => {
      command.arg("--auto-gateway");
    }
    GatewayPreference::Specific(gateway) => {
      command.arg("--gateway").arg(gateway);
    }
  }
  if profile.send_hip {
    command.arg("--hip");
  }
  if args.background {
    command.arg("--background");
  }
  let status = command
    .stdin(Stdio::inherit())
    .stdout(Stdio::inherit())
    .stderr(Stdio::inherit())
    .status()
    .context("Could not start the saved connection")?;
  if !status.success() {
    bail!("Saved connection exited with status {status}");
  }
  Ok(())
}

fn remove_profile(args: &ProfileRemoveArgs) -> anyhow::Result<()> {
  let path = profile_store_path()?;
  let mut store = load_store(&path)?;
  let Some(index) = store
    .profiles
    .iter()
    .position(|profile| profile.name.eq_ignore_ascii_case(&args.name))
  else {
    bail!("No saved profile named '{}'", args.name);
  };
  let profile = store.profiles.remove(index);
  let cache = cookie_cache_path(&profile)?;
  match fs::remove_file(&cache) {
    Ok(()) => {}
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
    Err(error) => return Err(error).with_context(|| format!("Could not remove cookie cache {}", cache.display())),
  }
  save_store(&path, &store)?;
  println!("Removed profile '{}' and its cached portal cookie.", profile.name);
  Ok(())
}

impl GatewayPreference {
  fn label(&self) -> &str {
    match self {
      Self::Prompt => "prompt",
      Self::Automatic => "automatic",
      Self::Specific(gateway) => gateway,
    }
  }
}

fn validate_profile_name(name: &str) -> anyhow::Result<()> {
  anyhow::ensure!(!name.is_empty() && name.len() <= 32, "Profile name must be 1–32 characters");
  anyhow::ensure!(
    name
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
    "Profile name can contain only ASCII letters, numbers, hyphens, and underscores"
  );
  Ok(())
}

fn profile_store_path() -> anyhow::Result<PathBuf> {
  let base_dirs = BaseDirs::new().context("Could not determine the current user's config directory")?;
  Ok(base_dirs.config_dir().join("gpclient").join("profiles.json"))
}

fn cookie_cache_path(profile: &SavedProfile) -> anyhow::Result<PathBuf> {
  validate_profile_name(&profile.name)?;
  let parent = profile_store_path()?
    .parent()
    .context("Profile store path has no parent directory")?
    .join("profiles");
  Ok(parent.join(format!("{}.cookie.json", profile.name.to_ascii_lowercase())))
}

fn load_store(path: &Path) -> anyhow::Result<ProfileStore> {
  let bytes = match fs::read(path) {
    Ok(bytes) => bytes,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ProfileStore::default()),
    Err(error) => {
      return Err(error).with_context(|| format!("Could not read profiles from {}", path.display()));
    }
  };
  let store: ProfileStore = serde_json::from_slice(&bytes).context("Saved profile file is invalid JSON")?;
  anyhow::ensure!(
    store.version == STORE_VERSION,
    "Unsupported saved profile file version {}",
    store.version
  );
  for profile in &store.profiles {
    validate_profile_name(&profile.name)?;
  }
  Ok(store)
}

fn save_store(path: &Path, store: &ProfileStore) -> anyhow::Result<()> {
  let parent = path.parent().context("Profile store path has no parent directory")?;
  fs::create_dir_all(parent)?;
  fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

  let stamp = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .unwrap_or_default()
    .as_nanos();
  let temporary = parent.join(format!("profiles-{}-{stamp}.tmp", std::process::id()));
  let result = (|| -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(&temporary)?;
    file.write_all(&serde_json::to_vec_pretty(store)?)?;
    file.sync_all()?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temporary, path)
      .with_context(|| format!("Could not save profiles to {}", path.display()))?;
    Ok(())
  })();
  if result.is_err() {
    let _ = fs::remove_file(&temporary);
  }
  result
}
