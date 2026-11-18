use std::{
  fs::{self, OpenOptions},
  io::ErrorKind,
  path::{Path, PathBuf},
  str::FromStr,
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use gpapi::{
  clap::{Args, InfoLevelVerbosity, handle_error},
  log_format::{LogFormat, write_json_record},
};
use log::info;
use sysinfo::{Pid, System};

use crate::connect::{ConnectArgs, ConnectHandler};

const VERSION: &str = concat!(
  env!("CARGO_PKG_VERSION"),
  " (",
  env!("GPCLIENT_GIT_COMMIT"),
  " ",
  compile_time::date_str!(),
  ")"
);

pub(crate) struct SharedArgs<'a> {
  pub(crate) ignore_tls_errors: bool,
  pub(crate) lock_file: &'a Path,
  pub(crate) verbose: &'a InfoLevelVerbosity,
  pub(crate) log_format: LogFormat,
}

#[derive(Subcommand)]
enum CliCommand {
  #[command(about = "Connect to a portal server")]
  Connect(Box<ConnectArgs>),
}

#[derive(Parser)]
#[command(
  version = VERSION,
  author,
  about = "DodoProtect VPN client, based on OpenConnect.",
  help_template = "{before-help}{name} {version}\n\n{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}\n"
)]
struct Cli {
  #[command(subcommand)]
  command: CliCommand,
  #[arg(long, global = true, help = "Ignore the TLS errors")]
  ignore_tls_errors: bool,
  #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
  log_format: LogFormat,
  #[arg(long, global = true, hide = true)]
  lock_file: Option<PathBuf>,
  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Args for Cli {
  fn ignore_tls_errors(&self) -> bool {
    self.ignore_tls_errors
  }

  fn log_format(&self) -> LogFormat {
    self.log_format
  }
}

pub(crate) async fn run() {
  let cli = Cli::parse();
  let mut logger = env_logger::builder();
  logger.filter_level(cli.verbose.log_level_filter());
  if cli.log_format == LogFormat::Json {
    logger.format(write_json_record);
  }
  logger.init();
  info!("gpclient started: {VERSION}");

  let result = run_cli(cli).await;
  if let Err((error, args)) = result {
    handle_error(error, &args);
    std::process::exit(1);
  }
}

async fn run_cli(cli: Cli) -> Result<(), (anyhow::Error, Cli)> {
  let lock_file = cli.lock_file.clone().unwrap_or_else(default_lock_file);
  if let Err(error) = fs::create_dir_all(lock_file.parent().unwrap_or_else(|| Path::new("."))) {
    return Err((error.into(), cli));
  }
  let _lock = match ClientLock::acquire(&lock_file) {
    Ok(lock) => lock,
    Err(error) => return Err((error, cli)),
  };
  let shared = SharedArgs {
    ignore_tls_errors: cli.ignore_tls_errors,
    lock_file: &lock_file,
    verbose: &cli.verbose,
    log_format: cli.log_format,
  };
  let result = match &cli.command {
    CliCommand::Connect(args) => ConnectHandler::run_windows(args, &shared).await,
  };
  result.map_err(|error| (error, cli))
}

fn default_lock_file() -> PathBuf {
  directories::ProjectDirs::from("com", "Shobuki", "DodoProtect")
    .map(|directories| directories.data_local_dir().join("gpclient.lock"))
    .unwrap_or_else(|| {
      std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("DodoProtect/gpclient.lock")
    })
}

struct ClientLock(PathBuf);

impl ClientLock {
  fn acquire(path: &Path) -> anyhow::Result<Self> {
    for _ in 0..2 {
      match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
          use std::io::Write;
          if let Err(error) = write!(file, "{}", std::process::id()) {
            let _ = fs::remove_file(path);
            return Err(error.into());
          }
          return Ok(Self(path.to_path_buf()));
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
          if is_running(path) {
            bail!("Another gpclient instance is already running");
          }
          let _ = fs::remove_file(path);
        }
        Err(error) => return Err(error).context("Could not create gpclient lock file"),
      }
    }
    bail!("Could not acquire gpclient lock file")
  }
}

impl Drop for ClientLock {
  fn drop(&mut self) {
    let _ = fs::remove_file(&self.0);
  }
}

fn is_running(lock_file: &Path) -> bool {
  let Ok(contents) = fs::read_to_string(lock_file) else {
    return false;
  };
  let Ok(pid) = Pid::from_str(contents.trim()) else {
    return false;
  };
  let mut system = System::new_all();
  system.refresh_all();
  system.process(pid).is_some_and(|process| {
    process.exe().is_some_and(|path| {
      path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("gpclient.exe"))
    })
  })
}
