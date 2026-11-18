use std::{
  env, fs, io,
  path::{Path, PathBuf},
  process::{Command, Output, Stdio},
};

use super::super::{command_runner::run_controlled, users::is_elevated};
use crate::collection::CollectionControl;

const COMMAND_OUTPUT_LIMIT: usize = 256 * 1024;

pub struct CollectorCommands<'a> {
  control: &'a dyn CollectionControl,
}

impl<'a> CollectorCommands<'a> {
  pub fn new(control: &'a dyn CollectionControl) -> Self {
    Self { control }
  }

  pub fn resolve(&self, name: &str) -> Option<PathBuf> {
    let name = if Path::new(name).extension().is_some() {
      name.to_owned()
    } else {
      format!("{name}.exe")
    };
    self.tool_directories().iter().find_map(|directory| {
      let path = fs::canonicalize(directory.join(&name)).ok()?;
      self.trusted_path(&path).then_some(path)
    })
  }

  pub fn run(&self, name: &str, args: &[&str]) -> io::Result<Option<Output>> {
    self.control.check()?;
    let Some(path) = self.resolve(name) else {
      return Ok(None);
    };
    self.run_path(&path, args)
  }

  /// Run a collector only when it is safe for the current token. Elevated
  /// processes accept executables from the protected Windows system directory.
  pub fn run_executable(&self, path: &Path, args: &[&str]) -> io::Result<Option<Output>> {
    self.control.check()?;
    let Ok(path) = fs::canonicalize(path) else {
      return Ok(None);
    };
    if !path.is_file() || !self.trusted_path(&path) {
      return Ok(None);
    }
    self.run_path(&path, args)
  }

  pub fn run_path(&self, path: &Path, args: &[&str]) -> io::Result<Option<Output>> {
    self.control.check()?;
    if !path.is_absolute() || !path.is_file() || !self.trusted_path(path) {
      return Ok(None);
    }

    let system_root = system_root();
    let mut command = Command::new(path);
    command
      .args(args)
      .env_clear()
      .env("SystemRoot", &system_root)
      .env("WINDIR", &system_root)
      .env("PATH", self.command_path()?)
      .current_dir(&system_root)
      .stdin(Stdio::null())
      .stderr(Stdio::null());

    match run_controlled(command, self.control, COMMAND_OUTPUT_LIMIT) {
      Ok(output) => Ok(Some(output)),
      Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => Ok(None),
      Err(error) => Err(error),
    }
  }

  fn tool_directories(&self) -> Vec<PathBuf> {
    let root = system_root();
    let mut directories = vec![root.join("System32"), root.join("System32/WindowsPowerShell/v1.0")];
    if !is_elevated()
      && let Some(configured) = env::var_os("GP_COMMAND_PATH")
    {
      directories.extend(env::split_paths(&configured).filter(|path| path.is_absolute()));
    }
    directories
  }

  fn command_path(&self) -> io::Result<std::ffi::OsString> {
    env::join_paths(self.tool_directories().into_iter().filter(|path| path.is_dir()))
      .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
  }

  fn trusted_path(&self, path: &Path) -> bool {
    if !is_elevated() {
      return true;
    }
    let system32 = system_root().join("System32");
    let Ok(system32) = fs::canonicalize(system32) else {
      return false;
    };
    path.starts_with(system32)
  }
}

fn system_root() -> PathBuf {
  env::var_os("SystemRoot")
    .or_else(|| env::var_os("WINDIR"))
    .map(PathBuf::from)
    .filter(|path| path.is_absolute())
    .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}
