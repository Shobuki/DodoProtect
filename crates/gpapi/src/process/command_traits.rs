use std::ffi::OsStr;
use tokio::process::Command;
#[cfg(unix)]
use uzers::os::unix::UserExt;

#[cfg(unix)]
use super::{desktop_session_env, users::get_non_root_user};

pub trait CommandExt {
  fn new_pkexec<S: AsRef<OsStr>>(program: S) -> Command;
  fn into_non_root(self) -> anyhow::Result<Command>;
}

impl CommandExt for Command {
  fn new_pkexec<S: AsRef<OsStr>>(program: S) -> Command {
    #[cfg(target_os = "macos")]
    {
      let mut cmd = Command::new("sudo");
      cmd.arg(program);
      cmd
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
      let mut cmd = Command::new("pkexec");
      cmd.arg("--user").arg("root").arg(program);
      cmd
    }
    #[cfg(windows)]
    {
      Command::new(program)
    }
  }

  fn into_non_root(mut self) -> anyhow::Result<Command> {
    #[cfg(unix)]
    {
      let user = get_non_root_user().map_err(|_| anyhow::anyhow!("{:?} cannot be run as root", self))?;

      desktop_session_env::apply(&mut self, user.uid(), user.home_dir());

      self
        .env("HOME", user.home_dir())
        .env("USER", user.name())
        .env("LOGNAME", user.name())
        .env("USERNAME", user.name())
        .uid(user.uid())
        .gid(user.primary_group_id());

      Ok(self)
    }

    #[cfg(windows)]
    {
      // Windows does not provide Unix-style setuid. Until the Windows service
      // broker can create a process with the interactive user's token, run the
      // authenticator under the token that launched gpclient.
      let user = super::users::get_current_user()?;
      let home = user.home_dir();
      self.env("HOME", home).env("USERNAME", user.name());
      Ok(self)
    }
  }
}
