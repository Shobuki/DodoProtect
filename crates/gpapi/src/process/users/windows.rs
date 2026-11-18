use std::{env, path::PathBuf};

#[derive(Debug, Clone)]
pub struct WindowsUser {
  username: String,
}

impl WindowsUser {
  pub fn uid(&self) -> u32 {
    // Windows does not assign POSIX user IDs. OpenConnect ignores this field
    // on its native Windows backend; 0 is retained for the shared HIP API.
    0
  }

  pub fn name(&self) -> &str {
    &self.username
  }

  pub fn home_dir(&self) -> PathBuf {
    env::var_os("USERPROFILE")
      .map(PathBuf::from)
      .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(r"C:\")))
  }
}

pub fn get_user_by_name(username: &str) -> anyhow::Result<WindowsUser> {
  let current = whoami::username().map_err(|error| anyhow::anyhow!("Failed to resolve current user: {error}"))?;
  if !current.eq_ignore_ascii_case(username) {
    anyhow::bail!("Windows does not support running HIP collectors as a different user yet")
  }
  Ok(WindowsUser { username: current })
}

pub fn get_current_user() -> anyhow::Result<WindowsUser> {
  let username = whoami::username().map_err(|error| anyhow::anyhow!("Failed to resolve current user: {error}"))?;
  Ok(WindowsUser { username })
}

pub fn get_non_root_user() -> anyhow::Result<WindowsUser> {
  get_current_user()
}

pub fn is_elevated() -> bool {
  #[link(name = "shell32")]
  unsafe extern "system" {
    fn IsUserAnAdmin() -> i32;
  }

  // IsUserAnAdmin checks whether the current access token belongs to the
  // built-in Administrators group.
  unsafe { IsUserAnAdmin() != 0 }
}
