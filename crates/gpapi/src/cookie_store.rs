use std::{
  fs,
  io::Write,
  path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::credential::AuthCookieCredential;

const STORE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StoredCookie {
  pub version: u32,
  pub server: String,
  pub username: String,
  pub host_id: String,
  pub last_gateway: String,
  pub auth_cookie: AuthCookieCredential,
  /// Gateway-issued session cookie from the last successful tunnel login.
  /// Kept so a dropped session can be resumed directly, like GlobalProtect.
  #[serde(default)]
  pub gateway_auth_cookie: Option<String>,
  #[serde(default)]
  pub gateway_connection_type: Option<String>,
  #[serde(default)]
  pub allow_extend_session: Option<bool>,
  pub saved_at: u64,
}

impl StoredCookie {
  pub fn new(
    server: String,
    username: String,
    host_id: String,
    last_gateway: String,
    auth_cookie: AuthCookieCredential,
  ) -> Self {
    let saved_at = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .unwrap_or(0);
    Self {
      version: STORE_VERSION,
      server,
      username,
      host_id,
      last_gateway,
      auth_cookie,
      gateway_auth_cookie: None,
      gateway_connection_type: None,
      allow_extend_session: None,
      saved_at,
    }
  }
}

pub fn cookie_path(custom: Option<&str>) -> PathBuf {
  if let Some(p) = custom {
    return PathBuf::from(p);
  }
  #[cfg(windows)]
  let home = std::env::var_os("USERPROFILE").unwrap_or_else(|| std::ffi::OsString::from("C:\\Users\\Default"));
  #[cfg(not(windows))]
  let home = std::env::var_os("HOME").unwrap_or_else(|| std::ffi::OsString::from("/root"));
  PathBuf::from(home).join(".config/gpclient/cookie.json")
}

pub fn load(path: &Path, server: &str, host_id: &str) -> Option<StoredCookie> {
  let bytes = fs::read(path).ok()?;
  let stored: StoredCookie = serde_json::from_slice(&bytes).ok()?;
  if stored.version != STORE_VERSION || stored.server != server || stored.host_id != host_id {
    return None;
  }
  Some(stored)
}

pub fn save(path: &Path, stored: &StoredCookie) -> anyhow::Result<()> {
  let parent = path
    .parent()
    .ok_or_else(|| anyhow::anyhow!("cookie path has no parent directory"))?;
  fs::create_dir_all(parent)?;
  set_private_dir_permissions(parent)?;

  let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
  tmp.write_all(&serde_json::to_vec(stored)?)?;
  tmp.flush()?;
  set_private_file_permissions(tmp.path())?;
  tmp.persist(path)?;
  Ok(())
}

pub fn clear(path: &Path) {
  let _ = fs::remove_file(path);
}

use permissions::{set_private_dir_permissions, set_private_file_permissions};

mod permissions {
  use std::path::Path;

  #[cfg(unix)]
  mod unix {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path};

    pub(super) fn set_private_dir(path: &Path) -> anyhow::Result<()> {
      fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
      Ok(())
    }

    pub(super) fn set_private_file(path: &Path) -> anyhow::Result<()> {
      fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
      Ok(())
    }

    #[cfg(test)]
    pub(super) fn file_mode(path: &Path) -> Option<u32> {
      Some(fs::metadata(path).ok()?.permissions().mode() & 0o777)
    }
  }

  pub(super) fn set_private_dir_permissions(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    unix::set_private_dir(path)?;
    #[cfg(windows)]
    windows::set_private_dir(path)?;
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
  }

  pub(super) fn set_private_file_permissions(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    unix::set_private_file(path)?;
    #[cfg(windows)]
    windows::set_private_file(path)?;
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
  }

  #[cfg(test)]
  pub(super) fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    return unix::file_mode(path);

    #[cfg(not(unix))]
    {
      let _ = path;
      None
    }
  }

  #[cfg(windows)]
  mod windows {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

    use windows_sys::Win32::{
      Foundation::LocalFree,
      Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
      },
      Security::{DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION},
    };

    pub(super) fn set_private_dir(path: &Path) -> anyhow::Result<()> {
      set_owner_only_acl(path, "D:P(A;OICI;FA;;;OW)")
    }

    pub(super) fn set_private_file(path: &Path) -> anyhow::Result<()> {
      set_owner_only_acl(path, "D:P(A;;FA;;;OW)")
    }

    fn set_owner_only_acl(path: &Path, sddl: &str) -> anyhow::Result<()> {
      let path = wide(path.as_os_str());
      let sddl = wide(OsStr::new(sddl));
      let mut descriptor = null_mut();
      let converted =
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, null_mut()) };
      if converted == 0 {
        return Err(std::io::Error::last_os_error().into());
      }

      let mut dacl_present = 0;
      let mut dacl = null_mut();
      let mut dacl_defaulted = 0;
      let extracted =
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
      if extracted == 0 || dacl_present == 0 || dacl.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe {
          LocalFree(descriptor);
        }
        return Err(error.into());
      }

      let status = unsafe {
        SetNamedSecurityInfoW(
          path.as_ptr(),
          SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
          null_mut(),
          null_mut(),
          dacl,
          null_mut(),
        )
      };
      unsafe {
        LocalFree(descriptor);
      }
      if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32).into());
      }
      Ok(())
    }

    fn wide(value: &OsStr) -> Vec<u16> {
      value.encode_wide().chain(std::iter::once(0)).collect()
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample() -> StoredCookie {
    StoredCookie::new(
      "vpn.example.com".to_string(),
      "alice".to_string(),
      "host-1".to_string(),
      "gw1.example.com".to_string(),
      AuthCookieCredential::new("alice", "user-auth", "prelogon-auth"),
    )
  }

  #[test]
  fn roundtrip_and_mode_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let s = sample();
    save(&path, &s).unwrap();

    if let Some(mode) = permissions::file_mode(&path) {
      assert_eq!(mode, 0o600, "cookie file must be mode 0600, got {:o}", mode);
    }

    let loaded = load(&path, "vpn.example.com", "host-1").unwrap();
    assert_eq!(loaded.username, "alice");
    assert_eq!(loaded.host_id, "host-1");
    assert_eq!(loaded.last_gateway, "gw1.example.com");
    assert_eq!(loaded.auth_cookie.user_auth_cookie(), "user-auth");

    assert!(
      load(&path, "other.example.com", "host-1").is_none(),
      "must reject mismatched server"
    );
    assert!(
      load(&path, "vpn.example.com", "host-2").is_none(),
      "must reject mismatched host id"
    );
    clear(&path);
    assert!(!path.exists());
  }

  #[test]
  fn rejects_version_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let mut s = sample();
    s.version = STORE_VERSION + 1;
    save(&path, &s).unwrap();
    assert!(load(&path, "vpn.example.com", "host-1").is_none());
  }

  #[test]
  fn gateway_session_fields_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let mut s = sample();
    s.gateway_auth_cookie = Some("authcookie=token&user=alice&portal=vpn.example.com".to_string());
    s.gateway_connection_type = Some("tunnel".to_string());
    s.allow_extend_session = Some(true);
    save(&path, &s).unwrap();

    let loaded = load(&path, "vpn.example.com", "host-1").unwrap();
    assert_eq!(
      loaded.gateway_auth_cookie.as_deref(),
      Some("authcookie=token&user=alice&portal=vpn.example.com")
    );
    assert_eq!(loaded.gateway_connection_type.as_deref(), Some("tunnel"));
    assert_eq!(loaded.allow_extend_session, Some(true));
  }

  #[test]
  fn legacy_cookie_file_without_gateway_session_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let mut value = serde_json::to_value(sample()).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("gateway_auth_cookie");
    object.remove("gateway_connection_type");
    object.remove("allow_extend_session");
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

    let loaded = load(&path, "vpn.example.com", "host-1").unwrap();
    assert!(loaded.gateway_auth_cookie.is_none());
    assert!(loaded.gateway_connection_type.is_none());
    assert!(loaded.allow_extend_session.is_none());
  }
}
