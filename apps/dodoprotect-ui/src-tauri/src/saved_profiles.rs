use std::{fs, path::PathBuf, ptr::null_mut, slice, sync::Mutex};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows_sys::Win32::{
  Foundation::{ERROR_NOT_FOUND, GetLastError},
  Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW, CredWriteW,
  },
};
use zeroize::Zeroizing;

const CREDENTIAL_BLOB_LIMIT: usize = 2560;
const CREDENTIAL_TARGET_PREFIX: &str = "DodoProtect:GlobalProtect:";
static PROFILE_STORE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedProfile {
  pub id: String,
  pub name: String,
  pub portal: String,
  pub username: String,
}

struct CredentialGuard(*mut CREDENTIALW);

impl Drop for CredentialGuard {
  fn drop(&mut self) {
    unsafe { CredFree(self.0.cast()) };
  }
}

pub fn list_profiles() -> Result<Vec<SavedProfile>, String> {
  let _guard = PROFILE_STORE_LOCK
    .lock()
    .map_err(|_| "Saved connection storage is unavailable".to_owned())?;
  let mut profiles = read_profiles()?;
  profiles.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
  Ok(profiles)
}

pub fn find_profile(profile_id: &str) -> Result<SavedProfile, String> {
  let _guard = PROFILE_STORE_LOCK
    .lock()
    .map_err(|_| "Saved connection storage is unavailable".to_owned())?;
  read_profiles()?
    .into_iter()
    .find(|profile| profile.id == profile_id)
    .ok_or_else(|| "That saved connection no longer exists".to_owned())
}

pub fn save_profile(
  name: String,
  portal: String,
  username: String,
  password: Zeroizing<String>,
) -> Result<SavedProfile, String> {
  let _guard = PROFILE_STORE_LOCK
    .lock()
    .map_err(|_| "Saved connection storage is unavailable".to_owned())?;
  let name = name.trim();
  let portal = portal.trim();
  let username = username.trim();
  validate_profile_fields(name, portal, username, &password)?;

  let profile = SavedProfile {
    id: Uuid::new_v4().to_string(),
    name: name.to_owned(),
    portal: portal.to_owned(),
    username: username.to_owned(),
  };
  let mut profiles = read_profiles()?;
  write_credential(&profile, &password)?;
  profiles.push(profile.clone());
  if let Err(error) = write_profiles(&profiles) {
    let _ = delete_credential(&profile.id);
    return Err(error);
  }
  Ok(profile)
}

pub fn load_profile(profile_id: &str) -> Result<(SavedProfile, Zeroizing<String>), String> {
  let _guard = PROFILE_STORE_LOCK
    .lock()
    .map_err(|_| "Saved connection storage is unavailable".to_owned())?;
  let profiles = read_profiles()?;
  let profile = profiles
    .into_iter()
    .find(|profile| profile.id == profile_id)
    .ok_or_else(|| "That saved connection no longer exists".to_owned())?;
  let password = read_credential(&profile.id)?
    .ok_or_else(|| "The saved password is missing. Recreate this saved connection.".to_owned())?;
  Ok((profile, password))
}

pub fn delete_profile(profile_id: &str) -> Result<(), String> {
  let _guard = PROFILE_STORE_LOCK
    .lock()
    .map_err(|_| "Saved connection storage is unavailable".to_owned())?;
  let mut profiles = read_profiles()?;
  let index = profiles
    .iter()
    .position(|profile| profile.id == profile_id)
    .ok_or_else(|| "That saved connection no longer exists".to_owned())?;
  let profile = profiles[index].clone();
  let password = read_credential(&profile.id)?;
  delete_credential(&profile.id)?;
  profiles.remove(index);
  if let Err(error) = write_profiles(&profiles) {
    if let Some(password) = password {
      let _ = write_credential(&profile, &password);
    }
    return Err(error);
  }
  Ok(())
}

fn validate_profile_fields(name: &str, portal: &str, username: &str, password: &str) -> Result<(), String> {
  if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
    return Err("Enter a profile name up to 80 characters".to_owned());
  }
  if portal.is_empty() || portal.len() > 2048 || portal.chars().any(char::is_control) {
    return Err("Enter a valid portal address".to_owned());
  }
  if username.is_empty() || username.len() > 1024 || username.chars().any(char::is_control) {
    return Err("Enter your GlobalProtect username".to_owned());
  }
  if password.len() > CREDENTIAL_BLOB_LIMIT {
    return Err("This password is too long to store in Windows Credential Manager".to_owned());
  }
  if password
    .chars()
    .any(|character| character == '\n' || character == '\r' || character == '\0')
  {
    return Err("The password cannot contain a line break".to_owned());
  }
  Ok(())
}

fn profiles_path() -> Result<PathBuf, String> {
  let local_app_data = std::env::var_os("LOCALAPPDATA")
    .map(PathBuf::from)
    .ok_or_else(|| "Windows could not locate the local app data folder".to_owned())?;
  Ok(local_app_data.join("DodoProtect").join("saved-profiles.json"))
}

fn read_profiles() -> Result<Vec<SavedProfile>, String> {
  let path = profiles_path()?;
  let contents = match fs::read(&path) {
    Ok(contents) => contents,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
    Err(_) => return Err("Could not read the saved connection list".to_owned()),
  };
  serde_json::from_slice(&contents).map_err(|_| "The saved connection list is invalid".to_owned())
}

fn write_profiles(profiles: &[SavedProfile]) -> Result<(), String> {
  let path = profiles_path()?;
  let directory = path
    .parent()
    .ok_or_else(|| "Could not locate the saved connection folder".to_owned())?;
  fs::create_dir_all(directory).map_err(|_| "Could not create the saved connection folder".to_owned())?;
  let temporary_path = path.with_extension("json.tmp");
  let contents =
    serde_json::to_vec_pretty(profiles).map_err(|_| "Could not encode the saved connection list".to_owned())?;
  fs::write(&temporary_path, contents).map_err(|_| "Could not write the saved connection list".to_owned())?;
  if let Err(error) = fs::rename(&temporary_path, &path) {
    let _ = fs::remove_file(&temporary_path);
    return Err(format!("Could not replace the saved connection list: {error}"));
  }
  Ok(())
}

fn credential_target(profile_id: &str) -> Result<Vec<u16>, String> {
  let profile_id = Uuid::parse_str(profile_id).map_err(|_| "The saved connection ID is invalid".to_owned())?;
  Ok(wide(&format!("{CREDENTIAL_TARGET_PREFIX}{profile_id}")))
}

fn write_credential(profile: &SavedProfile, password: &str) -> Result<(), String> {
  let mut target = credential_target(&profile.id)?;
  let mut username = wide(&profile.username);
  let mut blob = Zeroizing::new(password.as_bytes().to_vec());
  let mut credential = CREDENTIALW::default();
  credential.Type = CRED_TYPE_GENERIC;
  credential.TargetName = target.as_mut_ptr();
  credential.CredentialBlobSize = blob.len() as u32;
  credential.CredentialBlob = if blob.is_empty() { null_mut() } else { blob.as_mut_ptr() };
  credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
  credential.UserName = username.as_mut_ptr();
  if unsafe { CredWriteW(&credential, 0) } == 0 {
    return Err(format!(
      "Windows Credential Manager could not save this password (error {})",
      unsafe { GetLastError() }
    ));
  }
  Ok(())
}

fn read_credential(profile_id: &str) -> Result<Option<Zeroizing<String>>, String> {
  let target = credential_target(profile_id)?;
  let mut credential = null_mut();
  if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) } == 0 {
    let error = unsafe { GetLastError() };
    if error == ERROR_NOT_FOUND {
      return Ok(None);
    }
    return Err(format!(
      "Windows Credential Manager could not read this password (error {error})"
    ));
  }
  if credential.is_null() {
    return Err("Windows Credential Manager returned an empty credential".to_owned());
  }
  let _guard = CredentialGuard(credential);
  let credential = unsafe { &*credential };
  let size = credential.CredentialBlobSize as usize;
  if size > CREDENTIAL_BLOB_LIMIT {
    return Err("The saved password exceeds the Windows credential limit".to_owned());
  }
  if size == 0 {
    return Ok(Some(Zeroizing::new(String::new())));
  }
  if credential.CredentialBlob.is_null() {
    return Err("Windows Credential Manager returned an invalid password".to_owned());
  }
  let bytes = unsafe { slice::from_raw_parts(credential.CredentialBlob, size) };
  let password = String::from_utf8(bytes.to_vec()).map_err(|_| "The saved password is not valid text".to_owned())?;
  Ok(Some(Zeroizing::new(password)))
}

fn delete_credential(profile_id: &str) -> Result<(), String> {
  let target = credential_target(profile_id)?;
  if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
    let error = unsafe { GetLastError() };
    if error != ERROR_NOT_FOUND {
      return Err(format!(
        "Windows Credential Manager could not delete this password (error {error})"
      ));
    }
  }
  Ok(())
}

fn wide(value: &str) -> Vec<u16> {
  value.encode_utf16().chain(Some(0)).collect()
}
