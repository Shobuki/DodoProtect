use std::{
  env,
  ffi::c_void,
  fs,
  path::{Path, PathBuf},
  ptr,
};

use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use anyhow::{Context, Result, anyhow, bail};
use url::Url;
use windows_sys::Win32::{
  Foundation::LocalFree,
  Security::{
    Authentication::Identity::{
      LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LsaClose, LsaFreeMemory, LsaOpenPolicy, LsaQueryInformationPolicy,
      POLICY_ACCOUNT_DOMAIN_INFO, POLICY_VIEW_LOCAL_INFORMATION, PolicyAccountDomainInformation,
    },
    Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData},
    GetLengthSid,
  },
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};
use zeroize::Zeroize;

type Aes256CbcDec = cbc::Decryptor<Aes256>;

const GLOBALPROTECT_SETTINGS_KEY: &str = "Software\\Palo Alto Networks\\GlobalProtect\\Settings";
const GP_DATA_SUBDIR: &str = "Palo Alto Networks\\GlobalProtect";
const MAX_PUAC_FILE_SIZE: u64 = 64 * 1024;

/// A cookie held by the currently selected GlobalProtect portal account.
/// Keep this type non-Debug so bearer credentials never enter routine logs.
pub struct ImportedGlobalProtectCookie {
  pub username: String,
  pub user_auth_cookie: String,
}

/// Imports the one unambiguous, current-user PanPUAC cookie for `portal`.
///
/// GlobalProtect's Windows PanPUAC record is DPAPI-protected, then AES-256-CBC
/// encrypted. Its plaintext is a percent-encoded portal auth cookie. Several
/// cached accounts can coexist; if more than one distinct non-empty cookie is
/// present, refuse to guess which account the caller intended.
pub fn import_current_cookie(portal: &str) -> Result<Option<ImportedGlobalProtectCookie>> {
  let Some((current_portal, username)) = globalprotect_identity()? else {
    return Ok(None);
  };
  if !same_portal(portal, &current_portal) {
    return Ok(None);
  }

  let Some(local_app_data) = env::var_os("LOCALAPPDATA") else {
    return Ok(None);
  };
  let directory = PathBuf::from(local_app_data).join(GP_DATA_SUBDIR);
  if !directory.is_dir() {
    return Ok(None);
  }

  let mut key = derive_pan_key()?;
  let result = import_unique_cookie(&directory, &key);
  key.zeroize();
  let Some(user_auth_cookie) = result? else {
    return Ok(None);
  };

  Ok(Some(ImportedGlobalProtectCookie {
    username,
    user_auth_cookie,
  }))
}

fn globalprotect_identity() -> Result<Option<(String, String)>> {
  let current_user = RegKey::predef(HKEY_CURRENT_USER);
  let settings = match current_user.open_subkey(GLOBALPROTECT_SETTINGS_KEY) {
    Ok(settings) => settings,
    Err(_) => return Ok(None),
  };
  let portal = settings.get_value::<String, _>("LastUrl").unwrap_or_default();
  let username = settings.get_value::<String, _>("username").unwrap_or_default();
  if portal.trim().is_empty() || username.trim().is_empty() {
    return Ok(None);
  }
  Ok(Some((portal.trim().to_owned(), username.trim().to_owned())))
}

fn same_portal(requested: &str, current: &str) -> bool {
  fn host_and_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim().trim_end_matches('/');
    let with_scheme = if value.contains("://") {
      value.to_owned()
    } else {
      format!("https://{value}")
    };
    let url = Url::parse(&with_scheme).ok()?;
    Some((
      url.host_str()?.trim_end_matches('.').to_ascii_lowercase(),
      url.port_or_known_default()?,
    ))
  }

  host_and_port(requested).is_some() && host_and_port(requested) == host_and_port(current)
}

fn import_unique_cookie(directory: &Path, key: &[u8; 32]) -> Result<Option<String>> {
  let mut selected: Option<String> = None;
  for entry in fs::read_dir(directory).context("Failed to inspect the GlobalProtect cookie directory")? {
    let entry = entry.context("Failed to read a GlobalProtect cookie entry")?;
    let name = entry.file_name();
    let name = name.to_string_lossy();
    if !name.starts_with("PanPUAC_") || !name.ends_with(".dat") {
      continue;
    }
    let metadata = entry
      .metadata()
      .context("Failed to inspect a GlobalProtect cookie file")?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_PUAC_FILE_SIZE {
      continue;
    }

    let Ok(cookie) = decrypt_panpuac(&entry.path(), key) else {
      continue;
    };
    if cookie.trim().is_empty() || cookie.trim() == "empty" {
      continue;
    }
    match selected.as_ref() {
      Some(previous) if previous != &cookie => {
        bail!(
          "More than one active GlobalProtect portal cookie is available; sign in to the intended account and retry"
        )
      }
      Some(_) => {}
      None => selected = Some(cookie),
    }
  }
  Ok(selected)
}

fn decrypt_panpuac(path: &Path, key: &[u8; 32]) -> Result<String> {
  let encrypted = fs::read(path).context("Failed to read a GlobalProtect cookie file")?;
  let mut data = dpapi_unprotect(&encrypted)?;
  if data.is_empty() || data.len() % 16 != 0 {
    data.zeroize();
    bail!("GlobalProtect cookie ciphertext has an invalid AES block length");
  }

  let iv = [0u8; 16];
  let decrypted = Aes256CbcDec::new_from_slices(key, &iv)
    .map_err(|_| anyhow!("Invalid GlobalProtect AES key or IV"))?
    .decrypt_padded::<Pkcs7>(&mut data)
    .map_err(|_| anyhow!("GlobalProtect cookie AES decryption failed"))?;

  let mut encoded = decrypted.to_vec();
  data.zeroize();
  while encoded
    .last()
    .is_some_and(|byte| *byte == 0 || *byte == b'\r' || *byte == b'\n')
  {
    encoded.pop();
  }
  let decoded = decode_percent_encoded(&encoded);
  encoded.zeroize();
  decoded
}

fn decode_percent_encoded(input: &[u8]) -> Result<String> {
  let mut output = Vec::with_capacity(input.len());
  let mut offset = 0;
  while offset < input.len() {
    if input[offset] == b'%' {
      if offset + 2 >= input.len() {
        bail!("GlobalProtect cookie has a truncated percent escape");
      }
      let high = hex_value(input[offset + 1])?;
      let low = hex_value(input[offset + 2])?;
      output.push((high << 4) | low);
      offset += 3;
    } else {
      output.push(input[offset]);
      offset += 1;
    }
  }

  let decoded = String::from_utf8(output).context("GlobalProtect cookie is not valid UTF-8")?;
  if decoded.chars().any(char::is_control) {
    bail!("GlobalProtect cookie contains control characters");
  }
  Ok(decoded)
}

fn hex_value(value: u8) -> Result<u8> {
  match value {
    b'0'..=b'9' => Ok(value - b'0'),
    b'a'..=b'f' => Ok(value - b'a' + 10),
    b'A'..=b'F' => Ok(value - b'A' + 10),
    _ => bail!("GlobalProtect cookie contains an invalid percent escape"),
  }
}

fn dpapi_unprotect(encrypted: &[u8]) -> Result<Vec<u8>> {
  let data_len = u32::try_from(encrypted.len()).context("GlobalProtect cookie file is too large")?;
  let input = CRYPT_INTEGER_BLOB {
    cbData: data_len,
    pbData: encrypted.as_ptr() as *mut u8,
  };
  let mut output = CRYPT_INTEGER_BLOB::default();
  let success = unsafe {
    CryptUnprotectData(
      &input,
      ptr::null_mut(),
      ptr::null(),
      ptr::null(),
      ptr::null(),
      0,
      &mut output,
    )
  };
  if success == 0 {
    return Err(std::io::Error::last_os_error()).context("GlobalProtect DPAPI decryption failed");
  }
  if output.pbData.is_null() || output.cbData == 0 {
    if !output.pbData.is_null() {
      unsafe { LocalFree(output.pbData as *mut c_void) };
    }
    bail!("GlobalProtect DPAPI returned an empty cookie");
  }

  let result = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
  unsafe { LocalFree(output.pbData as *mut c_void) };
  Ok(result)
}

fn derive_pan_key() -> Result<[u8; 32]> {
  let sid = local_account_domain_sid()?;
  let pepper = md5::compute(b"pannetwork");
  let mut material = Vec::with_capacity(sid.len() + pepper.0.len());
  material.extend_from_slice(&sid);
  material.extend_from_slice(&pepper.0);
  let digest = md5::compute(&material).0;
  material.zeroize();

  let mut key = [0u8; 32];
  key[..16].copy_from_slice(&digest);
  key[16..].copy_from_slice(&digest);
  Ok(key)
}

fn local_account_domain_sid() -> Result<Vec<u8>> {
  let mut attributes = LSA_OBJECT_ATTRIBUTES::default();
  attributes.Length = std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32;
  let mut policy: LSA_HANDLE = 0;
  let status = unsafe {
    LsaOpenPolicy(
      ptr::null(),
      &attributes,
      POLICY_VIEW_LOCAL_INFORMATION as u32,
      &mut policy,
    )
  };
  if status != 0 {
    bail!("LsaOpenPolicy failed with NTSTATUS 0x{:08x}", status as u32);
  }

  let mut information = ptr::null_mut();
  let status = unsafe { LsaQueryInformationPolicy(policy, PolicyAccountDomainInformation, &mut information) };
  unsafe { LsaClose(policy) };
  if status != 0 {
    bail!("LsaQueryInformationPolicy failed with NTSTATUS 0x{:08x}", status as u32);
  }
  if information.is_null() {
    bail!("LsaQueryInformationPolicy returned no account domain information");
  }

  let domain = unsafe { &*(information.cast::<POLICY_ACCOUNT_DOMAIN_INFO>()) };
  if domain.DomainSid.is_null() {
    unsafe { LsaFreeMemory(information) };
    bail!("Local Windows account domain SID is unavailable");
  }
  let sid_len = unsafe { GetLengthSid(domain.DomainSid) } as usize;
  if sid_len == 0 || sid_len > 256 {
    unsafe { LsaFreeMemory(information) };
    bail!("Local Windows account domain SID has an invalid length");
  }

  let sid = unsafe { std::slice::from_raw_parts(domain.DomainSid.cast::<u8>(), sid_len).to_vec() };
  unsafe { LsaFreeMemory(information) };
  Ok(sid)
}
