use std::{
  ffi::{c_char, c_int},
  ptr,
};

#[cfg(unix)]
type AddrInfo = libc::addrinfo;
#[cfg(windows)]
type AddrInfo = windows_sys::Win32::Networking::WinSock::ADDRINFOA;

#[cfg(unix)]
const AF_INET: c_int = libc::AF_INET;
#[cfg(windows)]
const AF_INET: c_int = windows_sys::Win32::Networking::WinSock::AF_INET as c_int;
#[cfg(unix)]
const AF_INET6: c_int = libc::AF_INET6;
#[cfg(windows)]
const AF_INET6: c_int = windows_sys::Win32::Networking::WinSock::AF_INET6 as c_int;

/// Resolve with the system's normal policy, then prefer one family without
/// discarding alternatives. The returned list remains owned by the native
/// networking API and is released by OpenConnect with freeaddrinfo.
///
/// # Safety
/// Arguments must satisfy getaddrinfo's pointer and lifetime requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vpn_resolve_gateway(
  node: *const c_char,
  service: *const c_char,
  hints: *const AddrInfo,
  result: *mut *mut AddrInfo,
  preference: u32,
) -> c_int {
  // SAFETY: The OpenConnect callback forwards valid getaddrinfo arguments.
  let status = unsafe { native_getaddrinfo(node, service, hints, result) };
  if status != 0 {
    return status;
  }
  let family = match preference {
    4 => AF_INET,
    6 => AF_INET6,
    _ => return 0,
  };
  // SAFETY: A successful getaddrinfo call returns an owned, writable list.
  unsafe { *result = prefer_family(*result, family) };
  0
}

/// # Safety
/// `head` must be an exclusively owned, writable addrinfo list with no cycles.
unsafe fn prefer_family(head: *mut AddrInfo, family: c_int) -> *mut AddrInfo {
  let mut addresses = Vec::new();
  let mut current = head;
  // SAFETY: The caller owns every node; sorting only changes the list links.
  unsafe {
    while !current.is_null() {
      addresses.push(current);
      current = (*current).ai_next;
    }
    addresses.sort_by_key(|address| (**address).ai_family != family);
    for (index, address) in addresses.iter().enumerate() {
      (**address).ai_next = addresses.get(index + 1).copied().unwrap_or(ptr::null_mut());
    }
  }
  addresses.first().copied().unwrap_or(ptr::null_mut())
}

#[cfg(unix)]
unsafe fn native_getaddrinfo(
  node: *const c_char,
  service: *const c_char,
  hints: *const AddrInfo,
  result: *mut *mut AddrInfo,
) -> c_int {
  // SAFETY: This wrapper preserves the system getaddrinfo ABI.
  unsafe { libc::getaddrinfo(node, service, hints, result) }
}

#[cfg(windows)]
unsafe fn native_getaddrinfo(
  node: *const c_char,
  service: *const c_char,
  hints: *const AddrInfo,
  result: *mut *mut AddrInfo,
) -> c_int {
  // SAFETY: Winsock accepts NUL-terminated ANSI strings and the matching ADDRINFOA layout.
  unsafe {
    windows_sys::Win32::Networking::WinSock::getaddrinfo(node.cast(), service.cast(), hints, result)
  }
}

#[cfg(all(test, unix))]
unsafe fn native_freeaddrinfo(result: *mut AddrInfo) {
  // SAFETY: The list was allocated by the matching system getaddrinfo call.
  unsafe { libc::freeaddrinfo(result) }
}

#[cfg(all(test, windows))]
unsafe fn native_freeaddrinfo(result: *mut AddrInfo) {
  // SAFETY: The list was allocated by the matching Winsock getaddrinfo call.
  unsafe { windows_sys::Win32::Networking::WinSock::freeaddrinfo(result) }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn ordered_indices(families: &[c_int], preferred: c_int) -> Vec<usize> {
    let mut addresses: Vec<AddrInfo> = families
      .iter()
      .enumerate()
      .map(|(index, family)| {
        // SAFETY: All-zero addrinfo has null pointers; these fixtures own no OS data.
        let mut address: AddrInfo = unsafe { std::mem::zeroed() };
        address.ai_family = *family;
        address.ai_flags = index as c_int;
        address
      })
      .collect();
    for index in 1..addresses.len() {
      addresses[index - 1].ai_next = &mut addresses[index];
    }
    let head = if addresses.is_empty() {
      ptr::null_mut()
    } else {
      addresses.as_mut_ptr()
    };
    // SAFETY: The fixture owns stable nodes throughout sorting and traversal.
    unsafe {
      let mut current = prefer_family(head, preferred);
      let mut indices = Vec::new();
      while !current.is_null() {
        assert!(indices.len() < addresses.len(), "address list contains a cycle");
        indices.push((*current).ai_flags as usize);
        current = (*current).ai_next;
      }
      indices
    }
  }

  #[test]
  fn preferences_retain_all_addresses_and_order_within_each_family() {
    let mixed = [AF_INET6, AF_INET, AF_INET6, AF_INET];
    assert_eq!(ordered_indices(&mixed, AF_INET), [1, 3, 0, 2]);
    assert_eq!(ordered_indices(&mixed, AF_INET6), [0, 2, 1, 3]);
    assert_eq!(ordered_indices(&[AF_INET6, AF_INET6], AF_INET), [0, 1]);
    assert_eq!(ordered_indices(&[AF_INET, AF_INET], AF_INET6), [0, 1]);
    assert!(ordered_indices(&[], AF_INET).is_empty());
  }

  #[test]
  fn native_lookup_preserves_errors_and_returns_freeable_results() {
    let mut hints: AddrInfo = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    {
      hints.ai_socktype = libc::SOCK_STREAM;
      hints.ai_flags = libc::AI_NUMERICHOST;
    }
    #[cfg(windows)]
    {
      hints.ai_socktype = windows_sys::Win32::Networking::WinSock::SOCK_STREAM;
      hints.ai_flags = windows_sys::Win32::Networking::WinSock::AI_NUMERICHOST as c_int;
    }
    for preference in [0, 4, 6] {
      let mut result = ptr::null_mut();
      // SAFETY: Static NUL-terminated inputs, initialized hints and a writable output.
      unsafe {
        assert_ne!(
          vpn_resolve_gateway(c"invalid".as_ptr(), c"443".as_ptr(), &hints, &mut result, preference),
          0
        );
        assert_eq!(
          vpn_resolve_gateway(c"::1".as_ptr(), c"443".as_ptr(), &hints, &mut result, preference),
          0
        );
        assert!(!result.is_null());
        assert_eq!((*result).ai_family, AF_INET6);
        native_freeaddrinfo(result);
      }
    }
  }
}
