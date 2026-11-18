#[cfg(unix)]
#[path = "users/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "users/windows.rs"]
mod platform;

pub use platform::*;
