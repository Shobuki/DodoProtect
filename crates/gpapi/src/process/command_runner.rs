#[cfg(unix)]
#[path = "command_runner/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "command_runner/windows.rs"]
mod platform;

pub(crate) use platform::{ChildInput, run_controlled, run_observed};
