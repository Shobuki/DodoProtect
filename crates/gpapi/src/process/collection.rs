#[cfg(unix)]
#[path = "collection/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "collection/windows.rs"]
mod platform;

pub use platform::CollectorCommands;
#[cfg(unix)]
pub use platform::command_path;
