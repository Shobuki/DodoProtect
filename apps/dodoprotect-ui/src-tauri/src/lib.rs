#[cfg(windows)]
mod callback_protocol;
#[cfg(windows)]
mod diagnostics;
#[cfg(windows)]
mod socks_proxy;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub fn run() {
  windows::run();
}

#[cfg(not(windows))]
pub fn run() {
  eprintln!("The Windows connection window is available only on Windows.");
}
