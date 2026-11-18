use anyhow::Context;
use log::info;

use crate::Browser;

pub(super) fn open_url(url: &str, browser: Browser<'_>) -> anyhow::Result<()> {
  match browser {
    Browser::Auto | Browser::Default => open_default_browser(url),
    Browser::Chrome => open_with_browser(url, "chrome.exe"),
    Browser::Edge => open_with_browser(url, "msedge.exe"),
    Browser::Firefox => open_with_browser(url, "firefox.exe"),
    Browser::Safari => anyhow::bail!("Safari is not available on Windows"),
    Browser::Other(application) => open_with_browser(url, application),
  }
}

fn open_default_browser(url: &str) -> anyhow::Result<()> {
  if webbrowser::open(url).is_ok() {
    return Ok(());
  }

  open::that_detached(url).map_err(Into::into)
}

fn open_with_browser(url: &str, executable: &str) -> anyhow::Result<()> {
  info!("Launching browser: {executable}");
  open::with_detached(url, executable).with_context(|| format!("Failed to launch {executable}"))
}
