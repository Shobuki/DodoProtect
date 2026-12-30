mod args;
mod credential;
#[cfg(all(test, unix))]
mod flow_tests;
mod gateway;
#[cfg(not(windows))]
mod internal;
mod vpn_script;

use std::cell::RefCell;
#[cfg(windows)]
use std::io::Write;
use std::sync::{
  Arc,
  atomic::{AtomicBool, Ordering},
};

use anyhow::bail;
use gpapi::{
  clap::report,
  error::PortalError,
  gateway::GatewaySelection,
  gp_params::GpParams,
  os_profile::OsProfile,
  portal::{PreloginOptions, discovery::discover, prelogin},
  session::desktop::GatewaySessions,
  utils::request::RequestIdentityError,
};
use inquire::{Password, PasswordDisplayMode, Select};
use log::{Level, info, warn};

use crate::cli::SharedArgs;

pub(crate) use args::ConnectArgs;
use args::{build_os_profile, build_os_profile_with_host_id, warn_deprecated_connect_args};
use credential::CleanAuthState;
use gateway::GatewayConnectError;

pub(crate) struct ConnectHandler<'a> {
  cancellation: tokio_util::sync::CancellationToken,
  args: &'a ConnectArgs,
  shared_args: &'a SharedArgs<'a>,
  os_profile: RefCell<OsProfile>,
  latest_key_password: RefCell<Option<String>>,
  password_from_stdin: RefCell<Option<String>>,
  cookie_from_stdin: RefCell<Option<String>>,
  clean_auth_state: RefCell<CleanAuthState>,
  #[cfg(test)]
  auth_attempt_fixture: RefCell<credential::AuthAttemptFixture>,
  auth_recovery: RefCell<gpapi::process::rendering_recovery::RecoveryState>,
  sessions: RefCell<GatewaySessions>,
  pid_written: Arc<AtomicBool>,
  #[cfg(not(windows))]
  background: Option<crate::background::BackgroundWorker>,
}

fn credential_user_auth_cookie(credential: &gpapi::credential::Credential) -> Option<&str> {
  match credential {
    gpapi::credential::Credential::AuthCookie(cookie) => Some(cookie.user_auth_cookie()),
    gpapi::credential::Credential::Cached(cached) => cached
      .auth_cookie()
      .map(gpapi::credential::AuthCookieCredential::user_auth_cookie),
    gpapi::credential::Credential::Password(_) | gpapi::credential::Credential::Prelogin(_) => None,
  }
}

impl<'a> ConnectHandler<'a> {
  pub(crate) fn new(args: &'a ConnectArgs, shared_args: &'a SharedArgs) -> Self {
    warn_deprecated_connect_args(args);

    #[cfg(all(feature = "webview-auth", not(target_os = "windows")))]
    let clean_auth = args.clean;
    #[cfg(any(not(feature = "webview-auth"), target_os = "windows"))]
    let clean_auth = false;

    Self {
      cancellation: tokio_util::sync::CancellationToken::new(),
      args,
      shared_args,
      os_profile: RefCell::new(build_os_profile(args)),
      latest_key_password: Default::default(),
      password_from_stdin: Default::default(),
      cookie_from_stdin: Default::default(),
      clean_auth_state: RefCell::new(CleanAuthState::new(clean_auth)),
      #[cfg(test)]
      auth_attempt_fixture: Default::default(),
      auth_recovery: RefCell::default(),
      sessions: RefCell::default(),
      pid_written: Arc::default(),
      #[cfg(not(windows))]
      background: None,
    }
  }

  #[cfg(not(windows))]
  pub(crate) fn with_background(mut self, background: Option<crate::background::BackgroundWorker>) -> Self {
    self.background = background;
    self
  }

  #[cfg(windows)]
  pub(crate) async fn run_windows(args: &ConnectArgs, shared_args: &SharedArgs<'_>) -> anyhow::Result<()> {
    if args.script_tun && args.script.is_none() {
      bail!("Windows script-tun mode requires an external script; the built-in tunnel bridge is not available yet");
    }
    if !args.cookie_only && !args.script_tun && !args.service && !gpapi::process::users::is_elevated() {
      bail!("Creating the Windows tunnel adapter requires an Administrator terminal");
    }
    ConnectHandler::new(args, shared_args).handle().await
  }

  fn build_gp_params(&self) -> GpParams {
    let mut builder = GpParams::builder(self.os_profile.borrow().clone());
    builder
      .csc_mode(self.args.csc)
      .ignore_tls_errors(self.shared_args.ignore_tls_errors)
      .certificate(self.args.certificate.clone())
      .sslkey(self.args.sslkey.clone())
      .key_password(self.latest_key_password.borrow().clone());

    builder.build()
  }

  pub(super) fn prelogin_options(&self, gateway_browser_auth_allowed: bool) -> PreloginOptions {
    PreloginOptions::default()
      .external_browser_requested(self.external_browser_requested())
      .gateway_external_browser_allowed(gateway_browser_auth_allowed)
  }

  pub(super) fn direct_gateway_prelogin_options(&self) -> PreloginOptions {
    self.prelogin_options(true)
  }

  pub(super) fn gateway_browser_auth_allowed(&self, portal_config_default_browser: bool) -> bool {
    gateway_browser_auth_allowed(portal_config_default_browser, self.external_browser_requested())
  }

  fn external_browser_requested(&self) -> bool {
    #[cfg(target_os = "windows")]
    {
      true
    }

    #[cfg(all(feature = "webview-auth", not(target_os = "windows")))]
    {
      self.args.default_browser || self.args.browser.is_some()
    }

    #[cfg(all(not(feature = "webview-auth"), not(target_os = "windows")))]
    {
      self.args.browser.is_some()
    }
  }

  pub(crate) async fn handle(&self) -> anyhow::Result<()> {
    let cancellation = self.cancellation.clone();
    let signal = tokio::spawn(async move {
      gpapi::utils::shutdown_signal().await;
      cancellation.cancel();
    });
    self.auth_recovery.replace(Default::default());
    let result = self.handle_attempt().await;
    let sessions = self.sessions.take();
    #[cfg(windows)]
    let transfer_sessions = self.args.service;
    #[cfg(not(windows))]
    let transfer_sessions = false;
    if (self.args.cookie_only || transfer_sessions) && result.is_ok() {
      sessions.relinquish();
    } else {
      sessions.logout().await;
    }
    if self.pid_written.load(Ordering::SeqCst) {
      if let Err(error) = std::fs::remove_file(self.shared_args.lock_file) {
        warn!("Failed to remove PID file: {error}");
      }
    }
    signal.abort();
    let _ = signal.await;
    result
  }

  fn check_cancelled(&self) -> anyhow::Result<()> {
    if self.cancellation.is_cancelled() {
      Err(gpapi::auth::AuthenticationCancelled.into())
    } else {
      Ok(())
    }
  }

  async fn handle_attempt(&self) -> anyhow::Result<()> {
    if self.args.browser_listen.is_some()
      && !matches!(self.args.browser.as_deref(), Some(browser) if browser.eq_ignore_ascii_case("manual") || browser.eq_ignore_ascii_case("remote"))
    {
      bail!("The '--browser-listen' option requires '--browser manual'");
    }

    #[cfg(all(feature = "webview-auth", not(target_os = "windows")))]
    if self.args.default_browser && self.args.browser.is_some() {
      bail!("Cannot use `--default-browser` and `--browser` options at the same time");
    }

    self.latest_key_password.replace(self.args.key_password.clone());

    loop {
      self.check_cancelled()?;
      let result = self.handle_impl().await;
      let Err(err) = self.auth_recovery.borrow().finish(result) else {
        return Ok(());
      };

      if err
        .downcast_ref::<gpapi::process::rendering_recovery::RecoveryFailed>()
        .is_some()
      {
        return Err(err);
      }
      let Some(identity_error) = err.downcast_ref::<RequestIdentityError>() else {
        return Err(err);
      };

      match identity_error {
        RequestIdentityError::UnsupportedEncryption
        | RequestIdentityError::UnsupportedKeyFormat
        | RequestIdentityError::UnsupportedKeyAlgorithm(_)
        | RequestIdentityError::KeyMismatch
        | RequestIdentityError::InvalidKey
        | RequestIdentityError::InvalidCertificate
        | RequestIdentityError::IncompletePkcs12
        | RequestIdentityError::AmbiguousPkcs12
        | RequestIdentityError::InvalidPkcs12(_) => return Err(err),
        RequestIdentityError::NoKey => {
          let format = self.shared_args.log_format;
          report(
            format,
            Level::Error,
            "ERROR: No private key found in the certificate file",
          );
          report(
            format,
            Level::Error,
            "ERROR: Please provide the private key file using the `-k` option",
          );
          return Ok(());
        }
        RequestIdentityError::NoPassphrase(cert_type) | RequestIdentityError::DecryptError(cert_type) => {
          let message = if *cert_type == "PKCS#12" {
            "Enter the certificate file password:"
          } else {
            "Enter the private key password:"
          };
          let password = Password::new(message)
            .without_confirmation()
            .with_display_mode(PasswordDisplayMode::Masked)
            .prompt()?;

          self.latest_key_password.replace(Some(password));
        }
      }
    }
  }

  pub(crate) async fn handle_impl(&self) -> anyhow::Result<()> {
    self.check_cancelled()?;
    let server = self.args.server.as_str();
    let as_gateway = self.args.as_gateway;

    self.prepare_cookie_from_stdin()?;

    if as_gateway {
      info!("Treating the server as a gateway");
      return self.connect_gateway_with_prelogin(server, server, false, None).await;
    }

    if let Some(result) = self.try_resume_gateway_session(server).await {
      return result;
    }

    if !self.args.cookie_on_stdin && !self.args.choose_gateway && !self.args.auto_gateway && self.args.gateway.is_none()
    {
      if let Some(result) = self.try_cached_cookie(server).await {
        return result;
      }
    }
    self.check_cancelled()?;

    let Err(err) = self.connect_portal_with_prelogin(server).await else {
      return Ok(());
    };

    let err = self.auth_recovery.borrow().terminal(err);
    if err
      .downcast_ref::<gpapi::process::rendering_recovery::RecoveryFailed>()
      .is_some()
    {
      return Err(err);
    }
    warn!("Failed to connect portal with prelogin: {}", err);
    if err.root_cause().downcast_ref::<PortalError>().is_some() {
      info!("Trying the gateway authentication workflow...");
      self.connect_gateway_with_prelogin(server, server, false, None).await?;

      let format = self.shared_args.log_format;
      report(
        format,
        Level::Warn,
        "\nNOTE: the server may be a gateway, not a portal.",
      );
      report(
        format,
        Level::Warn,
        "NOTE: try to use the `--as-gateway` option if you were authenticated twice.",
      );

      Ok(())
    } else {
      Err(err)
    }
  }

  async fn connect_portal_with_prelogin(&self, portal: &str) -> anyhow::Result<()> {
    let gp_params = self.build_gp_params();

    let mut prelogin = tokio::select! {
      biased;
      _ = self.cancellation.cancelled() => return Err(gpapi::auth::AuthenticationCancelled.into()),
      result = prelogin(portal, &gp_params, self.prelogin_options(false)) => result?,
    };

    let cached_config = if let Some(cred) = self.cached_portal_credential(portal, None) {
      match discover(portal, &cred, &gp_params, &self.cancellation).await {
        Ok(config) => Some((cred, config)),
        Err(error) => {
          self.check_cancelled()?;
          if error.downcast_ref::<gpapi::error::AuthenticationRejected>().is_none() {
            // DNS, TLS, and transient network errors must not discard a usable
            // cookie or turn a connection retry into an interactive login.
            return Err(error);
          }

          warn!("Cached portal cookie was rejected; checking for a refreshed GlobalProtect cookie");
          let rejected_cookie = credential_user_auth_cookie(&cred);
          self.clear_cookie_cache();

          // A stale DodoProtect cache must not hide a newer PanPUAC cookie
          // written by the installed GlobalProtect app. Re-read it once before
          // asking the user to authenticate interactively.
          match self.cached_portal_credential(portal, rejected_cookie) {
            Some(refreshed_cred) => match discover(portal, &refreshed_cred, &gp_params, &self.cancellation).await {
              Ok(config) => Some((refreshed_cred, config)),
              Err(error) => {
                self.check_cancelled()?;
                if error.downcast_ref::<gpapi::error::AuthenticationRejected>().is_some() {
                  warn!("Refreshed GlobalProtect cookie was rejected; asking for fresh authentication");
                  self.clear_cookie_cache();
                  None
                } else {
                  return Err(error);
                }
              }
            },
            None => None,
          }
        }
      }
    } else {
      None
    };
    let (cred, mut portal_config) = match cached_config {
      Some(result) => result,
      None => {
        let (replacement, cred) = self
          .obtain_credential_with_recovery(prelogin.clone(), portal, false)
          .await?;
        prelogin = replacement;
        self.check_cancelled()?;
        let config = discover(portal, &cred, &gp_params, &self.cancellation).await?;
        (cred, config)
      }
    };
    self.check_cancelled()?;

    portal_config.sort_gateways(prelogin.region());

    let auth_cookie = match cred.password() {
      Some(password) => portal_config.auth_cookie().clone().with_password(password),
      None => portal_config.auth_cookie().clone(),
    };
    let portal_config_default_browser = portal_config.default_browser().unwrap_or(false);
    info!("Portal config default-browser: {}", portal_config_default_browser);

    if self.args.auto_gateway {
      let gateways = portal_config.gateways();
      if gateways.is_empty() {
        bail!("No gateways available in portal config for auto-gateway selection");
      }

      info!(
        "Auto-gateway mode: trying {} gateway(s) in priority order",
        gateways.len()
      );

      let mut last_err: Option<anyhow::Error> = None;
      for (index, gateway) in gateways.iter().enumerate() {
        info!("Auto-gateway: attempting gateway {}", gateway);
        match self
          .connect_gateway_with_fallback(
            portal,
            gateway,
            &auth_cookie,
            &portal_config,
            GatewaySelection::Auto,
            &gateways[index + 1..],
          )
          .await
        {
          Ok(()) => return Ok(()),
          Err(err) => {
            self.logout_gateway(gateway.server()).await;
            if self.auth_recovery.borrow().dmabuf_disabled() || !err.is_before_establishment() {
              return Err(self.auth_recovery.borrow().terminal(err.into_error()));
            }
            warn!(
              "Auto-gateway: gateway {} failed before session establishment: {}",
              gateway,
              err.as_error()
            );
            last_err = Some(err.into_error());
          }
        }
      }

      let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "unknown error".to_string());
      bail!(
        "Auto-gateway: all {} gateway(s) failed to connect; last error: {}",
        gateways.len(),
        detail
      );
    }

    #[cfg(windows)]
    let gateway_selection = if self.args.gateway.is_some() || self.args.windows_gateway_selection {
      GatewaySelection::Manual
    } else {
      GatewaySelection::Auto
    };
    #[cfg(not(windows))]
    let gateway_selection = if self.args.gateway.is_some() {
      GatewaySelection::Manual
    } else {
      GatewaySelection::Auto
    };
    let selected_gateway = match &self.args.gateway {
      Some(gateway) => portal_config
        .find_gateway(gateway)
        .ok_or_else(|| anyhow::anyhow!("Cannot find gateway specified: {}", gateway))?,
      None => {
        let gateways = portal_config.gateways();

        if gateways.is_empty() {
          bail!("No gateways available in portal configuration");
        }
        if gateways.len() > 1 {
          #[cfg(windows)]
          let gateway = if self.args.windows_gateway_selection {
            let choices: Vec<_> = gateways
              .iter()
              .enumerate()
              .map(|(index, gateway)| serde_json::json!({ "index": index, "label": gateway.to_string() }))
              .collect();
            println!("GPCLIENT_GATEWAY_CHOICES:{}", serde_json::to_string(&choices)?);
            std::io::stdout().flush()?;
            let mut selection = String::new();
            if std::io::stdin().read_line(&mut selection)? == 0 {
              bail!("No gateway selection was received from the Windows UI");
            }
            let index = selection
              .trim()
              .parse::<usize>()
              .map_err(|_| anyhow::anyhow!("The Windows UI sent an invalid gateway selection"))?;
            gateways
              .get(index)
              .copied()
              .ok_or_else(|| anyhow::anyhow!("The Windows UI selected a gateway outside the portal list"))?
          } else {
            Select::new("Which gateway do you want to connect to?", gateways)
              .with_vim_mode(true)
              .prompt()?
          };
          #[cfg(not(windows))]
          let gateway = Select::new("Which gateway do you want to connect to?", gateways)
            .with_vim_mode(true)
            .prompt()?;
          info!("Connecting to the selected gateway: {}", gateway);
          gateway
        } else {
          info!("Connecting to the only available gateway: {}", gateways[0]);
          gateways[0]
        }
      }
    };

    self
      .connect_gateway_with_fallback(
        portal,
        selected_gateway,
        &auth_cookie,
        &portal_config,
        gateway_selection,
        &[],
      )
      .await
      .map_err(GatewayConnectError::into_error)
  }

  fn apply_stdin_host_id(&self, host_id: Option<&str>) {
    let Some(host_id) = host_id else {
      return;
    };
    self
      .os_profile
      .replace(build_os_profile_with_host_id(self.args, Some(host_id)));
    info!(
      "connect profile host-id: {}",
      self.os_profile.borrow().host_identity().host_id()
    );
  }
}

fn gateway_browser_auth_allowed(portal_config_default_browser: bool, external_browser_requested: bool) -> bool {
  portal_config_default_browser || external_browser_requested
}

#[cfg(test)]
mod tests {
  use super::gateway_browser_auth_allowed;

  #[test]
  fn gateway_browser_auth_is_allowed_by_portal_config() {
    assert!(gateway_browser_auth_allowed(true, false));
  }

  #[test]
  fn gateway_browser_auth_is_allowed_by_explicit_browser_request() {
    assert!(gateway_browser_auth_allowed(false, true));
  }

  #[test]
  fn gateway_browser_auth_is_disabled_without_portal_config_or_user_request() {
    assert!(!gateway_browser_auth_allowed(false, false));
  }
}
