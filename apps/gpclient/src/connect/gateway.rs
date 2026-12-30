use std::{
  fs,
  path::Path,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::{SystemTime, UNIX_EPOCH},
};

use gpapi::{
  clap::report,
  cookie_store,
  credential::{AuthCookieCredential, Credential},
  gateway::{Gateway, GatewayLogin, GatewayLoginClient, GatewayLoginContext, GatewaySelection, SessionExtensionAuth},
  gp_params::GpParams,
  os_profile::OsProfile,
  portal::{PortalConfig, prelogin},
  process::users::get_user_by_name,
  session::{GatewayAuthentication, SessionMode},
};
use inquire::Text;
use log::{Level, info, warn};
use openconnect::{HipScript, HipSource, VpnBuilder};
use tokio::{runtime::Handle, task::JoinHandle};

use crate::session::{
  SessionContextInput, build_session_context, session_info_from_vpn, spawn_session_runtime_with_info,
};

use super::{ConnectHandler, args::cookie_cache_path, vpn_script};

const OPENCONNECT_INTERRUPTED_EXIT_CODE: i32 = -4;

pub(super) struct GatewayLoginSession {
  pub(super) authentication: GatewayAuthentication,
  pub(super) extension_auth: SessionExtensionAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GatewayConnectFailureStage {
  BeforeEstablishment,
  AfterEstablishment,
}

#[derive(Debug)]
pub(super) struct GatewayConnectError {
  stage: GatewayConnectFailureStage,
  error: anyhow::Error,
}

impl GatewayConnectError {
  fn before_establishment(error: anyhow::Error) -> Self {
    Self {
      stage: GatewayConnectFailureStage::BeforeEstablishment,
      error,
    }
  }

  fn after_establishment(error: anyhow::Error) -> Self {
    Self {
      stage: GatewayConnectFailureStage::AfterEstablishment,
      error,
    }
  }

  pub(super) fn is_before_establishment(&self) -> bool {
    self.stage == GatewayConnectFailureStage::BeforeEstablishment
  }

  pub(super) fn as_error(&self) -> &anyhow::Error {
    &self.error
  }

  pub(super) fn into_error(self) -> anyhow::Error {
    self.error
  }
}

impl ConnectHandler<'_> {
  pub(super) async fn try_cached_cookie(&self, server: &str) -> Option<anyhow::Result<()>> {
    let path = cookie_cache_path(self.args)?;
    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let stored = cookie_store::load(&path, server, &host_id)?;
    if !cookie_cache_matches_user(&stored, self.args.user.as_deref()) {
      return None;
    }
    if stored.last_gateway.trim().is_empty() {
      return None;
    }
    if !stored.auth_cookie.can_authenticate_gateway() {
      return None;
    }
    let credential = (&stored.auth_cookie).into();
    let mut params = self.build_gp_params();
    params.set_is_gateway(true);
    let session = match self
      .login_gateway(&stored.last_gateway, &credential, &params, None)
      .await
    {
      Ok(session) => session,
      Err(error) => {
        if self.cancellation.is_cancelled()
          || error
            .downcast_ref::<gpapi::gateway::GatewayLoginProtocolError>()
            .is_some()
        {
          return Some(Err(error));
        }
        // A failed gateway request does not prove that the portal cookie is
        // invalid. Keep it so a later portal discovery or reconnect can retry
        // with the same credential instead of forcing another SAML login.
        warn!("Cached gateway authentication could not be refreshed: {error}");
        return None;
      }
    };
    if session.authentication.mode() == SessionMode::NonTunnel && !self.args.cookie_only {
      self.logout_gateway(&stored.last_gateway).await;
      info!("Cached non-tunnel login requires fresh portal discovery");
      return None;
    }
    let result = self
      .connect_gateway(
        server,
        &stored.last_gateway,
        &session.authentication,
        stored.allow_extend_session.unwrap_or(false),
        session.extension_auth,
      )
      .await;
    match result {
      Ok(()) => Some(Ok(())),
      Err(error) if self.cancellation.is_cancelled() => Some(Err(error.into_error())),
      Err(error) => {
        self.logout_gateway(&stored.last_gateway).await;
        warn!("Cached gateway connection failed: {}", error.as_error());
        None
      }
    }
  }

  pub(super) fn cached_portal_credential(
    &self,
    server: &str,
    rejected_cookie: Option<&str>,
  ) -> Option<Credential> {
    if self.args.cookie_on_stdin {
      return None;
    }
    let path = cookie_cache_path(self.args)?;
    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let stored = cookie_store::load(&path, server, &host_id);
    if let Some(stored) = stored.as_ref() {
      if !cookie_cache_matches_user(stored, self.args.user.as_deref()) {
        return None;
      }
      if stored.auth_cookie.can_authenticate_gateway()
        && !rejected_cookie.is_some_and(|rejected| stored.auth_cookie.user_auth_cookie() == rejected)
      {
        info!("Using cached credential for fresh portal discovery");
        return Some((&stored.auth_cookie).into());
      }
    }

    #[cfg(windows)]
    {
      let imported = match gpapi::globalprotect_cookie::import_current_cookie(server) {
        Ok(imported) => imported,
        Err(error) => {
          warn!("GlobalProtect cookie import skipped: {error:#}");
          None
        }
      }?;
      if !imported_cookie_matches_user(&imported.username, self.args.user.as_deref()) {
        info!(
          "Skipping the active GlobalProtect cookie because it belongs to a different account"
        );
        return None;
      }
      if rejected_cookie.is_some_and(|rejected| imported.user_auth_cookie == rejected) {
        info!("Skipping the same GlobalProtect cookie after the portal rejected it");
        return None;
      }
      let profile_user = self
        .args
        .user
        .as_deref()
        .filter(|user| !user.trim().is_empty())
        .unwrap_or(&imported.username);
      let auth_cookie = AuthCookieCredential::new(&imported.username, &imported.user_auth_cookie, "empty");
      let mut stored = stored.unwrap_or_else(|| {
        cookie_store::StoredCookie::new(
          server.to_string(),
          profile_user.to_string(),
          host_id.clone(),
          String::new(),
          auth_cookie.clone(),
        )
      });
      stored.username = profile_user.to_string();
      stored.auth_cookie = auth_cookie.clone();
      stored.saved_at = unix_timestamp_secs();
      if let Err(error) = cookie_store::save(&path, &stored) {
        warn!(
          "Failed to save imported GlobalProtect cookie to {}: {error}",
          path.display()
        );
      }
      info!("Imported the active GlobalProtect cookie into this account's DodoProtect cache");
      Some((&auth_cookie).into())
    }

    #[cfg(not(windows))]
    {
      let _ = rejected_cookie;
      None
    }
  }

  pub(super) fn clear_cookie_cache(&self) {
    let Some(path) = cookie_cache_path(self.args) else {
      return;
    };
    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let portal = self.args.server.as_str();
    let Some(mut stored) = cookie_store::load(&path, portal, &host_id) else {
      return;
    };
    stored.auth_cookie = AuthCookieCredential::new(&stored.username, "empty", "empty");
    if stored.gateway_auth_cookie.is_none() {
      cookie_store::clear(&path);
      return;
    }
    if let Err(err) = cookie_store::save(&path, &stored) {
      warn!("Failed to clear the cached portal credential: {err}");
    }
  }

  pub(super) async fn connect_gateway_with_prelogin(
    &self,
    portal: &str,
    gateway: &str,
    allow_extend_session: bool,
    gateway_context: Option<GatewayLoginContext>,
  ) -> anyhow::Result<()> {
    info!("Performing the gateway authentication...");

    let mut gp_params = self.build_gp_params();
    gp_params.set_is_gateway(true);

    let gateway_browser_auth_allowed = true;
    let prelogin = tokio::select! {
      biased;
      _ = self.cancellation.cancelled() => return Err(gpapi::auth::AuthenticationCancelled.into()),
      result = prelogin(gateway, &gp_params, self.direct_gateway_prelogin_options()) => result?,
    };
    let (_, cred) = self
      .obtain_credential_with_recovery(prelogin, gateway, gateway_browser_auth_allowed)
      .await?;

    let login_session = self
      .login_gateway(gateway, &cred, &gp_params, gateway_context.as_ref())
      .await?;

    self
      .connect_gateway(
        portal,
        gateway,
        &login_session.authentication,
        allow_extend_session,
        login_session.extension_auth,
      )
      .await
      .map_err(GatewayConnectError::into_error)
  }

  pub(super) async fn connect_gateway_with_fallback(
    &self,
    portal: &str,
    gateway: &Gateway,
    portal_cred: &AuthCookieCredential,
    config: &PortalConfig,
    selection: GatewaySelection,
    _remaining: &[&Gateway],
  ) -> Result<(), GatewayConnectError> {
    let session = self
      .authenticate_gateway(
        portal,
        gateway.server(),
        portal_cred,
        config.default_browser().unwrap_or(false),
        GatewayLoginContext::new(gateway, selection).with_connect_method(config.connect_method()),
      )
      .await
      .map_err(GatewayConnectError::before_establishment)?;
    if !self.args.cookie_only && session.authentication.mode() == SessionMode::NonTunnel {
      if gateway.kind() != gpapi::gateway::GatewayKind::Internal {
        return Err(GatewayConnectError::after_establishment(anyhow::anyhow!(
          "Non-tunnel authentication requires freshly discovered internal gateways"
        )));
      }
      #[cfg(not(windows))]
      {
        return self
          .connect_internal_gateways(portal, config, portal_cred, gateway, session, _remaining)
          .await
          .map_err(GatewayConnectError::after_establishment);
      }
      #[cfg(windows)]
      {
        return Err(GatewayConnectError::after_establishment(anyhow::anyhow!(
          "Windows internal non-tunnel sessions are not supported yet"
        )));
      }
    }
    self
      .connect_gateway(
        portal,
        gateway.server(),
        &session.authentication,
        config.allow_extend_session().unwrap_or(false),
        session.extension_auth,
      )
      .await
  }

  pub(super) async fn authenticate_gateway(
    &self,
    portal: &str,
    gateway: &str,
    portal_cred: &AuthCookieCredential,
    portal_config_default_browser: bool,
    gateway_context: GatewayLoginContext,
  ) -> anyhow::Result<GatewayLoginSession> {
    self.check_cancelled()?;
    let mut gp_params = self.build_gp_params();
    gp_params.set_is_gateway(true);
    let browser_allowed = self.gateway_browser_auth_allowed(portal_config_default_browser);
    let gateway_prelogin = tokio::select! {
      biased;
      _ = self.cancellation.cancelled() => return Err(gpapi::auth::AuthenticationCancelled.into()),
      result = prelogin(gateway, &gp_params, self.prelogin_options(browser_allowed)) => result?,
    };
    self.check_cancelled()?;

    if portal_cred.can_authenticate_gateway() {
      let credential: Credential = portal_cred.into();
      match self
        .login_gateway(gateway, &credential, &gp_params, Some(&gateway_context))
        .await
      {
        Ok(session) => {
          self.save_cookie_cache(portal, gateway, portal_cred);
          return Ok(session);
        }
        Err(error) => {
          self.check_cancelled()?;
          let error = self.auth_recovery.borrow().terminal(error);
          if error
            .downcast_ref::<gpapi::process::rendering_recovery::RecoveryFailed>()
            .is_some()
          {
            return Err(error);
          }
          if error
            .downcast_ref::<gpapi::gateway::GatewayLoginProtocolError>()
            .is_some()
          {
            return Err(error);
          }
          if error.downcast_ref::<gpapi::error::AuthenticationRejected>().is_none() {
            // A resolver, TLS, or transport failure says nothing about whether
            // the saved cookie is valid. Do not turn it into an SSO prompt.
            return Err(error);
          }
          info!("Gateway rejected the portal cookie; using gateway prelogin authentication");
        }
      }
    }

    let (_, credential) = self
      .obtain_credential_with_recovery(gateway_prelogin, gateway, browser_allowed)
      .await
      .inspect_err(|_| self.print_direct_gateway_recommendation(gateway))?;
    self.check_cancelled()?;
    let result = self
      .login_gateway(gateway, &credential, &gp_params, Some(&gateway_context))
      .await;
    if result.is_err() {
      self.print_direct_gateway_recommendation(gateway);
    }
    result
  }

  fn save_cookie_cache(&self, portal: &str, gateway: &str, auth_cookie: &AuthCookieCredential) {
    let Some(path) = cookie_cache_path(self.args) else {
      return;
    };

    if !auth_cookie.can_authenticate_gateway() {
      return;
    }

    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let requested_user = self.args.user.as_deref().filter(|user| !user.trim().is_empty());
    let target_user = requested_user.unwrap_or(auth_cookie.username());
    let mut stored = cookie_store::load(&path, portal, &host_id)
      .filter(|existing| cookie_cache_matches_user(existing, Some(target_user)))
      .unwrap_or_else(|| {
        cookie_store::StoredCookie::new(
          portal.to_string(),
          target_user.to_string(),
          host_id.clone(),
          gateway.to_string(),
          auth_cookie.clone(),
        )
      });
    stored.username = target_user.to_string();
    stored.last_gateway = gateway.to_string();
    stored.auth_cookie = auth_cookie.clone();
    stored.saved_at = unix_timestamp_secs();

    match cookie_store::save(&path, &stored) {
      Ok(()) => info!("Saved portal cookie cache to {}", path.display()),
      Err(err) => warn!("Failed to save portal cookie cache to {}: {}", path.display(), err),
    }
  }

  /// Persist the gateway-issued session cookie so a later connection can resume
  /// the existing GlobalProtect session without repeating portal or SAML login.
  fn save_gateway_session_cache(
    &self,
    portal: &str,
    gateway: &str,
    authentication: &GatewayAuthentication,
    allow_extend_session: bool,
  ) {
    if self.args.cookie_only || authentication.mode() != SessionMode::Tunnel {
      return;
    }
    let Some(path) = cookie_cache_path(self.args) else {
      return;
    };
    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let username = self
      .args
      .user
      .as_deref()
      .filter(|user| !user.trim().is_empty())
      .unwrap_or_default();
    let mut stored = cookie_store::load(&path, portal, &host_id)
      .filter(|existing| cookie_cache_matches_user(existing, Some(username)))
      .unwrap_or_else(|| {
        cookie_store::StoredCookie::new(
          portal.to_string(),
          username.to_string(),
          host_id.clone(),
          gateway.to_string(),
          AuthCookieCredential::new(username, "empty", "empty"),
        )
      });
    if let Some(requested) = self.args.user.as_deref().filter(|user| !user.trim().is_empty()) {
      stored.username = requested.to_string();
    }
    stored.last_gateway = gateway.to_string();
    stored.gateway_auth_cookie = Some(authentication.cookie().to_string());
    stored.gateway_connection_type = Some(authentication.connection_type().to_string());
    stored.allow_extend_session = Some(allow_extend_session);
    stored.saved_at = unix_timestamp_secs();

    match cookie_store::save(&path, &stored) {
      Ok(()) => info!("Saved resumable gateway session cache to {}", path.display()),
      Err(err) => warn!("Failed to save gateway session cache to {}: {}", path.display(), err),
    }
  }

  /// Try to continue the last gateway session using the persisted gateway
  /// cookie. This skips portal prelogin and SAML entirely when the session is
  /// still valid on the gateway, which is what GlobalProtect does on reconnect.
  pub(super) async fn try_resume_gateway_session(&self, portal: &str) -> Option<anyhow::Result<()>> {
    if self.args.cookie_only || self.args.cookie_on_stdin || self.args.as_gateway || self.args.choose_gateway {
      return None;
    }
    let path = cookie_cache_path(self.args)?;
    let host_id = self.os_profile.borrow().host_identity().host_id().to_string();
    let mut stored = cookie_store::load(&path, portal, &host_id)?;
    if !cookie_cache_matches_user(&stored, self.args.user.as_deref()) {
      return None;
    }
    let cookie = stored.gateway_auth_cookie.as_deref()?;
    let connection_type = stored.gateway_connection_type.as_deref().unwrap_or("tunnel");
    if connection_type != "tunnel" {
      return None;
    }
    if let Some(requested) = self.args.gateway.as_deref()
      && !requested.eq_ignore_ascii_case(&stored.last_gateway)
    {
      return None;
    }
    let authentication = GatewayAuthentication::new(cookie.to_owned(), connection_type.to_owned()).ok()?;

    info!(
      "Resuming the cached gateway session for {} without re-authentication",
      stored.last_gateway
    );

    let mut params = self.build_gp_params();
    params.set_is_gateway(true);
    if let Err(error) = params.prepare_client_identity() {
      return Some(Err(error));
    }
    let client = match GatewayLoginClient::new(&stored.last_gateway, params) {
      Ok(client) => client,
      Err(error) => return Some(Err(error)),
    };
    let credential: Credential = if stored.auth_cookie.can_authenticate_gateway() {
      (&stored.auth_cookie).into()
    } else {
      Credential::AuthCookie(AuthCookieCredential::new(&stored.username, "empty", "empty"))
    };
    let extension_auth = SessionExtensionAuth::new(credential, client);

    let result = self
      .connect_gateway(
        portal,
        &stored.last_gateway,
        &authentication,
        stored.allow_extend_session.unwrap_or(false),
        extension_auth,
      )
      .await;
    match result {
      Ok(()) => Some(Ok(())),
      Err(error) if self.cancellation.is_cancelled() => Some(Err(error.into_error())),
      Err(error) => {
        #[cfg(windows)]
        let never_established = error
          .as_error()
          .downcast_ref::<crate::windows_service::ServiceConnectError>()
          .map_or_else(|| error.is_before_establishment(), |inner| inner.should_fallback());
        #[cfg(not(windows))]
        let never_established = error.is_before_establishment();
        if never_established {
          warn!(
            "Cached gateway session for {} could not be resumed: {}",
            stored.last_gateway,
            error.as_error()
          );
          stored.gateway_auth_cookie = None;
          stored.gateway_connection_type = None;
          stored.allow_extend_session = None;
          match cookie_store::save(&path, &stored) {
            Ok(()) => info!(
              "Discarded the rejected cached gateway cookie for {}; portal and GlobalProtect cookies remain available",
              stored.last_gateway
            ),
            Err(err) => warn!(
              "Could not discard the rejected cached gateway cookie for {}: {err}",
              stored.last_gateway
            ),
          }
          None
        } else {
          Some(Err(error.into_error()))
        }
      }
    }
  }

  fn print_direct_gateway_recommendation(&self, gateway: &str) {
    if !self.args.cookie_on_stdin {
      return;
    }

    let format = self.shared_args.log_format;
    report(
      format,
      Level::Warn,
      "\nNOTE: Gateway authentication failed after portal login.",
    );
    report(
      format,
      Level::Warn,
      "NOTE: If this server also accepts direct gateway login, try:",
    );
    report(
      format,
      Level::Warn,
      &format!("NOTE: {}", direct_gateway_command(gateway)),
    );
  }

  async fn login_gateway(
    &self,
    gateway: &str,
    cred: &Credential,
    gp_params: &GpParams,
    gateway_context: Option<&GatewayLoginContext>,
  ) -> anyhow::Result<GatewayLoginSession> {
    let mut gp_params = gp_params.clone();
    gp_params.prepare_client_identity()?;
    let cancellation = self.cancellation.clone();
    let internal = gateway_context.is_some_and(|context| context.kind() == gpapi::gateway::GatewayKind::Internal);
    let mut client = GatewayLoginClient::new(gateway, gp_params)?;

    loop {
      self.check_cancelled()?;
      let login = client.login(cred, gateway_context, &cancellation).await?;

      match login {
        GatewayLogin::Authenticated(authentication) => {
          let descriptor = Gateway::new(gateway.to_string(), gateway.to_string());
          self
            .sessions
            .borrow_mut()
            .register_login(descriptor.clone(), authentication.clone(), &client);
          self.check_cancelled()?;
          let binding = if internal && authentication.mode() == SessionMode::NonTunnel && !self.args.cookie_only {
            Some(
              self
                .sessions
                .borrow_mut()
                .bind_non_tunnel(&descriptor, &client, self.args.disable_ipv6, None, &cancellation)
                .await
                .map_err(|error| error.context(gpapi::gateway::GatewayLoginProtocolError))?,
            )
          } else {
            None
          };
          return Ok(GatewayLoginSession {
            authentication,
            extension_auth: SessionExtensionAuth::new(cred.clone(), client).with_binding(binding),
          });
        }
        GatewayLogin::Mfa(message, input_str) => {
          let otp = Text::new(&message).prompt()?;
          client.respond_mfa(&input_str, &otp);

          info!("Retrying gateway login with MFA...");
        }
      }
    }
  }

  pub(super) async fn connect_gateway(
    &self,
    portal: &str,
    gateway: &str,
    authentication: &GatewayAuthentication,
    allow_extend_session: bool,
    extension_auth: SessionExtensionAuth,
  ) -> Result<(), GatewayConnectError> {
    let cookie = authentication.cookie();
    // --cookie-only: print the gateway cookie and exit without opening a tunnel.
    // No tun device is allocated, no root is required, and no logout is issued
    // against the gateway — the cookie remains valid for subsequent use.
    // Output format matches openconnect --authenticate for easy shell consumption.
    if self.args.cookie_only {
      println!("COOKIE='{}'", cookie);
      println!("HOST='{}'", gateway);
      return Ok(());
    }

    if authentication.mode() != SessionMode::Tunnel {
      return Err(GatewayConnectError::after_establishment(anyhow::anyhow!(
        "Non-tunnel authentication requires fresh internal portal discovery"
      )));
    }

    self.save_gateway_session_cache(portal, gateway, authentication, allow_extend_session);

    #[cfg(windows)]
    if self.args.service {
      let request = self
        .build_windows_service_request(portal, gateway, authentication, allow_extend_session, &extension_auth)
        .map_err(GatewayConnectError::before_establishment)?;
      crate::windows_service::connect(request, self.cancellation.clone())
        .await
        .map_err(GatewayConnectError::before_establishment)?;
      return Ok(());
    }

    self
      .check_cancelled()
      .map_err(GatewayConnectError::after_establishment)?;
    let identity_files = extension_auth
      .client_identity()
      .map(|identity| identity.write_files(None))
      .transpose()
      .map_err(GatewayConnectError::before_establishment)?;
    let certificate = identity_files.as_ref().map(|files| files.certificate().to_owned());
    let sslkey = identity_files.as_ref().and_then(|files| files.key().map(str::to_owned));
    let key_password = extension_auth
      .client_identity()
      .and_then(|identity| identity.key_password())
      .map(str::to_owned);
    let mtu = self.args.mtu.unwrap_or(0);
    let os_profile = self.os_profile.borrow().clone();
    let hip_source = self
      .hip_source(os_profile.clone())
      .map_err(GatewayConnectError::before_establishment)?;

    let session_ctx = build_session_context(SessionContextInput {
      portal: portal.to_string(),
      gateway: gateway.to_string(),
      cookie: cookie.to_string(),
      os_profile: os_profile.clone(),
      certificate: certificate.clone(),
      sslkey: sslkey.clone(),
      key_password: key_password.clone(),
      disable_ipv6: self.args.disable_ipv6,
      extension_auth: Some(extension_auth),
    });
    let vpn_builder = vpn_script::builder(gateway, cookie, self.args)
      .interface(self.args.interface.clone())
      .certificate(certificate)
      .sslkey(sslkey)
      .key_password(key_password)
      .hip_source(hip_source)
      .reconnect_timeout(self.args.reconnect_timeout)
      .mtu(mtu)
      .disable_ipv6(self.args.disable_ipv6)
      .gateway_ip_preference(match self.args.ip_preference {
        gpapi::gateway::GatewayIpPreference::Auto => openconnect::GatewayIpPreference::Auto,
        gpapi::gateway::GatewayIpPreference::Ipv4 => openconnect::GatewayIpPreference::Ipv4,
        gpapi::gateway::GatewayIpPreference::Ipv6 => openconnect::GatewayIpPreference::Ipv6,
      })
      .no_dtls(self.args.no_dtls)
      .local_hostname(self.args.local_hostname.clone())
      .dpd_interval(self.args.dpd_interval.unwrap_or(0))
      .no_xmlpost(self.args.no_xmlpost);
    let vpn = apply_os_profile(vpn_builder, &os_profile)
      .build()
      .map_err(|err| GatewayConnectError::before_establishment(err.into()))?;

    let vpn = Arc::new(vpn);
    let vpn_clone = vpn.clone();
    let runtime_handle = Handle::current();
    let session_ctx = Arc::new(Mutex::new(Some(session_ctx)));
    let session_task: Arc<Mutex<Option<JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    let session_task_on_connect = Arc::clone(&session_task);
    let session_ctx_on_connect = Arc::clone(&session_ctx);
    let tunnel_established = Arc::new(AtomicBool::new(false));
    let tunnel_established_on_connect = Arc::clone(&tunnel_established);
    let disconnect_requested = Arc::new(AtomicBool::new(false));
    let disconnect_requested_on_signal = Arc::clone(&disconnect_requested);
    let cancellation = self.cancellation.clone();

    #[cfg(not(windows))]
    let mut background_stdio = self
      .background
      .as_ref()
      .map(|background| background.redirect_stdio())
      .transpose()
      .map_err(GatewayConnectError::before_establishment)?;

    #[cfg(not(windows))]
    let mut dashboard = if self.args.dashboard {
      Some(
        crate::dashboard::Dashboard::prepare(gateway.to_owned(), self.cancellation.clone())
          .map_err(GatewayConnectError::before_establishment)?,
      )
    } else {
      None
    };
    let monitor = gptunnel::TunnelMonitor::attach(vpn.clone());

    let disconnect_task = tokio::spawn(async move {
      cancellation.cancelled().await;
      info!("Received the interrupt signal, disconnecting...");
      disconnect_requested_on_signal.store(true, Ordering::SeqCst);
      vpn_clone.disconnect();
    });

    let lock_file_on_connect = self.shared_args.lock_file.to_path_buf();
    let pid_written = self.pid_written.clone();
    let log_format = self.shared_args.log_format;
    let session_cancellation = self.cancellation.clone();
    let (established_tx, established_rx) = tokio::sync::oneshot::channel();
    self.sessions.borrow_mut().relinquish_gateway(gateway);
    let mut worker = tokio::task::spawn_blocking(move || {
      vpn.connect(move |vpn_session_info| {
        if session_cancellation.is_cancelled() {
          return;
        }
        tunnel_established_on_connect.store(true, Ordering::SeqCst);
        pid_written.store(write_pid_file(&lock_file_on_connect), Ordering::SeqCst);
        let _ = established_tx.send(());

        let Some(session_ctx) = session_ctx_on_connect.lock().unwrap().take() else {
          return;
        };
        let session_info = session_info_from_vpn(vpn_session_info, allow_extend_session);
        info!("VPN session info: {}", session_info.log_summary());

        let task = spawn_session_runtime_with_info(&runtime_handle, session_ctx, session_info, log_format);
        session_task_on_connect.lock().unwrap().replace(task);
      })
    });
    #[allow(unused_mut)]
    let mut output_error = None;
    let connect_result = tokio::select! {
      result = &mut worker => result,
      established = established_rx => {
        if established.is_ok() {
          let unused = self.sessions.borrow().members().iter()
            .filter(|session| session.gateway.server() != gateway)
            .map(|session| session.gateway.server().to_owned())
            .collect::<Vec<_>>();
          wait_for_tunnel_exit(&mut worker, async {
            for server in unused {
              self.logout_gateway(&server).await;
            }
          }, || {
            #[cfg(not(windows))]
            if let Some(dashboard) = &mut dashboard {
              if let Err(error) = dashboard.start_tunnel(monitor.clone()) {
                self.cancellation.cancel();
                output_error = Some(error);
              }
            }
            #[cfg(not(windows))]
            if let (Some(background), Some(stdio)) = (&self.background, &mut background_stdio) {
              let detach = if self.pid_written.load(Ordering::SeqCst) {
                background.detach(stdio)
              } else {
                Err(anyhow::anyhow!("Cannot detach without a writable PID lock file"))
              };
              if let Err(error) = detach {
                self.cancellation.cancel();
                output_error = Some(error);
              }
            }
          }).await
        } else {
          (&mut worker).await
        }
      }
    };
    monitor.stop().await;
    #[cfg(not(windows))]
    if let Some(dashboard) = &mut dashboard {
      if let Err(error) = dashboard.finish() {
        output_error = Some(error);
      }
    }
    let tunnel_established = tunnel_established.load(Ordering::SeqCst);
    disconnect_task.abort();
    let _ = disconnect_task.await;

    let session_task = { session_task.lock().unwrap().take() };
    if let Some(task) = session_task {
      task.abort();
      let _ = task.await;
    }

    if let Some(error) = output_error {
      return Err(GatewayConnectError::after_establishment(error));
    }

    let disconnect_requested = disconnect_requested.load(Ordering::SeqCst);
    let connect_result = connect_result.map_err(|error| GatewayConnectError::after_establishment(error.into()))?;
    classify_openconnect_result(connect_result, tunnel_established, disconnect_requested)
  }

  #[cfg(windows)]
  fn build_windows_service_request(
    &self,
    portal: &str,
    gateway: &str,
    authentication: &GatewayAuthentication,
    allow_extend_session: bool,
    extension_auth: &SessionExtensionAuth,
  ) -> anyhow::Result<gpapi::service::request::ConnectRequest> {
    use gpapi::{
      gateway::Gateway,
      service::{request::ConnectRequest, vpn_state::ConnectInfo},
      session::{
        InternalSessionPolicy,
        desktop::{AuthenticatedGateway, ConnectionPlan},
      },
    };

    anyhow::ensure!(
      self.args.script.is_none(),
      "The Windows service broker does not permit custom VPN scripts"
    );
    anyhow::ensure!(
      !self.args.hip.as_deref().is_some_and(|path| !path.is_empty()) && self.args.csd_wrapper.is_none(),
      "Custom HIP scripts are unavailable through the Windows service broker"
    );

    let descriptor = Gateway::new(gateway.to_owned(), gateway.to_owned());
    let plan = ConnectionPlan::new(
      vec![AuthenticatedGateway {
        gateway: descriptor.clone(),
        authentication: authentication.clone(),
        binding: None,
      }],
      vec![],
      InternalSessionPolicy::default(),
    )?;
    let info = ConnectInfo::new(portal.to_owned(), descriptor.clone(), vec![descriptor]);
    let profile = self.os_profile.borrow().clone();
    let identity = extension_auth.client_identity();
    let hip_source = if self.args.hip.as_deref().is_some_and(|path| path.is_empty()) {
      gpapi::hip::HipSource::Generated
    } else {
      gpapi::hip::HipSource::Disabled
    };

    Ok(
      ConnectRequest::new(info, plan)
        .with_os_profile(&profile)
        .with_interface(self.args.interface.clone())
        .with_windows_intermediate_hosts(
          self
            .args
            .windows_intermediate_host
            .iter()
            .map(|host| host.to_string())
            .collect(),
        )
        .with_ignore_tls_errors(self.shared_args.ignore_tls_errors)
        .with_hip_source(hip_source)
        .with_certificate_data(identity.map(|value| value.certificate_data().to_vec()))
        .with_sslkey_data(identity.and_then(|value| value.key_data().map(|bytes| bytes.to_vec())))
        .with_key_password(identity.and_then(|value| value.key_password().map(str::to_owned)))
        .with_reconnect_timeout(self.args.reconnect_timeout)
        .with_mtu(self.args.mtu.unwrap_or(0))
        .with_disable_ipv6(self.args.disable_ipv6)
        .with_gateway_ip_preference(self.args.ip_preference)
        .with_no_dtls(self.args.no_dtls)
        .with_local_hostname(self.args.local_hostname.clone())
        .with_force_dpd(self.args.dpd_interval.unwrap_or(0))
        .with_no_xmlpost(self.args.no_xmlpost)
        .with_allow_extend_session(allow_extend_session),
    )
  }

  pub(super) fn hip_source(&self, profile: OsProfile) -> anyhow::Result<HipSource> {
    let user = self.determine_hip_user();
    let script = self.args.hip.as_ref().or(self.args.csd_wrapper.as_ref());
    match script {
      Some(path) if !path.is_empty() => Ok(HipSource::Script(HipScript::new(path.clone(), get_uid(&user)?)?)),
      Some(_) => {
        anyhow::ensure!(user.is_none(), "--hip-user requires an explicit HIP script");
        Ok(HipSource::Generator(Arc::new(move |request, control| {
          let input = gphip::ReportInput {
            profile: profile.clone(),
            context: gphip::ReportContext::Connected {
              cookie: request.cookie.clone(),
              client_ip: request.client_ip.clone(),
              client_ipv6: request.client_ipv6.clone(),
              md5: request.md5.clone(),
            },
          };
          gphip::generate_report_with_control(&input, &|| control.check())
            .map_err(|error| error.downcast::<std::io::Error>().unwrap_or_else(std::io::Error::other))
        })))
      }
      None => {
        anyhow::ensure!(user.is_none(), "--hip-user requires an explicit HIP script");
        Ok(HipSource::Disabled)
      }
    }
  }

  fn determine_hip_user(&self) -> Option<String> {
    if let Some(hip_user) = &self.args.hip_user {
      return Some(hip_user.clone());
    }

    self.args.csd_user.clone()
  }

  pub(super) async fn logout_gateway(&self, gateway: &str) {
    let mut sessions = self.sessions.take();
    sessions.logout_gateway(gateway).await;
    self.sessions.replace(sessions);
  }
}

async fn wait_for_tunnel_exit(
  worker: &mut JoinHandle<i32>,
  cleanup: impl std::future::Future<Output = ()>,
  on_ready: impl FnOnce(),
) -> Result<i32, tokio::task::JoinError> {
  tokio::pin!(cleanup);
  tokio::select! {
    // A finished tunnel must not publish readiness, including when cleanup is
    // also ready in the same poll.
    biased;
    result = &mut *worker => {
      // Logout temporarily owns the session registry. Complete it even when
      // the tunnel exits, so cancelling this future cannot discard sessions.
      cleanup.await;
      return result;
    },
    _ = &mut cleanup => {},
  }
  on_ready();
  worker.await
}

fn classify_openconnect_result(
  exit_code: i32,
  tunnel_established: bool,
  disconnect_requested: bool,
) -> Result<(), GatewayConnectError> {
  if exit_code == 0 {
    return Ok(());
  }

  if disconnect_requested && exit_code == OPENCONNECT_INTERRUPTED_EXIT_CODE {
    return Ok(());
  }

  let error = anyhow::anyhow!("OpenConnect exited with status {}", exit_code);
  if tunnel_established {
    Err(GatewayConnectError::after_establishment(error))
  } else {
    Err(GatewayConnectError::before_establishment(error))
  }
}

fn direct_gateway_command(gateway: &str) -> String {
  format!("gpauth --gateway {gateway} | sudo gpclient connect {gateway} --as-gateway --cookie-on-stdin")
}

fn unix_timestamp_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|duration| duration.as_secs())
    .unwrap_or(0)
}

fn usernames_match(left: &str, right: &str) -> bool {
  let left = left.trim();
  let right = right.trim();
  !left.is_empty() && !right.is_empty() && left.eq_ignore_ascii_case(right)
}

fn imported_cookie_matches_user(imported_user: &str, requested_user: Option<&str>) -> bool {
  let Some(requested_user) = requested_user.filter(|user| !user.trim().is_empty()) else {
    return true;
  };
  usernames_match(imported_user, requested_user)
}

fn cookie_cache_matches_user(stored: &cookie_store::StoredCookie, requested_user: Option<&str>) -> bool {
  let Some(requested_user) = requested_user.filter(|user| !user.trim().is_empty()) else {
    return true;
  };
  if !usernames_match(&stored.username, requested_user) {
    return false;
  }
  let cookie_user = stored.auth_cookie.username().trim();
  cookie_user.is_empty() || usernames_match(cookie_user, requested_user)
}

pub(super) fn write_pid_file(lock_file: &Path) -> bool {
  let pid = std::process::id();

  if let Err(err) = fs::write(lock_file, pid.to_string()) {
    warn!("Failed to write PID file: {}", err);
    false
  } else {
    info!("Wrote PID {} to {}", pid, lock_file.display());
    true
  }
}

fn get_uid(user: &Option<String>) -> anyhow::Result<Option<u32>> {
  user
    .as_ref()
    .map(|user| get_user_by_name(user).map(|user| user.uid()))
    .transpose()
}

fn apply_os_profile(builder: VpnBuilder, profile: &OsProfile) -> VpnBuilder {
  builder
    .os(Some(profile.client_os().to_openconnect_os().to_string()))
    .os_version(Some(profile.os_version().to_string()))
    .client_version(Some(profile.client_version().to_string()))
    .host_id(Some(profile.host_identity().host_id().to_string()))
    .user_agent(Some(profile.user_agent().to_string()))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn tunnel_exit_during_startup_cleanup_does_not_publish_readiness() {
    let (cleanup_started_tx, cleanup_started_rx) = tokio::sync::oneshot::channel();
    let (worker_exited_tx, worker_exited_rx) = tokio::sync::oneshot::channel();
    let mut worker = tokio::spawn(async move {
      cleanup_started_rx.await.unwrap();
      worker_exited_tx.send(()).unwrap();
      7
    });
    let mut ready = false;
    let result = tokio::time::timeout(
      std::time::Duration::from_secs(5),
      wait_for_tunnel_exit(
        &mut worker,
        async {
          cleanup_started_tx.send(()).unwrap();
          worker_exited_rx.await.unwrap();
          tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        },
        || ready = true,
      ),
    )
    .await
    .expect("Tunnel exit must preserve completed cleanup")
    .unwrap();
    assert_eq!(result, 7);
    assert!(!ready, "An exited tunnel must not report background startup success");
  }

  #[tokio::test]
  async fn finished_tunnel_takes_priority_over_finished_startup_cleanup() {
    let mut worker = tokio::spawn(async { 7 });
    while !worker.is_finished() {
      tokio::task::yield_now().await;
    }
    let mut ready = false;
    let result = wait_for_tunnel_exit(&mut worker, async {}, || ready = true)
      .await
      .unwrap();
    assert_eq!(result, 7);
    assert!(!ready, "A ready cleanup must not conceal a finished tunnel");
  }

  #[tokio::test]
  async fn running_tunnel_publishes_readiness_after_startup_cleanup() {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut worker = tokio::spawn(async move {
      ready_rx.await.unwrap();
      0
    });
    let cleanup_complete = AtomicBool::new(false);
    let result = wait_for_tunnel_exit(
      &mut worker,
      async { cleanup_complete.store(true, Ordering::SeqCst) },
      || {
        assert!(cleanup_complete.load(Ordering::SeqCst));
        ready_tx.send(()).unwrap();
      },
    )
    .await
    .unwrap();
    assert_eq!(result, 0);
  }

  #[test]
  fn hip_script_defaults_to_inherited_process_identity() {
    assert_eq!(get_uid(&None).unwrap(), None);
  }

  #[cfg(not(windows))]
  #[test]
  fn explicit_hip_user_must_exist() {
    assert!(get_uid(&Some("gpclient-nonexistent-hip-user".to_string())).is_err());
  }

  #[cfg(not(windows))]
  #[test]
  fn explicit_hip_user_resolves_to_the_selected_account() {
    // Build sandboxes may use a UID without an entry in the user database.
    assert_eq!(get_uid(&Some("root".to_string())).unwrap(), Some(0));
  }

  #[cfg(windows)]
  #[test]
  fn windows_hip_user_is_limited_to_the_current_account() {
    let current_user = gpapi::process::users::get_current_user().unwrap();
    assert_eq!(get_uid(&Some(current_user.name().to_owned())).unwrap(), Some(0));
    assert!(get_uid(&Some(format!("{}-other", current_user.name()))).is_err());
  }

  #[test]
  fn openconnect_success_is_not_a_gateway_failure() {
    assert!(classify_openconnect_result(0, false, false).is_ok());
    assert!(classify_openconnect_result(0, true, false).is_ok());
  }

  #[test]
  fn openconnect_failure_before_callback_is_retryable_gateway_failure() {
    let err = classify_openconnect_result(1, false, false).expect_err("nonzero exit should fail");

    assert!(err.is_before_establishment());
  }

  #[test]
  fn openconnect_failure_after_callback_is_terminal_gateway_failure() {
    let err = classify_openconnect_result(1, true, false).expect_err("nonzero exit should fail");

    assert!(!err.is_before_establishment());
  }

  #[test]
  fn interrupted_exit_after_requested_disconnect_is_success() {
    assert!(classify_openconnect_result(OPENCONNECT_INTERRUPTED_EXIT_CODE, true, true).is_ok());
  }

  #[test]
  fn interrupted_exit_without_requested_disconnect_is_failure() {
    let err = classify_openconnect_result(OPENCONNECT_INTERRUPTED_EXIT_CODE, true, false)
      .expect_err("unexpected interrupt should fail");

    assert!(!err.is_before_establishment());
  }

  #[test]
  fn direct_gateway_recommendation_uses_gateway_server() {
    assert_eq!(
      direct_gateway_command("gateway.example.test"),
      "gpauth --gateway gateway.example.test | sudo gpclient connect gateway.example.test --as-gateway --cookie-on-stdin"
    );
  }

  #[test]
  fn cached_session_requires_the_requested_username() {
    let stored = cookie_store::StoredCookie::new(
      "vpn.example.com".to_string(),
      "alice".to_string(),
      "host-1".to_string(),
      "gw.example.com".to_string(),
      AuthCookieCredential::new("alice", "user-cookie", "empty"),
    );

    assert!(cookie_cache_matches_user(&stored, None));
    assert!(cookie_cache_matches_user(&stored, Some("alice")));
    assert!(cookie_cache_matches_user(&stored, Some("ALICE")));
    assert!(!cookie_cache_matches_user(&stored, Some("bob")));

    let unattributed = cookie_store::StoredCookie::new(
      "vpn.example.com".to_string(),
      String::new(),
      "host-1".to_string(),
      "gw.example.com".to_string(),
      AuthCookieCredential::new("", "user-cookie", "empty"),
    );
    assert!(!cookie_cache_matches_user(&unattributed, Some("alice")));

    let poisoned = cookie_store::StoredCookie::new(
      "vpn.example.com".to_string(),
      "bob".to_string(),
      "host-1".to_string(),
      "gw.example.com".to_string(),
      AuthCookieCredential::new("alice", "user-cookie", "empty"),
    );
    assert!(!cookie_cache_matches_user(&poisoned, Some("bob")));
  }

  #[test]
  fn imported_cookie_rejects_different_username() {
    assert!(imported_cookie_matches_user("alice", None));
    assert!(imported_cookie_matches_user("alice", Some("alice")));
    assert!(imported_cookie_matches_user("alice", Some(" ALICE ")));
    assert!(!imported_cookie_matches_user("alice", Some("bob")));
    assert!(!imported_cookie_matches_user("", Some("bob")));
  }
}
