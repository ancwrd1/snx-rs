use std::sync::Arc;

use anyhow::anyhow;
use async_trait::async_trait;
use i18n::tr;
use tokio::sync::mpsc::Sender;
use tracing::{debug, warn};

use crate::{
    model::{
        AuthenticatedSession, MfaChallenge, MfaType, SessionState, TunnelSession,
        params::{CertType, TunnelParams},
        proto::{AuthResponse, LoginOption},
        wrappers::SessionId,
    },
    tunnel::{GatewayConnector, TunnelCommand, TunnelConnector, TunnelEvent, VpnTunnel, ssl::SslTunnel},
};

pub struct SslTunnelConnector {
    params: Arc<TunnelParams>,
    command_sender: Option<Sender<TunnelCommand>>,
    gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
}

impl SslTunnelConnector {
    pub async fn new(
        params: Arc<TunnelParams>,
        gateway_connector: Arc<dyn GatewayConnector + Send + Sync>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            params,
            command_sender: None,
            gateway_connector,
        })
    }

    async fn process_auth_response(&self, data: AuthResponse) -> anyhow::Result<Arc<TunnelSession>> {
        let session_id = data.session_id.unwrap_or_default();

        match data.authn_status.as_str() {
            "continue" => {
                let mfa_type = if data.prompt.as_ref().is_some_and(|p| p.0.starts_with("https://")) {
                    MfaType::IdentityProvider
                } else {
                    MfaType::PasswordInput
                };

                return Ok(Arc::new(TunnelSession {
                    session_id,
                    state: SessionState::PendingChallenge(MfaChallenge {
                        mfa_type,
                        prompt: data.prompt.map(|p| p.0).unwrap_or_default(),
                        user_name_required: false,
                    }),
                    username: None,
                }));
            }
            "done" => {}
            other => {
                warn!("Authn status: {}", other);
                anyhow::bail!(tr!("error-auth-failed"));
            }
        }

        let active_key = match (data.is_authenticated, data.active_key) {
            (Some(true), Some(ref key)) => key.clone(),
            _ => {
                let msg = match (data.error_message, data.error_id, data.error_code) {
                    (Some(message), Some(id), Some(code)) => format!("[{} {}] {}", code, id.0, message.0),
                    _ => tr!("error-auth-failed"),
                };
                warn!("{}", msg);
                anyhow::bail!(msg);
            }
        };

        debug!("Authentication OK, session id: {session_id}");

        let session = Arc::new(TunnelSession {
            session_id,
            state: SessionState::Authenticated(AuthenticatedSession::SslSessionKey(active_key.0)),
            username: data.username.map(Into::into),
        });
        Ok(session)
    }
}

#[async_trait]
impl TunnelConnector for SslTunnelConnector {
    async fn authenticate(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        debug!("Authenticating to endpoint: {}", self.params.server_name);

        if self.params.login_type == LoginOption::MOBILE_ACCESS_ID {
            return Ok(Arc::new(TunnelSession {
                session_id: SessionId::default(),
                state: SessionState::PendingChallenge(MfaChallenge {
                    mfa_type: MfaType::MobileAccess,
                    prompt: format!("https://{}/", self.params.server_name),
                    user_name_required: false,
                }),
                username: None,
            }));
        }

        let info = self.gateway_connector.get_gateway_information().await?;
        let option = info.get_login_option(&self.params.login_type);
        let is_saml = option.is_some_and(|o| o.factors.values().any(|f| f.factor_type == "identity_provider"));

        if self.params.cert_type == CertType::None && self.params.user_name.is_empty() && !is_saml {
            Ok(Arc::new(TunnelSession {
                session_id: SessionId::default(),
                state: SessionState::PendingChallenge(MfaChallenge {
                    mfa_type: MfaType::PasswordInput,
                    prompt: tr!("label-password"),
                    user_name_required: true,
                }),
                username: None,
            }))
        } else {
            let data = self.gateway_connector.authenticate(&self.params.user_name).await?;

            self.process_auth_response(data).await
        }
    }

    async fn delete_session(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn restore_session(&mut self) -> anyhow::Result<Arc<TunnelSession>> {
        Err(anyhow!(tr!("error-not-implemented")))
    }

    async fn challenge_code(
        &mut self,
        session: Arc<TunnelSession>,
        user_name: &str,
        user_input: &str,
    ) -> anyhow::Result<Arc<TunnelSession>> {
        debug!(
            "Authenticating with challenge code to endpoint: {}",
            self.params.server_name
        );

        if self.params.login_type == LoginOption::MOBILE_ACCESS_ID {
            return Ok(Arc::new(TunnelSession {
                session_id: SessionId::default(),
                state: SessionState::Authenticated(AuthenticatedSession::SslSessionKey(user_input.to_owned())),
                username: None,
            }));
        }

        let session_id = if session.requires_user_name() {
            let data = self.gateway_connector.authenticate(user_name.trim()).await?;
            let session = self.process_auth_response(data).await?;
            if !session.is_pending_password() {
                return Ok(session);
            }
            session.session_id.clone()
        } else {
            session.session_id.clone()
        };

        let data = self.gateway_connector.challenge_code(&session_id, user_input).await?;

        self.process_auth_response(data).await
    }

    async fn create_tunnel(
        &mut self,
        session: Arc<TunnelSession>,
        command_sender: Sender<TunnelCommand>,
    ) -> anyhow::Result<Box<dyn VpnTunnel + Send>> {
        self.command_sender = Some(command_sender);
        Ok(Box::new(
            SslTunnel::create(self.params.clone(), session.clone(), self.gateway_connector.clone()).await?,
        ))
    }

    async fn terminate_tunnel(&mut self, signout: bool) -> anyhow::Result<()> {
        if let Some(sender) = self.command_sender.take() {
            let _ = sender.send(TunnelCommand::Terminate(signout)).await;
        }
        Ok(())
    }

    async fn handle_tunnel_event(&mut self, event: TunnelEvent) -> anyhow::Result<()> {
        match event {
            TunnelEvent::Connected(_) => {
                debug!("Tunnel connected");
            }
            TunnelEvent::Disconnected => {
                debug!("Tunnel disconnected");
            }
            TunnelEvent::RekeyCheck => {}
            TunnelEvent::RemoteControlData(_) | TunnelEvent::IkeMessagePending => {
                warn!("Tunnel data received: shouldn't happen for SSL tunnel!");
            }
            TunnelEvent::Rekeyed(_) => {
                debug!("Tunnel rekeyed");
            }
            TunnelEvent::Rtt(_) | TunnelEvent::KeepaliveFailed => {}
        }
        Ok(())
    }

    async fn rekey(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}
