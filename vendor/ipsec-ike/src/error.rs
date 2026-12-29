//! The error type of the crate.
//!
//! Every fallible function returns an [`Error`]. Its [`kind`](Error::kind) says what a caller can do about it; its
//! message is for people. The alternate format, `{error:#}`, adds the messages of what caused it.

use std::{borrow::Cow, error::Error as StdError, fmt, io};

use crate::ikev2::{model::NotifyType, service::ExchangeRejected};

/// A `Result` with the [`Error`] of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

type BoxError = Box<dyn StdError + Send + Sync>;

/// What went wrong, as far as it matters to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// One side did not prove who it is: the gateway refused our credentials, or its certificate, identity or
    /// signature is not what it should be. Trying again with the same credentials does not help.
    Authentication,
    /// The peer did not answer in time.
    Timeout,
    /// The two sides have no algorithms or traffic selectors in common.
    NoProposal,
    /// The peer refused a request for another reason, see [`Error::rejection`].
    Rejected,
    /// The peer sent something malformed, unexpected or unsupported.
    Protocol,
    /// The network, or a file, failed.
    Io,
    /// A cryptographic operation failed, or a key, certificate or token cannot be used for it.
    Crypto,
    /// The caller supplied something unusable, such as a configuration that offers nothing, or called a method out
    /// of order.
    InvalidInput,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authentication => "authentication failed",
            Self::Timeout => "timed out",
            Self::NoProposal => "no proposal in common",
            Self::Rejected => "rejected by the peer",
            Self::Protocol => "protocol error",
            Self::Io => "I/O error",
            Self::Crypto => "cryptographic error",
            Self::InvalidInput => "invalid input",
        })
    }
}

/// The error of every fallible function in this crate.
pub struct Error {
    kind: ErrorKind,
    /// Without one, the source speaks for itself.
    message: Option<Cow<'static, str>>,
    source: Option<BoxError>,
}

impl Error {
    /// An error of the given kind, from another error or a message. For implementations of this crate's traits,
    /// such as a transport or a client certificate.
    ///
    /// ```
    /// use ipsec_ike::{Error, ErrorKind};
    ///
    /// let error = Error::new(ErrorKind::Crypto, "the token was removed");
    /// assert_eq!(error.kind(), ErrorKind::Crypto);
    /// assert_eq!(error.to_string(), "the token was removed");
    /// ```
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            kind,
            message: None,
            source: Some(source.into()),
        }
    }

    /// What went wrong, as far as it matters to a caller.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The IKEv2 error notification the peer answered with, if that is what caused this.
    pub fn rejection(&self) -> Option<&ExchangeRejected> {
        self.find()
    }

    pub(crate) fn message(kind: ErrorKind, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            source: None,
        }
    }

    pub(crate) fn with_kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }

    /// Reading from a buffer fails with an I/O error where it is too short, but it is the peer that got it wrong.
    pub(crate) fn while_parsing(self) -> Self {
        match self.kind {
            ErrorKind::Io => self.with_kind(ErrorKind::Protocol),
            _ => self,
        }
    }

    #[cfg_attr(not(feature = "tcpt"), allow(dead_code))]
    pub(crate) fn io_error(&self) -> Option<&io::Error> {
        self.find().filter(|_| self.kind == ErrorKind::Io)
    }

    /// The first error of the given type in the chain.
    fn find<T: StdError + 'static>(&self) -> Option<&T> {
        let source = self.source.as_deref()?;
        source
            .downcast_ref::<T>()
            .or_else(|| source.downcast_ref::<Self>()?.find())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.message, &self.source) {
            (Some(message), _) => f.write_str(message)?,
            (None, Some(source)) => write!(f, "{source}")?,
            (None, None) => write!(f, "{}", self.kind)?,
        }

        if f.alternate() {
            let mut source = self.source();
            while let Some(error) = source {
                write!(f, ": {error}")?;
                source = error.source();
            }
        }

        Ok(())
    }
}

/// The whole chain, so that a failed `unwrap` says as much as it can.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {self:#}", self.kind)
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        let source = self.source.as_deref()?;
        match self.message {
            Some(_) => Some(source),
            // its own message was ours already
            None => source.source(),
        }
    }
}

macro_rules! from_errors {
    ($($(#[$meta:meta])* $error:ty => $kind:ident,)*) => {
        $(
            $(#[$meta])*
            impl From<$error> for Error {
                fn from(error: $error) -> Self {
                    Self::new(ErrorKind::$kind, error)
                }
            }
        )*
    };
}

// These appear in the public API only as conversions: an `Error` is what comes out.
from_errors! {
    io::Error => Io,
    tokio::time::error::Elapsed => Timeout,
    openssl::error::ErrorStack => Crypto,
    #[cfg(feature = "pkcs11")]
    cryptoki::error::Error => Crypto,
    #[cfg(target_os = "macos")]
    security_framework::base::Error => Crypto,
    rustls::Error => Authentication,
    rustls::server::VerifierBuilderError => Authentication,
    rmp_serde::encode::Error => InvalidInput,
    rmp_serde::decode::Error => InvalidInput,
    std::array::TryFromSliceError => Protocol,
    std::num::TryFromIntError => Protocol,
}

impl From<ExchangeRejected> for Error {
    fn from(rejected: ExchangeRejected) -> Self {
        let kind = match rejected.notify_type {
            NotifyType::AuthenticationFailed => ErrorKind::Authentication,
            NotifyType::NoProposalChosen | NotifyType::TsUnacceptable => ErrorKind::NoProposal,
            _ => ErrorKind::Rejected,
        };
        Self::new(kind, rejected)
    }
}

/// Adds a message in front of an error, which keeps its kind, or makes one of the kind `Protocol` from a `None`.
pub(crate) trait Context<T> {
    fn context(self, message: impl Into<Cow<'static, str>>) -> Result<T>;

    fn with_context(self, message: impl FnOnce() -> String) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, message: impl Into<Cow<'static, str>>) -> Result<T> {
        self.map_err(|e| {
            let source = e.into();
            Error {
                kind: source.kind,
                message: Some(message.into()),
                source: Some(source.into()),
            }
        })
    }

    fn with_context(self, message: impl FnOnce() -> String) -> Result<T> {
        self.map_err(Into::into).or_else(|e: Error| Err(e).context(message()))
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, message: impl Into<Cow<'static, str>>) -> Result<T> {
        self.ok_or_else(|| Error::message(ErrorKind::Protocol, message))
    }

    fn with_context(self, message: impl FnOnce() -> String) -> Result<T> {
        self.ok_or_else(|| Error::message(ErrorKind::Protocol, message()))
    }
}

/// Makes an [`Error`] from a format string, of the kind `Protocol` unless another comes first.
macro_rules! err {
    ($kind:ident, $($arg:tt)+) => {
        $crate::error::Error::message($crate::error::ErrorKind::$kind, format!($($arg)+))
    };
    ($($arg:tt)+) => {
        err!(Protocol, $($arg)+)
    };
}

/// Returns an [`err!`].
macro_rules! bail {
    ($($arg:tt)+) => {
        return Err(err!($($arg)+))
    };
}

/// Returns an [`err!`] unless the condition holds.
macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            bail!($($arg)+);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::model::ExchangeType;

    fn rejected(notify_type: NotifyType) -> Error {
        ExchangeRejected {
            exchange_type: ExchangeType::IkeAuth,
            notify_type,
            dh_group: None,
        }
        .into()
    }

    #[test]
    fn test_context_keeps_the_kind_and_the_chain() {
        let error = Err::<(), _>(rejected(NotifyType::AuthenticationFailed))
            .context("login")
            .with_context(|| "tunnel".to_owned())
            .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::Authentication);
        assert_eq!(error.to_string(), "tunnel");
        assert_eq!(
            format!("{error:#}"),
            "tunnel: login: IkeAuth rejected: AuthenticationFailed"
        );
        assert_eq!(error.rejection().unwrap().notify_type, NotifyType::AuthenticationFailed);

        // the same through anyhow, which walks the sources itself
        assert_eq!(
            format!("{:#}", anyhow::Error::from(error)),
            "tunnel: login: IkeAuth rejected: AuthenticationFailed"
        );
    }

    #[test]
    fn test_rejections_are_told_apart() {
        for (notify_type, kind) in [
            (NotifyType::AuthenticationFailed, ErrorKind::Authentication),
            (NotifyType::NoProposalChosen, ErrorKind::NoProposal),
            (NotifyType::TsUnacceptable, ErrorKind::NoProposal),
            (NotifyType::TemporaryFailure, ErrorKind::Rejected),
        ] {
            assert_eq!(rejected(notify_type).kind(), kind);
        }
    }

    #[test]
    fn test_short_buffers_are_not_io_errors() {
        let short = || Error::from(io::Error::from(io::ErrorKind::UnexpectedEof));
        assert_eq!(short().kind(), ErrorKind::Io);
        assert!(short().io_error().is_some());
        assert!(Err::<(), _>(short()).context("read").unwrap_err().io_error().is_some());

        let parsing = short().while_parsing();
        assert_eq!(parsing.kind(), ErrorKind::Protocol);
        assert!(parsing.io_error().is_none());
    }

    #[test]
    fn test_macros() {
        fn check(value: u8) -> Result<()> {
            ensure!(value < 10, InvalidInput, "{value} is too much");
            ensure!(value != 3, "not {}", 3);
            Ok(())
        }
        assert_eq!(check(11).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(check(11).unwrap_err().to_string(), "11 is too much");
        assert_eq!(check(3).unwrap_err().kind(), ErrorKind::Protocol);
        assert!(check(2).is_ok());
    }
}
