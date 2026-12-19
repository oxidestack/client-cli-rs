//! The errors the tools raise. Upstream throws Java exceptions; the command line prints only the top message
//! (`ShortErrorMessageHandler`) and picks the exit code from the exception's class: an `IllegalArgumentException`
//! (like a picocli `ParameterException`) is invalid input, anything else an execution failure. [`ErrorKind`] keeps
//! that distinction; the cause chain is kept for `-x` (upstream's stack trace).

use std::fmt;

/// Which Java exception class upstream throws at this point; it decides the exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// `RuntimeException` and its plain subclasses.
    Runtime,
    /// `IllegalArgumentException`: invalid input.
    IllegalArgument,
    /// `AttributeException`: a `-s`/`-d` attribute could not be applied; carries the attribute name.
    Attribute(String),
    /// `HttpResponseException`: a request answered with a status outside 2xx; carries the status code and reason
    /// (`"404 Not Found"`).
    HttpResponse(String),
}

/// An error with upstream's message text and its cause chain.
#[derive(Debug)]
pub struct CliError {
    kind: ErrorKind,
    message: String,
    cause: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl CliError {
    /// A `RuntimeException(message)`.
    pub fn runtime(message: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Runtime, message: message.into(), cause: None }
    }

    /// An `IllegalArgumentException(message)`.
    pub fn illegal_argument(message: impl Into<String>) -> Self {
        Self { kind: ErrorKind::IllegalArgument, message: message.into(), cause: None }
    }

    /// An `AttributeException(attrName, message)`.
    pub fn attribute(attribute: impl Into<String>, message: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Attribute(attribute.into()), message: message.into(), cause: None }
    }

    /// `new HttpResponseException(status, message, cause)`: `message`, or `HTTP error - <status>` without one.
    pub fn http_response(status: impl Into<String>, message: Option<String>) -> Self {
        let status = status.into();
        let message = message.unwrap_or_else(|| format!("HTTP error - {status}"));
        Self { kind: ErrorKind::HttpResponse(status), message, cause: None }
    }

    /// `HttpResponseException.getStatusCode()`; `None` for other kinds.
    pub fn status_code(&self) -> Option<u16> {
        match &self.kind {
            ErrorKind::HttpResponse(status) => status.split(' ').next()?.parse().ok(),
            _ => None,
        }
    }

    /// The same error with a cause attached (Java's `(message, cause)` constructors).
    pub fn caused_by(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// `getMessage()`.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// `AttributeException.getAttributeName()`; `None` for other kinds.
    pub fn attribute_name(&self) -> Option<&str> {
        match &self.kind {
            ErrorKind::Attribute(name) => Some(name),
            _ => None,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
}

pub type Result<T, E = CliError> = std::result::Result<T, E>;
