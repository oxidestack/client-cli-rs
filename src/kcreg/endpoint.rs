//! `org.keycloak.client.registration.cli.EndpointType` and its picocli `EndpointTypeConverter`.

use crate::cli::Converter;
use crate::error::{CliError, Result};

/// The client registration endpoints (providers) kcreg talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointType {
    Default,
    Oidc,
    Install,
    Saml2,
}

impl EndpointType {
    /// `EndpointType.of`: the endpoint path segment or one of the alternative names.
    pub fn of(name: &str) -> Result<EndpointType> {
        match name {
            "default" => Ok(EndpointType::Default),
            "openid-connect" | "oidc" => Ok(EndpointType::Oidc),
            "install" | "adapter" => Ok(EndpointType::Install),
            "saml2-entity-descriptor" | "saml2" => Ok(EndpointType::Saml2),
            _ => Err(CliError::illegal_argument(format!("Endpoint not supported: {name}"))),
        }
    }

    /// `getEndpoint()`: the registration provider id in the endpoint URL.
    pub fn endpoint(self) -> &'static str {
        match self {
            EndpointType::Default => "default",
            EndpointType::Oidc => "openid-connect",
            EndpointType::Install => "install",
            EndpointType::Saml2 => "saml2-entity-descriptor",
        }
    }

    /// `getName()`: the preferred short name.
    pub fn name(self) -> &'static str {
        match self {
            EndpointType::Default => "default",
            EndpointType::Oidc => "oidc",
            EndpointType::Install => "install",
            EndpointType::Saml2 => "saml2",
        }
    }

    /// The Java enum constant's name (`toString()`).
    pub fn constant(self) -> &'static str {
        match self {
            EndpointType::Default => "DEFAULT",
            EndpointType::Oidc => "OIDC",
            EndpointType::Install => "INSTALL",
            EndpointType::Saml2 => "SAML2",
        }
    }
}

/// `EndpointTypeConverter`: the option value becomes the endpoint's preferred name; a failure carries the
/// exception's `toString()`, which picocli puts in its "cannot convert" message.
pub const CONVERTER: Converter = Converter {
    type_name: "EndpointType",
    convert: |value| match EndpointType::of(value) {
        Ok(t) => Ok(t.name().to_owned()),
        Err(e) => Err(format!("java.lang.IllegalArgumentException: {}", e.message())),
    },
};
