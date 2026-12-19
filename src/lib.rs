//! A Rust port of Keycloak 26.5.3's `integration/client-cli` (`kcadm.sh`, `kcreg.sh`), the port keycloak-rs an ADR
//! and ticket tree 0405 describe.
//!
//! The library holds the shared core both tools build on (upstream's
//! `org.keycloak.client.cli.{common,config,util}` and the two `ReflectionUtil`s), the picocli-equivalent parser
//! ([`cli`]), the command bases both tools share ([`command`]), kcadm with all its commands ([`kcadm`],
//! an earlier change) and kcreg ([`kcreg`], an earlier change: its command framework; `create`, `get`, `update`,
//! `delete` and `update-token` are still to come).

pub mod attr;
pub mod auth;
pub mod cli;
pub mod command;
pub mod config;
pub mod config_util;
pub mod console;
pub mod error;
pub mod http;
pub mod json;
pub mod kcadm;
pub mod kcreg;
pub mod keystore;
pub mod login;
pub mod output;
pub mod reflection;
pub mod return_fields;

/// The Keycloak version whose client tools this crate ports.
pub const UPSTREAM_VERSION: &str = "26.5.3";
