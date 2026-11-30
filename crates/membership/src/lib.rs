//! Membership authentication, clients, and the disposable authority's service/store.

pub mod chain;
pub mod client;
pub mod quota;
pub mod service;
pub mod store;

pub use chain::{Contradiction, Forged, Frontier, InvalidProof, WrongLog};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the membership service refused: {}", .0.code())]
pub struct Refused(pub lmk_proto::membership::Refusal);

/// A log the service let go, by its reference: its entries are gone, and it cannot start again.
#[derive(Debug, thiserror::Error)]
#[error("the membership service let that log go")]
pub struct Expired(pub [u8; 32]);

/// A service that answers 404 to a route runs another minor. Its text is not shown: a page reads it as the service's.
#[derive(Clone, Debug, thiserror::Error)]
#[error("the membership service at {0} runs another minor")]
pub struct Unsupported(pub String);

/// The domain's service signs with another key than the group's, as a reply that key did not sign, or a directory naming
/// another, shows: the domain's name.
#[derive(Debug, thiserror::Error)]
#[error("the membership service at {0} signs with another key than the group's")]
pub struct WrongDirectory(pub String);
