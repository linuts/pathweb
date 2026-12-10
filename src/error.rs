//! Error types for the library boundary.
//!
//! Probe failures stay distinct from storage failures so the CLI can print the
//! CAP_NET_RAW hint without parsing strings, and so a database problem is not
//! mistaken for a network problem.

use crate::probe::ProbeError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Probe(#[from] ProbeError),
    #[error("config error: {0}")]
    Config(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

pub type Result<T> = std::result::Result<T, Error>;
