//! Crate-wide error type.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unexpected end of message")]
    EndOfBuffer,
    #[error("message exceeds the size limit")]
    BufferFull,
    #[error("invalid domain name: {0}")]
    InvalidName(String),
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("timed out")]
    Timeout,
    #[error("{file}:{line}: {msg}")]
    Zone {
        file: String,
        line: usize,
        msg: String,
    },
    #[error("configuration error: {0}")]
    Config(String),
    #[error("resolution failed: {0}")]
    Resolve(String),
    #[error("dnssec: {0}")]
    Dnssec(String),
}

impl Error {
    pub fn malformed(msg: impl Into<String>) -> Self {
        Error::Malformed(msg.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
