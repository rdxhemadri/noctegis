use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by Noctegis core and CLI.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    PlainIo(#[from] std::io::Error),

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Noctegis is not initialized at {0} (run `noctegis init` first)")]
    NotInitialized(String),

    #[error("invalid decoy request: {0}")]
    Decoy(String),

    #[error("sandbox error: {0}")]
    Sandbox(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("audit error: {0}")]
    Audit(String),

    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
