use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    InvalidArgument(String),
    Configuration(String),
    Profile(String),
    Storage(String),
    Permission(String),
    Lifecycle(String),
    Io(String, io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(message) => write!(formatter, "invalid argument: {message}"),
            Error::Configuration(message) => write!(formatter, "configuration error: {message}"),
            Error::Profile(message) => write!(formatter, "profile error: {message}"),
            Error::Storage(message) => write!(formatter, "storage error: {message}"),
            Error::Permission(message) => write!(formatter, "permission error: {message}"),
            Error::Lifecycle(message) => write!(formatter, "lifecycle error: {message}"),
            Error::Io(message, source) => write!(formatter, "{message}: {source}"),
        }
    }
}

impl Error {
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Error::InvalidArgument(message.into())
    }

    pub fn configuration(message: impl Into<String>) -> Self {
        Error::Configuration(message.into())
    }

    pub fn profile(message: impl Into<String>) -> Self {
        Error::Profile(message.into())
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Error::Storage(message.into())
    }

    pub fn permission(message: impl Into<String>) -> Self {
        Error::Permission(message.into())
    }

    pub fn lifecycle(message: impl Into<String>) -> Self {
        Error::Lifecycle(message.into())
    }

    pub fn io(message: impl Into<String>, source: io::Error) -> Self {
        Error::Io(message.into(), source)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
