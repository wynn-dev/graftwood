use std::fmt;
use std::io;
use std::path::PathBuf;

/// Result type used throughout `gw-package`.
pub type Result<T> = std::result::Result<T, PackageError>;

/// Errors produced when building, verifying, or unpacking Apple packages.
///
/// Unsupported inputs are always returned as hard errors, never warnings.
#[derive(Debug)]
pub enum PackageError {
    /// Underlying I/O error.
    Io { context: String, source: io::Error },
    /// Input is structurally invalid, corrupted, or truncated.
    InvalidFormat {
        format: &'static str,
        message: String,
    },
    /// Input uses a feature, file type, or option that is not supported.
    Unsupported { message: String },
    /// Input bundle (`.app` or similar) is missing required files or metadata.
    InvalidBundle { path: PathBuf, message: String },
    /// Mach-O thin or universal binary error.
    InvalidMachO { message: String },
    /// Signing hook failed.
    Signing { message: String },
}

impl PackageError {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn invalid_format(format: &'static str, message: impl Into<String>) -> Self {
        Self::InvalidFormat {
            format,
            message: message.into(),
        }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported {
            message: message.into(),
        }
    }

    pub fn invalid_bundle(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::InvalidBundle {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn invalid_macho(message: impl Into<String>) -> Self {
        Self::InvalidMachO {
            message: message.into(),
        }
    }

    pub fn signing(message: impl Into<String>) -> Self {
        Self::Signing {
            message: message.into(),
        }
    }
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::InvalidFormat { format, message } => {
                write!(f, "invalid {format}: {message}")
            }
            Self::Unsupported { message } => write!(f, "unsupported input: {message}"),
            Self::InvalidBundle { path, message } => {
                write!(f, "invalid bundle {}: {message}", path.display())
            }
            Self::InvalidMachO { message } => write!(f, "invalid Mach-O: {message}"),
            Self::Signing { message } => write!(f, "signing error: {message}"),
        }
    }
}

impl std::error::Error for PackageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
