use serde_json::Value;

/// A failure with a stable `code` for scripts and a message for people.
#[derive(Debug)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
    /// Facts a script may need to go on, such as a submission id.
    pub data: Option<Value>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), data: None }
    }
    /// The input is broken, or an option is wrong.
    pub fn input(message: impl Into<String>) -> Self {
        Self::new("invalid-input", message)
    }
    /// The input may be fine, but `gw` can't handle it.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new("unsupported", message)
    }
    /// A signature or ticket doesn't match what it covers.
    pub fn signature(message: impl Into<String>) -> Self {
        Self::new("invalid-signature", message)
    }
    pub fn network(message: impl Into<String>) -> Self {
        Self::new("network", message)
    }
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }
    /// Says which file or part the failure is about.
    pub fn at(mut self, place: impl std::fmt::Display) -> Self {
        self.message = format!("{place}: {}", self.message);
        self
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl From<openssl::error::ErrorStack> for Error {
    fn from(e: openssl::error::ErrorStack) -> Self {
        Self::new("crypto", format!("OpenSSL failed: {e}"))
    }
}

/// Reads a whole file, naming it when that fails.
pub fn read(path: &std::path::Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::input(format!("{}: {e}", path.display())))
}
