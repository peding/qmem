use crate::linux::sym::SymError;


#[derive(Debug)]
pub enum LinuxError {
    ScanFailed,
    Symbol(SymError),
}

impl std::error::Error for LinuxError {}

impl std::fmt::Display for LinuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinuxError::ScanFailed => write!(f, "scan failed to find dtb"),
            LinuxError::Symbol(err) => write!(f, "{err}"),
        }
    }
}

impl From<SymError> for LinuxError {
    fn from(err: SymError) -> Self {
        LinuxError::Symbol(err)
    }
}