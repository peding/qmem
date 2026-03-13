use crate::{mem::{addr::VirtAddr, error::MemError}, win::sym::error::SymError};


#[derive(Debug)]
pub enum WinError {
    InvalidPeMagic(u16),
    InvalidLfa(i32),
    InvalidNtSignature(u32),
    OutsideModuleRange(VirtAddr, u32),
    SectionNotFound([u8; 8]),
    Memory(MemError),
    Symbol(SymError),
    ImageNotSupported(u16),
    NoExportName,
    KernelNotFound,
    ScanFailed,
    ObsoleteFeature(String),
    Io(std::io::Error),
}

impl std::error::Error for WinError {}

impl std::fmt::Display for WinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WinError::InvalidPeMagic(magic) => write!(f, "invalid pe magic: {magic:x}"),
            WinError::InvalidLfa(lfa) => write!(f, "invalid lfa value: {lfa:x}"),
            WinError::InvalidNtSignature(signature) => write!(f, "invalid nt signature: {signature:x}"),
            WinError::OutsideModuleRange(addr, size) => write!(f, "address outside module range: {addr:x} ({size} bytes)"),
            WinError::SectionNotFound(section) => write!(f, "section not found: {section:02x?}"),
            WinError::Memory(err) => write!(f, "{}", err),
            WinError::Symbol(err) => write!(f, "{}", err),
            WinError::ImageNotSupported(machine) => write!(f, "image not supported: {machine:x}"),
            WinError::NoExportName => write!(f, "image does not export name"),
            WinError::KernelNotFound => write!(f, "failed to find kernel image"),
            WinError::ScanFailed => write!(f, "scan failed to find dtb"),
            WinError::ObsoleteFeature(name) => write!(f, "obsolete feature: {name}"),
            WinError::Io(err) => write!(f, "{}", err),
        }
    }
}

impl From<MemError> for WinError {
    fn from(err: MemError) -> Self {
        WinError::Memory(err)
    }
}

impl From<SymError> for WinError {
    fn from(err: SymError) -> Self {
        WinError::Symbol(err)
    }
}

impl From<std::io::Error> for WinError {
    fn from(err: std::io::Error) -> Self {
        WinError::Io(err)
    }
}