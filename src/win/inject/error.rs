use crate::{mem::error::MemError, win::{error::WinError, inject::ntstatus::NtError, sym::error::SymError}};


pub enum InjectError {
    SectionNotFound([u8; 8]),
    TooSmallCodeCave(u64, u64),
    TooSmallDataCave(u64, u64),
    NoCreateThreadNotifyRoutineFound,
    AllocationFail,
    Kernel32NotFound,
    CreateProcessNotFound,
    NtError(NtError),
    Win(WinError),
    Symbol(SymError),
    Memory(MemError),
}

impl std::error::Error for InjectError {}

impl std::fmt::Debug for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl std::fmt::Display for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InjectError::SectionNotFound(section) => write!(f, "section not found: {section:02x?}"),
            InjectError::TooSmallCodeCave(size, required) => write!(f, "too small code cave size: {size} bytes, required: {required} bytes"),
            InjectError::TooSmallDataCave(size, required) => write!(f, "too small data cave size: {size} bytes, required: {required} bytes"),
            InjectError::NoCreateThreadNotifyRoutineFound => write!(f, "no callback routine found in PspCreateThreadNotifyRoutine"),
            InjectError::AllocationFail => write!(f, "failed to allocate memory in process"),
            InjectError::Kernel32NotFound => write!(f, "failed to find kernel32.dll in process"),
            InjectError::CreateProcessNotFound => write!(f, "failed to find CreateProcessW in kernel32.dll"),
            InjectError::NtError(err) => write!(f, "{err}"),
            InjectError::Win(err) => write!(f, "{}", err),
            InjectError::Symbol(err) => write!(f, "{}", err),
            InjectError::Memory(err) => write!(f, "{}", err),
        }
    }
}

impl From<WinError> for InjectError {
    fn from(err: WinError) -> Self {
        InjectError::Win(err)
    }
}

impl From<SymError> for InjectError {
    fn from(err: SymError) -> Self {
        InjectError::Symbol(err)
    }
}

impl From<MemError> for InjectError {
    fn from(err: MemError) -> Self {
        InjectError::Memory(err)
    }
}

impl From<NtError> for InjectError {
    fn from(err: NtError) -> Self {
        InjectError::NtError(err)
    }
}