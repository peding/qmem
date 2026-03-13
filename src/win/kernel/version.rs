use std::mem::offset_of;

use windows_sys::Wdk::System::SystemServices::KUSER_SHARED_DATA;

use crate::{mem::{page::mmu::Mmu, ram::RamReader}, win::{error::WinError, pe::Pe, sym::Symbols}};


#[derive(Debug)]
pub struct OsVersion {
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub build_qfe: u32,
}

impl OsVersion {
    pub fn new(major_version: u32, minor_version: u32, build_number: u32, build_qfe: u32) -> Self {
        Self {
            major_version,
            minor_version,
            build_number,
            build_qfe,
        }
    }

    pub fn from_symbols<R: RamReader>(mmu: &Mmu<R>, ntoskrnl_pe: &Pe, symbols: &Symbols) -> Result<Self, WinError> {
        let build_number = mmu.get_u32(symbols.get_global_addr(ntoskrnl_pe, "NtBuildNumber")?)? & 0xffff;
        let build_qfe = mmu.get_u32(symbols.get_global_addr(ntoskrnl_pe, "NtBuildQfe")?)?;
        let major_version = mmu.get_u32(0xfffff78000000000 + offset_of!(KUSER_SHARED_DATA, NtMajorVersion) as u64)?;
        let minor_version = mmu.get_u32(0xfffff78000000000 + offset_of!(KUSER_SHARED_DATA, NtMinorVersion) as u64)?;

        Ok(Self::new(major_version, minor_version, build_number, build_qfe))
    }
}

impl std::fmt::Display for OsVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.major_version, self.minor_version, self.build_number, self.build_qfe)
    }
}

impl PartialEq for OsVersion {
    fn eq(&self, other: &Self) -> bool {
        self.major_version == other.major_version &&
            self.minor_version == other.minor_version &&
            self.build_number == other.build_number &&
            self.build_qfe == other.build_qfe
    }
}

impl PartialOrd for OsVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        if self.major_version != other.major_version {
            Some(self.major_version.cmp(&other.major_version))
        } else if self.minor_version != other.minor_version {
            Some(self.minor_version.cmp(&other.minor_version))
        } else if self.build_number != other.build_number {
            Some(self.build_number.cmp(&other.build_number))
        } else if self.build_qfe != other.build_qfe {
            Some(self.build_qfe.cmp(&other.build_qfe))
        } else {
            Some(std::cmp::Ordering::Equal)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_equal() {
        assert_eq!(OsVersion::new(10, 1, 2, 3), OsVersion::new(10, 1, 2, 3));
        assert_ne!(OsVersion::new(10, 1, 2, 3), OsVersion::new(10, 1, 2, 4));
    }

    #[test]
    fn test_version_cmp() {
        assert!(OsVersion::new(10, 1, 100, 3) > OsVersion::new(10, 1, 50, 3));
        assert!(OsVersion::new(10, 1, 50, 3) < OsVersion::new(10, 1, 100, 3));
        assert!(OsVersion::new(10, 9999, 9999, 9999) < OsVersion::new(11, 0, 0, 0));
    }
}