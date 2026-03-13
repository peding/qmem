pub mod scan;
pub mod task;

use log::{debug, info};

use crate::{linux::{error::LinuxError, kernel::{scan::{scan_dtb, scan_dtb_fallback}, task::TaskOffsets}, sym::Symbols}, mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}};


pub struct LinuxKernel {
    pub symbols: Symbols,
    pub text_addr: VirtAddr,

    pub task_offsets: TaskOffsets,
}

impl LinuxKernel {
    pub fn from_scan<'r, R: RamReader>(ram: &'r R, isf_path: &str) -> Result<(Self, Mmu<'r, R>), LinuxError> {
        let symbols = Symbols::from_path(isf_path)?;

        let (dtb, text_addr) = scan_dtb(ram, &symbols)
            .or_else(|| {
                debug!("failed to find dtb, using fallback method");
                scan_dtb_fallback(ram, &symbols)
            })
            .ok_or(LinuxError::ScanFailed)?;
        info!("dtb: {dtb:x} kernel text addr: {text_addr:x?}");

        let task_offsets = TaskOffsets::from_symbols(&symbols, text_addr)?;

        let kernel = Self {
            symbols,
            text_addr,
            task_offsets,
        };
        let mmu = Mmu::new(ram, dtb);

        Ok((kernel, mmu))
    }
}