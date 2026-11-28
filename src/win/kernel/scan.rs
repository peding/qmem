use log::info;

use crate::{mem::{addr::{PhysAddr, VirtAddr}, page::{PageTableEntry, mmu::Mmu}, ram::RamReader}, win::error::WinError};


pub fn scan_dtb(ram: &impl RamReader) -> Result<(PhysAddr, Option<VirtAddr>), WinError> {
    scan_low_stub(ram).map(|(dtb, kernel_addr)| (dtb, Some(kernel_addr)))
        .or_else(|| scan_pml4(ram).map(|dtb| (dtb, None)))
        .ok_or(WinError::ScanFailed)
}

pub fn scan_low_stub(ram: &impl RamReader) -> Option<(PhysAddr, VirtAddr)> {
    // scan for the frame that contains HalpLowStub (PROCESSOR_START_BLOCK)
    // https://github.com/ufrisk/MemProcFS/blob/master/vmm/vmmwininit.c
    // http://publications.alex-ionescu.com/Recon/ReconBru%202017%20-%20Getting%20Physical%20with%20USB%20Type-C,%20Windows%2010%20RAM%20Forensics%20and%20UEFI%20Attacks.pdf
    info!("scan for low stub in 1mb memory range");
    for addr in (0..0x100000).step_by(0x1000) {
        // verify PROCESSOR_START_BLOCK.Jmp.OpCode == 0xe9 (jmp)
        // and PROCESSOR_START_BLOCK.Jmp.Offset points to 16-byte aligned address within the same frame
        let jmp = ram.get_u32(addr).ok()?;
        let offset = jmp >> 8;
        if jmp & 0xff != 0xe9 || offset & 0xf != 0xd || offset >= 0x1000 {
            continue;
        }
        // verify PROCESSOR_START_BLOCK.CompletionFlag == 1
        if ram.get_u32(addr + 4).ok()? != 1 {
            continue;
        }
        // verify PROCESSOR_START_BLOCK.SpecialRegisters.Cr3 is page aligned
        let dtb = ram.get_u64(addr + 0x0a0).ok()?;
        if dtb & 0xfff != 0 {
            continue;
        }
        // verify PROCESSOR_START_BLOCK.SelfMap points at the page address of HalpLowStub
        let self_map = ram.get_u64(addr + 0x078).ok()?;
        let Ok((frame, _)) = Mmu::new(ram, dtb).translate(self_map) else {
            continue;
        };
        if addr != frame {
            continue;
        }
        // get PROCESSOR_START_BLOCK.ContextFrame.Rip (should be KiSystemStartup)
        let entry_point = ram.get_u64(addr + 0x90 + 0xf0 + 0xf8).ok()?;

        return Some((dtb, entry_point));
    }

    None
}

pub fn scan_pml4(ram: &impl RamReader) -> Option<PhysAddr> {
    info!("scan for pml4 in 2mb memory range");
    for addr in (0..0x200000).step_by(0x1000).rev().map(|addr| addr as u64) {
        for i in 256..512 {
            let entry = PageTableEntry::new(ram.get_u64(addr + i * 8).ok()?);
            if entry.addr() == addr && entry.writable() && entry.present() && entry.execute_disable() {
                return Some(addr)
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::ram::cache::tests::load_test_dump;

    #[test]
    fn test_scan_low_1mb() {
        let (cache_ram, expected_dtb, kernel_addr) = load_test_dump("scan_low_1mb.qdmp");

        let (dtb, entry_point) = scan_low_stub(&cache_ram).expect("failed to find dtb/kernel_addr_range");
        assert_eq!(dtb, expected_dtb.unwrap());
        assert!(entry_point.abs_diff(kernel_addr.unwrap()) < 30 * 1024 * 1024);
    }
}