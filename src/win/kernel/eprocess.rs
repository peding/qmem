use windows_sys::Win32::Foundation::STILL_ACTIVE;

use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{kernel::{ethread::{EThreadIterator, EThreadOffsets}, handle::{HandleIterator, HandleOffsets}, list::ListEntryIterator, vad::{Vad, VadOffsets}}, pe::Pe, str::get_unicode_string, sym::{error::SymError, Symbols}}};


pub struct EProcessOffsets {
    pub ps_active_process_head: VirtAddr,
    pub pid_offset: u16,
    pub dtb_offset: u16,
    pub image_file_name_offset: u16,
    pub exit_status_offset: u16,
    pub next_offset: u16,
    pub se_audit_process_creation_info_offset: u16,
    pub thread_list_head_offset: u16,
    pub object_table_offset: u16,
}

impl EProcessOffsets {
    pub fn from_symbols(ntoskrnl_pe: &Pe, symbols: &Symbols) -> Result<Self, SymError> {
        let ps_active_process_head = symbols.get_global_addr(ntoskrnl_pe, "PsActiveProcessHead")?;

        let pid_offset = symbols.get_offset("_EPROCESS", "UniqueProcessId")?.try_into().expect("offset overflow");
        let dtb_offset = symbols.get_child_offset("_EPROCESS", &["Pcb", "DirectoryTableBase"])?.try_into().expect("offset overflow");
        let image_file_name_offset = symbols.get_offset("_EPROCESS", "ImageFileName")?.try_into().expect("offset overflow");
        let exit_status_offset = symbols.get_offset("_EPROCESS", "ExitStatus")?.try_into().expect("offset overflow");
        let next_offset = symbols.get_offset("_EPROCESS", "ActiveProcessLinks")?.try_into().expect("offset overflow");
        let se_audit_process_creation_info_offset = symbols.get_offset("_EPROCESS", "SeAuditProcessCreationInfo")?.try_into().expect("offset overflow");

        let thread_list_head_offset = symbols.get_offset("_EPROCESS", "ThreadListHead")?.try_into().expect("offset overflow");
        let object_table_offset = symbols.get_offset("_EPROCESS", "ObjectTable")?.try_into().expect("offset overflow");

        Ok(Self {
            ps_active_process_head,
            pid_offset,
            dtb_offset,
            exit_status_offset,
            image_file_name_offset,
            next_offset,
            se_audit_process_creation_info_offset,
            thread_list_head_offset,
            object_table_offset,
        })
    }
}

pub struct EProcess<'o> {
    pub addr: VirtAddr,
    offsets: &'o EProcessOffsets,
}

impl<'o> EProcess<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o EProcessOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_pid<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        mmu.get_u64(self.addr + self.offsets.pid_offset as u64)
    }

    pub fn get_dtb<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        mmu.get_u64(self.addr + self.offsets.dtb_offset as u64)
    }

    pub fn get_image_file_name<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, MemError> {
        mmu.get_utf8(
            self.addr + self.offsets.image_file_name_offset as u64,
            15
        )
    }

    pub fn get_path<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, MemError> {
        let uni_str_ptr = mmu.get_u64(self.addr + self.offsets.se_audit_process_creation_info_offset as u64)?;
        get_unicode_string(mmu, uni_str_ptr)
    }

    pub fn get_exit_status<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.addr + self.offsets.exit_status_offset as u64)
    }

    pub fn is_alive<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<bool, MemError> {
        Ok(self.get_exit_status(mmu)? == STILL_ACTIVE as u32)
    }

    pub fn get_threads<'to, 'r, R: RamReader>(&self, mmu: &'r Mmu<R>, ethread_offsets: &'to EThreadOffsets) -> EThreadIterator<'r, 'to, R> {
        let ethread_list_addr = self.addr + self.offsets.thread_list_head_offset as u64;
        EThreadIterator::new(mmu, ethread_offsets, ethread_list_addr)
    }

    pub fn get_handles<'ho, 'r, R: RamReader>(&self, mmu: &'r Mmu<R>, handle_offsets: &'ho HandleOffsets) -> Result<HandleIterator<'r, 'ho, R>, MemError> {
        let handle_table_addr = mmu.get_u64(self.addr + self.offsets.object_table_offset as u64)?;
        HandleIterator::new(mmu, handle_offsets, handle_table_addr)
    }

    pub fn get_vads<'vo, 'r, R: RamReader>(&self, mmu: &'r Mmu<'r, R>, vad_offsets: &'vo VadOffsets) -> Result<impl Iterator<Item = Vad<'vo>>, MemError> {
        Vad::get_vads(mmu, self.addr, vad_offsets)
    }
}

pub struct EProcessIterator<'r, 'o, R: RamReader> {
    iter: ListEntryIterator<'r, R>,
    offsets: &'o EProcessOffsets,
}

impl<'r, 'o, R: RamReader> EProcessIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, offsets: &'o EProcessOffsets) -> Self {
        Self {
            iter: ListEntryIterator::new(mmu, offsets.ps_active_process_head, offsets.next_offset),
            offsets,
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for EProcessIterator<'r, 'o, R> {
    type Item = EProcess<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter
            .next()
            .map(|addr| {
                EProcess {
                    addr,
                    offsets: self.offsets,
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use crate::{mem::{page::mmu::Mmu, ram::cache::tests::load_test_dump}, win::kernel::WindowsKernel};

    #[test]
    fn test_eprocess_addr() {
        let (cache_ram, dtb, kernel_addr) = load_test_dump("eprocess.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());
        let kernel = WindowsKernel::from_mmu(&mmu, kernel_addr.unwrap()).unwrap();

        let mut iter = kernel.get_processes(&mmu);

        for eprocess_addr in [
            0xffffd78f6c693040, 0xffffd78f6c71b080, 0xffffd78f6e549040,
            0xffffd78f6f9cd140, 0xffffd78f6fcbc080, 0xffffd78f6fcc9080,
            0xffffd78f6fd0d080, 0xffffd78f6fdaa080, 0xffffd78f6fdce080
        ] {
            assert_eq!(iter.next().unwrap().addr, eprocess_addr);
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_eprocess_pid() {
        let (cache_ram, dtb, kernel_addr) = load_test_dump("eprocess.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());
        let kernel = WindowsKernel::from_mmu(&mmu, kernel_addr.unwrap()).unwrap();

        let mut iter = kernel.get_processes(&mmu);

        for pid in [0x4, 0x60, 0x1b0, 0x260, 0x2a8, 0x2b8, 0x2e8, 0x330, 0x338] {
            assert_eq!(iter.next().unwrap().get_pid(&mmu), Ok(pid));
        }
        assert!(iter.next().is_none());
    }

    #[test]
    fn test_eprocess_path() {
        let (cache_ram, dtb, kernel_addr) = load_test_dump("eprocess.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());
        let kernel = WindowsKernel::from_mmu(&mmu, kernel_addr.unwrap()).unwrap();

        let mut iter = kernel.get_processes(&mmu);

        for path in [
            "",
            "Registry",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\smss.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\csrss.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\wininit.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\csrss.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\winlogon.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\bootim.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\fontdrvhost.exe",
        ] {
            assert_eq!(iter.next().unwrap().get_path(&mmu), Ok(path.to_string()));
        }
        assert!(iter.next().is_none());
    }
}