pub mod module;
pub mod vad;
pub mod eprocess;
pub mod scan;
pub mod list;
pub mod ethread;
pub mod handle;
pub mod version;
pub mod tree;
pub mod heap;

use log::{debug, info};

use crate::{mem::{addr::VirtAddr, page::{iter::{PageIterator, PageIteratorRange}, mmu::Mmu, KERNEL_RANGE, LOADER_MAP_RANGE}, ram::RamReader},win::{error::WinError, kernel::{eprocess::{EProcessIterator, EProcessOffsets}, ethread::EThreadOffsets, handle::{HandleOffsets, HandleTableIterator}, heap::HeapOffsets, module::{ModuleIterator, ModuleOffsets}, scan::scan_dtb, vad::VadOffsets, version::OsVersion}, pe::Pe, sym::{error::SymError, lookup::AddressLookup, Symbols}}};


pub struct WindowsKernel {
    pub pe: Pe,
    pub symbols: Symbols,
    pub version: OsVersion,

    pub eprocess_offsets: EProcessOffsets,
    pub ethread_offsets: EThreadOffsets,
    pub module_offsets: ModuleOffsets,
    pub vad_offsets: VadOffsets,
    pub handle_offsets: HandleOffsets,
    pub heap_offsets: HeapOffsets,
}

impl WindowsKernel {
    pub fn from_scan<R: RamReader>(ram: &R) -> Result<(Self, Mmu<'_, R>), WinError> {
        let (dtb, entry_point) = scan_dtb(ram)?;
        info!("dtb: {dtb:x} entry_point: {entry_point:x?}");
        let entry_point = entry_point.unwrap_or(KERNEL_RANGE.0);

        let mmu = Mmu::new(ram, dtb);
        let kernel = Self::from_mmu(&mmu, entry_point)?;
                
        Ok((kernel, mmu))
    }

    pub fn from_mmu<R: RamReader>(mmu: &Mmu<R>, kernel_range_addr: VirtAddr) -> Result<Self, WinError> {
        let pe = Self::find_ntoskrnl(mmu, kernel_range_addr).ok()
            .or_else(|| Self::find_ntoskrnl_fallback(mmu).ok())
            .ok_or(WinError::KernelNotFound)?;
        info!("ntoskrnl.exe: {:x}", pe.addr);

        let symbols = Symbols::from_pe(mmu, &pe)?;
        let version = OsVersion::from_symbols(mmu, &pe, &symbols)?;
        info!("nt version: {version}");

        let eprocess_offsets = EProcessOffsets::from_symbols(&pe, &symbols)?;
        let ethread_offsets = EThreadOffsets::from_symbols(&symbols)?;
        let module_offsets = ModuleOffsets::from_symbols(&pe, &symbols)?;
        let vad_offsets = VadOffsets::from_symbols(&symbols)?;
        let handle_offsets = HandleOffsets::from_symbols(mmu, &pe, &symbols)?;
        let heap_offsets = HeapOffsets::from_symbols(mmu, &pe, &symbols, &version)?;

        Ok(Self {
            pe,
            symbols,
            version,
            eprocess_offsets,
            ethread_offsets,
            module_offsets,
            vad_offsets,
            handle_offsets,
            heap_offsets,
        })
    }

    fn find_ntoskrnl<R: RamReader>(mmu: &Mmu<R>, start_addr: VirtAddr) -> Result<Pe, WinError> {
        for (mut addr, offset_dec) in [(start_addr & !0x1fffff, 0x200000), (start_addr & !0xfff, 0x1000)] {
            while addr >= KERNEL_RANGE.0 && start_addr - addr <= 32 * 1024 * 1024 {
                if let Ok(pe) = Pe::from_addr(mmu, addr) && pe.get_image_name(mmu).ok().as_deref() == Some("ntoskrnl.exe") {
                    return Ok(pe);
                }
                addr -= offset_dec;
            }
        }

        Err(WinError::KernelNotFound)
    }

    fn find_ntoskrnl_fallback<R: RamReader>(mmu: &Mmu<R>) -> Result<Pe, WinError> {
        debug!("failed to find ntoskrnl, using fallback method");
        PageIterator::from_range(mmu.ram, mmu.dtb, LOADER_MAP_RANGE.0, LOADER_MAP_RANGE.1)
            .filter(|region| !region.permission.executable && !region.permission.writable)
            .flat_map(|region| (region.start..region.start + region.size).step_by(0x1000))
            .filter_map(|start| Pe::from_addr( mmu, start).ok())
            .find(|pe| pe.get_image_name(mmu).ok().as_deref() == Some("ntoskrnl.exe"))
            .ok_or(WinError::KernelNotFound)
    }

    pub fn get_global_addr(&self, global_name: &str) -> Result<VirtAddr, SymError> {
        self.symbols.get_global_addr(&self.pe, global_name)
    }

    pub fn get_processes<'r, 'o, R: RamReader>(&'o self, mmu: &'r Mmu<R>) -> EProcessIterator<'r, 'o, R> {
        EProcessIterator::new(mmu, &self.eprocess_offsets)
    }

    pub fn get_modules<'r, 'o, R: RamReader>(&'o self, mmu: &'r Mmu<R>) -> ModuleIterator<'r, 'o, R> {
        ModuleIterator::new(mmu, &self.module_offsets)
    }

    pub fn get_handle_tables<'r, 'o, R: RamReader>(&'o self, mmu: &'r Mmu<R>) -> HandleTableIterator<'r, 'o, R> {
        HandleTableIterator::new(mmu, &self.handle_offsets)
    }

    pub fn get_address_lookup_table<R: RamReader>(&self, mmu: &Mmu<R>) -> AddressLookup {
        AddressLookup::from_kernel_modules(mmu, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::ram::cache::tests::load_test_dump;

    #[test]
    fn test_find_ntoskrnl() {
        let (cache_ram, dtb, kernel_addr) = load_test_dump("find_ntoskrnl.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());

        let pe = WindowsKernel::find_ntoskrnl(&mmu, kernel_addr.unwrap()).expect("failed to find ntoskrnl");
        assert_eq!(pe.addr, 0xfffff805b4c00000);
        assert_eq!(pe.get_image_name(&mmu).unwrap(), "ntoskrnl.exe");
    }

    #[test]
    fn test_find_ntoskrnl_fallback() {
        let (cache_ram, dtb, _) = load_test_dump("find_ntoskrnl_fallback.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());

        let pe = WindowsKernel::find_ntoskrnl_fallback(&mmu).expect("failed to find ntoskrnl");
        assert_eq!(pe.addr, 0xfffff80685400000);
        assert_eq!(pe.get_image_name(&mmu).unwrap(), "ntoskrnl.exe");
    }

    #[test]
    fn test_kernel_from_mmu() {
        let (cache_ram, dtb, kernel_addr) = load_test_dump("kernel_from_mmu.qdmp");
        let mmu = Mmu::new(&cache_ram, dtb.unwrap());

        let kernel = WindowsKernel::from_mmu(&mmu, kernel_addr.unwrap()).expect("failed to get kernel");
        assert_eq!(kernel.pe.addr, 0xfffff805b4c00000);
        assert_eq!(kernel.pe.get_image_name(&mmu).unwrap(), "ntoskrnl.exe");
        assert_eq!(kernel.version, OsVersion::new(10, 0, 26200, 6584));
    }
}