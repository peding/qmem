use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{kernel::list::ListEntryIterator, pe::Pe, str::get_unicode_string, sym::{error::SymError, Symbols}}};

pub struct ModuleOffsets {
    pub ps_loaded_module_list: VirtAddr,
    pub dll_base_offset: u16,
    pub full_dll_name_offset: u16,
    pub base_dll_name_offset: u16,
    pub size_of_image_offset: u16,
    pub entry_point_offset: u16,
    pub next_offset: u16,
}

impl ModuleOffsets {
    pub fn from_symbols(ntoskrnl_pe: &Pe, symbols: &Symbols) -> Result<Self, SymError> {
        let ps_loaded_module_list = symbols.get_global_addr(ntoskrnl_pe, "PsLoadedModuleList")?;

        let dll_base_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "DllBase")?.try_into().expect("offset overflow");
        let full_dll_name_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "FullDllName")?.try_into().expect("offset overflow");
        let base_dll_name_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "BaseDllName")?.try_into().expect("offset overflow");
        let size_of_image_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "SizeOfImage")?.try_into().expect("offset overflow");
        let entry_point_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "EntryPoint")?.try_into().expect("offset overflow");

        // TODO: support InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks
        let next_offset = symbols.get_offset("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks")?.try_into().expect("offset overflow");

        Ok(Self {
            ps_loaded_module_list,
            dll_base_offset,
            full_dll_name_offset,
            base_dll_name_offset,
            size_of_image_offset,
            entry_point_offset,
            next_offset,
        })
    }
}

pub struct Module<'o> {
    pub addr: VirtAddr,
    offsets: &'o ModuleOffsets
}

impl<'o> Module<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o ModuleOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_base_addr<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        mmu.get_u64(self.addr + self.offsets.dll_base_offset as u64)
    }

    pub fn get_full_name<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, MemError> {
        get_unicode_string(mmu, self.addr + self.offsets.full_dll_name_offset as u64)
    }

    pub fn get_base_name<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, MemError> {
        get_unicode_string(mmu, self.addr + self.offsets.base_dll_name_offset as u64)
    }

    pub fn get_image_size<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.addr + self.offsets.size_of_image_offset as u64)
    }

    pub fn get_entry_point<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        mmu.get_u64(self.addr + self.offsets.entry_point_offset as u64)
    }
}

pub struct ModuleIterator<'r, 'o, R: RamReader> {
    iter: ListEntryIterator<'r, R>,
    offsets: &'o ModuleOffsets,
}

impl<'r, 'o, R: RamReader> ModuleIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, offsets: &'o ModuleOffsets) -> Self {
        Self {
            iter: ListEntryIterator::new(mmu, offsets.ps_loaded_module_list, offsets.next_offset),
            offsets,
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for ModuleIterator<'r, 'o, R> {
    type Item = Module<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter
            .next()
            .map(|addr| {
                Module {
                    addr,
                    offsets: self.offsets,
                }
            })
    }
}