use log::info;
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER;

use crate::{mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::{kernel::WindowsKernel, pe::Pe, sym::Symbols}};


#[derive(Debug)]
pub struct AddressSymbol<'a> {
    pub module_name: Option<&'a str>,
    pub section_name: Option<[u8; 8]>,
    pub symbol_name: Option<&'a str>,
    pub offset: u32,
}

impl<'a> AddressSymbol<'a> {
    pub fn new(module_name: Option<&'a str>, section_name: Option<[u8; 8]>, symbol_name: Option<&'a str>, offset: u32) -> Self {
        Self {
            module_name,
            section_name,
            symbol_name,
            offset,
        }
    }
}

impl std::fmt::Display for AddressSymbol<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.module_name, self.symbol_name) {
            (Some(module), Some(symbol)) if self.offset == 0 => write!(f, "{module}:{symbol}"),
            (Some(module), Some(symbol)) => write!(f, "{module}:{symbol} + {:x}", self.offset),
            (Some(module), None) if self.offset == 0 => write!(f, "{module}"),
            (Some(module), None) => write!(f, "{module} + {:x}", self.offset),
            _ => unreachable!(),
        }
    }
}

pub struct SectionLookup {
    pub name: [u8; 8],
    pub addr: VirtAddr,
    pub size: u32,
    pub addr_map: Vec<(VirtAddr, String)>,
}

impl SectionLookup {
    pub fn new(module_addr: VirtAddr, section: &IMAGE_SECTION_HEADER) -> Self {
        Self {
            name: section.Name,
            addr: module_addr + section.VirtualAddress as u64,
            size: section.SizeOfRawData.max(unsafe { section.Misc.VirtualSize }),
            addr_map: Vec::new(),
        }
    }

    pub fn find(&self, addr: VirtAddr) -> Option<AddressSymbol<'_>> {
        if addr < self.addr || self.addr + self.size as u64 <= addr {
            return None;
        }

        let result = match self.addr_map.binary_search_by_key(&addr, |entry| entry.0) {
            Ok(i) => AddressSymbol::new(
                None,
                Some(self.name),
                Some(self.addr_map[i].1.as_ref()),
                (addr - self.addr_map[i].0) as u32
            ),
            Err(i) if i != 0 => AddressSymbol::new(
                None,
                Some(self.name),
                Some(self.addr_map[i - 1].1.as_ref()),
                (addr - self.addr_map[i - 1].0) as u32
            ),
            Err(_) => return None,
        };
        Some(result)
    }
}

pub struct ModuleLookup {
    pub name: Option<String>,
    pub addr: VirtAddr,
    pub size: u32,
    pub sections: Vec<SectionLookup>,
}

impl ModuleLookup {
    pub fn new(name: Option<String>, pe: &Pe, addr_map: Vec<(VirtAddr, String)>) -> Self {
        let mut sections = Vec::with_capacity(pe.section_headers.len());
        for section in pe.section_headers.iter() {
            sections.push(SectionLookup::new(pe.addr, section));
        }
        sections.sort_by_key(|section| section.addr);

        for (addr, name) in addr_map {
            match sections.binary_search_by_key(&addr, |section| section.addr) {
                Ok(i) => {
                    sections[i].addr_map.push((addr, name));
                },
                Err(i) if i != 0 && (sections[i - 1].addr <= addr && addr < sections[i - 1].addr + sections[i - 1].size as u64) => {
                    sections[i - 1].addr_map.push((addr, name));
                },
                Err(_) => panic!("symbol outside sections: {addr:x} ({name})"),
            }
        }

        for section in sections.iter_mut() {
            section.addr_map.sort();
        }

        Self {
            name,
            addr: pe.addr,
            size: pe.size,
            sections,
        }
    }

    pub fn from_symbols(name: Option<String>, pe: &Pe, symbols: &Symbols) -> Self {
        let addr_map = Self::load_symbols(pe, symbols);
        Self::new(name, pe, addr_map)
    }

    pub fn from_exports<R: RamReader>(mmu: &Mmu<R>, name: Option<String>, pe: &Pe) -> Self {
        let addr_map = Self::load_exports(mmu, pe);
        Self::new(name, pe, addr_map)
    }

    pub fn placeholder(name: Option<String>, addr: VirtAddr, size: u32) -> Self {
        Self {
            name,
            addr,
            size,
            sections: Vec::new(),
        }
    }

    fn load_symbols(pe: &Pe, symbols: &Symbols) -> Vec<(VirtAddr, String)> {
        let mut addr_map = Vec::with_capacity(symbols.globals.len());

        for name in symbols.globals.keys() {
            let Ok(addr) = symbols.get_global_addr(pe, name) else { continue };
            addr_map.push((addr, name.clone()));
        }
        addr_map.sort_by_key(|k| k.0);

        addr_map
    }

    fn load_exports<R: RamReader>(mmu: &Mmu<R>, pe: &Pe) -> Vec<(VirtAddr, String)> {
        let Ok(exports) = pe.get_exports(mmu) else {
            return Vec::new();
        };
        let mut addr_map = Vec::with_capacity(exports.len());

        for export in exports {
            addr_map.push((export.addr, export.name));
        }
        addr_map.sort_by_key(|k| k.0);

        addr_map
    }

    pub fn find(&self, addr: VirtAddr) -> Option<AddressSymbol<'_>> {
        if addr < self.addr || self.addr + self.size as u64 <= addr {
            return None;
        }

        let result = match self.sections.binary_search_by_key(&addr, |section| section.addr) {
            Ok(i) => {
                self.sections[i].find(addr)
                    .map(|mut sym| {
                        sym.module_name = self.name.as_deref();
                        sym
                    })
                    .unwrap_or_else(|| AddressSymbol::new(
                            self.name.as_deref(),
                            Some(self.sections[i].name),
                            None,
                            (addr - self.addr) as u32
                    ))
            },
            Err(i) if i != 0 && (self.sections[i - 1].addr <= addr && addr < self.sections[i - 1].addr + self.sections[i - 1].size as u64) => {
                self.sections[i - 1].find(addr)
                    .map(|mut sym| {
                        sym.module_name = self.name.as_deref();
                        sym
                    })
                    .unwrap_or_else(|| AddressSymbol::new(
                        self.name.as_deref(),
                        Some(self.sections[i].name),
                        None,
                        (addr - self.addr) as u32
                    ))
            },
            Err(_) => AddressSymbol::new(
                self.name.as_deref(),
                None,
                None,
                (addr - self.addr) as u32
            ),
        };

        Some(result)
    }
}

#[derive(Default)]
pub struct AddressLookup {
    pub modules: Vec<ModuleLookup>,
}

impl AddressLookup {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn from_kernel_modules<R: RamReader>(mmu: &Mmu<R>, kernel: &WindowsKernel) -> Self {
        let mut lookup = Self::new();

        for module in kernel.get_modules(mmu) {
            let Ok(addr) = module.get_base_addr(mmu) else { continue };
            let pe = match Pe::from_addr(mmu, addr) {
                Ok(pe) => pe,
                Err(err) => {
                    // if it fails to load pe, use placeholder module so it can at least know when the address is in the module
                    let Ok(name) = module.get_base_name(mmu) else {
                        continue;
                    };
                    let Ok(size) = module.get_image_size(mmu) else {
                        continue;
                    };
                    info!("failed to load module {name} at {addr:x}: {err}, using place holder instead");
                    lookup.modules.push(ModuleLookup::placeholder(Some(name), addr, size));
                    continue;
                }
            };

            let name = module.get_base_name(mmu).ok()
                .or_else(|| pe.get_image_name(mmu).ok());

            let module = if let Ok(symbols) = Symbols::from_pe(mmu, &pe) {
                ModuleLookup::from_symbols(name, &pe, &symbols)
            } else {
                ModuleLookup::from_exports(mmu, name, &pe)
            };
            lookup.modules.push(module);
        }
        lookup.modules.sort_by_key(|module| module.addr);
        
        lookup
    }

    pub fn load_module(&mut self, name: Option<String>, pe: &Pe, symbols: &Symbols) {
        let module = ModuleLookup::from_symbols(name, pe, symbols);
        match self.modules.binary_search_by_key(&module.addr, |m| m.addr) {
            Ok(i) => self.modules[i] = module,
            Err(i) => self.modules.insert(i, module),
        }
    }

    pub fn find(&self, addr: VirtAddr) -> Option<AddressSymbol<'_>> {
        match self.modules.binary_search_by_key(&addr, |module| module.addr) {
            Ok(i) => self.modules[i].find(addr),
            Err(i) if i != 0 => self.modules[i - 1].find(addr),
            Err(_) => None,
        }
    }

    pub fn find_exact(&self, addr: VirtAddr) -> Option<AddressSymbol<'_>> {
        self.find(addr)
            .filter(|sym| sym.offset == 0)
    }
}