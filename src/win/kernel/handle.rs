use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{error::WinError, kernel::list::ListEntryIterator, pe::Pe, str::get_unicode_string, sym::Symbols}};


pub struct HandleOffsets {
    pub handle_table_list_head: VirtAddr,
    pub ob_type_index_table: VirtAddr,
    pub ob_header_cookie: u32,

    pub next_offset: u16,
    pub pid_offset: u16,
    pub next_handle_needing_pool_offset: u16,
    pub table_code_offset: u16,

    pub type_index_offset: u16,
    pub body_offset: u16,
    pub type_name_offset: u16,
}

impl HandleOffsets {
    pub fn from_symbols<R: RamReader>(mmu: &Mmu<R>, ntoskrnl_pe: &Pe, symbols: &Symbols) -> Result<Self, WinError> {
        let handle_table_list_head = symbols.get_global_addr(ntoskrnl_pe, "HandleTableListHead")?;
        let ob_type_index_table = symbols.get_global_addr(ntoskrnl_pe, "ObTypeIndexTable")?;
        let ob_header_cookie = mmu.get_u32(symbols.get_global_addr(ntoskrnl_pe, "ObHeaderCookie")?)?;
        
        let next_offset = symbols.get_offset("_HANDLE_TABLE", "HandleTableList")?.try_into().expect("offset overflow");
        let pid_offset = symbols.get_offset("_HANDLE_TABLE", "UniqueProcessId")?.try_into().expect("offset overflow");
        let next_handle_needing_pool_offset = symbols.get_offset("_HANDLE_TABLE", "NextHandleNeedingPool")?.try_into().expect("offset overflow");
        let table_code_offset = symbols.get_offset("_HANDLE_TABLE", "TableCode")?.try_into().expect("offset overflow");

        let type_index_offset = symbols.get_offset("_OBJECT_HEADER", "TypeIndex")?.try_into().expect("offset overflow");
        let body_offset = symbols.get_offset("_OBJECT_HEADER", "Body")?.try_into().expect("offset overflow");
        let type_name_offset = symbols.get_offset("_OBJECT_TYPE", "Name")?.try_into().expect("offset overflow");

        Ok(Self {
            handle_table_list_head,
            ob_type_index_table,
            ob_header_cookie,
            next_offset,
            pid_offset,
            next_handle_needing_pool_offset,
            table_code_offset,
            type_index_offset,
            body_offset,
            type_name_offset,
        })
    }
}

pub struct HandleTable<'o> {
    pub addr: VirtAddr,
    offsets: &'o HandleOffsets,
}

impl<'o> HandleTable<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o HandleOffsets) -> Self {
        Self {
            addr,
            offsets
        }
    }

    pub fn get_pid<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.addr + self.offsets.pid_offset as u64)
    }

    pub fn get_next_handle_needing_pool<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.addr + self.offsets.next_handle_needing_pool_offset as u64)
    }

    pub fn get_table_code<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        mmu.get_u64(self.addr + self.offsets.table_code_offset as u64)
    }
}

pub struct HandleTableIterator<'r, 'o, R: RamReader> {
    iter: ListEntryIterator<'r, R>,
    offsets: &'o HandleOffsets,
}

impl<'r, 'o, R: RamReader> HandleTableIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, offsets: &'o HandleOffsets) -> Self {
        Self {
            iter: ListEntryIterator::new(mmu, offsets.handle_table_list_head, offsets.next_offset),
            offsets,
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for HandleTableIterator<'r, 'o, R> {
    type Item = HandleTable<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter
            .next()
            .map(|addr| HandleTable::new(addr, self.offsets))
    }
}

pub struct Handle<'o> {
    pub value: u32,
    pub addr: VirtAddr,
    pub object_header_addr: VirtAddr,
    offsets: &'o HandleOffsets,
}

impl<'o> Handle<'o> {
    pub fn object_addr(&self) -> VirtAddr {
        self.object_header_addr + self.offsets.body_offset as u64
    }

    pub fn get_granted_access<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        Ok(mmu.get_u32(self.addr + 8)? & 0x1ffffff)
    }

    pub fn get_type_index<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        Ok(mmu.get_u8(self.object_header_addr + self.offsets.type_index_offset as u64)? ^ self.offsets.ob_header_cookie as u8 ^ (self.object_header_addr >> 8) as u8)
    }

    pub fn get_type_name<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, MemError> {
        let object_type_addr = mmu.get_u64(self.offsets.ob_type_index_table + self.get_type_index(mmu)? as u64 * 8)?;
        get_unicode_string(mmu, object_type_addr + self.offsets.type_name_offset as u64)
    }
}

pub struct HandleIterator<'r, 'o, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    table_code: u64,
    handle_value: u32,
    length: u32,
    offsets: &'o HandleOffsets,
}

impl<'r, 'o, R: RamReader> HandleIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, handle_offsets: &'o HandleOffsets, handle_table_addr: VirtAddr) -> Result<Self, MemError> {
        let handle_table = HandleTable::new(handle_table_addr, handle_offsets);

        Ok(Self {
            mmu,
            table_code: handle_table.get_table_code(mmu)?,
            handle_value: 0,
            length: handle_table.get_next_handle_needing_pool(mmu)?,
            offsets: handle_table.offsets,
        })
    }

    pub fn from_handle_table(mmu: &'r Mmu<R>, handle_table: &'o HandleTable) -> Result<Self, MemError> {
        Self::new(mmu, handle_table.offsets, handle_table.addr)
    }
}

impl<'r, 'o, R: RamReader> Iterator for HandleIterator<'r, 'o, R> {
    type Item = Result<Handle<'o>, MemError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.handle_value < self.length {
            let handle_value = self.handle_value as u64;
            self.handle_value += 4;

            let handle_addr = match self.table_code & 3 {
                1 => {
                    match self.mmu.get_u64(self.table_code - 1 + 8 * (handle_value >> 10)) {
                        Ok(value) => value + 4 * (handle_value & 0x3ff),
                        Err(err) => return Some(Err(err)),
                    }
                },
                2|3 => {
                    let value = match self.mmu.get_u64(self.table_code - 2 + 8 * (handle_value >> 19)) {
                        Ok(value) => value + 4 * (handle_value & 0x3ff),
                        Err(err) => return Some(Err(err)),
                    };
                    match self.mmu.get_u64(value + 8 * ((handle_value >> 10) & 0x1ff)) {
                        Ok(value) => value + 4 * (handle_value & 0x3ff),
                        Err(err) => return Some(Err(err)),
                    }
                },
                _ => self.table_code + 4 * handle_value,
            };
            let entry_value = match self.mmu.get_u64(handle_addr) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            if entry_value == 0 {
                continue;
            }

            let object_header_addr = (entry_value as i64 >> 16) as u64 & !0xf;

            return Some(Ok(Handle {
                value: handle_value as u32,
                addr: handle_addr,
                object_header_addr,
                offsets: self.offsets,
            }));
        }

        None
    }
}

