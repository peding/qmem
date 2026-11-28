use log::{info, warn};

use crate::mem::{addr::{PhysAddr, VirtAddr}, error::MemError, page::{PageTableEntry, PAGE_TABLE_ENTRIES}, ram::{Ram, RamReader, RamWriter}};


#[derive(Debug)]
pub struct Mmu<'r, R: RamReader> {
    pub ram: &'r R,
    pub dtb: PhysAddr,
}

impl<R: RamReader> Ram for Mmu<'_, R> {
    fn size(&self) -> u64 {
        u64::MAX
    }
    
    fn set_map_list(&mut self, _map_list: crate::mem::mapping::MappingList) {
        unreachable!("unused");
    }

    fn get_map_list(&self) -> &crate::mem::mapping::MappingList {
        unreachable!("unused");
    }

    fn is_in_range(&self, _addr: PhysAddr, _size: u64) -> Result<(), MemError> {
        Ok(())
    }

    fn is_valid(&self, _addr: PhysAddr, _size: u64) -> bool {
        true
    }
}

impl<'r, R: RamReader> Mmu<'r, R> {
    pub fn new(ram: &'r R, dtb: PhysAddr) -> Self {
        assert_eq!(dtb & 0xfff, 0); // must be aligned
        Self { ram, dtb }
    }

    pub fn context_switch(&self, dtb: PhysAddr) -> Self {
        Self {
            ram: self.ram,
            dtb,
        }
    }

    pub fn translate(&self, addr: VirtAddr) -> Result<(PhysAddr, u64), MemError> {
        PageTableEntry::translate(self.ram, self.dtb, addr)
    }
    
    pub fn print_directory_table(&self) {
        Self::print_directory_table_recursive(self.ram, self.dtb, 0, 0);
    }
    
    pub fn print_directory_table_recursive(ram: &R, table_addr: PhysAddr, depth: usize, addr: VirtAddr) {
        let Ok(entries) = ram.get::<[u64; PAGE_TABLE_ENTRIES as usize]>(table_addr) else {
            return;
        };
    
        let page_shift = PageTableEntry::get_page_shift(depth);

        for (i, &entry_value) in entries.iter().enumerate() {
            let entry = PageTableEntry::new(entry_value);
            if !entry.present() {
                continue;
            }
            
            let addr = PageTableEntry::sign_extend_addr(addr + ((i as u64) << page_shift));
            info!("[{i:03}] {}{:016x}: {entry} {entry_value:016x} {:016x}", " ".repeat(depth), addr, entry.addr());

            if depth != 3 && !entry.large_page() {
                if !ram.is_valid(entry.addr(), PAGE_TABLE_ENTRIES * 8) {
                    warn!("     {} invalid memory region ({})", " ".repeat(depth), entry.addr() < ram.size());
                    continue;
                }
                Self::print_directory_table_recursive(ram, entry.addr(), depth + 1, addr);
            }
        }
    }
}

impl<R: RamReader> RamReader for Mmu<'_, R> {
    fn get_u8(&self, addr: VirtAddr) -> Result<u8, MemError> {
        self.ram.get_u8(self.translate(addr)?.0)
    }

    fn get_bytes(&self, mut addr: VirtAddr, mut size: u64) -> Result<Vec<u8>, MemError> {
        let mut bytes = Vec::with_capacity(size as usize);
        
        while size > 0 {
            let (phys_addr, available_size) = self.translate(addr)?;
            
            let buf_size = std::cmp::min(available_size, size);
            if buf_size == 0 {
                return Err(MemError::InvalidVirtRange(addr, size));
            }
            bytes.extend_from_slice(&self.ram.get_bytes(phys_addr, buf_size)?);

            size -= buf_size;
            addr += buf_size;
        }

        Ok(bytes)
    }

    fn get_utf8(&self, mut addr: u64, mut max_len: u64) -> Result<String, MemError> {
        // TODO: improve by "caching" translated address and available size
        let mut bytes = Vec::new();

        'main_loop: while max_len > 0 {
            let (mut phys_addr, available_size) = self.translate(addr)?;

            let buf_size = std::cmp::min(available_size, max_len);
            if buf_size == 0 {
                return Err(MemError::InvalidVirtRange(addr, max_len));
            }

            for _ in 0..buf_size {
                let byte = self.ram.get_u8(phys_addr)?;
                if byte == 0 {
                    break 'main_loop;
                }

                bytes.push(byte);
                phys_addr += 1;
            }
            
            max_len -= buf_size;
            addr += buf_size;
        }

        Ok(String::from_utf8(bytes)?)
    }

    fn get_utf16(&self, mut addr: u64, mut max_len: u64) -> Result<String, MemError> {
        // TODO: improve by "caching" translated address and available size
        let mut bytes = Vec::new();

        'main_loop: while max_len > 0 {
            let (mut phys_addr, available_size) = self.translate(addr)?;

            let buf_size = std::cmp::min(available_size, max_len * 2);
            if buf_size == 0 {
                return Err(MemError::InvalidVirtRange(addr, max_len * 2));
            }

            for _ in (0..buf_size & !1).step_by(2) {
                let word = self.ram.get_u16(phys_addr)?;
                if word == 0 {
                    break 'main_loop;
                }

                bytes.push(word);
                phys_addr += 2;
                max_len -= 1;
                addr += 2;
            }
            if buf_size % 2 == 1 && max_len > 0 {
                let word = self.get_u16(addr)?;
                if word == 0 {
                    break 'main_loop;
                }
                bytes.push(word);
                max_len -= 1;
                addr += 2;
            }
            
        }

        Ok(String::from_utf16(&bytes)?)
    }
}

impl<'r, R: RamReader + RamWriter> RamWriter for Mmu<'r, R> {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        self.ram.set_u8(self.translate(addr)?.0, value)
    }

    fn set_bytes(&self, mut addr: u64, mut bytes: &[u8]) -> Result<(), MemError> {
        while !bytes.is_empty() {
            let (phys_addr, available_size) = self.translate(addr)?;
            
            let buf_size = std::cmp::min(available_size, bytes.len() as u64);
            if buf_size == 0 {
                return Err(MemError::InvalidVirtRange(addr, bytes.len() as u64));
            }
            self.ram.set_bytes(phys_addr, &bytes[..buf_size as usize])?;

            bytes = &bytes[buf_size as usize..];
            addr += buf_size;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::{mapping::Mapping, ram::shm::{ShmRam, tests::init_ram}};

    fn init_mmu<'r>(ram: &'r mut ShmRam) -> (Mmu<'r, ShmRam>, PhysAddr) {
        let dtb = 0x90 * 0x1000;
        let mmu = Mmu::new(ram, dtb);

        let virt_addr_start = 0x100 * 0x1000;
        let table_indexes = PageTableEntry::get_table_indexes(virt_addr_start);
        for i in 0..3 {
            unsafe {
                let ptr = mmu.ram.mmap().add((0x90 + i as usize) * 0x1000 + (table_indexes[i as usize] * 8) as usize) as *mut u64;
                *ptr = PageTableEntry::from_addr((0x91 + i) * 0x1000).0;
            }
        }
        unsafe {
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + (table_indexes[3] * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(0x4000).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 1) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(0x1000).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 2) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(0x3000).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 3) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(0x2000).0;
        }

        (mmu, virt_addr_start)
    }

    #[test]
    fn test_mmu_read() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![Mapping::new(0x80 * 0x1000, 0x90 * 0x1000 - 1, 0x60 * 0x1000)]);
        let (mmu, virt_addr_start) = init_mmu(&mut ram);

        let data = (0..0x1000).collect::<Vec<u32>>();
        unsafe {
            let ptr = mmu.ram.mmap().add(0x1000) as *mut u8;
            ptr.copy_from_nonoverlapping(data.as_ptr() as *const u8, data.len() * 4);
        }
        
        let result = mmu.get::<[u32;0x1000]>(virt_addr_start).map(|b| b.to_vec()).unwrap();
        assert_eq!(result[..0x400], data[0xc00..0x1000]);
        assert_eq!(result[0x400..0x800], data[..0x400]);
        assert_eq!(result[0x800..0xc00], data[0x800..0xc00]);
        assert_eq!(result[0xc00..0x1000], data[0x400..0x800]);

        assert_eq!(mmu.get_u8(0), Err(MemError::NoPageTableEntry(0)));
        assert_eq!(mmu.get_u8(virt_addr_start - 1), Err(MemError::NoPageTableEntry(virt_addr_start - 1)));
        assert_eq!(mmu.get_u8(virt_addr_start + 0x1000 * 4), Err(MemError::NoPageTableEntry(virt_addr_start + 0x1000 * 4)));
        assert_eq!(mmu.get_bytes(virt_addr_start - 1, 3), Err(MemError::NoPageTableEntry(virt_addr_start - 1)));
        assert_eq!(mmu.get_bytes(virt_addr_start + 0x1000 * 4 - 5, 10), Err(MemError::NoPageTableEntry(virt_addr_start + 0x1000 * 4)));
    }

    #[test]
    fn test_mmu_write() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![Mapping::new(0x80 * 0x1000, 0x90 * 0x1000 - 1, 0x60 * 0x1000)]);
        let (mmu, virt_addr_start) = init_mmu(&mut ram);

        assert_eq!(mmu.set_u8(virt_addr_start, 0x90), Ok(()));
        assert_eq!(mmu.get_u8(virt_addr_start), Ok(0x90));

        assert_eq!(mmu.set_u64(virt_addr_start + 0x1000 - 4, 0xc0ffeeb234cc), Ok(()));
        assert_eq!(mmu.get_u64(virt_addr_start + 0x1000 - 4), Ok(0xc0ffeeb234cc));

        let bytes = "expecto patronum".as_bytes();
        assert_eq!(mmu.set_bytes(virt_addr_start + 0x2000 - 8, bytes), Ok(()));
        assert_eq!(mmu.get_bytes(virt_addr_start + 0x2000 - 8, bytes.len() as u64), Ok(bytes.to_vec()));
    }
}