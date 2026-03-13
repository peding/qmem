pub mod iter;
pub mod mmu;

use crate::mem::{addr::{PhysAddr, VirtAddr}, error::MemError, ram::RamReader};


pub const PAGE_TABLE_ENTRIES: u64 = 512;
pub const LAST_PAGE_TABLE_ENTRY: u64 = PAGE_TABLE_ENTRIES - 1;
pub const USER_RANGE: (VirtAddr, VirtAddr) = (0, 0x7fffffffffff);
pub const KERNEL_RANGE: (VirtAddr, VirtAddr) = (0xffff800000000000, 0xffffffffffffffff);
pub const LOADER_MAP_RANGE: (VirtAddr, VirtAddr) = (0xfffff80000000000, 0xffffffffffffffff);

pub struct PageTableEntry(pub u64);

impl PageTableEntry {
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    pub fn from_addr(addr: PhysAddr) -> Self {
        Self(0)
            .set_addr(addr)
            .set_present(true)
    }

    pub fn execute_disable(&self) -> bool {
        (self.0 >> 63) != 0
    }

    pub fn set_execute_disable(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 63)) | ((bit as u64) << 63))
    }

    pub fn global(&self) -> bool {
        ((self.0 >> 8) & 1) != 0
    }

    pub fn set_global(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 8)) | ((bit as u64) << 8))
    }

    pub fn large_page(&self) -> bool {
        ((self.0 >> 7) & 1) != 0
    }

    pub fn set_large_page(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 7)) | ((bit as u64) << 7))
    }

    pub fn dirty(&self) -> bool {
        ((self.0 >> 6) & 1) != 0
    }

    pub fn set_dirty(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 6)) | ((bit as u64) << 6))
    }

    pub fn accessed(&self) -> bool {
        ((self.0 >> 5) & 1) != 0
    }

    pub fn set_accessed(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 5)) | ((bit as u64) << 5))
    }

    pub fn cache_disabled(&self) -> bool {
        ((self.0 >> 4) & 1) != 0
    }

    pub fn set_cache_disabled(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 4)) | ((bit as u64) << 4))
    }

    pub fn write_through(&self) -> bool {
        ((self.0 >> 3) & 1) != 0
    }

    pub fn set_write_through(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 3)) | ((bit as u64) << 3))
    }

    pub fn user(&self) -> bool {
        ((self.0 >> 2) & 1) != 0
    }

    pub fn set_user(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 2)) | ((bit as u64) << 2))
    }

    pub fn writable(&self) -> bool {
        ((self.0 >> 1) & 1) != 0
    }

    pub fn set_writable(self, bit: bool) -> Self {
        Self((self.0 & !(1 << 1)) | ((bit as u64) << 1))
    }

    pub fn present(&self) -> bool {
        (self.0 & 1) != 0
    }

    pub fn set_present(self, bit: bool) -> Self {
        Self((self.0 & !1) | (bit as u64))
    }

    pub fn addr(&self) -> PhysAddr {
        self.0 & 0xf_ffff_ffff_f000
    }

    pub fn set_addr(self, addr: PhysAddr) -> Self {
        Self((self.0 & !0xf_ffff_ffff_f000) | (addr & 0xf_ffff_ffff_f000))
    }

    pub fn sign_extend_addr(addr: VirtAddr) -> VirtAddr {
        if (addr >> 47) & 1 != 0 {
            addr | (0b1111111111111111 << 48)
        } else {
            addr
        }
    }

    pub fn trunc_sign_addr(addr: VirtAddr) -> VirtAddr {
        addr & ((1 << 48) - 1)
    }

    pub fn translate<R: RamReader>(ram: &R, dtb: PhysAddr, addr: VirtAddr) -> Result<(PhysAddr, u64), MemError> {
        let mut table_addr = dtb;
        for (i, &table_index, ) in Self::get_table_indexes(addr).iter().enumerate() {
            let entry = PageTableEntry::new(ram.get_u64(table_addr + 8 * table_index as u64)?);
            //log::trace!("[{i}] entry: {entry} ({:x})", entry.addr());
            if !entry.present() {
                break;
            }
            
            if i == 3 || entry.large_page() {
                let size = Self::get_page_size(i);
                let offset = addr & (size - 1);
                return Ok((entry.addr() | offset, size - offset));
            }

            table_addr = entry.addr();
        }

        Err(MemError::NoPageTableEntry(addr))
    }

    pub fn get_entry_addresses<R: RamReader>(ram: &R, dtb: PhysAddr, addr: VirtAddr) -> Result<Vec<PhysAddr>, MemError> {
        let mut entry_addr_list = Vec::with_capacity(4);
        let mut table_addr = dtb;
        for (i, &table_index, ) in Self::get_table_indexes(addr).iter().enumerate() {
            let entry = PageTableEntry::new(ram.get_u64(table_addr + 8 * table_index as u64)?);
            if !entry.present() {
                break;
            }
            
            entry_addr_list.push(table_addr + 8 * table_index as u64);
            if i == 3 || entry.large_page() {
                return Ok(entry_addr_list);
            }

            table_addr = entry.addr();
        }

        Err(MemError::NoPageTableEntry(addr))
    }

    pub fn get_table_indexes(addr: VirtAddr) -> [u16; 4] {
        [
            ((addr >> Self::get_page_shift(0) as u64) & 0x1ff) as u16,
            ((addr >> Self::get_page_shift(1) as u64) & 0x1ff) as u16,
            ((addr >> Self::get_page_shift(2) as u64) & 0x1ff) as u16,
            ((addr >> Self::get_page_shift(3) as u64) & 0x1ff) as u16,
        ]
    }

    pub fn get_page_size(depth: usize) -> u64 {
        1 << Self::get_page_shift(depth)
    }

    pub fn get_page_shift(depth: usize) -> usize {
        debug_assert!(depth < 4);
        12 + (3 - depth) * 9
    }
}

impl std::fmt::Display for PageTableEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:016x} {}{}{}{}{}{}{}{}{}{}", 
            self.0,
            if self.execute_disable() { "X" } else { "-" },
            if self.global() { "G" } else { "-" },
            if self.large_page() { "S" } else { "-" },
            if self.dirty() { "D" } else { "-" },
            if self.accessed() { "A" } else { "-" },
            if self.cache_disabled() { "C" } else { "-" },
            if self.write_through() { "T" } else { "-" },
            if self.user() { "U" } else { "-" },
            if self.writable() { "W" } else { "-" },
            if self.present() { "P" } else { "-" },
        )
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    /*#[test]
    fn test_entry_encode() {
        for value in [
            0x25828f04c174845, 0x3dcda29f7bdd2589, 0xe4606bc08459559d, 0x1e90e4895d28e934,
            0xb261224643bae62f, 0xd4673d892e58a013, 0x61c57446e28686ec, 0xf6c3307d4cdcee6d
        ] {
            let entry = PageTableEntry::new(value);
            assert_eq!(entry.encode(), value);
        }
    }*/

    #[test]
    fn test_table_indexes() {
        assert_eq!(PageTableEntry::get_table_indexes(0x0), [0, 0, 0, 0]);
        assert_eq!(PageTableEntry::get_table_indexes(0xffffffffffffffff), [511, 511, 511, 511]);
        assert_eq!(PageTableEntry::get_table_indexes(0xffff123456789000), [36, 209, 179, 393]);
        assert_eq!(PageTableEntry::get_table_indexes(0xffff123456789fff), [36, 209, 179, 393]);
    }
}
