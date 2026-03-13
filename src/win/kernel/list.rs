use crate::mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader};

pub struct ListEntryIterator<'r, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    start_list_addr: VirtAddr,
    next_list_addr: VirtAddr,
    next_offset: u16,
}

impl<'r, R: RamReader> ListEntryIterator<'r, R> {
    pub fn new(mmu: &'r Mmu<R>, start_list_addr: VirtAddr, next_offset: u16) -> Self {
        Self {
            mmu,
            start_list_addr,
            next_list_addr: start_list_addr,
            next_offset,
        }
    }
}

impl<'r, R: RamReader> Iterator for ListEntryIterator<'r, R> {
    type Item = VirtAddr;

    fn next(&mut self) -> Option<Self::Item> {
        if let Ok(next_addr) = self.mmu.get_u64(self.next_list_addr) && next_addr != self.start_list_addr && next_addr != 0 {
            self.next_list_addr = next_addr;
            Some(next_addr - self.next_offset as u64)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{mem::{page::mmu::Mmu, ram::{cache::tests::create_1gb_identity_paging, RamWriter}}, win::kernel::list::ListEntryIterator};

    #[test]
    pub fn test_list_entry() {
        let cache_ram = create_1gb_identity_paging();
        for i in (0x10000..0x11000).step_by(16) {
            cache_ram.store(i, Box::new([0; 16]));
        }
        cache_ram.set_u64(0x10000, 0x10110).unwrap();
        cache_ram.set_u64(0x10110, 0x10210).unwrap();
        cache_ram.set_u64(0x10210, 0x10310).unwrap();
        cache_ram.set_u64(0x10310, 0x10000).unwrap();

        let mmu = Mmu::new(&cache_ram, 0);
        let mut iter = ListEntryIterator::new(&mmu, 0x10000, 0x10);
        assert_eq!(iter.next(), Some(0x10100));
        assert_eq!(iter.next(), Some(0x10200));
        assert_eq!(iter.next(), Some(0x10300));
        assert_eq!(iter.next(), None);
    }

    #[test]
    pub fn test_list_entry_null() {
        let cache_ram = create_1gb_identity_paging();
        for i in (0x10000..0x11000).step_by(16) {
            cache_ram.store(i, Box::new([0; 16]));
        }
        cache_ram.set_u64(0x10000, 0x10110).unwrap();
        cache_ram.set_u64(0x10110, 0).unwrap();

        let mmu = Mmu::new(&cache_ram, 0);
        let mut iter = ListEntryIterator::new(&mmu, 0x10000, 0x10);
        assert_eq!(iter.next(), Some(0x10100));
        assert_eq!(iter.next(), None);
    }
}