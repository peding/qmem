use std::iter::Peekable;

use crate::mem::{addr::{PhysAddr, VirtAddr}, page::{PageTableEntry, PAGE_TABLE_ENTRIES}, ram::RamReader};


#[derive(Debug, PartialEq)]
pub struct PagePermission {
    pub executable: bool,
    pub writable: bool,
    pub user: bool,
}

#[derive(Debug, PartialEq)]
pub struct PageRegion {
    pub start: VirtAddr,
    pub size: u64,
    pub permission: PagePermission,
}

pub struct PageIterator<'r, R: RamReader> {
    ram: &'r R,
    tables: Vec<(u16, [u64; PAGE_TABLE_ENTRIES as usize])>,
    addr: VirtAddr,
    end: VirtAddr,
}

impl<'r, R: RamReader> PageIterator<'r, R> {
    pub fn new(ram: &'r R, dtb: PhysAddr) -> Self {
        let tables = if let Ok(entries) = ram.get::<[u64; PAGE_TABLE_ENTRIES as usize]>(dtb) {
            let mut tables = Vec::with_capacity(4);
            tables.push((0, entries));
            tables
        } else {
            Vec::new()
        };

        Self {
            ram,
            tables,
            addr: 0,
            end: PageTableEntry::trunc_sign_addr(!0),
        }
    }

    pub fn get_next_page(ram: &'r R, dtb: PhysAddr, start: VirtAddr, end: VirtAddr) -> Option<PageRegion> {
        let mut entry_addresses = Vec::with_capacity(4);
        let mut addr = 0;
        let mut table_addr = dtb;

        let start = PageTableEntry::trunc_sign_addr(start);
        let end = PageTableEntry::trunc_sign_addr(end);

        let next_entry = |entry_addresses: &mut Vec<PhysAddr>| {
            for i in (0..entry_addresses.len()).rev() {
                entry_addresses[i] = entry_addresses[i].wrapping_add(8);

                if entry_addresses[i] & 0xfff == 0 {
                    entry_addresses.pop();
                } else {
                    break;
                }
            }
        };
        
        for (i, &table_index) in PageTableEntry::get_table_indexes(start).iter().enumerate() {
            let page_shift = PageTableEntry::get_page_shift(i);
            addr |= (table_index as u64) << page_shift;

            let entry_addr = table_addr + 8 * table_index as u64;
            let Ok(entry) = ram.get_u64(entry_addr).map(PageTableEntry::new) else {
                break;
            };
            if !entry.present() || i == 3 || entry.large_page() {
                entry_addresses.push(entry_addr);
                addr += 1 << page_shift;
                next_entry(&mut entry_addresses);
                break;
            }

            entry_addresses.push(entry_addr);
            table_addr = entry.addr();
        }

        while addr < end && let Some(entry_addr) = entry_addresses.last_mut() {
            let Ok(entry_value) = ram.get_u64(*entry_addr) else {
                // entry_addr is pointing at invalid frame, no reason to try reading rest in that table
                let entries_left = (0x1000 - (*entry_addr & 0xfff)) / 8;
                *entry_addr = 0xff8; // point at last entry so next_entry will drop the table

                addr += entries_left << PageTableEntry::get_page_shift(entry_addresses.len() - 1);
                next_entry(&mut entry_addresses);
                continue;
            };
            let entry = PageTableEntry::new(entry_value);
            
            if entry.present() {
                if entry_addresses.len() == 4 || entry.large_page() {
                    // entry points to a page
                    let page_size = PageTableEntry::get_page_size(entry_addresses.len() - 1);
                    let region = Self::get_region(addr, page_size, entry);
                    return Some(region);
                }

                // entry points to a child table
                entry_addresses.push(entry.addr());
            } else {
                addr += PageTableEntry::get_page_size(entry_addresses.len() - 1);
                next_entry(&mut entry_addresses);
            }
        }

        None
    }

    fn get_region(start: VirtAddr, page_size: u64, entry: PageTableEntry) -> PageRegion {
        debug_assert_eq!(start & (page_size - 1), 0);

        PageRegion {
            start: PageTableEntry::sign_extend_addr(start),
            size: page_size,
            permission: PagePermission {
                executable: !entry.execute_disable(),
                writable: entry.writable(),
                user: entry.user(),
            },
        }
    }
}

impl<'r, R: RamReader> Iterator for PageIterator<'r, R> {
    type Item = PageRegion;

    fn next(&mut self) -> Option<Self::Item> {
        let next_entry = |entry_addresses: &mut Vec<(u16, [u64; _])>| {
            for i in (0..entry_addresses.len()).rev() {
                entry_addresses[i].0 += 1;

                if entry_addresses[i].0 == PAGE_TABLE_ENTRIES as u16 {
                    entry_addresses.pop();
                } else {
                    break;
                }
            }
        };

        while self.addr < self.end && let Some((table_index, entries)) = self.tables.last() {
            let entry = PageTableEntry::new(entries[*table_index as usize]);
            
            if entry.present() {
                if self.tables.len() == 4 || entry.large_page() {
                    // entry points to a page
                    let page_size = PageTableEntry::get_page_size(self.tables.len() - 1);
                    let region = Self::get_region(self.addr, page_size, entry);
                    self.addr += page_size;

                    next_entry(&mut self.tables);
                    return Some(region);
                }

                // entry points to a child table
                if let Ok(entries) = self.ram.get::<[u64; PAGE_TABLE_ENTRIES as usize]>(entry.addr()) {
                    self.tables.push((0, entries));
                } else {
                    // failed to get child table, skip and go to next entry instead
                    self.addr += PageTableEntry::get_page_size(self.tables.len() - 1);
                    next_entry(&mut self.tables);
                }
            } else {
                self.addr += PageTableEntry::get_page_size(self.tables.len() - 1);
                next_entry(&mut self.tables);
            }
        }

        None
    }
}

pub struct PageBlockIterator<'r, R: RamReader> {
    page_iterator: Peekable<PageIterator<'r, R>>,
}

impl<'r, R: RamReader> PageBlockIterator<'r, R> {
    pub fn new(ram: &'r R, dtb: PhysAddr) -> Self {
        Self {
            page_iterator: PageIterator::new(ram, dtb).peekable()
        }
    }
}

impl<'r, R: RamReader> Iterator for PageBlockIterator<'r, R> {
    type Item = PageRegion;

    fn next(&mut self) -> Option<Self::Item> {
        let mut first = self.page_iterator.next()?;
        while let Some(next) = self.page_iterator.peek() &&
            first.permission == next.permission && first.start + first.size == next.start
        {
            first.size += next.size;
            self.page_iterator.next();
        }

        Some(first)
    }
}

pub trait PageIteratorRange<'r, R: RamReader>
where Self: Sized + Iterator<Item = PageRegion> {
    fn from_range(ram: &'r R, dtb: PhysAddr, start: VirtAddr, end: VirtAddr) -> Self;

    fn from_range_clamp(ram: &'r R, dtb: PhysAddr, start: VirtAddr, end: VirtAddr) -> impl Iterator<Item = PageRegion> {
        let get_clamp_values = move |region: &PageRegion| -> (u64, u64) {
            let clamp_start = region.start.max(start);
            let clamp_end = (region.start + region.size).min(end);
            let clamp_size = region.size - (clamp_start - region.start) - ((region.start + region.size) - clamp_end);

            (clamp_start, clamp_size)
        };

        let mut iter = Self::from_range(ram, dtb, start, end);
        let first = iter.next()
            .into_iter().filter_map(move |mut region| {
                let (clamp_start, clamp_size) = get_clamp_values(&region);

                if clamp_size != 0 {
                    region.start = clamp_start;
                    region.size = clamp_size;
                    Some(region)
                } else {
                    None
                }
            });
        let rest = iter
            .map(move |mut region| {
                let (clamp_start, clamp_size) = get_clamp_values(&region);

                region.start = clamp_start;
                region.size = clamp_size;
                region
            });

        first.chain(rest)
    }
}

impl<'r, R: RamReader> PageIteratorRange<'r, R> for PageIterator<'r, R> {
    fn from_range(ram: &'r R, dtb: PhysAddr, start: VirtAddr, end: VirtAddr) -> Self {
        let mut tables = Vec::with_capacity(4);
        let mut addr = 0;
        let mut table_addr = dtb;
        
        let start = PageTableEntry::trunc_sign_addr(start);
        let end = PageTableEntry::trunc_sign_addr(end);

        for (i, &table_index) in PageTableEntry::get_table_indexes(start).iter().enumerate() {
            addr |= (table_index as u64) << PageTableEntry::get_page_shift(i);

            let Ok(entries_left) = ram.get_bytes(table_addr + 8 * table_index as u64, 0x1000 - 8 * table_index as u64) else {
                break;
            };
            let entries_left = entries_left
                .chunks(8)
                .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("always correct size")));
            
            let mut entries = [0u64; PAGE_TABLE_ENTRIES as usize];
            for (entry, entry_left) in entries[table_index as usize..PAGE_TABLE_ENTRIES as usize].iter_mut().zip(entries_left) {
                *entry = entry_left;
            }
            
            let entry = PageTableEntry::new(entries[table_index as usize]);
            tables.push((table_index, entries));
            if !entry.present() || i == 3 || entry.large_page() {
                break;
            }

            table_addr = entry.addr();
        }

        Self {
            ram,
            tables,
            addr,
            end,
        }
    }
}

impl<'r, R: RamReader> PageIteratorRange<'r, R> for PageBlockIterator<'r, R> {
    fn from_range(ram: &'r R, dtb: PhysAddr, start: VirtAddr, end: VirtAddr) -> Self {
        Self {
            page_iterator: PageIterator::from_range(ram, dtb, start, end).peekable()
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::mem::{
        page::{mmu::Mmu, LAST_PAGE_TABLE_ENTRY},
        ram::shm::{tests::init_ram, ShmRam},
    };

    fn init_pages<'r>(ram: &'r mut ShmRam) -> (Mmu<'r, ShmRam>, PhysAddr) {
        let dtb = 0x90 * 0x1000;
        let mmu = Mmu::new(ram, dtb);
        let mut frames = (0..0x90 * 0x1000).step_by(0x1000);

        let virt_addr_start = 0x100 * 0x1000;
        let table_indexes = PageTableEntry::get_table_indexes(virt_addr_start);
        for i in 0..3 {
            unsafe {
                let ptr = mmu.ram.mmap().add((0x90 + i as usize) * 0x1000 + (table_indexes[i as usize] * 8) as usize) as *mut u64;
                *ptr = PageTableEntry::from_addr((0x91 + i) * 0x1000).0;
            }
        }
        unsafe {
            // 0000000000100000-0000000000103000: r--
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + (table_indexes[3] * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 1) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 2) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).0;
            // 0000000000104000-0000000000105000: r--
            // 0000000000105000-0000000000106000: rw-
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 4) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
            let ptr = mmu.ram.mmap().add(0x93 * 0x1000 + ((table_indexes[3] + 5) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_writable(true).set_large_page(true).0;
            // large pages
            // the frames are overlapping and not aligned to page size, but it should not matter since we are only testing the tables and not the content itself
            // 0000000000200000-0000000000600000: r--
            let ptr = mmu.ram.mmap().add(0x92 * 0x1000 + ((table_indexes[2] + 1) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
            let ptr = mmu.ram.mmap().add(0x92 * 0x1000 + ((table_indexes[2] + 2) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
            // 0000000000800000-0000000000a00000: r--
            // 0000000000a00000-0000000000c00000: rw-
            let ptr = mmu.ram.mmap().add(0x92 * 0x1000 + ((table_indexes[2] + 4) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
            let ptr = mmu.ram.mmap().add(0x92 * 0x1000 + ((table_indexes[2] + 5) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_writable(true).set_large_page(true).0;
            // 000000003fe00000-0000000040000000: r--
            // 0000000040000000-0000000080000000: r--
            let ptr = mmu.ram.mmap().add(0x92 * 0x1000 + (LAST_PAGE_TABLE_ENTRY * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
            let ptr = mmu.ram.mmap().add(0x91 * 0x1000 + ((table_indexes[1] + 1) * 8) as usize) as *mut u64;
            *ptr = PageTableEntry::from_addr(frames.next().unwrap()).set_large_page(true).0;
        }

        (mmu, dtb)
    }

    #[test]
    fn test_page_iterator() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageIterator::new(mmu.ram, dtb);
        for (start, size, executable, writable, user) in [
            (0x100000, 0x1000, true, false, false),
            (0x101000, 0x1000, true, false, false),
            (0x102000, 0x1000, true, false, false),
            (0x104000, 0x1000, true, false, false),
            (0x105000, 0x1000, true, true, false),
            (0x200000, 0x200000, true, false, false),
            (0x400000, 0x200000, true, false, false),
            (0x800000, 0x200000, true, false, false),
            (0xa00000, 0x200000, true, true, false),
            (0x3fe00000, 0x200000, true, false, false),
            (0x40000000, 0x40000000, true, false, false),
        ] {
            assert_eq!(pages.next(), Some(PageRegion { start, size, permission: PagePermission { executable, writable, user } }));
        }
        assert_eq!(pages.next(), None);
    }

    #[test]
    fn test_page_iterator_range_start() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_start, start, size) in [
            (0, 0x100000, 0x1000),
            (0xf0000, 0x100000, 0x1000),
            (0x100000, 0x100000, 0x1000),
            (0x101000, 0x101000, 0x1000),
            (0x103000, 0x104000, 0x1000),
            (0x106000, 0x200000, 0x200000),
            (0x200000, 0x200000, 0x200000),
            (0x400000, 0x400000, 0x200000),
            (0xc00000, 0x3fe00000, 0x200000),
        ] {
            let mut pages = PageIterator::from_range(mmu.ram, dtb, range_start, !0);
            assert_eq!(pages.next().map(|p| (p.start, p.size)), Some((start, size)));
        }

        let mut pages = PageIterator::from_range(mmu.ram, dtb, 0x80000000, !0);
        assert_eq!(pages.next(), None);
    }

    #[test]
    fn test_page_iterator_range_start_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_start, start, size) in [
            (0xfffff, 0x100000, 0x1000),
            (0x10000f, 0x100000, 0x1000),
            (0x100ff0, 0x100000, 0x1000),
            (0x103123, 0x104000, 0x1000),
            (0x1f0f00, 0x200000, 0x200000),
            (0x212345, 0x200000, 0x200000),
            (0x4892afe3, 0x40000000, 0x40000000),
        ] {
            let mut pages = PageIterator::from_range(mmu.ram, dtb, range_start, !0);
            assert_eq!(pages.next().map(|p| (p.start, p.size)), Some((start, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_clamp_start_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_start, start, size) in [
            (0xfffff, 0x100000, 0x1000),
            (0x10000f, 0x10000f, 0x1000 - 0xf),
            (0x100fff, 0x100fff, 1),
            (0x103123, 0x104000, 0x1000),
            (0x1f0f00, 0x200000, 0x200000),
            (0x212345, 0x212345, 0x200000 - 0x12345),
            (0x4892afe3, 0x4892afe3, 0x40000000 - 0x892afe3),
        ] {
            let mut pages = PageIterator::from_range_clamp(mmu.ram, dtb, range_start, !0);
            assert_eq!(pages.next().map(|p| (p.start, p.size)), Some((start, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_end() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageIterator::from_range(mmu.ram, dtb, 0, 0xf0000);
        assert_eq!(pages.next(), None);
        let mut pages = PageIterator::from_range(mmu.ram, dtb, 0, 0xfffff);
        assert_eq!(pages.next(), None);

        for (range_end, end, size) in [
            (0x100fff, 0x101000, 0x1000),
            (0x101fff, 0x102000, 0x1000),
            (0x103fff, 0x103000, 0x1000),
            (0x106fff, 0x106000, 0x1000),
            (0x3fffff, 0x400000, 0x200000),
            (0xffffffff, 0x80000000, 0x40000000),
        ] {
            let pages = PageIterator::from_range(mmu.ram, dtb, 0, range_end);
            assert_eq!(pages.last().map(|p| (p.start + p.size, p.size)), Some((end, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_clamp_end_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_end, end, size) in [
            (0x100001, 0x100001, 1),
            (0x100ffe, 0x100ffe, 0xffe),
            (0x103123, 0x103000, 0x1000),
            (0x105800, 0x105800, 0x800),
            (0x48000000, 0x48000000, 0x8000000),
        ] {
            let pages = PageIterator::from_range_clamp(mmu.ram, dtb, 0, range_end);
            assert_eq!(pages.last().map(|p| (p.start + p.size, p.size)), Some((end, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_end_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_end, end, size) in [
            (0x100001, 0x101000, 0x1000),
            (0x100ffe, 0x101000, 0x1000),
            (0x103123, 0x103000, 0x1000),
            (0x105800, 0x106000, 0x1000),
            (0x48000000, 0x80000000, 0x40000000),
        ] {
            let pages = PageIterator::from_range(mmu.ram, dtb, 0, range_end);
            assert_eq!(pages.last().map(|p| (p.start + p.size, p.size)), Some((end, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageIterator::from_range(mmu.ram, dtb, 0x103000, 0x103fff);
        assert_eq!(pages.next(), None);

        for (range_start, range_end, start) in [
            (0x100000, 0x100fff, 0x100000),
            (0x100001, 0x100ffe, 0x100000),
            (0x100ffe, 0x100ffe, 0x100000),
            (0x100fff, 0x100fff, 0x100000),
            (0x100000, 0x100001, 0x100000),
            (0x102fff, 0x103000, 0x102000),
            (0x41208291, 0x68928975, 0x40000000),
        ] {
            let pages = PageIterator::from_range(mmu.ram, dtb, range_start, range_end);
            assert_eq!(pages.last().map(|p| p.start), Some(start));
        }
    }

    #[test]
    fn test_page_iterator_range_clamp_middle() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_start, range_end, size) in [
            (0x100001, 0x100ffe, 4093),
            (0x100ffd, 0x100ffe, 0x1),
            (0x100ffe, 0x100fff, 0x1),
            (0x102fff, 0x103000, 0x1),
            (0x41208291, 0x68928975, 0x68928975 - 0x41208291),
        ] {
            let pages = PageIterator::from_range_clamp(mmu.ram, dtb, range_start, range_end);
            assert_eq!(pages.last().map(|p| (p.start, p.size)), Some((range_start, size)));
        }
    }

    #[test]
    fn test_page_iterator_range_clamp_empty() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        for (range_start, range_end) in [
            (0x100000, 0x100000),
            (0x100fff, 0x100fff),
            (0x101000, 0x101000),
            (0x103000, 0x104000),
        ] {
            let mut pages = PageIterator::from_range_clamp(mmu.ram, dtb, range_start, range_end);
            assert_eq!(pages.next(), None);
        }
    }

    #[test]
    fn test_page_block_iterator() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageBlockIterator::new(mmu.ram, dtb);
        for (start, size, executable, writable, user) in [
            (0x100000, 0x3000, true, false, false),
            (0x104000, 0x1000, true, false, false),
            (0x105000, 0x1000, true, true, false),
            (0x200000, 0x400000, true, false, false),
            (0x800000, 0x200000, true, false, false),
            (0xa00000, 0x200000, true, true, false),
            (0x3fe00000, 0x40200000, true, false, false),
        ] {
            assert_eq!(pages.next(), Some(PageRegion { start, size, permission: PagePermission { executable, writable, user } }));
        }
        assert_eq!(pages.next(), None);
    }

    #[test]
    fn test_page_block_iterator_range() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageBlockIterator::from_range(mmu.ram, dtb, 0xf8900, 0x1027ff);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x100000, size: 0x3000, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), None);

        let mut pages = PageBlockIterator::from_range(mmu.ram, dtb, 0x104200, 0x1058ff);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x104000, size: 0x1000, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), Some(PageRegion { start: 0x105000, size: 0x1000, permission: PagePermission { executable: true, writable: true, user: false } }));
        assert_eq!(pages.next(), None);

        let mut pages = PageBlockIterator::from_range(mmu.ram, dtb, 0x3ff00000, 0x6fffffff);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x3fe00000, size: 0x80000000 - 0x3fe00000, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), None);
    }

    #[test]
    fn test_page_block_iterator_range_clamp() {
        let mut ram = init_ram(0xa0 * 0x1000, vec![]);
        let (mmu, dtb) = init_pages(&mut ram);

        let mut pages = PageBlockIterator::from_range_clamp(mmu.ram, dtb, 0xf8900, 0x102800);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x100000, size: 0x2800, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), None);

        let mut pages = PageBlockIterator::from_range_clamp(mmu.ram, dtb, 0x100300, 0x102830);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x100300, size: 0x2530, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), None);

        let mut pages = PageBlockIterator::from_range_clamp(mmu.ram, dtb, 0x104200, 0x105900);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x104200, size: 0xe00, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), Some(PageRegion { start: 0x105000, size: 0x900, permission: PagePermission { executable: true, writable: true, user: false } }));
        assert_eq!(pages.next(), None);

        let mut pages = PageBlockIterator::from_range_clamp(mmu.ram, dtb, 0x3ff00000, 0x70000000);
        assert_eq!(pages.next(), Some(PageRegion { start: 0x3ff00000, size: 0x70000000 - 0x3ff00000, permission: PagePermission { executable: true, writable: false, user: false } }));
        assert_eq!(pages.next(), None);
    }
}