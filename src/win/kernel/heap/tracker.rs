use std::collections::HashMap;

use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{error::WinError, kernel::heap::HeapOffsets}};


pub type PoolTagMap = HashMap<VirtAddr, u32>;

pub struct TrackerBigPages {
    pub addr: VirtAddr,
    pub pool_tag: u32,
}

impl TrackerBigPages {
    pub fn new(addr: VirtAddr, pool_tag: u32) -> Self {
        Self {
            addr,
            pool_tag,
        }
    }

    pub fn get_iter<R: RamReader>(mmu: &Mmu<R>, offsets: &HeapOffsets, pool_big_page_table_addr: VirtAddr, pool_big_page_table_size_addr: VirtAddr) -> Result<impl Iterator<Item = TrackerBigPages>, MemError> {
        let pool_big_page_table = mmu.get_u64(pool_big_page_table_addr)?;
        let pool_big_page_table_size = mmu.get_u64(pool_big_page_table_size_addr)?;

        let iter = (0..pool_big_page_table_size)
            .filter_map(move |i| {
                let entry_addr = pool_big_page_table + i * offsets.pool_tracker_big_pages_size as u64;
                let Ok(va) = mmu.get_u64(entry_addr + offsets.pool_tracker_big_pages_va_offset as u64) else {
                    return None
                };
                if va == 0 || va & 1 != 0 {
                    return None;
                }

                let Ok(key) = mmu.get_u32(entry_addr + offsets.pool_tracker_big_pages_key_offset as u64) else {
                    return None
                };
                Some(Self::new(va, key))
            });
        Ok(iter)
    }

    pub fn get_tag_map<R: RamReader>(mmu: &Mmu<R>, offsets: &HeapOffsets) -> Result<PoolTagMap, MemError> {
        let map = Self::get_iter(mmu, offsets, offsets.pool_big_page_table_addr, offsets.pool_big_page_table_size_addr)?
            .map(|tracker| (tracker.addr, tracker.pool_tag))
            .collect();
        Ok(map)
    }

    pub fn get_session_tag_map<R: RamReader>(mmu: &Mmu<R>, offsets: &HeapOffsets, session_space_addr: VirtAddr) -> Result<PoolTagMap, WinError> {
        let pool_track_big_pages_addr = session_space_addr + offsets.session_pool_track_big_pages_offset
            .ok_or_else(|| WinError::ObsoleteFeature("_MM_SESSION_SPACE".to_string()))? as u64;
        let pool_track_big_pages_size_addr = session_space_addr + offsets.session_pool_track_big_pages_size_offset
            .ok_or_else(|| WinError::ObsoleteFeature("_MM_SESSION_SPACE".to_string()))? as u64;

        let map = Self::get_iter(mmu, offsets, pool_track_big_pages_addr, pool_track_big_pages_size_addr)?
            .map(|tracker| (tracker.addr, tracker.pool_tag))
            .collect();
        Ok(map)
    }
}