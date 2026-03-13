use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::kernel::heap::{tracker::PoolTagMap, HeapOffsets}};


pub struct LargeAlloc<'o> {
    pub struct_addr: VirtAddr,
    offsets: &'o HeapOffsets
}

impl<'o> LargeAlloc<'o> {
    pub fn new(struct_addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            struct_addr,
            offsets,
        }
    }

    pub fn get_pool_addr<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<VirtAddr, MemError> {
        mmu.get_u64(self.struct_addr + self.offsets.large_alloc_virtual_address_offset as u64)
            .map(|addr| addr & !0xff)
    }

    pub fn get_pool_size<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<VirtAddr, MemError> {
        mmu.get_u64(self.struct_addr + self.offsets.large_alloc_allocated_pages_offset as u64)
            .map(|pages| (pages >> 12) * 0x1000)
    }

    pub fn get_pool_tag<R: RamReader>(&self, mmu: &Mmu<R>, tag_map: &PoolTagMap) -> Result<Option<u32>, MemError> {
        let alloc_addr = self.get_pool_addr(mmu)?;
        let tag = tag_map.get(&alloc_addr).cloned();

        Ok(tag)
    }
}