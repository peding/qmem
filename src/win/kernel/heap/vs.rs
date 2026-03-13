use crate::{mem::{addr::VirtAddr, error::MemError, page::{iter::PageIterator, mmu::Mmu}, ram::RamReader}, win::kernel::heap::{tracker::PoolTagMap, HeapOffsets}};


const VS_POOL_MAX_SIZE: u32 = 0x1020;

pub struct VsSubSegment<'o> {
    pub addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> VsSubSegment<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_size<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u16, MemError> {
        mmu.get_u16(self.addr + self.offsets.vs_subsegment_size_offset as u64)
            .map(|v| v << 4)
    }

    pub fn chunk_start_addr(&self) -> VirtAddr {
        (self.addr + (self.offsets.vs_subsegment_header_size + 0xf) as u64) & !0xf
    }

    pub fn get_chunks<'r, R: RamReader>(&self, mmu: &'r Mmu<R>) -> Result<VsChunkIterator<'r, 'o, R>, MemError> {
        let chunk_header_addr = self.chunk_start_addr();
        let subsegment_end = chunk_header_addr + self.get_size(mmu)? as u64;

        Ok(VsChunkIterator::new(mmu, self.offsets, chunk_header_addr, subsegment_end))
    }
}

pub struct VsChunkIterator<'r, 'o, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    offsets: &'o HeapOffsets,
    pub chunk_addr: VirtAddr,
    pub subsegment_end: VirtAddr,
}

impl<'r, 'o, R: RamReader> VsChunkIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, offsets: &'o HeapOffsets, chunk_addr: VirtAddr, subsegment_end: VirtAddr) -> Self {
        Self {
            mmu,
            offsets,
            chunk_addr,
            subsegment_end,
        }
    }

    pub fn find_next_chunk(&self, start_addr: VirtAddr) -> Option<VsChunk<'o>> {
        let mut addr = start_addr;

        while addr < self.subsegment_end {
            let Ok(chunk) = VsChunk::from_addr(self.mmu, addr, self.offsets) else {
                addr = PageIterator::get_next_page(self.mmu.ram, self.mmu.dtb, addr, self.subsegment_end)?.start;
                continue;
            };
            let Ok(allocated_chunk_bits) = chunk.get_allocated_chunk_bits(self.mmu) else {
                addr = PageIterator::get_next_page(self.mmu.ram, self.mmu.dtb, addr, self.subsegment_end)?.start;
                continue;
            };

            if allocated_chunk_bits >> 10 == 0 && // 10: bit offset of spare (unused?)
                chunk.sizes >> 49 == 0 // bit offset (48) of allocated + 1
            {
                return Some(chunk);
            }

            addr += 0x10;
        }

        None
    }
}

impl<'r, 'o, R: RamReader> Iterator for VsChunkIterator<'r, 'o, R> {
    type Item = VsChunk<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.chunk_addr < self.subsegment_end {
            let chunk = if let Ok(chunk) = VsChunk::from_addr(self.mmu, self.chunk_addr, self.offsets) {
                chunk
            } else {
                let start_addr = PageIterator::get_next_page(self.mmu.ram, self.mmu.dtb, self.chunk_addr, self.subsegment_end)?.start;
                let chunk = self.find_next_chunk(start_addr)?;
                self.chunk_addr = chunk.chunk_addr;
                chunk
            };
            
            self.chunk_addr += chunk.chunk_size() as u64;
            Some(chunk)
        } else {
            None
        }
    }
}

pub struct VsChunk<'o> {
    pub chunk_addr: VirtAddr,
    sizes: u64,
    offsets: &'o HeapOffsets,
}

impl<'o> VsChunk<'o> {
    pub fn new(chunk_addr: VirtAddr, sizes: u64, offsets: &'o HeapOffsets) -> Self {
        Self {
            chunk_addr,
            sizes,
            offsets,
        }
    }

    pub fn from_addr<R: RamReader>(mmu: &Mmu<R>, addr: VirtAddr, offsets: &'o HeapOffsets) -> Result<Self, MemError> {
        let sizes = {
            let sizes = mmu.get_u64(addr + offsets.vs_sizes_offset as u64)?;
            sizes ^ offsets.heap_key ^ addr
        };

        Ok(VsChunk::new(addr, sizes, offsets))
    }

    pub fn get_allocated_chunk_bits<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.chunk_addr + self.offsets.vs_allocated_chunk_bits_offset as u64)
    }

    pub fn free(&self) -> bool {
        (self.sizes >> 48) & 1 == 0
    }

    pub fn chunk_size(&self) -> u32 {
        ((self.sizes >> 16) as u32 & 0xffff) << 4
    }

    fn align_addr(&self) -> VirtAddr {
        if ((self.chunk_addr + self.offsets.vs_chunk_header_size as u64) & 0xfff) + (self.chunk_size() as u64 - self.offsets.vs_chunk_header_size as u64) <= 0x1000 {
            self.chunk_addr + self.offsets.vs_chunk_header_size as u64
        } else {
            (self.chunk_addr + 0xfff) & !0xfff
        }
    }

    pub fn pool_header_addr(&self) -> Option<VirtAddr> {
        if self.chunk_size() > VS_POOL_MAX_SIZE {
            None
        } else {
            Some(self.align_addr())
        }
    }

    pub fn pool_addr(&self) -> VirtAddr {
        self.align_addr() + if self.chunk_size() <= VS_POOL_MAX_SIZE { 0x10 } else { 0 }
    }

    pub fn pool_size(&self) -> u32 {
        self.chunk_size() - (self.pool_addr() - self.chunk_addr) as u32
    }

    pub fn get_pool_tag<R: RamReader>(&self, mmu: &Mmu<R>, tag_map: &PoolTagMap) -> Result<Option<u32>, MemError> {
        if let Some(pool_header_addr) = self.pool_header_addr() {
            Ok(Some(
                mmu.get_u32(pool_header_addr + 4)?
            ))
        } else {
            Ok(tag_map.get(&self.pool_addr()).cloned())
        }
    }
}