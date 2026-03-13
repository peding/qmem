use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::kernel::heap::HeapOffsets};

pub struct LfhSubSegment<'o> {
    pub struct_addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> LfhSubSegment<'o> {
    pub fn new(struct_addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            struct_addr,
            offsets,
        }
    }

    pub fn get_block_count<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u16, MemError> {
        mmu.get_u16(self.struct_addr + self.offsets.lfh_block_count_offset as u64)
    }

    pub fn get_witheld_block_count<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.struct_addr + self.offsets.lfh_witheld_block_count_offset as u64)
    }

    pub fn get_block_offsets<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<(u16, u16), MemError> {
        let value = if self.offsets.lfh_v2 {
            (self.struct_addr >> 12) as u32
        } else {
            self.struct_addr as u32 >> 12
        } ^ mmu.get_u32(self.struct_addr + self.offsets.lfh_block_offsets_offset as u64)? ^ self.offsets.lfh_key as u32;

        Ok((
            (value & 0xffff) as u16, // BlockSize
            (value >> 16) as u16, // FirstBlockOffset
        ))
    }

    pub fn get_block_bitmap<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<Vec<u8>, MemError> {
        mmu.get_bytes(
            self.struct_addr + self.offsets.lfh_block_bitmap_offset as u64,
            (self.get_block_count(mmu)? as u64 + self.get_witheld_block_count(mmu)? as u64).div_ceil(if self.offsets.lfh_v2 { 8 } else { 4 })
        )
    }

    pub fn get_blocks<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<LfhBlockIterator<'o>, MemError> {
        let (block_size, first_block_offset) = self.get_block_offsets(mmu)?;
        let block_count = self.get_block_count(mmu)?;
        let witheld_block_count = self.get_witheld_block_count(mmu)?;
        let first_block_addr = self.struct_addr + first_block_offset as u64;
        let bitmap = self.get_block_bitmap(mmu)?;

        let iter = LfhBlockIterator::new(self.offsets, first_block_addr, block_count, witheld_block_count, block_size, bitmap);
        Ok(iter)
    }
}

pub struct LfhBlock {
    pub pool_header_addr: VirtAddr,
    pub block_size: u16,
    pub free: bool,
    pub cross_page: bool,
}

impl LfhBlock {
    pub fn new(block_addr: VirtAddr, size: u16, free: bool, cross_page: bool) -> Self {
        Self {
            pool_header_addr: block_addr,
            block_size: size,
            free,
            cross_page,
        }
    }

    pub fn pool_addr(&self) -> u64 {
        self.pool_header_addr + 0x10
    }

    pub fn pool_size(&self) -> u16 {
        self.block_size - 0x10
    }

    pub fn get_pool_tag<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u32, MemError> {
        mmu.get_u32(self.pool_header_addr + 4)
    }
}

pub struct LfhBlockIterator<'o> {
    offsets: &'o HeapOffsets,
    first_block_addr: VirtAddr,
    block_count: u16,
    witheld_block_count: u8,
    block_size: u16,
    bitmap: Vec<u8>,
    i: u16,
}

impl<'o> LfhBlockIterator<'o> {
    pub fn new(offsets: &'o HeapOffsets, first_block_addr: VirtAddr, block_count: u16, witheld_block_count: u8, block_size: u16, bitmap: Vec<u8>) -> Self {
        Self {
            offsets,
            first_block_addr,
            block_count,
            witheld_block_count,
            block_size,
            bitmap,
            i: 0,
        }
    }
}

impl Iterator for LfhBlockIterator<'_> {
    type Item = LfhBlock;

    fn next(&mut self) -> Option<Self::Item> {
        if self.i < self.block_count + self.witheld_block_count as u16 {
            let block_addr = self.first_block_addr + self.i as u64 * self.block_size as u64;
            let free = if self.offsets.lfh_v2 {
                (self.bitmap[self.i as usize / 8] >> (self.i % 8)) & 1 == 0
            } else {
                (self.bitmap[self.i as usize / 4] >> ((self.i % 4) * 2)) & 1 == 0
            };
            let cross_page = self.witheld_block_count > 0 && (block_addr & 0xfff) + self.block_size as u64 > 0x1000;

            self.i += 1;
            Some(LfhBlock::new(block_addr, self.block_size, free, cross_page))
        } else {
            None
        }
    }
}