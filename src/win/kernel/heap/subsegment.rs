use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::kernel::heap::{lfh::{LfhBlockIterator, LfhSubSegment}, pool::PoolMemory, tracker::PoolTagMap, vs::{VsChunkIterator, VsSubSegment}, HeapOffsets}};


pub enum SubSegment<'o> {
    Free {
        start_addr: VirtAddr,
        end_addr: VirtAddr,
    },
    Segment {
        start_addr: VirtAddr,
        end_addr: VirtAddr,
    },
    Vs(VsSubSegment<'o>),
    Lfh(LfhSubSegment<'o>),
    Unknown {
        start_addr: VirtAddr,
        end_addr: VirtAddr,
        range_flags: u8,
    }
}

impl<'o> SubSegment<'o> {
    pub fn new(subsegment_start: VirtAddr, subsegment_end: VirtAddr, range_flags: u8, offsets: &'o HeapOffsets) -> Self {
        match range_flags {
            0x2 => Self::Free { start_addr: subsegment_start, end_addr: subsegment_end },
            0x3 => Self::Segment { start_addr: subsegment_start, end_addr: subsegment_end },
            0xb => Self::Lfh(LfhSubSegment::new(subsegment_start, offsets)),
            0xf => Self::Vs(VsSubSegment::new(subsegment_start, offsets)),
            range_flags => Self::Unknown { start_addr: subsegment_start, end_addr: subsegment_end, range_flags },
        }
    }

    pub fn get_pools<'r, 't, R: RamReader>(&self, mmu: &'r Mmu<'r, R>, tag_map: &'t PoolTagMap) -> Result<SubSegmentIterator<'r, 'o, 't, R>, MemError> {
        let iter_type = match self {
            Self::Lfh(lfh) =>
                SubSegmentIteratorType::Lfh(lfh.get_blocks(mmu)?),
            Self::Vs(vs) =>
                SubSegmentIteratorType::Vs(vs.get_chunks(mmu)?),
            Self::Segment { start_addr, end_addr } =>
                SubSegmentIteratorType::Segment(Some((*start_addr, (*end_addr - *start_addr).try_into().expect("should always fit")))),
            Self::Free { start_addr, end_addr } =>
                SubSegmentIteratorType::Free(Some((*start_addr, (*end_addr - *start_addr).try_into().expect("should always fit")))),
            Self::Unknown { .. } =>
                SubSegmentIteratorType::Unknown,
        };
        
        Ok(SubSegmentIterator::new(mmu, iter_type, tag_map))
    }
}

pub enum SubSegmentIteratorType<'r, 'o, R: RamReader> {
    Lfh(LfhBlockIterator<'o>),
    Vs(VsChunkIterator<'r, 'o, R>),
    Segment(Option<(VirtAddr, u32)>),
    Free(Option<(VirtAddr, u32)>),
    Unknown,
}

pub struct SubSegmentIterator<'r, 'o, 't, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    iter_type: SubSegmentIteratorType<'r, 'o, R>,
    tag_map: &'t PoolTagMap,
}

impl<'r, 'o, 't, R: RamReader> SubSegmentIterator<'r, 'o, 't, R> {
    pub fn new(mmu: &'r Mmu<'r, R>, iter_type: SubSegmentIteratorType<'r, 'o, R>, tag_map: &'t PoolTagMap) -> Self {
        Self {
            mmu,
            iter_type,
            tag_map,
        }
    }
}

impl<R: RamReader> Iterator for SubSegmentIterator<'_, '_, '_, R> {
    type Item = PoolMemory;

    fn next(&mut self) -> Option<Self::Item> {
        let (pool_header_addr, pool_addr, size, pool_tag, free) = match &mut self.iter_type {
            SubSegmentIteratorType::Vs(iter) => {
                let chunk = iter.next()?;
                (chunk.pool_header_addr(), chunk.pool_addr(), chunk.pool_size() as u64, chunk.get_pool_tag(self.mmu, self.tag_map).ok().flatten(), chunk.free())
            },
            SubSegmentIteratorType::Lfh(iter) => {
                let block = iter.find(|block| !block.cross_page)?;
                (Some(block.pool_header_addr), block.pool_addr(), block.pool_size() as u64, block.get_pool_tag(self.mmu).ok(), block.free)
            },
            SubSegmentIteratorType::Segment(segment) => {
                let segment = segment.take()?;
                (None, segment.0, segment.1 as u64 , self.tag_map.get(&segment.0).cloned(), false)
            },
            SubSegmentIteratorType::Free(segment) => {
                let segment = segment.take()?;
                (None, segment.0, segment.1 as u64, None, true)
            },
            SubSegmentIteratorType::Unknown => return None,
        };

        Some(PoolMemory::new(pool_header_addr, pool_addr, size, pool_tag, free))
    }
}