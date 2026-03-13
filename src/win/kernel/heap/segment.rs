use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{error::WinError, kernel::{heap::{large::LargeAlloc, pool::PoolMemory, subsegment::SubSegment, tracker::PoolTagMap, HeapOffsets}, list::ListEntryIterator, tree::TreeNodeIterator}}};

pub struct SegmentHeap<'o> {
    pub addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> SegmentHeap<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_heap_session_state<'r, R: RamReader>(mmu: &'r Mmu<'r, R>, offsets: &HeapOffsets, eprocess_addr: VirtAddr) -> Result<(VirtAddr, VirtAddr, u32), WinError> {
        let session_id_offset = offsets.session_id_offset
            .ok_or_else(|| WinError::ObsoleteFeature("_MM_SESSION_SPACE".to_string()))?;
        let heap_state_offset = offsets.heap_state_offset
            .ok_or_else(|| WinError::ObsoleteFeature("_MM_SESSION_SPACE".to_string()))?;
        
        let session_space_addr = mmu.get_u64(eprocess_addr + offsets.session_offset as u64)?;
        let session_id = mmu.get_u32(session_space_addr + session_id_offset as u64)?;
        let heap_state_addr = mmu.get_u64(session_space_addr + heap_state_offset as u64)?;

        Ok((heap_state_addr, session_space_addr, session_id))
    }

    pub fn get_seg_contexts(&self) -> impl Iterator<Item = SegContext<'o>> {
        (0..2).map(|i| {
            SegContext::new(self.addr + self.offsets.seg_contexts_offset as u64 + self.offsets.seg_context_size as u64 * i, self.offsets)
        })
    }

    pub fn get_large_allocs<'r, R: RamReader>(&self, mmu: &'r Mmu<'r, R>) -> Result<impl Iterator<Item = LargeAlloc<'o>> + use<'r, 'o, R>, MemError> {
        let root = mmu.get_u64(self.addr + self.offsets.large_alloc_metadata_root_offset as u64)?;
        let iter = TreeNodeIterator::new(mmu, root)
            .map(|addr| LargeAlloc::new(addr, self.offsets));

        Ok(iter)
    }

    pub fn get_pools<'r, R: RamReader>(&self, mmu: &'r Mmu<'r, R>, tag_map: &PoolTagMap) -> impl Iterator<Item = PoolMemory> {
        let large_alloc_iter = self.get_large_allocs(mmu)
            .into_iter()
            .flatten()
            .flat_map(|large_alloc| {
                let Ok(addr) = large_alloc.get_pool_addr(mmu) else {
                    return None;
                };
                let Ok(size) = large_alloc.get_pool_size(mmu) else {
                    return None;
                };
                let pool_tag = tag_map.get(&addr).cloned();
                let pool = PoolMemory::new(None, addr, size, pool_tag, false);

                Some(pool)
            });
        
        let subsegment_iter = self.get_seg_contexts()
            .filter_map(move |seg_context| {
                let Ok(first_descriptor_index) = seg_context.get_first_descriptor_index(mmu) else {
                    return None;
                };
                let Ok(unit_shift) = seg_context.get_unit_shift(mmu) else {
                    return None;
                };
                let page_segments = seg_context.get_page_segments(mmu)
                    .map(move |page_segment| page_segment.get_descriptors(mmu, unit_shift, first_descriptor_index));
                Some(page_segments)
            })
            .flatten()
            .flatten()
            .filter_map(|descriptor| {
                descriptor.get_subsegment(mmu).ok()
            })
            .filter_map(|subsegment| {
                subsegment.get_pools(mmu, tag_map).ok()
            })
            .flatten();

        subsegment_iter.chain(large_alloc_iter)
    }
}

pub struct SegContext<'o> {
    pub addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> SegContext<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_unit_shift<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.addr + self.offsets.unit_shift_offset as u64)
    }

    pub fn get_first_descriptor_index<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.addr + self.offsets.first_descriptor_index_offset as u64)
    }

    pub fn get_page_segments<'r, R: RamReader>(&self, mmu: &'r Mmu<'r, R>) -> impl Iterator<Item = PageSegment<'o>> + use<'o, 'r, R> {
        let segment_list_start = self.addr + self.offsets.segment_list_head_offset as u64;
        ListEntryIterator::new(mmu, segment_list_start, 0)
            .map(|addr| PageSegment::new(addr, self.offsets))
    }
}

pub struct PageSegment<'o> {
    pub addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> PageSegment<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o HeapOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_descriptors<'r, R: RamReader>(&self, mmu: &'r Mmu<'r, R>, unit_shift: u8, first_descriptor_index: u8) -> PageRangeDescriptorIterator<'r, 'o, R> {
        PageRangeDescriptorIterator::new(mmu, self.offsets, self.addr, unit_shift, first_descriptor_index)
    }
}

pub struct PageRangeDescriptorIterator<'r, 'o, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    offsets: &'o HeapOffsets,
    pub addr: VirtAddr,
    pub unit_shift: u8,
    pub desc_index: u16,
}

impl<'r, 'o, R: RamReader> PageRangeDescriptorIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<'r, R>, offsets: &'o HeapOffsets, page_segment_addr: VirtAddr, unit_shift: u8, first_descriptor_index: u8) -> Self {
        Self {
            mmu,
            offsets,
            addr: page_segment_addr,
            unit_shift,
            desc_index: first_descriptor_index as u16,
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for PageRangeDescriptorIterator<'r, 'o, R> {
    type Item = PageRangeDescriptor<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.desc_index < 256 {
            let page_range_descriptor_addr = self.addr + self.offsets.heap_page_range_descriptor_size as u64 * self.desc_index as u64;
            let Ok(unit_size) = self.mmu.get_u8(page_range_descriptor_addr + self.offsets.unit_size_offset as u64) else {
                self.desc_index += 1;
                continue;
            };

            let page_range_descriptor = PageRangeDescriptor::new(
                page_range_descriptor_addr, self.addr, self.desc_index as u8, self.unit_shift, unit_size, self.offsets
            );
            self.desc_index += unit_size.max(1) as u16;
            return Some(page_range_descriptor)
        }

        None
    }
}

pub struct PageRangeDescriptor<'o> {
    pub addr: VirtAddr,
    pub segment_addr: VirtAddr,
    pub desc_index: u8,
    pub unit_shift: u8,
    pub unit_size: u8,
    offsets: &'o HeapOffsets,
}

impl<'o> PageRangeDescriptor<'o> {
    pub fn new(addr: VirtAddr, segment_addr: VirtAddr, desc_index: u8, unit_shift: u8, unit_size: u8, offsets: &'o HeapOffsets) -> Self {
        Self {
            addr,
            segment_addr,
            desc_index,
            unit_shift,
            unit_size,
            offsets,
        }
    }

    pub fn get_range_flags<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.addr + self.offsets.range_flags_offset as u64)
    }

    pub fn get_unit_offset<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.addr + self.offsets.unit_offset_offset as u64)
    }
    
    pub fn subsegment_start(&self) -> VirtAddr {
        self.segment_addr + self.desc_index as u64 * (1 << self.unit_shift)
    }
    
    pub fn subsegment_end(&self) -> VirtAddr {
        self.segment_addr + (self.desc_index as u64 + self.unit_size as u64) * (1 << self.unit_shift)
    }

    pub fn get_subsegment<R: RamReader>(&self, mmu: &Mmu<'_, R>) -> Result<SubSegment<'o>, MemError> {
        let range_flags = self.get_range_flags(mmu)?;
        Ok(SubSegment::new(self.subsegment_start(), self.subsegment_end(), range_flags, self.offsets))
    }
}