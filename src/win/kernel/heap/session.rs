use std::collections::HashSet;

use crate::{mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::kernel::{eprocess::EProcessIterator, heap::{segment::SegmentHeap, HeapOffsets}, WindowsKernel}};

pub struct SessionSegmentHeapIterator<'r, 'o, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    offsets: &'o HeapOffsets,
    iter: EProcessIterator<'r, 'o, R>,
    done: HashSet<VirtAddr>,
}

impl<'r, 'o, R: RamReader> SessionSegmentHeapIterator<'r, 'o, R> {
    pub fn new(kernel: &'o WindowsKernel, mmu: &'r Mmu<R>) -> Self {
        let iter = kernel.get_processes(mmu);

        Self {
            mmu,
            offsets: &kernel.heap_offsets,
            iter,
            done: HashSet::new(),
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for SessionSegmentHeapIterator<'r, 'o, R> {
    type Item = (Mmu<'r, R>, SegmentHeap<'o>, VirtAddr, u32);

    fn next(&mut self) -> Option<Self::Item> {
        for eprocess in self.iter.by_ref() {
            let Ok(dtb) = eprocess.get_dtb(self.mmu) else { continue };
            let mmu = self.mmu.context_switch(dtb);

            let Ok((heap_state_addr, session_space_addr, session_id)) = SegmentHeap::get_heap_session_state(self.mmu, self.offsets, eprocess.addr) else { continue };
            if !self.done.insert(heap_state_addr) {
                continue;
            }
            let Ok(paged_heap_addr) = self.mmu.get_u64(heap_state_addr + self.offsets.paged_heap_offset as u64) else { continue };
            
            return Some((
                mmu,
                SegmentHeap::new(paged_heap_addr, self.offsets),
                session_space_addr,
                session_id,
            ));
        }
        None
    }
}