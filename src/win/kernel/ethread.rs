use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::{RamReader, RamWriter}}, win::{kernel::list::ListEntryIterator, sym::{error::SymError, Symbols}}};


pub struct EThreadOffsets {
    pub previous_mode_offset: u16,
    pub next_offset: u16,
}

impl EThreadOffsets {
    pub fn from_symbols(symbols: &Symbols) -> Result<Self, SymError> {
        let previous_mode_offset = symbols.get_child_offset("_ETHREAD", &["Tcb", "PreviousMode"])?.try_into().expect("offset overflow");
        let next_offset = symbols.get_offset("_ETHREAD", "ThreadListEntry")?.try_into().expect("offset overflow");

        Ok(Self {
            previous_mode_offset,
            next_offset,
        })
    }
}

pub struct EThread<'o> {
    pub addr: VirtAddr,
    offsets: &'o EThreadOffsets,
}

impl<'o> EThread<'o> {
    pub fn new(addr: VirtAddr, offsets: &'o EThreadOffsets) -> Self {
        Self {
            addr,
            offsets,
        }
    }

    pub fn get_previous_mode<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u8, MemError> {
        mmu.get_u8(self.addr + self.offsets.previous_mode_offset as u64)
    }

    pub fn set_previous_mode<R: RamReader + RamWriter>(&self, mmu: &Mmu<R>, value: u8) -> Result<(), MemError> {
        mmu.set_u8(self.addr + self.offsets.previous_mode_offset as u64, value)
    }
}

pub struct EThreadIterator<'r, 'o, R: RamReader> {
    iter: ListEntryIterator<'r, R>,
    offsets: &'o EThreadOffsets,
}

impl<'r, 'o, R: RamReader> EThreadIterator<'r, 'o, R> {
    pub fn new(mmu: &'r Mmu<R>, offsets: &'o EThreadOffsets, ethread_list_addr: VirtAddr) -> Self {
        Self {
            iter: ListEntryIterator::new(mmu, ethread_list_addr, offsets.next_offset),
            offsets,
        }
    }
}

impl<'r, 'o, R: RamReader> Iterator for EThreadIterator<'r, 'o, R> {
    type Item = EThread<'o>;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter
            .next()
            .map(|addr| {
                EThread {
                    addr,
                    offsets: self.offsets,
                }
            })
    }
}