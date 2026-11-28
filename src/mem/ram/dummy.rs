use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}};

#[derive(Debug)]
pub struct DummyRam {
    size: u64,
}

impl DummyRam {
    pub fn new(size: u64) -> Self {
        Self {
            size,
        }
    }
}

impl Ram for DummyRam {
    fn size(&self) -> u64 {
        self.size
    }

    fn set_map_list(&mut self, _map_list: MappingList) {
        panic!("should never be called");
    }

    fn get_map_list(&self) -> &MappingList {
        panic!("should never be called");
    }
}

impl RamReader for DummyRam {
    fn get_u8(&self, _addr: PhysAddr) -> Result<u8, MemError> {
        panic!("should never be called: DummyRam::get_u8({_addr:x}")
    }

    fn get_bytes(&self, mut _addr: PhysAddr, mut _size: u64) -> Result<Vec<u8>, MemError> {
        panic!("should never be called: DummyRam::get_bytes({_addr:x}, {_size:x})")
    }
}

impl RamWriter for DummyRam {
    fn set_u8(&self, _addr: u64, _value: u8) -> Result<(), MemError> {
        Ok(())
    }

    fn set_bytes(&self, mut _addr: u64, mut _bytes: &[u8]) -> Result<(), MemError> {
        Ok(())
    }
}