use crate::{mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}}, qvm::{guest_memory, read_mem_phys, write_mem_phys}};

#[derive(Debug, Default)]
pub struct QvmRam {
    map_list: MappingList,
}

impl Ram for QvmRam {
    fn size(&self) -> u64 {
        !0
    }

    fn set_map_list(&mut self, _map_list: MappingList) {}

    fn get_map_list(&self) -> &MappingList {
        &self.map_list
    }
}

impl RamReader for QvmRam {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        let mut byte = 0;
        if unsafe { read_mem_phys(&raw mut guest_memory, &mut byte, addr, 1, 0) == 0 } {
            return Err(MemError::InvalidPhysRange(addr, 1));
        }
        Ok(byte)
    }

    fn get_bytes(&self, addr: PhysAddr, size: u64) -> Result<Vec<u8>, MemError> {
        let mut buf = vec![0; size as usize];
        if unsafe { read_mem_phys(&raw mut guest_memory, buf.as_mut_ptr(), addr, size, 0) < size } {
            return Err(MemError::InvalidPhysRange(addr, size));
        }
        Ok(buf)
    }
}

impl RamWriter for QvmRam {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        if unsafe { write_mem_phys(&raw mut guest_memory, &value, addr, 1, 0) == 0 } {
            return Err(MemError::InvalidPhysRange(addr, 1));
        }
        Ok(())
    }

    fn set_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        if unsafe { write_mem_phys(&raw mut guest_memory, bytes.as_ptr(), addr, bytes.len() as u64, 0) == 0 } {
            return Err(MemError::InvalidPhysRange(addr, bytes.len() as u64));
        }
        Ok(())
    }
}