use crate::mem::{addr::PhysAddr, error::MemError, ram::{cache::CacheRam, gdb::GdbRam, procfs::ProcFsRam, shm::ShmRam, Ram, RamReader, RamWriter}};


pub enum RamWrapper {
    ProcFs(ProcFsRam),
    Shm(ShmRam),
    Gdb(CacheRam<GdbRam, 2048, 512>),
}

macro_rules! wrap_call {
    ( $self:ident, $func:ident $(,$v:ident)* ) => {
        match $self {
            RamWrapper::ProcFs(ram) => ram.$func($($v),*),
            RamWrapper::Shm(ram) => ram.$func($($v),*),
            RamWrapper::Gdb(ram) => ram.$func($($v),*),
        }
    };
}

impl Ram for RamWrapper {
    fn size(&self) -> u64 {
        wrap_call!(self, size)
    }

    fn set_map_list(&mut self, map_list: crate::mem::mapping::MappingList) {
        wrap_call!(self, set_map_list, map_list);
    }

    fn get_map_list(&self) -> &crate::mem::mapping::MappingList {
        wrap_call!(self, get_map_list)
    }
}

impl RamReader for RamWrapper {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        wrap_call!(self, get_u8, addr)
    }

    fn get_u16(&self, addr: PhysAddr) -> Result<u16, MemError> {
        wrap_call!(self, get_u16, addr)
    }

    fn get_u32(&self, addr: PhysAddr) -> Result<u32, MemError> {
        wrap_call!(self, get_u32, addr)
    }

    fn get_u64(&self, addr: PhysAddr) -> Result<u64, MemError> {
        wrap_call!(self, get_u64, addr)
    }

    fn get<T: Copy>(&self, addr: PhysAddr) -> Result<T, MemError> {
        wrap_call!(self, get, addr)
    }

    fn get_bytes(&self, addr: PhysAddr, size: u64) -> Result<Vec<u8>, MemError> {
        wrap_call!(self, get_bytes, addr, size)
    }

    fn get_utf8(&self, addr: u64, max_len: u64) -> Result<String, MemError> {
        wrap_call!(self, get_utf8, addr, max_len)
    }

    fn get_utf16(&self, addr: u64, max_len: u64) -> Result<String, MemError> {
        wrap_call!(self, get_utf16, addr, max_len)
    }
}

impl RamWriter for RamWrapper {
    fn set_u8(&self, addr: PhysAddr, value: u8) -> Result<(), MemError> {
        wrap_call!(self, set_u8, addr, value)
    }

    fn set_u16(&self, addr: PhysAddr, value: u16) -> Result<(), MemError> {
        wrap_call!(self, set_u16, addr, value)
    }

    fn set_u32(&self, addr: PhysAddr, value: u32) -> Result<(), MemError> {
        wrap_call!(self, set_u32, addr, value)
    }

    fn set_u64(&self, addr: PhysAddr, value: u64) -> Result<(), MemError> {
        wrap_call!(self, set_u64, addr, value)
    }

    fn set<T: Copy>(&self, addr: PhysAddr, value: T) -> Result<(), MemError> {
        wrap_call!(self, set, addr, value)
    }

    fn set_bytes(&self, addr: PhysAddr, bytes: &[u8]) -> Result<(), MemError> {
        wrap_call!(self, set_bytes, addr, bytes)
    }
}