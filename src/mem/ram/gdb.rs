use std::{cell::RefCell, net::ToSocketAddrs};

use gdb::Gdb;

use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}};


#[derive(Debug)]
pub struct GdbRam {
    gdb: RefCell<Gdb>,
    map_list: MappingList,
}

impl GdbRam {
    pub fn from_addr<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        let mut gdb = Gdb::connect(addr)?;
        gdb.command("Qqemu.PhyMemMode:1")?;

        Ok(Self {
            gdb: RefCell::new(gdb),
            map_list: MappingList::empty(),
        })
    }
}

impl Drop for GdbRam {
    fn drop(&mut self) {
        let _ = self.gdb.borrow_mut().send_command("vCont;c:p1.-1");
    }
}

impl Ram for GdbRam {
    fn size(&self) -> u64 {
        // TODO: find if there is a way to get ram size
        !0 
    }

    fn set_map_list(&mut self, map_list: MappingList) {
        self.map_list = map_list;
    }

    fn get_map_list(&self) -> &MappingList {
        &self.map_list
    }
}

impl RamReader for GdbRam {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        self.get_bytes(addr, 1)
            .map(|data| data[0])
    }

    fn get_bytes(&self, addr: PhysAddr, size: u64) -> Result<Vec<u8>, MemError> {
        self.is_in_range(addr, size)?;
        Ok(self.gdb.borrow_mut().get_memory(addr, size)?)
    }
}

impl RamWriter for GdbRam {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        self.set_bytes(addr, &[value])
    }

    fn set_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        self.is_in_range(addr, bytes.len() as u64)?;
        Ok(self.gdb.borrow_mut().set_memory(addr, bytes)?)
    }
}