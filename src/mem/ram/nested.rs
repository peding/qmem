use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}};


#[derive(Debug)]
pub struct NestedRam<T> {
    ram: T,
    start: u64,
    size: u64,
    map_list: MappingList,
}

impl<T> NestedRam<T> {
    pub fn from_ram(ram: T, start: u64, size: u64, map_list: MappingList) -> Self {
        Self {
            ram,
            start,
            size,
            map_list
        }
    }
}

impl<T> Ram for NestedRam<T> {
    fn size(&self) -> u64 {
        self.size
    }

    fn set_map_list(&mut self, map_list: MappingList) {
        self.map_list = map_list;
    }

    fn get_map_list(&self) -> &MappingList {
        &self.map_list
    }
}

impl<R: RamReader> RamReader for NestedRam<R> {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;
    
        self.ram.get_u8(self.start + addr)
    }

    fn get_bytes(&self, mut addr: PhysAddr, mut size: u64) -> Result<Vec<u8>, MemError> {
        let mut bytes = Vec::with_capacity(size as usize);

        while size > 0 {
            let (dest_addr, available_size) =
                match self.map_list.get_mapping(addr) {
                    Ok(map) => (map.translate(addr), map.from.end + 1 - addr),
                    Err(Some(dist)) => (addr, dist),
                    Err(None) => (
                        addr,
                        self.size.checked_sub(addr).ok_or(MemError::InvalidPhysRange(addr, size))?
                    ),
                };

            let buf_size = std::cmp::min(available_size, size);
            if buf_size == 0 {
                return Err(MemError::InvalidPhysRange(addr, size));
            }
            self.is_in_range(dest_addr, buf_size)?;

            let buf = self.ram.get_bytes(self.start + dest_addr, buf_size)?;
            bytes.extend_from_slice(&buf);

            size -= buf_size;
            addr += buf_size;
        }

        Ok(bytes)
    }
}

impl<R: RamWriter> RamWriter for NestedRam<R> {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;
    
        self.ram.set_u8(self.start + addr, value)?;

        Ok(())
    }

    fn set_bytes(&self, mut addr: u64, mut bytes: &[u8]) -> Result<(), MemError> {
        while !bytes.is_empty() {
            let (dest_addr, available_size) =
                match self.map_list.get_mapping(addr) {
                    Ok(map) => (map.translate(addr), map.from.end + 1 - addr),
                    Err(Some(dist)) => (addr, dist),
                    Err(None) => (
                        addr,
                        self.size().checked_sub(addr).ok_or(MemError::InvalidPhysRange(addr, bytes.len() as u64))?
                    ),
                };

            let buf_size = std::cmp::min(available_size, bytes.len() as u64);
            if buf_size == 0 {
                return Err(MemError::InvalidPhysRange(addr, bytes.len() as u64));
            }
            self.is_in_range(dest_addr, buf_size)?;

            self.ram.set_bytes(self.start + dest_addr, &bytes[..buf_size as usize])?;

            bytes = &bytes[buf_size as usize..];
            addr += buf_size;
        }

        Ok(())
    }
}