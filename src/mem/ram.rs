pub mod shm;
pub mod procfs;
pub mod nested;
pub mod gdb;
pub mod cache;
pub mod dummy;

#[cfg(feature = "qvm")]
pub mod qvm;

use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList};


pub trait Ram {
    fn size(&self) -> u64;
    fn set_map_list(&mut self, map_list: MappingList);
    fn get_map_list(&self) -> &MappingList;

    fn is_valid(&self, addr: PhysAddr, size: u64) -> bool {
        self.is_in_range(self.get_map_list().translate(addr), size).is_ok()
    }

    fn is_in_range(&self, addr: PhysAddr, size: u64) -> Result<(), MemError> {
        if let Some(end) = addr.checked_add(size) && end <= self.size() {
            Ok(())
        } else {
            Err(MemError::InvalidPhysRange(addr, size))
        }
    }
}

pub trait RamReader: Ram {
    fn get_u8(&self, addr: u64) -> Result<u8, MemError>;

    fn get_u16(&self, addr: u64) -> Result<u16, MemError> {
        self.get::<u16>(addr)
    }

    fn get_u32(&self, addr: u64) -> Result<u32, MemError> {
        self.get::<u32>(addr)
    }

    fn get_u64(&self, addr: u64) -> Result<u64, MemError> {
        self.get::<u64>(addr)
    }

    fn get_bytes(&self, addr: u64, size: u64) -> Result<Vec<u8>, MemError>;

    fn get<T: Copy>(&self, addr: u64) -> Result<T, MemError> {
        let data = unsafe {
            let bytes = self.get_bytes(
                addr,
                std::mem::size_of::<T>() as u64
            )?;
            *bytes.as_ptr().cast::<T>()
        };

        Ok(data)
    }

    fn get_utf8(&self, mut addr: u64, mut max_len: u64) -> Result<String, MemError> {
        // TODO: improve by "caching" translated address and available size
        let mut bytes = Vec::new();

        while max_len > 0 {
            let byte = self.get_u8(addr)?;
            if byte == 0 {
                break;
            }
            bytes.push(byte);

            addr += 1;
            max_len -= 1;
        }

        Ok(String::from_utf8(bytes)?)
    }

    fn get_utf16(&self, mut addr: u64, mut max_len: u64) -> Result<String, MemError> {
        // TODO: improve by "caching" translated address and available size
        let mut bytes = Vec::new();

        while max_len > 0 {
            let wide = self.get_u16(addr)?;
            if wide == 0 {
                break;
            }
            bytes.push(wide);

            addr += 2;
            max_len -= 1;
        }

        Ok(String::from_utf16(&bytes)?)
    }
}

pub trait RamWriter: Ram {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError>;

    fn set_u16(&self, addr: u64, value: u16) -> Result<(), MemError> {
        self.set::<u16>(addr, value)
    }

    fn set_u32(&self, addr: u64, value: u32) -> Result<(), MemError> {
        self.set::<u32>(addr, value)
    }

    fn set_u64(&self, addr: u64, value: u64) -> Result<(), MemError> {
        self.set::<u64>(addr, value)
    }

    fn set_bytes(&self, addr: u64, bytes: &[u8]) -> Result<(), MemError>;

    fn set<T: Copy>(&self, addr: u64, value: T) -> Result<(), MemError> {
        let bytes = (&value as *const T) as *const u8;
        self.set_bytes(addr, unsafe { std::slice::from_raw_parts(bytes, std::mem::size_of::<T>()) })
    }
}