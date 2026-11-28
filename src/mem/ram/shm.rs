use std::{ffi::c_void, ptr};

use libc::{close, lseek, mmap, munmap, open, MAP_FAILED, MAP_SHARED, O_RDWR, PROT_READ, PROT_WRITE, SEEK_END};

use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}};


#[derive(Debug)]
pub struct ShmRam {
    ram_mmap: *mut c_void,
    size: u64,
    map_list: MappingList,
}

impl ShmRam {
    pub fn from_path(shm_path: &str) -> Result<Self, std::io::Error> {
        let c_path = {
            let mut v = shm_path.as_bytes().to_vec();
            v.push(0);
            v
        };

        let shm = unsafe { open(c_path.as_ptr() as *const i8, O_RDWR, 0) };
        if shm < 0 {
            return Err(std::io::Error::other(format!("failed to open {shm_path}: {:}", std::io::Error::last_os_error())));
        }

        let size = match unsafe { lseek(shm, 0, SEEK_END) } {
            -1 => return Err(std::io::Error::other(format!("failed to lseek: {:}", std::io::Error::last_os_error()))),
            n => n as u64,
        };

        let ram_mmap = unsafe { mmap(ptr::null_mut(), size as usize, PROT_READ | PROT_WRITE, MAP_SHARED, shm, 0) };
        if ram_mmap == MAP_FAILED {
            return Err(std::io::Error::other(format!("failed to mmap: {:}", std::io::Error::last_os_error())))
        }

        unsafe { close(shm) };

        Ok(Self { ram_mmap, size, map_list: Default::default() })
    }

    pub fn mmap(&self) -> *mut c_void {
        self.ram_mmap
    }
}

impl Ram for ShmRam {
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

impl Drop for ShmRam {
    fn drop(&mut self) {
        unsafe { munmap(self.ram_mmap, self.size as usize) };
    }
}

impl RamReader for ShmRam {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;
    
        let value = unsafe { 
            *(self.ram_mmap.add(addr as usize) as *const u8)
        };
        Ok(value)
    }

    fn get_u16(&self, addr: PhysAddr) -> Result<u16, MemError> {
        if addr & 1 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 2)?;
    
        let value = unsafe { 
            *(self.ram_mmap.add(addr as usize) as *const u16)
        };
        Ok(value)
    }

    fn get_u32(&self, addr: PhysAddr) -> Result<u32, MemError> {
        if addr & 3 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 4)?;
    
        let value = unsafe { 
            *(self.ram_mmap.add(addr as usize) as *const u32)
        };
        Ok(value)
    }

    fn get_u64(&self, addr: PhysAddr) -> Result<u64, MemError> {
        if addr & 7 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 8)?;
    
        let value = unsafe { 
            *(self.ram_mmap.add(addr as usize) as *const u64)
        };
        Ok(value)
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

            let buf = unsafe {
                let ptr = self.ram_mmap.add(dest_addr as usize) as *const u8;
                std::slice::from_raw_parts(ptr, buf_size as usize)
            };
            bytes.extend_from_slice(buf);

            size -= buf_size;
            addr += buf_size;
        }

        Ok(bytes)
    }
}

impl RamWriter for ShmRam {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;
    
        unsafe { 
            *(self.ram_mmap.add(addr as usize) as *mut u8) = value;
        };
        Ok(())
    }

    fn set_u16(&self, addr: PhysAddr, value: u16) -> Result<(), MemError> {
        if addr & 1 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 2)?;
    
        unsafe { 
            *(self.ram_mmap.add(addr as usize) as *mut u16) = value;
        };
        Ok(())
    }

    fn set_u32(&self, addr: PhysAddr, value: u32) -> Result<(), MemError> {
        if addr & 3 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 4)?;
    
        unsafe { 
            *(self.ram_mmap.add(addr as usize) as *mut u32) = value;
        };
        Ok(())
    }

    fn set_u64(&self, addr: PhysAddr, value: u64) -> Result<(), MemError> {
        if addr & 7 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 8)?;
    
        unsafe { 
            *(self.ram_mmap.add(addr as usize) as *mut u64) = value;
        };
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
                        self.size.checked_sub(addr).ok_or(MemError::InvalidPhysRange(addr, bytes.len() as u64))?
                    ),
                };

            let buf_size = std::cmp::min(available_size, bytes.len() as u64);
            if buf_size == 0 {
                return Err(MemError::InvalidPhysRange(addr, bytes.len() as u64));
            }
            self.is_in_range(dest_addr, buf_size)?;

            unsafe {
                let ptr = self.ram_mmap.add(dest_addr as usize) as *mut u8;
                let buf = std::slice::from_raw_parts_mut(ptr, buf_size as usize);
                buf.copy_from_slice(&bytes[..buf.len()]);
            };

            bytes = &bytes[buf_size as usize..];
            addr += buf_size;
        }

        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use crate::mem::mapping::Mapping;

    use super::*;
    use libc::MAP_ANONYMOUS;

    pub fn init_ram(size: u64, mappings: Vec<Mapping>) -> ShmRam {
        let ram_mmap = unsafe {
            mmap(ptr::null_mut(), size as usize, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_SHARED, -1, 0)
        };
        if ram_mmap == MAP_FAILED {
            panic!("failed to mmap: {:}", std::io::Error::last_os_error());
        }
        ShmRam { ram_mmap, size, map_list: MappingList::new(mappings) }
    }

    fn setup_ram_content(size: u64) -> ShmRam {
        let ram = init_ram(size, vec![]);
        for i in 0..size / 4 {
            unsafe {
                let ptr = ram.ram_mmap.add((i * 4) as usize) as *mut u32;
                *ptr = i as u32;
            }
        }
        ram
    }

    #[test]
    fn test_mmap_read_u8() {
        let ram = setup_ram_content(100 * 0x1000);

        for i in 0..ram.size / 4 {
            assert_eq!(ram.get_u8(i * 4), Ok(i as u8));
            assert_eq!(ram.get_u8(i * 4 + 1), Ok((i >> 8) as u8));
            assert_eq!(ram.get_u8(i * 4 + 2), Ok((i >> 16) as u8));
            assert_eq!(ram.get_u8(i * 4 + 3), Ok((i >> 24) as u8));
        }
    }

    #[test]
    fn test_mmap_write_u8() {
        let ram = init_ram(100 * 0x1000, vec![]);
        let rng = |i| (251 * i + (i & 0b10101101)) as u8;

        for i in 0..ram.size {
            assert_eq!(ram.set_u8(i, rng(i)), Ok(()));
        }
        for i in 0..ram.size {
            assert_eq!(ram.get_u8(i), Ok(rng(i)));
        }
    }

    #[test]
    fn test_mmap_read_u32() {
        let ram = setup_ram_content(100 * 0x1000);

        for i in 0..ram.size / 4 {
            assert_eq!(ram.get_u32(i * 4), Ok(i as u32));
        }
    }

    #[test]
    fn test_mmap_write_u32() {
        let ram = init_ram(100 * 0x1000, vec![]);
        
        for i in (0..ram.size).step_by(4) {
            assert_eq!(ram.set_u32(i, i as u32), Ok(()));
        }
        for i in (0..ram.size).step_by(4) {
            assert_eq!(ram.get_u32(i), Ok(i as u32));
        }
    }

    #[test]
    fn test_mmap_read_bytes() {
        let ram = setup_ram_content(100 * 0x1000);

        assert_eq!(ram.get_bytes(0x1000 - 3, 0x10), Ok(vec![3, 0, 0, 0, 4, 0, 0, 1, 4, 0, 0, 2, 4, 0, 0, 3]));
    }

    #[test]
    fn test_mmap_write_bytes() {
        let ram = init_ram(100 * 0x1000, vec![]);
        let bytes = "68 65 6c 6c 6f 2c 20 77 6f 72 6c 64".as_bytes();

        assert_eq!(ram.set_bytes(0x2008, bytes), Ok(()));
        assert_eq!(ram.get_bytes(0x2008, bytes.len() as u64), Ok(bytes.to_vec()));
    }

    #[test]
    fn test_mmap_read_utf8() {
        let ram = init_ram(100 * 0x1000, vec![]);

        let pattern = "etaoin shrdlu";
        unsafe {
            let ptr = ram.ram_mmap.add(0x1000) as *mut u8;
            ptr.copy_from_nonoverlapping(pattern.as_ptr(), pattern.len());
        }

        assert_eq!(ram.get_utf8(0x1000, 0x1000), Ok(pattern.to_string()));
        assert_eq!(ram.get_utf8(0x1000, pattern.len() as u64), Ok(pattern.to_string()));
        assert_eq!(ram.get_utf8(0x1000, 3), Ok(pattern[..3].to_string()));
    }

    #[test]
    fn test_mmap_read_utf16() {
        let ram = init_ram(100 * 0x1000, vec![]);

        let pattern = "etaoin shrdlu".encode_utf16().collect::<Vec<_>>();
        unsafe {
            let ptr = ram.ram_mmap.add(0x1000) as *mut u8;
            ptr.copy_from_nonoverlapping(pattern.as_ptr() as *const u8, pattern.len() * 2);
        }

        assert_eq!(ram.get_utf16(0x1000, 0x1000), Ok(String::from_utf16(&pattern).unwrap()));
        assert_eq!(ram.get_utf16(0x1000, pattern.len() as u64), Ok(String::from_utf16(&pattern).unwrap()));
        assert_eq!(ram.get_utf16(0x1000, 3), Ok(String::from_utf16(&pattern[..3]).unwrap()));
    }

    #[test]
    fn test_mmap_read_mapping() {
        let mappings = vec![
            Mapping::new(0x10000, 0x10fff, 0x5000)
        ];
        let ram = init_ram(100 * 0x1000, mappings);

        let pattern = "baadfood".as_bytes().to_vec();
        unsafe {
            let ptr = ram.ram_mmap.add(0x5000 - 4) as *mut u8;
            ptr.copy_from_nonoverlapping(pattern.as_ptr(), pattern.len());

            let ptr = ram.ram_mmap.add(0x10000 - 4) as *mut u8;
            ptr.copy_from_nonoverlapping("good".as_ptr(), 4);
        }

        assert_eq!(ram.get_bytes(0x5000 - 4, pattern.len() as u64), Ok("baadfood".as_bytes().to_vec()));
        assert_eq!(ram.get_bytes(0x10000 - 4, pattern.len() as u64), Ok("goodfood".as_bytes().to_vec()));

        assert_eq!(ram.get_utf8(0x5000 - 4, 0x1000), Ok("baadfood".to_string()));
        assert_eq!(ram.get_utf8(0x10000 - 4, 0x1000), Ok("goodfood".to_string()));

        let pattern = "beefdead".as_bytes().to_vec();
        unsafe {
            let ptr = ram.ram_mmap.add(0x6000 - 4) as *mut u8;
            ptr.copy_from_nonoverlapping(pattern.as_ptr(), pattern.len());
            
            let ptr = ram.ram_mmap.add(0x11000) as *mut u8;
            ptr.copy_from_nonoverlapping("feed".as_ptr(), 4);
        }

        assert_eq!(ram.get_bytes(0x6000 - 4, pattern.len() as u64), Ok("beefdead".as_bytes().to_vec()));
        assert_eq!(ram.get_bytes(0x11000 - 4, pattern.len() as u64), Ok("beeffeed".as_bytes().to_vec()));

        assert_eq!(ram.get_utf8(0x6000 - 4, 0x1000), Ok("beefdead".to_string()));
        assert_eq!(ram.get_utf8(0x11000 - 4, 0x1000), Ok("beeffeed".to_string()));
    }
}