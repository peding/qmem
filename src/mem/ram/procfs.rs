use std::{cell::{Cell, RefCell}, fs::File, io::{BufRead, BufReader, Read, Seek, Write}};

use log::debug;

use crate::mem::{addr::PhysAddr, error::MemError, mapping::MappingList, ram::{Ram, RamReader, RamWriter}};


#[derive(Debug)]
pub struct ProcFsRam {
    file: RefCell<File>,
    start: u64,
    end: u64,
    pos: Cell<u64>,
    map_list: MappingList,
}

impl ProcFsRam {
    pub fn from_process(pid: u32) -> Result<Self, std::io::Error> {
        let file = File::open(format!("/proc/{pid}/maps"))?;
        let mut lines = BufReader::new(file).lines();

        let mut ram_range = None;

        while let Some(line) = lines.next().transpose()? {
            let columns = line.split(' ').filter(|c| !c.is_empty()).collect::<Vec<_>>();
            let &[addr_range, _perms, _offset, _dev, _inode, ..] = columns.as_slice() else {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("failed to parse row: {line}")));
            };
            let path = columns.get(5);

            let (start, end) = if let &[start, end] = addr_range.split('-').collect::<Vec<_>>().as_slice() {
                if let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16)) {
                    (start, end)
                } else {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("failed to parse address range: {addr_range}")));
                }
            }
            else {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("failed to get address range: {line}")));
            };
                
            let size = end - start;
            if size >= 1024 * 1024 * 1024 {
                debug!("ram candidate: {} {line}", size);
                match ram_range {
                    Some((s, e)) if end - start > e - s && !path.unwrap_or(&"").contains("[vfio-device]") => ram_range = Some((start, end)),
                    None if !path.unwrap_or(&"").contains("[vfio-device]") => ram_range = Some((start, end)),
                    _ => (),
                }
            }
        }

        let Some((start, end)) = ram_range else {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "failed to find qemu ram"));
        };

        assert!(start < end);

        let mut file = File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))?;
        file.seek(std::io::SeekFrom::Start(start))?;

        Ok(Self {
            file: RefCell::new(file),
            start,
            end,
            pos: Cell::new(0),
            map_list: Default::default(),
        })
    }

    fn read(&self, addr: PhysAddr, buf: &mut [u8]) -> Result<(), std::io::Error> {
        let mut file = self.file.borrow_mut();

        if self.pos.get() != addr {
            file.seek(std::io::SeekFrom::Start(self.start + addr))?;
        }
        file.read_exact(buf)
            .inspect_err(|_| self.pos.set(!0))?;
        self.pos.set(addr + buf.len() as u64);

        Ok(())
    }

    fn write(&self, addr: PhysAddr, buf: &[u8]) -> Result<(), std::io::Error> {
        let mut file = self.file.borrow_mut();
        
        if self.pos.get() != addr {
            file.seek(std::io::SeekFrom::Start(self.start + addr))?;
        }
        file.write_all(buf)
            .inspect_err(|_| self.pos.set(!0))?;
        self.pos.set(addr + buf.len() as u64);

        Ok(())
    }
}

impl Ram for ProcFsRam {
    fn size(&self) -> u64 {
        self.end - self.start
    }

    fn set_map_list(&mut self, map_list: MappingList) {
        self.map_list = map_list;
    }

    fn get_map_list(&self) -> &MappingList {
        &self.map_list
    }
}

impl RamReader for ProcFsRam {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;

        let mut byte = [0u8];
        self.read(addr, &mut byte)?;

        Ok(byte[0])
    }

    fn get_u16(&self, addr: PhysAddr) -> Result<u16, MemError> {
        if addr & 1 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 2)?;

        let mut bytes = [0u8; _];
        self.read(addr, &mut bytes)?;

        Ok(u16::from_le_bytes(bytes))
    }

    fn get_u32(&self, addr: PhysAddr) -> Result<u32, MemError> {
        if addr & 3 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 4)?;

        let mut bytes = [0u8; _];
        self.read(addr, &mut bytes)?;

        Ok(u32::from_le_bytes(bytes))
    }

    fn get_u64(&self, addr: PhysAddr) -> Result<u64, MemError> {
        if addr & 7 != 0 {
            return self.get(addr);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 8)?;

        let mut bytes = [0u8; _];
        self.read(addr, &mut bytes)?;

        Ok(u64::from_le_bytes(bytes))
    }

    fn get_bytes(&self, mut addr: PhysAddr, mut size: u64) -> Result<Vec<u8>, MemError> {
        let mut bytes = vec![0; size as usize];
        let mut offset = 0;

        while size > 0 {
            let (dest_addr, available_size) =
                match self.map_list.get_mapping(addr) {
                    Ok(map) => (map.translate(addr), map.from.end + 1 - addr),
                    Err(Some(dist)) => (addr, dist),
                    Err(None) => (
                        addr,
                        self.size().checked_sub(addr).ok_or(MemError::InvalidPhysRange(addr, size))?
                    ),
                };

            let buf_size = std::cmp::min(available_size, size);
            if buf_size == 0 {
                return Err(MemError::InvalidPhysRange(addr, size));
            }
            self.is_in_range(dest_addr, buf_size)?;

            self.read(dest_addr, &mut bytes[offset as usize..(offset + buf_size) as usize])?;

            offset += buf_size;
            size -= buf_size;
            addr += buf_size;
        }

        Ok(bytes)
    }
}

impl RamWriter for ProcFsRam {
    fn set_u8(&self, addr: u64, value: u8) -> Result<(), MemError> {
        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 1)?;
    
        self.write(addr, &u8::to_le_bytes(value))?;

        Ok(())
    }

    fn set_u16(&self, addr: u64, value: u16) -> Result<(), MemError> {
        if addr & 1 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 2)?;
    
        self.write(addr, &u16::to_le_bytes(value))?;

        Ok(())
    }

    fn set_u32(&self, addr: u64, value: u32) -> Result<(), MemError> {
        if addr & 3 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 4)?;
    
        self.write(addr, &u32::to_le_bytes(value))?;

        Ok(())
    }

    fn set_u64(&self, addr: u64, value: u64) -> Result<(), MemError> {
        if addr & 7 != 0 {
            return self.set(addr, value);
        }

        let addr = self.map_list.translate(addr);
        self.is_in_range(addr, 8)?;
    
        self.write(addr, &u64::to_le_bytes(value))?;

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

            self.write(dest_addr, &bytes[..buf_size as usize])?;

            bytes = &bytes[buf_size as usize..];
            addr += buf_size;
        }

        Ok(())
    }
}