use std::{cell::{Cell, Ref, RefCell}, fs::File, io::{Read, Write}};

use log::debug;

use crate::mem::{addr::{PhysAddr, VirtAddr}, error::MemError, mapping::MappingList, ram::{dummy::DummyRam, Ram, RamReader, RamWriter}};


#[derive(Debug)]
struct CacheLine<const B: usize> {
    pub addr: PhysAddr,
    pub age: usize,
    pub data: Box<[u8; B]>,
}

impl<const B: usize> CacheLine<B> {
    pub fn new(addr: PhysAddr, age: usize, data: Box<[u8; B]>) -> Self {
        Self {
            addr,
            age,
            data,
        }
    }
}

#[derive(Debug)]
pub struct CacheRam<R: Ram, const B: usize, const S: usize> {
    ram: R,
    cache: RefCell<Vec<CacheLine<B>>>,
    lru_age: Cell<usize>,
    hits: Cell<usize>,
    misses: Cell<usize>,
    drops: Cell<usize>,
}

impl<R: Ram, const B: usize, const S: usize> CacheRam<R, B, S> {
    pub fn from_ram(ram: R) -> Self {
        assert_eq!(B & (B - 1), 0, "B is not power of 2");

        Self {
            ram,
            cache: RefCell::new(Vec::with_capacity(S)),
            lru_age: Cell::new(0),
            hits: Cell::new(0),
            misses: Cell::new(0),
            drops: Cell::new(0),
        }
    }

    pub fn search_cache(&self, addr: PhysAddr) -> Result<usize, usize> {
        self.cache.borrow()
            .binary_search_by_key(&addr, |line| line.addr)
    }

    pub fn load(&self, addr: PhysAddr) -> Option<Ref<'_, Box<[u8; B]>>> {
        assert_eq!(addr, self.align_addr(addr), "addr must be aligned to B");

        match self.search_cache(addr) {
            Ok(i) => {
                self.hits.update(|hits| hits + 1);
                self.cache.borrow_mut()[i].age = self.tick_lru();
                Some(Ref::map(self.cache.borrow(), |line| &line[i].data))
            },
            _ => {
                self.misses.update(|misses| misses + 1);
                None
            },
        }
    }

    pub fn store(&self, addr: PhysAddr, data: Box<[u8; B]>) -> Ref<'_, Box<[u8; B]>>{
        assert_eq!(addr, self.align_addr(addr), "addr must be aligned to B");

        let i = match self.search_cache(addr) {
            Ok(i) => {
                let age = self.tick_lru();
                let mut cache = self.cache.borrow_mut();
                cache[i].age = age;
                cache[i].data = data;
                i
            },
            Err(mut i) => {
                if let Some(remove_index) = self.remove_lru() && remove_index < i {
                    i -= 1;
                }

                let age = self.tick_lru();
                self.cache.borrow_mut()
                    .insert(i, CacheLine::new(addr, age, data));
                i
            }
        };

        assert!(self.cache.borrow().len() <= S);

        Ref::map(self.cache.borrow(), |line| &line[i].data)
    }

    fn remove_lru(&self) -> Option<usize> {
        let mut cache = self.cache.borrow_mut();
        if cache.len() != S {
            return None;
        }

        let mut oldest_i = 0;
        let mut oldest_age = usize::MAX;
        for (i, line) in cache.iter().enumerate() {
            if line.age < oldest_age {
                oldest_i = i;
                oldest_age = line.age;
            }
        }

        self.drops.update(|drops| drops + 1);
        cache.remove(oldest_i);

        Some(oldest_i)
    }

    fn tick_lru(&self) -> usize {
        let age = self.lru_age.get();
        if age + 1 == usize::MAX {
            // reset the age count while reserving the order of cache lines' age
            let mut cache = self.cache.borrow_mut();
            let mut ages = cache.iter_mut()
                .map(|line| &mut line.age)
                .collect::<Vec<_>>();

            ages.sort();
            for (i, age) in ages.iter_mut().enumerate() {
                **age = i;
            }

            self.lru_age.set(ages.len() + 1);
            ages.len()
        } else {
            self.lru_age.set(age + 1);
            age
        }
    }

    pub fn flush_all(&self) {
        self.cache.borrow_mut().clear();
        self.lru_age.set(0);
        self.hits.set(0);
        self.misses.set(0);
        self.drops.set(0);
    }

    pub fn has_drops(&self) -> bool {
        self.drops.get() > 0
    }

    pub fn dump_cache_file(&self, path: &str, dtb: Option<VirtAddr>, kernel_addr: Option<VirtAddr>) -> Result<(), std::io::Error> {
        let mut file = File::create(path)?;
        file.write_all(&(B as u64).to_le_bytes())?;
        file.write_all(&(self.cache.borrow().len() as u64).to_le_bytes())?;
        file.write_all(&self.ram.size().to_le_bytes())?;
        file.write_all(&dtb.unwrap_or(0).to_le_bytes())?;
        file.write_all(&kernel_addr.unwrap_or(0).to_le_bytes())?;

        for line in self.cache.borrow().iter() {
            file.write_all(&line.addr.to_le_bytes())?;
            file.write_all(&*line.data)?;
        }

        Ok(())
    }

    const fn align_addr(&self, addr: PhysAddr) -> PhysAddr {
        addr & !(B as PhysAddr - 1)
    }

    const fn addr_offset(&self, addr: PhysAddr) -> u64 {
        addr & ((B - 1) as u64)
    }
}

impl<R: RamReader, const B: usize, const S: usize> CacheRam<R, B, S> {
    fn get_or_fetch(&self, addr: PhysAddr) -> Result<Ref<'_, Box<[u8; B]>>, MemError> {
        assert_eq!(addr, self.align_addr(addr), "addr must be aligned to B");

        if let Some(bytes) = self.load(addr) {
            Ok(bytes)
        } else {
            let bytes = self.ram.get_bytes(addr, B as u64)?;
            let bytes = self.store(addr, bytes.try_into().expect("always correct size"));
            Ok(bytes)
        }
    }
}

impl<const B: usize, const S: usize> CacheRam<DummyRam, B, S> {
    #[allow(clippy::type_complexity)]
    pub fn load_cache_file(path: &str) -> Result<(CacheRam<DummyRam, B, S>, Option<VirtAddr>, Option<VirtAddr>), std::io::Error> {
        let mut file = File::open(path)?;
        let mut buf = [0u8; 8];

        file.read_exact(&mut buf)?;
        let b = u64::from_le_bytes(buf);
        if b != B as u64 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("the file's B size ({b}) must match CacheRam's B size ({B})")))
        }

        file.read_exact(&mut buf)?;
        let s = u64::from_le_bytes(buf);
        if s > S as u64 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("the # of cache lines in the file ({s}) does not fit in in CacheRam ({S})")))
        }

        file.read_exact(&mut buf)?;
        let size = u64::from_le_bytes(buf);

        file.read_exact(&mut buf)?;
        let dtb = {
            let value = u64::from_le_bytes(buf);
            if value != 0 {
                Some(value)
            } else {
                None
            }
        };

        file.read_exact(&mut buf)?;
        let kernel_addr = {
            let value = u64::from_le_bytes(buf);
            if value != 0 {
                Some(value)
            } else {
                None
            }
        };

        let cache_ram: CacheRam<DummyRam, B, S> = CacheRam::from_ram(DummyRam::new(size));

        for _ in 0..s {
            file.read_exact(&mut buf)?;
            let addr = u64::from_le_bytes(buf);

            let mut bytes = Box::new([0u8; B]);
            file.read_exact(&mut *bytes)?;

            cache_ram.store(addr, bytes);
        }

        Ok((cache_ram, dtb, kernel_addr))
    }
}

impl<R: Ram, const B: usize, const S: usize> Drop for CacheRam<R, B, S> {
    fn drop(&mut self) {
        debug!(
            "cache drop: cache size: {B}, # of caches: {}/{S} ({} bytes), hits/misses/drops: {}/{}/{}",
            self.cache.borrow().len(), self.cache.borrow().len() * B, self.hits.get(), self.misses.get(), self.drops.get()
        );
    }
}

impl<R: Ram, const B: usize, const S: usize> Ram for CacheRam<R, B, S> {
    fn size(&self) -> u64 {
        self.ram.size()
    }

    fn set_map_list(&mut self, map_list: MappingList) {
        self.ram.set_map_list(map_list);
    }

    fn get_map_list(&self) -> &MappingList {
        self.ram.get_map_list()
    }
}

impl<R: RamReader, const B: usize, const S: usize> RamReader for CacheRam<R, B, S> {
    fn get_u8(&self, addr: PhysAddr) -> Result<u8, MemError> {
        let start_addr = self.align_addr(addr);
        let bytes = self.get_or_fetch(start_addr)?;
        Ok(bytes[self.addr_offset(addr) as usize])
    }

    fn get_u16(&self, addr: PhysAddr) -> Result<u16, MemError> {
        if B < 2 || addr & 1 != 0 {
            self.get(addr)
        } else {
            let start_addr = self.align_addr(addr);
            let line = self.get_or_fetch(start_addr)?;
            let offset = self.addr_offset(addr) as usize;
            let bytes = line[offset..offset + 2].try_into().expect("always correct size");
            Ok(u16::from_le_bytes(bytes))
        }
    }

    fn get_u32(&self, addr: PhysAddr) -> Result<u32, MemError> {
        if B < 4 || addr & 3 != 0 {
            self.get(addr)
        } else {
            let start_addr = self.align_addr(addr);
            let line = self.get_or_fetch(start_addr)?;
            let offset = self.addr_offset(addr) as usize;
            let bytes = line[offset..offset + 4].try_into().expect("always correct size");
            Ok(u32::from_le_bytes(bytes))
        }
    }

    fn get_u64(&self, addr: PhysAddr) -> Result<u64, MemError> {
        if B < 8 || addr & 7 != 0 {
            self.get(addr)
        } else {
            let start_addr = self.align_addr(addr);
            let line = self.get_or_fetch(start_addr)?;
            let offset = self.addr_offset(addr) as usize;
            let bytes = line[offset..offset + 8].try_into().expect("always correct size");
            Ok(u64::from_le_bytes(bytes))
        }
    }

    fn get_bytes(&self, addr: PhysAddr, size: u64) -> Result<Vec<u8>, MemError> {
        let mut bytes = Vec::with_capacity(size as usize);
        let mut start_addr = self.align_addr(addr);

        if start_addr != addr {
            // beginning is not aligned to B, meaning it has to read in middle of cache line
            let cache = self.get_or_fetch(start_addr)?;
            let end = self.addr_offset(addr) as usize + (B - self.addr_offset(addr) as usize).min(size as usize);
            bytes.extend_from_slice(&cache[self.addr_offset(addr) as usize..end]);
            start_addr += B as u64;
        }

        for addr in (start_addr..self.align_addr(addr + size)).step_by(B) {
            let cache = self.get_or_fetch(addr)?;
            bytes.extend_from_slice(&**cache);
        }

        let end_addr = self.align_addr(addr + size);
        if end_addr != addr + size && bytes.len() != size as usize {
            // end is not aligned to B, meaning it has to read until middle of cache line
            let cache = self.get_or_fetch(end_addr)?;
            bytes.extend_from_slice(&cache[..self.addr_offset(addr + size) as usize]);
        }

        assert_eq!(bytes.len(), size as usize);

        Ok(bytes)
    }
}

impl<R: RamWriter, const B: usize, const S: usize> RamWriter for CacheRam<R, B, S> {
    fn set_u8(&self, addr: PhysAddr, value: u8) -> Result<(), MemError> {
        if let Ok(i) = self.search_cache(self.align_addr(addr)) {
            self.cache.borrow_mut()[i].data[self.addr_offset(addr) as usize] = value;
        }
        self.ram.set_u8(addr, value)
    }

    fn set_u16(&self, addr: PhysAddr, value: u16) -> Result<(), MemError> {
        if B < 2 || addr & 1 != 0 {
            self.set(addr, value)
        } else {
            if let Ok(i) = self.search_cache(self.align_addr(addr)) {
                let offset = self.addr_offset(addr) as usize;
                self.cache.borrow_mut()[i].data[offset..offset + 2]
                    .copy_from_slice(&u16::to_le_bytes(value));
            }
            self.ram.set_u16(addr, value)
        }
    }

    fn set_u32(&self, addr: PhysAddr, value: u32) -> Result<(), MemError> {
        if B < 4 || addr & 3 != 0 {
            self.set(addr, value)
        } else {
            if let Ok(i) = self.search_cache(self.align_addr(addr)) {
                let offset = self.addr_offset(addr) as usize;
                self.cache.borrow_mut()[i].data[offset..offset + 4]
                    .copy_from_slice(&u32::to_le_bytes(value));
            }
            self.ram.set_u32(addr, value)
        }
    }

    fn set_u64(&self, addr: PhysAddr, value: u64) -> Result<(), MemError> {
        if B < 8 || addr & 7 != 0 {
            self.set(addr, value)
        } else {
            if let Ok(i) = self.search_cache(self.align_addr(addr)) {
                let offset = self.addr_offset(addr) as usize;
                self.cache.borrow_mut()[i].data[offset..offset + 8]
                    .copy_from_slice(&u64::to_le_bytes(value));
            }
            self.ram.set_u64(addr, value)
        }
    }

    fn set_bytes(&self, addr: PhysAddr, mut bytes: &[u8]) -> Result<(), MemError> {
        let mut start_addr = self.align_addr(addr);
        let size = bytes.len() as u64;

        if start_addr != addr {
            // beginning is not aligned to B, meaning it has to read in middle of cache line
            let len = (B - self.addr_offset(addr) as usize).min(bytes.len());
            if let Ok(i) = self.search_cache(start_addr) {
                let end = self.addr_offset(addr) as usize + len;
                self.cache.borrow_mut()[i].data[self.addr_offset(addr) as usize..end]
                    .copy_from_slice(&bytes[..len]);
            }
            bytes = &bytes[len..];
            start_addr += B as u64;
        }

        for addr in (start_addr..self.align_addr(addr + bytes.len() as u64)).step_by(B) {
            if let Ok(i) = self.search_cache(self.align_addr(addr)) {
                self.cache.borrow_mut()[i].data
                    .copy_from_slice(&bytes[..B]);
            }
            bytes = &bytes[B..];
        }

        let end_addr = self.align_addr(addr + size);
        if end_addr != addr + size && !bytes.is_empty() {
            // end is not aligned to B, meaning it has to read until middle of cache line
            if let Ok(i) = self.search_cache(self.align_addr(end_addr)) {
                self.cache.borrow_mut()[i].data[..self.addr_offset(addr + size) as usize]
                    .copy_from_slice(&bytes[..self.addr_offset(addr + size) as usize]);
            }
        }

        self.ram.set_bytes(addr, bytes)
    }
}

#[cfg(test)]
pub mod tests {
    use crate::mem::{addr::VirtAddr, page::{mmu::Mmu, PageTableEntry}, ram::{cache::CacheRam, dummy::DummyRam, RamWriter}};

    pub fn load_test_dump(test_dump_name: &str) -> (CacheRam<DummyRam, 16, {16 * 1024 * 1024}>, Option<VirtAddr>, Option<VirtAddr>) {
        CacheRam::load_cache_file(&format!("{}/tests/{test_dump_name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    pub fn create_1gb_identity_paging() -> CacheRam<DummyRam, 16, {16 * 1024 * 1024}> {
        let cache_ram = CacheRam::from_ram(DummyRam::new(4 * 1024 * 1024 * 1024));

        // PML4 (pfn 0)
        for i in (0..0x1000).step_by(16) {
            cache_ram.store(i, Box::new([0; 16]));
        }
        let entry = PageTableEntry::from_addr(0x1000);
        cache_ram.set_u64(0, entry.0).unwrap();
        // PDPT (pfn 1)
        for i in (0x1000..0x2000).step_by(16) {
            cache_ram.store(i, Box::new([0; 16]));
        }
        let entry = PageTableEntry::from_addr(0).set_large_page(true);
        cache_ram.set_u64(0x1000, entry.0).unwrap();

        cache_ram
    }

    #[test]
    fn test_1gb_identity_paging() {
        let cache_ram = create_1gb_identity_paging();
        let mmu = Mmu::new(&cache_ram, 0);

        for i in (0..1024 * 1024 * 1024).step_by(0x1000) {
            assert_eq!(mmu.translate(i), Ok((i, 1024 * 1024 * 1024 - i)));
        }
        assert!(mmu.translate(1024 * 1024 * 1024).is_err());
    }

    #[test]
    fn test_cache_age_overflow() {
        let cache_ram = CacheRam::<_, 1, 16>::from_ram(DummyRam::new(0x1000));
        cache_ram.lru_age.set(usize::MAX - 9);

        for i in 0..4 {
            cache_ram.store(i, Box::new([i as u8]));
        }
        for i in (1..4).rev() {
            cache_ram.store(i, Box::new([i as u8]));
        }
        for i in 4..6 {
            cache_ram.store(i, Box::new([i as u8]));
        }

        for (line, expected_age) in cache_ram.cache.borrow().iter().zip([0, 3, 2, 1, 4, 5]) {
            assert_eq!(line.age, expected_age);
        }
    }
}
