use crate::mem::addr::VirtAddr;


#[derive(Debug)]
pub struct PoolMemory {
    pub pool_header_addr: Option<VirtAddr>,
    pub pool_addr: VirtAddr,
    pub size: u64,
    pub pool_tag: Option<u32>,
    pub free: bool,
}

impl PoolMemory {
    pub fn new(pool_header_addr: Option<VirtAddr>, pool_addr: VirtAddr, size: u64, pool_tag: Option<u32>, free: bool) -> Self {
        Self {
            pool_header_addr,
            pool_addr,
            size,
            pool_tag,
            free,
        }
    }
}

impl PoolMemory {
    pub fn pool_size(&self) -> u64 {
        self.size - (self.pool_addr - self.pool_header_addr.unwrap_or(self.pool_addr))
    }
}