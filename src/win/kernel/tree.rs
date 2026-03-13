use crate::mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader};


const LEFT_NODE_OFFSET: u64 = 0;
const RIGHT_NODE_OFFSET: u64 = 8;

#[derive(Debug)]
pub struct TreeNodeIterator<'r, R: RamReader> {
    mmu: &'r Mmu<'r, R>,
    node_addr_list: Vec<VirtAddr>,
}

impl<'r, R: RamReader> TreeNodeIterator<'r, R> {
    pub fn new(mmu: &'r Mmu<R>, root_addr: VirtAddr) -> Self {
        let node_addr_list = Self::get_left_leaf(mmu, root_addr);

        Self {
            mmu,
            node_addr_list,
        }
    }

    fn get_left_leaf(mmu: &Mmu<R>, mut node_addr: VirtAddr) -> Vec<VirtAddr> {
        let mut node_addr_list = Vec::new();

        while node_addr != 0 {
            node_addr_list.push(node_addr);

            node_addr = mmu.get_u64(
                node_addr + LEFT_NODE_OFFSET
            ).unwrap_or(0);
        }

        node_addr_list
    }
}

impl<'r, R: RamReader> Iterator for TreeNodeIterator<'r, R> {
    type Item = u64;
    fn next(&mut self) -> Option<Self::Item> {
        let addr = self.node_addr_list.pop()?;

        let right_node = self.mmu.get_u64(
            addr + RIGHT_NODE_OFFSET
        ).unwrap_or(0);
        self.node_addr_list.extend(
            Self::get_left_leaf(self.mmu, right_node)
        );

        Some(addr)
    }
}