use crate::{linux::sym::Symbols, mem::{addr::{PhysAddr, VirtAddr}, page::{iter::PageIterator, mmu::Mmu}, ram::RamReader}};


pub fn scan_dtb<R: RamReader>(ram: &R, symbols: &Symbols) -> Option<(PhysAddr, VirtAddr)> {
    let dtb = 0x9c000; // points to dtb for some reason
    let secondary_startup_64 = ram.get_u64(0x9d000).ok()?; // points to secondary_startup_64 for some reason
    let kernel_text_addr = secondary_startup_64
        .checked_sub(symbols.get_symbol_offset("secondary_startup_64").ok()?)?;
    
    // must be page aligned
    if kernel_text_addr & 0xfff != 0 {
        return None;
    }
    // validate that the addresses points to valid memory location
    let mmu = Mmu::new(ram, dtb);
    mmu.translate(secondary_startup_64).ok()?;
    mmu.translate(kernel_text_addr).ok()?;

    Some((dtb, kernel_text_addr))
}

pub fn scan_dtb_fallback<R: RamReader>(ram: &R, symbols: &Symbols) -> Option<(PhysAddr, VirtAddr)> {
    let active_mm_offset = symbols.get_offset("task_struct", "active_mm").ok()?;
    let pgd_offset = symbols.get_child_offset("mm_struct", &["unnamed_field_0", "pgd"]).ok()?;
    let comm_offset = symbols.get_offset("task_struct", "comm").ok()?;
    let init_task_offset = symbols.get_symbol_offset("init_task").ok()?;    
    let page_offset_base_offset = symbols.get_symbol_offset("page_offset_base").ok()?;    

    let swapper_comm_page_offset = (init_task_offset + comm_offset as u64) & 0xfff;

    let map_list = ram.get_map_list().get_reverse_list();

    for addr in (swapper_comm_page_offset..ram.size()).step_by(0x1000).map(|addr| map_list.translate(addr)) {
        if let Ok(value) = ram.get_bytes(addr, 16) && value == b"swapper/0\0\0\0\0\0\0\0" {
            let init_task_phys = addr - comm_offset as u64;
            let kernel_text_addr_phys = init_task_phys - init_task_offset;

            let page_offset_base = ram.get_u64(kernel_text_addr_phys + page_offset_base_offset).ok()?;
            let active_mm = ram.get_u64(init_task_phys + active_mm_offset as u64).ok()?
                .checked_sub(page_offset_base)?;
            let dtb = ram.get_u64(active_mm + pgd_offset as u64).ok()?
                .checked_sub(page_offset_base)?;

            let kernel_text_addr = PageIterator::get_next_page(ram, dtb, 0xffffffff80000000 - 1, !0)?.start;

            return Some((dtb, kernel_text_addr));
        }
    }

    None
}