use crate::mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader};


pub fn get_unicode_string<R: RamReader>(mmu: &Mmu<R>, addr: VirtAddr) -> Result<String, MemError> {
    let uni_str_len = mmu.get_u16(addr)?;
    let uni_str_buffer = mmu.get_u64(addr + 8)?;

    if uni_str_len > 0 && uni_str_buffer > 0 {
        Ok(mmu.get_utf16(uni_str_buffer, uni_str_len as u64 / 2)?)
    } else {
        Ok("".to_string())
    }
}