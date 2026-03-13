use windows_sys::Win32::Foundation::UNICODE_STRING;

use crate::{mem::{addr::VirtAddr, ram::{RamReader, RamWriter}}, win::inject::{alloc::PoolMem, error::InjectError, Inject}};


pub struct UnicodeString<'r, R: RamReader + RamWriter> {
    src: PoolMem<'r, R>,
}

impl<'r, R: RamReader + RamWriter> UnicodeString<'r, R> {
    pub fn alloc(inject: &'r Inject<'_, R>, path: &str) -> Result<Self, InjectError> {
        let path = format!("{path}\0").encode_utf16()
            .map(u16::to_le_bytes)
            .fold(vec![], |mut acc, b| {
                acc.extend_from_slice(&b);
                acc
            });

        let src = inject.alloc_pool((size_of::<UNICODE_STRING>() + path.len()) as u64)?;

        let uni_str = UNICODE_STRING {
            Length: path.len() as u16 - 2, // exclude null
            MaximumLength: path.len() as u16,
            Buffer: (src.addr() + size_of::<UNICODE_STRING>() as u64) as *mut u16,
        };

        inject.mmu.set(src.addr(), uni_str)?;
        inject.mmu.set_bytes(uni_str.Buffer as u64, &path)?;

        Ok(Self {
            src
        })
    }

    pub fn addr(&self) -> VirtAddr {
        self.src.addr()
    }
}