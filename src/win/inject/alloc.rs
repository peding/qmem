use windows_sys::Wdk::System::SystemServices::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE};

use crate::{mem::{addr::VirtAddr, ram::{RamReader, RamWriter}}, win::{inject::{error::InjectError, process::Process, Inject}, kernel::WindowsKernel, sym::error::SymError}};


pub const QMEM_POOL_TAG: u32 = 0x6d656d71;

pub const POOL_FLAG_NON_PAGED: u64 = 0x40;
pub const POOL_FLAG_NON_PAGED_EXECUTE: u64 = 0x80;
pub const POOL_FLAG_PAGED: u64 = 0x100;

pub struct AllocFuncs {
    pub ex_allocate_pool_2: VirtAddr,
    pub ex_free_pool_with_tag: VirtAddr,
    pub zw_allocate_virtual_memory: VirtAddr,
    pub zw_free_virtual_memory: VirtAddr,
    pub ob_dereference_object: VirtAddr,
}

impl AllocFuncs {
    pub fn from_kernel(kernel: &WindowsKernel) -> Result<Self, SymError> {
        let ex_allocate_pool_2 = kernel.get_global_addr("ExAllocatePool2")?;
        let ex_free_pool_with_tag = kernel.get_global_addr("ExFreePoolWithTag")?;

        let zw_allocate_virtual_memory = kernel.get_global_addr("ZwAllocateVirtualMemory")?;
        let zw_free_virtual_memory = kernel.get_global_addr("ZwFreeVirtualMemory")?;

        let ob_dereference_object = kernel.get_global_addr("ObDereferenceObject")?;

        Ok(Self {
            ex_allocate_pool_2,
            ex_free_pool_with_tag,
            zw_allocate_virtual_memory,
            zw_free_virtual_memory,
            ob_dereference_object,
        })
    }
}

pub struct PoolMem<'r, R: RamReader + RamWriter> {
    addr: VirtAddr,
    tag: u32,
    inject: &'r Inject<'r, R>,
}

impl<'r, R: RamReader + RamWriter> PoolMem<'r, R> {
    pub fn alloc(inject: &'r Inject<'_, R>, pool_flags: u64, size: u64, tag: u32) -> Result<Self, InjectError> {
        let addr = inject.call(inject.alloc_funcs.ex_allocate_pool_2, &[pool_flags, size, tag.into()])?;
        if addr == 0 {
            return Err(InjectError::AllocationFail);
        }

        Ok(Self {
            addr,
            tag,
            inject,
        })
    }

    pub fn addr(&self) -> u64 {
        self.addr
    }

    pub fn leak(mut self) {
        self.addr = 0;
    }
}

impl<'r, R: RamReader + RamWriter> Drop for PoolMem<'r, R> {
    fn drop(&mut self) {
        if self.addr != 0 {
            self.inject.call(self.inject.alloc_funcs.ex_free_pool_with_tag, &[self.addr, self.tag.into()])
                .expect("failed to free pool memory");
        }
    }
}

pub struct ProcessMem<'r, R: RamReader + RamWriter> {
    addr: VirtAddr,
    addr_ptr: PoolMem<'r, R>,
    size_ptr: PoolMem<'r, R>,
    process: &'r Process<'r, R>,
    inject: &'r Inject<'r, R>,
}

impl<'r, R: RamReader + RamWriter> ProcessMem<'r, R> {
    pub fn alloc(inject: &'r Inject<'_, R>, process: &'r Process<'r, R>, size: u64, protect: u32) -> Result<Self, InjectError> {
        let addr_ptr = inject.alloc_pool(8)?;
        let size_ptr = inject.alloc_pool(8)?;
        inject.mmu.set_u64(size_ptr.addr(), size)?;
        inject.call_ntstatus(
            inject.alloc_funcs.zw_allocate_virtual_memory,
            &[process.handle(), addr_ptr.addr(), 1, size_ptr.addr(), (MEM_RESERVE | MEM_COMMIT).into(), protect.into()]
        )??;

        let addr = inject.mmu.get_u64(addr_ptr.addr())?;

        Ok(Self {
            addr,
            addr_ptr,
            size_ptr,
            process,
            inject,
        })
    }

    pub fn addr(&self) -> VirtAddr {
        self.addr
    }

    pub fn write(&self, offset: u64, data: &[u8]) -> Result<(), InjectError> {
        let buf = self.inject.alloc_pool(data.len() as u64)?;
        self.inject.mmu.set_bytes(buf.addr(), data)?;
        self.inject.call_ntstatus(
            self.inject.proc_funcs.zw_write_virtual_memory,
            &[self.process.handle(), self.addr + offset, buf.addr(), data.len() as u64, 0]
        )??;

        Ok(())
    }
}

impl<'r, R: RamReader + RamWriter> Drop for ProcessMem<'r, R> {
    fn drop(&mut self) {
        self.inject.call_ntstatus(
            self.inject.alloc_funcs.zw_free_virtual_memory,
            &[self.process.handle(), self.addr_ptr.addr(), self.size_ptr.addr(), MEM_RELEASE.into()]
        ).expect("failed to free process memory").expect("failed to free process memory");
    }
}