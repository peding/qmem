pub mod alloc;
pub mod object;
pub mod file;
pub mod str;
pub mod dir;
pub mod handle;
pub mod error;
pub mod ntstatus;
pub mod process;

use std::{cell::Cell, mem::offset_of, time::Duration};

use log::{debug, warn};
use windows_sys::{Wdk::Storage::FileSystem::KAPC_STATE, Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER};

use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::{RamReader, RamWriter}}, win::{inject::{alloc::{AllocFuncs, PoolMem, POOL_FLAG_NON_PAGED, POOL_FLAG_NON_PAGED_EXECUTE, QMEM_POOL_TAG}, error::InjectError, file::FileFuncs, ntstatus::{NtError, NtStatus}, process::{ProcFuncs, Process}}, kernel::WindowsKernel}};


const MAX_ARGS: usize = 12; // changing this requires adjustment to the hook code

pub const POST_ACTION_RETURN: i8 = 0;
pub const POST_ACTION_WAIT: i8 = 1;
pub const POST_ACTION_READY: i8 = -1;


#[repr(C, packed)]
pub struct InjectData {
    target_addr: VirtAddr,
    args: [u64; MAX_ARGS],
    ret_value: u64,
    done: bool,
    lock: bool,
    post_action: i8,
}

type CleanupFunc<T> = Option<Box<dyn FnOnce(&Mmu<T>) -> Result<(), MemError>>>;

pub struct Inject<'r, R: RamReader + RamWriter> {
    pub mmu: &'r Mmu<'r, R>,
    code_cave: (VirtAddr, u32),
    data_cave: (VirtAddr, u32),
    func_ptr_addr: VirtAddr,
    org_func_addr: VirtAddr,
    cleanup_func: CleanupFunc<R>,
    first_call: Cell<bool>,
    pub alloc_funcs: AllocFuncs,
    pub file_funcs: FileFuncs,
    pub proc_funcs: ProcFuncs,
}

impl<'r, R: RamReader + RamWriter> Inject<'r, R> {
    pub fn hook_create_thread_notify_routine(mmu: &'r Mmu<'_, R>, kernel: &WindowsKernel) -> Result<Self, InjectError> {
        // use the first notify routine in PspCreateThreadNotifyRoutine
        let psp_create_thread_notify_routine = kernel.get_global_addr("PspCreateThreadNotifyRoutine")?;
        let psp_create_thread_notify_routine_count_addr = kernel.get_global_addr("PspCreateThreadNotifyRoutineCount")?;
        let psp_create_thread_notify_routine_count = mmu.get_u32(
            kernel.get_global_addr("PspCreateThreadNotifyRoutineCount")?
        )?;

        let code_cave = Self::get_section_cave(
            kernel.pe.addr,
            kernel.pe.get_section(b".text\0\0\0")?
        );
        debug!("code cave: {code_cave:x?}");
        let data_cave = Self::get_section_cave(
            kernel.pe.addr,
            kernel.pe.get_section(b".data\0\0\0")?
        );
        debug!("data cave: {data_cave:x?}");

        let ret_0 = [
            0x31, 0xc0, // xor eax, eax
            0xc3,       // ret
        ];
        let ret_0_addr = (code_cave.0 + 0xf) & !0xf;
        let ret_0_size = ret_0_addr + ret_0.len() as u64 - code_cave.0;
        if ret_0_size > code_cave.1 as u64 {
            return Err(InjectError::TooSmallCodeCave(code_cave.1.into(), ret_0_size));
        }
        mmu.set_bytes(ret_0_addr, &ret_0)?;

        let mut callback_routine_block = [0u8; 24];
        callback_routine_block[0..8].copy_from_slice(&0x20u64.to_le_bytes()); // RundownProtect
        callback_routine_block[8..16].copy_from_slice(&ret_0_addr.to_le_bytes()); // Function
        callback_routine_block[16..24].copy_from_slice(&0u64.to_le_bytes()); // Context

        let hook_callback_routine_block_addr = (data_cave.0 + data_cave.1 as u64 - callback_routine_block.len() as u64) & !0xf;
        let hook_callback_routine_block_size = data_cave.0 + data_cave.1 as u64 - hook_callback_routine_block_addr;
        if hook_callback_routine_block_addr < data_cave.0 {
            return Err(InjectError::TooSmallDataCave(data_cave.1.into(), hook_callback_routine_block_size));
        }
        debug!("hook CallbackRoutineBlock: {hook_callback_routine_block_addr:x}");

        let mut hook_exists = false;
        for i in 0..psp_create_thread_notify_routine_count {
            let ex_callback_routine_block_addr = mmu.get_u64(psp_create_thread_notify_routine + 8 * i as u64)? & !0xf;
            if ex_callback_routine_block_addr == hook_callback_routine_block_addr {
                warn!("hook already exists, reusing the existing");
                hook_exists = true;
                break;
            }
        }
        
        let notifiy_routine_ptr = hook_callback_routine_block_addr + 8;
        if !hook_exists {
            // write callback routine block
            mmu.set_bytes(hook_callback_routine_block_addr, &callback_routine_block)?;

            // hook the routine callback
            let sub_code_cave = (code_cave.0 + ret_0_size, code_cave.1 - ret_0_size as u32);
            let sub_data_cave = (data_cave.0, data_cave.1 - hook_callback_routine_block_size as u32);

            Self::hook_func_ptr(mmu, sub_code_cave, sub_data_cave, notifiy_routine_ptr)?;
            
            // register routine callback
            mmu.set_u64(psp_create_thread_notify_routine + 8 * psp_create_thread_notify_routine_count as u64, hook_callback_routine_block_addr)?;
            mmu.set_u32(psp_create_thread_notify_routine_count_addr, psp_create_thread_notify_routine_count + 1)?;
        } else {
            mmu.set_bytes(data_cave.0, &b"\0".repeat(data_cave.1 as usize - hook_callback_routine_block_size as usize))?;
        }

        let alloc_funcs = AllocFuncs::from_kernel(kernel)?;
        let file_funcs = FileFuncs::from_kernel(kernel)?;
        let proc_funcs = ProcFuncs::from_kernel(kernel)?;

        Ok(Self {
            mmu,
            code_cave,
            data_cave,
            func_ptr_addr: notifiy_routine_ptr,
            org_func_addr: ret_0_addr,
            cleanup_func: Some(Box::new(move |mmu| {
                let psp_create_thread_notify_routine_count = mmu.get_u32(psp_create_thread_notify_routine_count_addr)?;
                mmu.set_u32(psp_create_thread_notify_routine_count_addr, psp_create_thread_notify_routine_count - 1)?;

                for i in 0..psp_create_thread_notify_routine_count {
                    let ex_callback_routine_block_addr = mmu.get_u64(psp_create_thread_notify_routine + 8 * i as u64)? & !0xf;

                    if ex_callback_routine_block_addr == hook_callback_routine_block_addr {
                        if i == psp_create_thread_notify_routine_count {
                            let last_block_addr = mmu.get_u64(psp_create_thread_notify_routine + 8 * (psp_create_thread_notify_routine_count - 1) as u64)?;
                            mmu.set_u64(psp_create_thread_notify_routine + 8 * i as u64, last_block_addr)?;
                        }
                        mmu.set_u64(psp_create_thread_notify_routine + 8 * (psp_create_thread_notify_routine_count - 1) as u64, 0)?;

                        break;
                    }
                }

                Ok(())
            })),
            first_call: Cell::new(true),
            alloc_funcs,
            file_funcs,
            proc_funcs,
        })

    }

    pub fn hook_func_ptr(mmu: &'r Mmu<'_, R>, code_cave: (VirtAddr, u32), data_cave: (VirtAddr, u32), func_ptr_addr: VirtAddr) -> Result<(), InjectError> {
        let org_func_addr = mmu.get_u64(func_ptr_addr)?;
        let hook_addr = Self::setup_cave(mmu, code_cave, data_cave, org_func_addr)?;
        mmu.set_u64(func_ptr_addr, hook_addr)?;

        Ok(())
    }

    fn get_section_cave(base_addr: VirtAddr, section: &IMAGE_SECTION_HEADER) -> (VirtAddr, u32) {
        let virtual_size = unsafe { section.Misc.VirtualSize };
        let code_cave_size = (0x1000 - (virtual_size & 0xfff)) & 0xfff;
        let code_cave_addr = base_addr + section.VirtualAddress as u64 + virtual_size as u64;
        (code_cave_addr, code_cave_size)
    }

    fn setup_cave(mmu: &Mmu<'_, R>, code_cave: (VirtAddr, u32), data_cave: (VirtAddr, u32), org_func_addr: VirtAddr) -> Result<VirtAddr, InjectError> {
        let mut hook = [
            0x50, // push rax
            0x51, // push rcx
            0x52, // push rdx
            0x48, 0xba, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, lock address
            0x31, 0xc0, // xor eax, eax
            0x31, 0xc9, // xor ecx, ecx
            0xff, 0xc0, // inc eax
            0xf0, 0x0f, 0xb0, 0x0a, // lock cmpxchg [rdx], cl
            0x75, 0x68, // jnz rip + 104
            // got the lock - setup arguments and call function
            0x41, 0x50, // push r8
            0x41, 0x51, // push r9

            0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax, args address
            0x48, 0x8b, 0x48, 0x08, // mov  rcx, qword ptr [rax + 8]
            0x48, 0x8b, 0x50, 0x10, // mov  rdx, qword ptr [rax + 16]
            0x4c, 0x8b, 0x40, 0x18, // mov  r8, qword ptr [rax + 0x18]
            0x4c, 0x8b, 0x48, 0x20, // mov  r9, qword ptr [rax + 0x20]
            0xff, 0x70, 0x60, // push qword ptr [rax + 0x60]
            0xff, 0x70, 0x58, // push qword ptr [rax + 0x58]
            0xff, 0x70, 0x50, // push qword ptr [rax + 0x50]
            0xff, 0x70, 0x48, // push qword ptr [rax + 0x48]
            0xff, 0x70, 0x40, // push qword ptr [rax + 0x40]
            0xff, 0x70, 0x38, // push qword ptr [rax + 0x38]
            0xff, 0x70, 0x30, // push qword ptr [rax + 0x30]
            0xff, 0x70, 0x28, // push qword ptr [rax + 0x28]
            0x48, 0x8b, 0x00, // mov rax, qword ptr [rax]
            0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
            0xff, 0xd0, // call rax
            0x48, 0x83, 0xc4, 0x60, // add rsp, 0x60
            0x48, 0xba, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, ret-value address
            0x48, 0x89, 0x02, // mov [rdx], rax - set ret-value
            0xc6, 0x42, 0x08, 0x01, // mov byte ptr [rdx + 8], 1 ; set done flag

            0x80, 0x7a, 0x0a, 0x00, // cmp byte ptr [rdx + 0x0a], 0 ; check post-action
            0x74, 0x0a , // je rip + 10 ; return
            0xf3, 0x90, // pause
            0x7f, 0xf6, // jg rip - 10 ; wait
            0xc6, 0x42, 0x0a, 0x01, // mov byte ptr [rdx + 0x0a], 1 ; set post-action to wait
            0xeb, 0xa0, // jmp rip - 96 ; ready

            0x41, 0x59, // pop r9
            0x41, 0x58, // pop r8
            // epilogue - restore registers and return to the original function
            0x5a, // pop rdx
            0x59, // pop rcx
            0x58, // pop rax
            0xff, 0x25, 0x00, 0x00, 0x00, 0x00, // jmp [rip]
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // address to original function
        ];
        let hook_addr = (code_cave.0 + 0xf) & !0xf;
        let code_size = hook_addr + hook.len() as u64 - code_cave.0;
        debug!("hook code: {hook_addr:x}, {code_size} bytes (aligned)");
        if code_size > code_cave.1 as u64 {
            return Err(InjectError::TooSmallCodeCave(code_cave.1.into(), code_size));
        }

        let data_addr = Self::cave_start_addr(data_cave);
        let data_size_aligned = data_addr - data_cave.0 + size_of::<InjectData>() as u64;
        debug!("hook data: {data_addr:x}, {data_size_aligned} bytes (aligned)");
        if data_size_aligned > data_cave.1 as u64 {
            return Err(InjectError::TooSmallDataCave(code_cave.1.into(), data_size_aligned));
        }

        hook[5..13].copy_from_slice(&(data_addr + offset_of!(InjectData, lock) as u64).to_le_bytes());
        hook[31..39].copy_from_slice(&(data_addr + offset_of!(InjectData, target_addr) as u64).to_le_bytes());
        let len = hook.len();
        hook[len - 8..len].copy_from_slice(&org_func_addr.to_le_bytes());
        hook[len - 52..len - 52 + 8].copy_from_slice(&(data_addr + offset_of!(InjectData, ret_value) as u64).to_le_bytes());

        mmu.set_bytes(hook_addr, &hook)?;
        mmu.set_bytes(data_addr, &vec![0; size_of::<InjectData>()])?;

        Ok(hook_addr)
    }

    pub fn call(&self, target_addr: VirtAddr, args: &[u64]) -> Result<u64, InjectError> {
        assert!(args.len() <= MAX_ARGS, "too many args, exceeds the limit: {} > {MAX_ARGS}", args.len());

        let data_addr = Self::cave_start_addr(self.data_cave);

        self.mmu.set_u64(data_addr + offset_of!(InjectData, target_addr) as u64, target_addr)?;
        for (i, &arg) in args.iter().enumerate() {
            self.mmu.set_u64(data_addr + offset_of!(InjectData, args) as u64 + (i * 8) as u64, arg)?;
        }

        self.mmu.set_u8(data_addr + offset_of!(InjectData, done) as u64, 0)?; // must be set before setting post_action
        if self.first_call.get() {
            self.mmu.set_u8(
                Self::cave_start_addr(self.data_cave) + offset_of!(InjectData, post_action) as u64,
                POST_ACTION_WAIT as u8
            )?;
            self.mmu.set_u8(data_addr + offset_of!(InjectData, lock) as u64, 1)?;
            self.first_call.set(false);
        } else {
            self.mmu.set_u8(
                Self::cave_start_addr(self.data_cave) + offset_of!(InjectData, post_action) as u64,
                POST_ACTION_READY as u8
            )?;
        }

        while self.mmu.get_u8(data_addr + offset_of!(InjectData, done) as u64)? == 0 {};

        let ret_value = self.mmu.get_u64(data_addr + offset_of!(InjectData, ret_value) as u64)?;

        Ok(ret_value)
    }

    pub fn call_shellcode(&self, shellcode: &[u8]) -> Result<u64, InjectError> {
        let pool = self.alloc_pool_exec(shellcode.len() as u64)?;
        self.mmu.set_bytes(pool.addr(), shellcode)?;
        let ret_value = self.call(pool.addr(), &[])?;
        Ok(ret_value)
    }

    pub fn call_ntstatus(&self, target_addr: VirtAddr, args: &[u64]) -> Result<Result<i32, NtError>, InjectError> {
        let status = self.call(target_addr, args)?;
        Ok(NtStatus::ok(status as i32))
    }

    /// # Safety
    /// 
    /// This method must not be called between `attach_process` and `detach_process`.
    pub unsafe fn stop_polling(&self) -> Result<(), MemError> {
        self.mmu.set_u8(
            Self::cave_start_addr(self.data_cave) + offset_of!(InjectData, post_action) as u64,
            POST_ACTION_RETURN as u8,
        )?;
        self.first_call.set(true);
        Ok(())
    }

    fn cave_start_addr(cave: (VirtAddr, u32)) -> u64 {
        (cave.0 + 7) & !0x7
    }

    pub fn alloc_pool(&'r self, size: u64) -> Result<PoolMem<'r, R>, InjectError> {
        PoolMem::alloc(self, POOL_FLAG_NON_PAGED, size, QMEM_POOL_TAG)
    }

    pub fn alloc_pool_exec(&'r self, size: u64) -> Result<PoolMem<'r, R>, InjectError> {
        PoolMem::alloc(self, POOL_FLAG_NON_PAGED_EXECUTE, size, QMEM_POOL_TAG)
    }

    pub fn attach_process_scoped(&self, pid: u64, f: impl FnOnce() -> Result<(), InjectError>) -> Result<(), InjectError> {
        let state = unsafe { self.attach_process(pid)? };

        if let Err(err) = f() {
            let _ = unsafe { self.detach_process(state) };
            return Err(err);
        }
        unsafe { self.detach_process(state)? };

        Ok(())
    }

    /// # Safety
    /// 
    /// After calling this method, `detach_process` must be called before the hook exits.
    pub unsafe fn attach_process(&'r self, pid: u64) -> Result<PoolMem<'r, R>, InjectError> {
        let eprocess = Process::get_eprocess(self, pid)?;
        let kapc_state = self.alloc_pool(size_of::<KAPC_STATE>() as u64)?;
        self.call(self.proc_funcs.ke_stack_attach_process, &[eprocess.get(), kapc_state.addr()])?;

        Ok(kapc_state)
    }

    /// # Safety
    /// 
    /// A `PoolMem` returned by `attach_process` must be passed.
    pub unsafe fn detach_process(&'r self, kapc_state: PoolMem<'r, R>) -> Result<(), InjectError> {
        self.call(self.proc_funcs.ke_unstack_detach_process, &[kapc_state.addr()])?;
        Ok(())
    }
}

impl<'r, R: RamReader + RamWriter> Drop for Inject<'r, R> {
    fn drop(&mut self) {
        debug!("restoring orgianal func addr: *{:x} = {:x}", self.func_ptr_addr, self.org_func_addr);
        self.mmu.set_u64(self.func_ptr_addr, self.org_func_addr).expect("failed to restore orginal func addr");
        unsafe { self.stop_polling().expect("failed to release hook poll") };
        std::thread::sleep(Duration::from_millis(10)); // wait before cleaning the cave

        if let Some(cleanup_func) = self.cleanup_func.take() && let Err(err) = cleanup_func(self.mmu) {
            log::error!("failed to run inject cleanup func: {err}");
        }
        self.mmu.set_bytes(self.code_cave.0, &b"\0".repeat(self.code_cave.1 as usize)).expect("failed to clean the code cave");
        self.mmu.set_bytes(self.data_cave.0, &b"\0".repeat(self.data_cave.1 as usize)).expect("failed to clean the data cave");
    }
}