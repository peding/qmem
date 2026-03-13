use std::mem::offset_of;

use windows_sys::{Wdk::{Foundation::OBJECT_ATTRIBUTES, System::{SystemServices::PAGE_EXECUTE_READWRITE, Threading::ThreadBasicInformation}}, Win32::{Foundation::STILL_ACTIVE, System::{Threading::PROCESS_ALL_ACCESS, WindowsProgramming::CLIENT_ID}}};

use crate::{mem::{addr::VirtAddr, ram::{RamReader, RamWriter}}, win::{inject::{alloc::ProcessMem, error::InjectError, handle::Handle, object::ObjectReference, Inject}, kernel::{eprocess::EProcess, vad::Vad, WindowsKernel}, pe::{ExportTrait, Pe}, sym::error::SymError}};


pub struct ProcFuncs {
    pub ke_stack_attach_process: VirtAddr,
    pub ke_unstack_detach_process: VirtAddr,
    pub ps_lookup_process_by_process_id: VirtAddr,
    pub zw_open_process: VirtAddr,
    pub zw_read_virtual_memory: VirtAddr,
    pub zw_write_virtual_memory: VirtAddr,
    pub rtl_crete_user_thread: VirtAddr,
    pub zw_query_information_thread: VirtAddr,
}

impl ProcFuncs {
    pub fn from_kernel(kernel: &WindowsKernel) -> Result<Self, SymError> {
        let ke_stack_attach_process = kernel.get_global_addr("KeStackAttachProcess")?;
        let ke_unstack_detach_process = kernel.get_global_addr("KeUnstackDetachProcess")?;

        let ps_lookup_process_by_process_id = kernel.get_global_addr("PsLookupProcessByProcessId")?;
        let zw_open_process = kernel.get_global_addr("ZwOpenProcess")?;
        let zw_read_virtual_memory = kernel.get_global_addr("ZwReadVirtualMemory")?;
        let zw_write_virtual_memory = kernel.get_global_addr("ZwWriteVirtualMemory")?;

        let rtl_crete_user_thread = kernel.get_global_addr("RtlCreateUserThread")?;
        let zw_query_information_thread = kernel.get_global_addr("ZwQueryInformationThread")?;

        Ok(Self {
            ke_stack_attach_process,
            ke_unstack_detach_process,
            ps_lookup_process_by_process_id,
            zw_read_virtual_memory,
            zw_write_virtual_memory,
            zw_open_process,
            rtl_crete_user_thread,
            zw_query_information_thread
        })
    }
}

pub struct Process<'r, R: RamReader + RamWriter> {
    handle: Handle<'r, R>,
    inject: &'r Inject<'r, R>,
    eprocess: ObjectReference<'r, R>,
}

impl<'r, R: RamReader + RamWriter> Process<'r, R> {
    pub fn open(inject: &'r Inject<'_, R>, pid: u64) -> Result<Self, InjectError> {
        let eprocess = Self::get_eprocess(inject, pid)?;

        let obj_attrs = inject.alloc_pool(size_of::<OBJECT_ATTRIBUTES>() as u64)?;
        let client_id = inject.alloc_pool(size_of::<CLIENT_ID>() as u64)?;
        let handle = inject.alloc_pool(8)?;
        inject.mmu.set_u64(
            client_id.addr() + offset_of!(CLIENT_ID, UniqueProcess) as u64,
            pid
        )?;
        inject.call_ntstatus(inject.proc_funcs.zw_open_process, &[handle.addr(), PROCESS_ALL_ACCESS.into(), obj_attrs.addr(), client_id.addr()])??;
        let handle = Handle::new(
                inject, 
                inject.mmu.get_u64(handle.addr())?
        );

        Ok(Self {
            handle,
            inject,
            eprocess,
        })
    }

    pub fn get_eprocess(inject: &'r Inject<'_, R>, pid: u64) -> Result<ObjectReference<'r, R>, InjectError> {
        let eprocess = inject.alloc_pool(8)?;
        inject.call_ntstatus(inject.proc_funcs.ps_lookup_process_by_process_id, &[pid, eprocess.addr()])??;
        let eprocess = ObjectReference::new(inject, inject.mmu.get_u64(eprocess.addr())?);

        Ok(eprocess)
    }

    pub fn alloc(&'r self, size: u64, protect: u32) -> Result<ProcessMem<'r, R>, InjectError> {
        ProcessMem::alloc(self.inject, self, size, protect)
    }

    pub fn handle(&self) -> u64 {
        self.handle.get()
    }

    pub fn create_thread(&self, addr: VirtAddr) -> Result<Handle<'r, R>, InjectError> {
        let handle = self.inject.alloc_pool(8)?;
        let client_id = self.inject.alloc_pool(size_of::<CLIENT_ID>() as u64)?;
        self.inject.call_ntstatus(
            self.inject.proc_funcs.rtl_crete_user_thread,
            &[self.handle.get(), 0, 0, 0, 0, 0, addr, 0, handle.addr(), client_id.addr()]
        )??;

        let handle = Handle::new(
                self.inject, 
                self.inject.mmu.get_u64(handle.addr())?
        );
        Ok(handle)
    }

    pub fn get_exit_code_thread(inject: &Inject<'_, R>, thread_handle: u64) -> Result<u32, InjectError> {
        let info_size = 0x30;
        let info = inject.alloc_pool(info_size)?;
        inject.call_ntstatus(
            inject.proc_funcs.zw_query_information_thread,
            &[thread_handle, ThreadBasicInformation as u64, info.addr(), info_size, 0]
        )??;

        Ok(inject.mmu.get_u32(info.addr())?)
    }

    pub fn is_thread_alive(inject: &Inject<'_, R>, thread_handle: u64) -> Result<bool, InjectError> {
        Ok(Self::get_exit_code_thread(inject, thread_handle)? == STILL_ACTIVE as u32)
    }

    pub fn read(&self, addr: VirtAddr, size: u64) -> Result<Vec<u8>, InjectError> {
        let buf = self.inject.alloc_pool(size)?;
        self.inject.call_ntstatus(
            self.inject.proc_funcs.zw_read_virtual_memory,
            &[self.handle(), addr, buf.addr(), size, 0]
        )??;

        Ok(self.inject.mmu.get_bytes(buf.addr(), size)?)
    }

    pub fn create_process(&self, kernel: &WindowsKernel, command_line: &str) -> Result<(), InjectError> {
        let vad = Vad::get_vads(self.inject.mmu, self.eprocess.get(), &kernel.vad_offsets)?
            .find(|vad| {
                let file = vad.get_file(self.inject.mmu)
                    .ok()
                    .flatten()
                    .map(|file| file.to_lowercase());
            
                file.as_deref() == Some("\\windows\\system32\\kernel32.dll")
            })
            .ok_or(InjectError::Kernel32NotFound)?;
        let eprocess = EProcess::new(self.eprocess.get(), &kernel.eprocess_offsets);
        let vad_start = vad.get_start(self.inject.mmu)?;
        let vad_end = vad.get_end(self.inject.mmu)?;
        // force kernel32 to be paged so parsing the pe in memory does not fail
        self.read(vad_start, vad_end - vad_start)?;

        let mmu = self.inject.mmu.context_switch(eprocess.get_dtb(self.inject.mmu)?);
        let kernel32 = Pe::from_addr(&mmu, vad_start)?;
        let exports = kernel32.get_exports(&mmu)?;
        let create_process_w = exports
            .find("CreateProcessW")
            .ok_or(InjectError::CreateProcessNotFound)?
            .0;

        let shellcode_dest = self.alloc(0x1000, PAGE_EXECUTE_READWRITE)?;
        let mut shellcode = [
            0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax, CreateProcessW
            0x48, 0xba, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rdx, commandline
            0x48, 0x8d, 0x1d, 0xe5, 0x01, 0x00, 0x00, // lea rbx, [rip + 0x1e5] (pi)
            0x31, 0xc9, // xor ecx, ecx
            0x4d, 0x31, 0xc0, // xor r8, r8
            0x4d, 0x31, 0xc9, // xor r9, r9
            0x53, // push rbx (align stack)
            0x53, // push rbx (pi)
            0x48, 0x81, 0xc3, 0x00, 0x01, 0x00, 0x00, // add rbx, 0x100 
            0x53, // push rbx (si)
            0x51, // push rcx
            0x51, // push rcx
            0x51, // push rcx
            0x51, // push rcx
            0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
            0xff, 0xd0, // call rax
            0x48, 0x83, 0xc4, 0x58, // add rsp, 0x58
            0xc3,
        ];
        shellcode[2..10].copy_from_slice(&u64::to_le_bytes(create_process_w));
        shellcode[12..20].copy_from_slice(&u64::to_le_bytes(shellcode_dest.addr() + 0x400));
        shellcode_dest.write(0, &shellcode)?;
        shellcode_dest.write(
            0x400,
            &command_line.encode_utf16()
                .map(u16::to_le_bytes)
                .fold(vec![], |mut acc, b| {
                    acc.extend_from_slice(&b);
                    acc
                })
        )?;

        let handle = self.create_thread(shellcode_dest.addr())?;
        while Process::is_thread_alive(self.inject, handle.get())? {};

        Ok(())
    }
}