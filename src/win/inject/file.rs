use std::io::{Read, Write};

use windows_sys::{Wdk::{Storage::FileSystem::{FILE_BASIC_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT}, System::SystemServices::IO_STATUS_BLOCK64}, Win32::{Foundation::STATUS_END_OF_FILE, Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE}}};

use crate::{mem::{addr::VirtAddr, ram::{RamReader, RamWriter}}, win::{inject::{alloc::PoolMem, error::InjectError, handle::Handle, object::ObjectAttributes, str::UnicodeString, Inject}, kernel::WindowsKernel, sym::error::SymError}};


const BUF_SIZE: usize = 16 * 1024 * 1024;

pub struct FileFuncs {
    pub zw_create_file: VirtAddr,
    pub zw_read_file: VirtAddr,
    pub zw_write_file: VirtAddr,
    pub zw_close: VirtAddr,
    pub zw_query_directory_file: VirtAddr,
    pub zw_query_attributes_file: VirtAddr,
}

impl FileFuncs {
    pub fn from_kernel(kernel: &WindowsKernel) -> Result<Self, SymError> {
        let zw_create_file = kernel.get_global_addr("ZwCreateFile")?;
        let zw_read_file = kernel.get_global_addr("ZwReadFile")?;
        let zw_write_file = kernel.get_global_addr("ZwWriteFile")?;
        let zw_close = kernel.get_global_addr("ZwClose")?;
        let zw_query_directory_file = kernel.get_global_addr("ZwQueryDirectoryFile")?;
        let zw_query_attributes_file = kernel.get_global_addr("ZwQueryAttributesFile")?;

        Ok(Self {
            zw_create_file,
            zw_read_file,
            zw_write_file,
            zw_close,
            zw_query_directory_file,
            zw_query_attributes_file,
        })
    }
}

pub struct KernelFile<'r, R: RamReader + RamWriter> {
    handle: Handle<'r, R>,
    io_status_block: PoolMem<'r, R>,
    buffer: PoolMem<'r, R>,
    inject: &'r Inject<'r, R>,
}

impl<'r, R: RamReader + RamWriter> KernelFile<'r, R> {
    pub fn open(inject: &'r Inject<'_, R>, path: &str, desired_access: u32, create_disposition: u32) -> Result<Self, InjectError> {
        let (handle, io_status_block) =
            Self::create_handle(inject, path, desired_access, create_disposition, FILE_SYNCHRONOUS_IO_NONALERT)?;
        let buffer = inject.alloc_pool(BUF_SIZE as u64)?;

        Ok(Self {
            handle,
            io_status_block,
            buffer,
            inject,
        })
    }

    pub fn create_handle(inject: &'r Inject<'_, R>, path: &str, desired_access: u32, create_disposition: u32, create_options: u32) -> Result<(Handle<'r, R>, PoolMem<'r, R>), InjectError> {
        let handle = inject.alloc_pool(8)?;
        let io_status_block = inject.alloc_pool(size_of::<IO_STATUS_BLOCK64>() as u64)?;

        let path = UnicodeString::alloc(inject, path)?;
        let obj_attrs = ObjectAttributes::alloc(inject, path.addr())?;

        inject.call_ntstatus(
            inject.file_funcs.zw_create_file,
            &[
                handle.addr(), desired_access.into(), obj_attrs.addr(),
                io_status_block.addr(), 0, FILE_ATTRIBUTE_NORMAL.into(), (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).into(),
                create_disposition.into(), create_options.into(), 0, 0
            ]
        )??;

        Ok((
            Handle::new(
                inject, 
                inject.mmu.get_u64(handle.addr())?
            ),
            io_status_block
        ))
    }

    pub fn handle(&self) -> u64 {
        self.handle.get()
    }

    pub fn get_file_attributes(inject: &'r Inject<'_, R>, path: &str) -> Result<FILE_BASIC_INFORMATION, InjectError> {
        let path = UnicodeString::alloc(inject, path)?;
        let object_attrs = ObjectAttributes::alloc(inject, path.addr())?;
        let file_info = inject.alloc_pool(size_of::<FILE_BASIC_INFORMATION>() as u64)?;

        inject.call_ntstatus(
            inject.file_funcs.zw_query_attributes_file,
            &[object_attrs.addr(), file_info.addr()]
        )??;
        let file_info = inject.mmu.get::<FILE_BASIC_INFORMATION>(file_info.addr())?;

        Ok(file_info)
    }

    pub fn is_file(inject: &'r Inject<'_, R>, path: &str) -> Result<bool, InjectError> {
        let file_info = KernelFile::get_file_attributes(inject, path)?;
        Ok(file_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0)
    }
}

impl<'r, R: RamReader + RamWriter> Read for KernelFile<'r, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut total_read = 0;
        loop {
            let buf_size = buf.len().min(BUF_SIZE);
            let status =
                self.inject.call_ntstatus(
                    self.inject.file_funcs.zw_read_file,
                    &[
                        self.handle.get(), 0, 0, 0,
                        self.io_status_block.addr(), self.buffer.addr(), buf_size as u64,
                        0, 0
                    ]
                )
                .map_err(std::io::Error::other)?;
            
            if let Err(status) = &status && status.get() == STATUS_END_OF_FILE {
                break;
            }
            status.map_err(std::io::Error::other)?;

            let io_status_block = self.inject.mmu.get::<IO_STATUS_BLOCK64>(self.io_status_block.addr())
                .map_err(std::io::Error::other)?;
            let n = io_status_block.Information as usize;
            buf[total_read..total_read + n].copy_from_slice(
                &self.inject.mmu.get_bytes(self.buffer.addr(), n as u64)
                    .map_err(std::io::Error::other)?
            );
            total_read += n;

            if n < BUF_SIZE || total_read == buf.len() {
                break;
            }
        }

        Ok(total_read)
    }
}

impl<'r, R: RamReader + RamWriter> Write for KernelFile<'r, R> {
    fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
        let size = buf.len();
        while !buf.is_empty() {
            let buf_size = buf.len().min(BUF_SIZE);
            self.inject.mmu.set_bytes(self.buffer.addr(), &buf[..buf_size])
                .map_err(std::io::Error::other)?;
            buf = &buf[buf_size..];

            self.inject
                .call_ntstatus(
                    self.inject.file_funcs.zw_write_file,
                    &[
                        self.handle.get(), 0, 0, 0,
                        self.io_status_block.addr(), self.buffer.addr(), buf_size as u64,
                        0, 0
                    ]
                )
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
        }

        Ok(size)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
