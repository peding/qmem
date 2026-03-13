use std::mem::offset_of;

use windows_sys::{Wdk::Storage::FileSystem::{FileBothDirectoryInformation, FILE_BOTH_DIR_INFORMATION, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN}, Win32::{Foundation::MAX_PATH, Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_GENERIC_READ, FILE_GENERIC_WRITE}}};

use crate::{mem::ram::{RamReader, RamWriter}, win::inject::{alloc::PoolMem, error::InjectError, file::KernelFile, handle::Handle, Inject}};


#[derive(Debug)]
pub struct KernelDirEntry {
    pub name: String,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub attributes: u32,
    pub size: u64,
}

impl KernelDirEntry {
    pub fn is_file(&self) -> bool {
        !self.is_dir()
    }

    pub fn is_dir(&self) -> bool {
        (self.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    }
}

pub struct KernelDir<'r, R: RamReader + RamWriter> {
    handle: Handle<'r, R>,
    io_status_block: PoolMem<'r, R>,
    buffer: PoolMem<'r, R>,
    inject: &'r Inject<'r, R>,
    first_time: bool,
}

impl<'r, R: RamReader + RamWriter> KernelDir<'r, R> {
    pub fn create(inject: &'r Inject<'_, R>, path: &str) -> Result<(), InjectError> {
        KernelFile::create_handle(inject, path, FILE_GENERIC_READ | FILE_GENERIC_WRITE, FILE_CREATE, FILE_DIRECTORY_FILE)?;
        Ok(())
    }

    pub fn is_dir(inject: &'r Inject<'_, R>, path: &str) -> Result<bool, InjectError> {
        Ok(!KernelFile::is_file(inject, path)?)
    }

    pub fn list_dir(inject: &'r Inject<'_, R>, path: &str) -> Result<Self, InjectError> {
        let (handle, io_status_block) = KernelFile::create_handle(inject, path, FILE_GENERIC_READ, FILE_OPEN, FILE_DIRECTORY_FILE)?;
        let buffer = inject.alloc_pool(size_of::<FILE_BOTH_DIR_INFORMATION>() as u64 + MAX_PATH as u64 * 2)?;

        Ok(Self {
            handle,
            io_status_block,
            buffer,
            inject,
            first_time: true,
        })
    }
}

impl<'r, R: RamReader + RamWriter> Iterator for KernelDir<'r, R> {
    type Item = KernelDirEntry;

    fn next(&mut self) -> Option<Self::Item> {
        self.inject.call_ntstatus(
            self.inject.file_funcs.zw_query_directory_file,
            &[
                self.handle.get(), 0, 0, 0, self.io_status_block.addr(),
                self.buffer.addr(), size_of::<FILE_BOTH_DIR_INFORMATION>() as u64 + MAX_PATH as u64 * 2,
                FileBothDirectoryInformation as u64, true.into(), 0, self.first_time.into()
            ]
        ).ok()?.ok()?;
        let info = self.inject.mmu.get::<FILE_BOTH_DIR_INFORMATION>(self.buffer.addr()).ok()?;
        let name = self.inject.mmu.get_utf16(
            self.buffer.addr() + offset_of!(FILE_BOTH_DIR_INFORMATION, FileName) as u64,
            info.FileNameLength as u64 / 2,
        ).ok()?;

        self.first_time = false;

        Some(KernelDirEntry {
            name,
            creation_time: info.CreationTime as u64,
            last_access_time: info.LastAccessTime as u64,
            last_write_time: info.LastWriteTime as u64,
            change_time: info.ChangeTime as u64,
            attributes: info.FileAttributes,
            size: info.EndOfFile as u64,
        })
    }
}