use std::ptr::{null, null_mut};

use windows_sys::{Wdk::Foundation::OBJECT_ATTRIBUTES, Win32::Foundation::{OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, UNICODE_STRING}};

use crate::{mem::{addr::VirtAddr, ram::{RamReader, RamWriter}}, win::inject::{alloc::PoolMem, error::InjectError, Inject}};


pub struct ObjectAttributes<'r, R: RamReader + RamWriter> {
    pool: PoolMem<'r, R>
}

impl<'r, R: RamReader + RamWriter> ObjectAttributes<'r, R> {
    pub fn alloc(inject: &'r Inject<'_, R>, object_name: VirtAddr) -> Result<Self, InjectError> {
        let obj_attrs = inject.alloc_pool(size_of::<OBJECT_ATTRIBUTES>() as u64)?;

        let obj_attrs_data = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: object_name as *const UNICODE_STRING,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            RootDirectory: null_mut(),
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        inject.mmu.set(obj_attrs.addr(), obj_attrs_data)?;

        Ok(Self {
            pool: obj_attrs
        })
    }

    pub fn addr(&self) -> VirtAddr {
        self.pool.addr()
    }
}

pub struct ObjectReference<'r, R: RamReader + RamWriter> {
    object: VirtAddr,
    inject: &'r Inject<'r, R>,

}

impl<'r, R: RamReader + RamWriter> ObjectReference<'r, R> {
    pub fn new(inject: &'r Inject<'_, R>, object: u64) -> Self {
        Self {
            object,
            inject,
        }
    }

    pub fn get(&self) -> u64 {
        self.object
    }
}

impl<'r, R: RamReader + RamWriter> Drop for ObjectReference<'r, R> {
    fn drop(&mut self) {
        self.inject.call(self.inject.alloc_funcs.ob_dereference_object, &[self.object])
            .expect("failed to dereference object");
    }
}