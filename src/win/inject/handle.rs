use crate::{mem::ram::{RamReader, RamWriter}, win::inject::Inject};

pub struct Handle<'r, R: RamReader + RamWriter> {
    handle: u64,
    inject: &'r Inject<'r, R>,

}

impl<'r, R: RamReader + RamWriter> Handle<'r, R> {
    pub fn new(inject: &'r Inject<'_, R>, handle: u64) -> Self {
        Self {
            handle,
            inject,
        }
    }

    pub fn get(&self) -> u64 {
        self.handle
    }
}

impl<'r, R: RamReader + RamWriter> Drop for Handle<'r, R> {
    fn drop(&mut self) {
        self.inject.call(self.inject.file_funcs.zw_close, &[self.handle])
            .expect("failed to close file handle");
    }
}