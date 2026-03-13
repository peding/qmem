use std::string::{FromUtf8Error, FromUtf16Error};

use super::addr::{PhysAddr, VirtAddr};

#[derive(Debug)]
pub enum MemError {
    InvalidPhysRange(PhysAddr, u64),
    InvalidVirtRange(VirtAddr, u64),
    NoPageTableEntry(VirtAddr),
    FromUtf8Error(FromUtf8Error),
    FromUtf16Error(FromUtf16Error),
    Io(std::io::Error),
}

impl std::error::Error for MemError {}

impl std::fmt::Display for MemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemError::InvalidPhysRange(addr, size) => write!(f, "invalid physical address: {addr:x}, size: {size:x}"),
            MemError::InvalidVirtRange(addr, size) => write!(f, "invalid virtual address: {addr:x}, size: {size:x}"),
            MemError::NoPageTableEntry(addr) => write!(f, "page table entry not found for virtual address: {addr:x}"),
            MemError::FromUtf8Error(err) => write!(f, "{}", err),
            MemError::FromUtf16Error(err) => write!(f, "{}", err),
            MemError::Io(err) => write!(f, "{}", err),
        }
    }
}

impl From<std::string::FromUtf8Error> for MemError {
    fn from(err: std::string::FromUtf8Error) -> Self {
        MemError::FromUtf8Error(err)
    }
}

impl From<std::string::FromUtf16Error> for MemError {
    fn from(err: std::string::FromUtf16Error) -> Self {
        MemError::FromUtf16Error(err)
    }
}

impl From<std::io::Error> for MemError {
    fn from(err: std::io::Error) -> Self {
        MemError::Io(err)
    }
}

impl PartialEq for MemError {
    fn eq(&self, other: &Self) -> bool {
        use MemError::*;

        match (self, other) {
            (InvalidPhysRange(addr, size), InvalidPhysRange(addr2, size2)) => addr == addr2 && size == size2,
            (InvalidVirtRange(addr, size), InvalidVirtRange(addr2, size2)) => addr == addr2 && size == size2,
            (NoPageTableEntry(addr), NoPageTableEntry(addr2)) => addr == addr2,
            (FromUtf8Error(_), FromUtf8Error(_)) => true,
            (FromUtf16Error(_), FromUtf16Error(_)) => true,
            (Io(_), Io(_)) => true,
            _ => false,
        }
    }
}