use log::debug;
use windows_sys::Win32::System::{Diagnostics::Debug::{IMAGE_DEBUG_DIRECTORY, IMAGE_DEBUG_TYPE_CODEVIEW, IMAGE_DIRECTORY_ENTRY_DEBUG, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_NT_HEADERS64, IMAGE_SECTION_HEADER}, SystemInformation::IMAGE_FILE_MACHINE_AMD64, SystemServices::{IMAGE_DOS_HEADER, IMAGE_EXPORT_DIRECTORY}, WindowsProgramming::IMAGE_THUNK_DATA32};

use crate::{mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::error::WinError};

#[derive(Debug)]
pub struct Export {
    pub addr: VirtAddr,
    pub ordinal: u16,
    pub name: String,
}

pub trait ExportTrait {
    fn find(&self, name: &str) -> Option<(u64, u16)>;
}

impl ExportTrait for Vec<Export> {
    fn find(&self, name: &str) -> Option<(u64, u16)> {
        match self.binary_search_by(|e| e.name.as_str().cmp(name)) {
            Ok(i) => Some((self[i].addr, self[i].ordinal)),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct DebugCodeView {
    pub guid: String,
    pub pdb_path: String,
}

pub struct Pe {
    pub addr: VirtAddr,
    pub size: u32,
    pub dos_header: IMAGE_DOS_HEADER,
    pub nt_header: IMAGE_NT_HEADERS64,
    pub section_headers: Vec<IMAGE_SECTION_HEADER>,
}

impl Pe {
    pub fn from_addr<R: RamReader>(mmu: &Mmu<R>, addr: VirtAddr) -> Result<Self, WinError> {
        // split each header into own function
        let dos_header = mmu.get::<IMAGE_DOS_HEADER>(addr)?;
        if dos_header.e_magic != 0x5a4d {
            return Err(WinError::InvalidPeMagic(dos_header.e_magic));
        } else if dos_header.e_lfanew > 0x800 {
            return Err(WinError::InvalidLfa(dos_header.e_lfanew));
        }

        let machine = mmu.get_u16(
            addr + dos_header.e_lfanew as u64 + 4
        )?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(WinError::ImageNotSupported(machine));
        }
        let nt_header = mmu.get::<IMAGE_NT_HEADERS64>(addr + dos_header.e_lfanew as u64)?;
        if nt_header.Signature != 0x4550 {
            return Err(WinError::InvalidNtSignature(nt_header.Signature));
        }

        let mut header_addr = addr + dos_header.e_lfanew as u64 + size_of::<IMAGE_NT_HEADERS64>() as u64;
        let mut section_headers = Vec::with_capacity(nt_header.FileHeader.NumberOfSections as usize);
        for _ in 0..nt_header.FileHeader.NumberOfSections {
            let section_header = mmu.get::<IMAGE_SECTION_HEADER>(header_addr)?;
            section_headers.push(section_header);
            header_addr += size_of::<IMAGE_SECTION_HEADER>() as u64;
        }

        Ok(Self {
            addr,
            size: nt_header.OptionalHeader.SizeOfImage,
            dos_header,
            nt_header,
            section_headers,
        })
    }

    pub fn get_image_name<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<String, WinError> {
        let export_data_dir = self.nt_header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT as usize];
        if export_data_dir.VirtualAddress == 0 || export_data_dir.Size == 0 {
            return Err(WinError::NoExportName);
        }

        let export_dir = mmu.get::<IMAGE_EXPORT_DIRECTORY>(
            self.check_boundary(self.addr + export_data_dir.VirtualAddress as u64, size_of::<IMAGE_EXPORT_DIRECTORY>() as u32)?
        )?;
        let name = mmu.get_utf8(
            self.check_boundary(self.addr + export_dir.Name as u64, 0x1000)?,
            0x1000
        )?;

        Ok(name)
    }

    pub fn get_debug_codeview<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<DebugCodeView, WinError> {
        let debug_data_dir = self.nt_header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG as usize];

        for i in 0..debug_data_dir.Size / size_of::<IMAGE_DEBUG_DIRECTORY>() as u32 {
            let header_addr = self.addr + debug_data_dir.VirtualAddress as u64 + i as u64 * size_of::<IMAGE_DEBUG_DIRECTORY>() as u64;
            let debug_dir = mmu.get::<IMAGE_DEBUG_DIRECTORY>(
                self.check_boundary(header_addr, size_of::<IMAGE_DEBUG_DIRECTORY>() as u32)?
            )?;

            if debug_dir.Type != IMAGE_DEBUG_TYPE_CODEVIEW {
                continue;
            }
            let cv_sig = mmu.get_u32(
                self.check_boundary(self.addr + debug_dir.AddressOfRawData as u64, 4)?
            )?;
            if cv_sig != 0x53445352 /* RSDS */ {
                continue;
            }

            let signature = mmu.get_bytes(
                self.check_boundary(self.addr + debug_dir.AddressOfRawData as u64 + 4, 16)?, 16
            )?;
            let age = mmu.get_u32(
                self.check_boundary(self.addr + debug_dir.AddressOfRawData as u64 + 20, 4)?
            )?;
            let pdb_path = mmu.get_utf8(
                self.check_boundary(self.addr + debug_dir.AddressOfRawData as u64 + 24, 0x80)?,
                0x1000
            )?;
            debug!("pdb_path: {pdb_path}");

            let guid = format!("{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{age:X}", 
                signature[3], signature[2], signature[1], signature[0],
                signature[5], signature[4], signature[7], signature[6],
                signature[8], signature[9], signature[10], signature[11],
                signature[12], signature[13], signature[14], signature[15],
            );
            debug!("pdb guid: {guid}");
            debug!("exe/dll guid: {:x}{:x}", debug_dir.TimeDateStamp, self.nt_header.OptionalHeader.SizeOfImage);

            return Ok(DebugCodeView {
                guid,
                pdb_path,
            });
        }
        
        Err(WinError::KernelNotFound)
    }

    pub fn get_exports<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<Vec<Export>, WinError> {
        let export_data_dir = self.nt_header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT as usize];
        if export_data_dir.VirtualAddress == 0 || export_data_dir.Size == 0 {
            return Ok(Vec::new());
        }

        let export_dir = mmu.get::<IMAGE_EXPORT_DIRECTORY>(
            self.check_boundary(self.addr + export_data_dir.VirtualAddress as u64, size_of::<IMAGE_EXPORT_DIRECTORY>() as u32)?
        )?;
        let eat_addr = self.addr + export_dir.AddressOfFunctions as u64;
        let ent_addr = self.addr + export_dir.AddressOfNames as u64;

        let mut exports = Vec::with_capacity(export_dir.NumberOfNames as usize);

        for i in 0..export_dir.NumberOfNames {
            let ordinal = mmu.get_u16(
                self.check_boundary(self.addr + export_dir.AddressOfNameOrdinals as u64 + 2 * i as u64, 2)?
            )?;
            let thunk = mmu.get::<IMAGE_THUNK_DATA32>(
                self.check_boundary(eat_addr + size_of::<IMAGE_THUNK_DATA32>() as u64 * ordinal as u64, size_of::<IMAGE_THUNK_DATA32>() as u32)?
            )?;
            let name_addr = self.addr + mmu.get_u32(
                self.check_boundary(ent_addr + 4 * i as u64, 4)?
            )? as u64;
            let name = mmu.get_utf8(
                self.check_boundary(name_addr, 0x1000)?,
                0x1000
            )?;
                
            exports.push(
                Export {
                    addr: self.addr + unsafe { thunk.u1.Function as u64 },
                    ordinal,
                    name,
                }
            );
        }

        exports.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));

        Ok(exports)
    }

    pub fn get_section(&self, section_name: &[u8; 8]) -> Result<&IMAGE_SECTION_HEADER, WinError> {
        self.section_headers
            .iter()
            .find(|section| {
                &section.Name == section_name
            })
            .ok_or(WinError::SectionNotFound(*section_name))
    }

    fn check_boundary(&self, addr: VirtAddr, size: u32) -> Result<VirtAddr, WinError> {
        if self.addr <= addr && addr + size as u64 <= self.addr + self.size as u64 {
            Ok(addr)
        } else {
            Err(WinError::OutsideModuleRange(addr, size))
        }
    }
}