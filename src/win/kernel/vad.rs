use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::{RamReader, RamWriter}}, win::{kernel::tree::TreeNodeIterator, sym::{error::SymError, Symbols}}};

#[derive(Debug)]
pub struct VadOffsets {
    pub vad_root_offset: u16,
    pub starting_vpn_offset: u16,
    pub ending_vpn_offset: u16,
    pub starting_vpn_high_offset: u16,
    pub ending_vpn_high_offset: u16,
    pub flags_offset: u16,
    pub subsection_offset: u16,
    pub control_area_offset: u16,
    pub file_pointer_offset: u16,
    pub length_offset: u16,
    pub buffer_offset: u16,
    pub private_offset: u8,
    pub protection_offset: u8,
    pub vad_type_offset: u8,
    pub no_change_offset: u8,
}

impl VadOffsets {
    pub fn from_symbols(symbols: &Symbols) -> Result<Self, SymError> {
        let vad_root_offset = symbols.get_offset("_EPROCESS", "VadRoot")?.try_into().expect("offset overflow");

        let starting_vpn_offset = symbols.get_child_offset("_MMVAD", &["Core", "StartingVpn"])?.try_into().expect("offset overflow");
        let ending_vpn_offset = symbols.get_child_offset("_MMVAD", &["Core", "EndingVpn"])?.try_into().expect("offset overflow");
        let starting_vpn_high_offset = symbols.get_child_offset("_MMVAD", &["Core", "StartingVpnHigh"])?.try_into().expect("offset overflow");
        let ending_vpn_high_offset = symbols.get_child_offset("_MMVAD", &["Core", "EndingVpnHigh"])?.try_into().expect("offset overflow");
        let flags_offset = symbols.get_child_offset("_MMVAD", &["Core", "u", "VadFlags"])?.try_into().expect("offset overflow");
        let subsection_offset = symbols.get_offset("_MMVAD", "Subsection")?.try_into().expect("offset overflow");
        let control_area_offset = symbols.get_offset("_SUBSECTION", "ControlArea")?.try_into().expect("offset overflow");
        let file_pointer_offset = symbols.get_offset("_CONTROL_AREA", "FilePointer")?.try_into().expect("offset overflow");
        let length_offset = symbols.get_child_offset("_FILE_OBJECT", &["FileName", "Length"])?.try_into().expect("offset overflow");
        let buffer_offset = symbols.get_child_offset("_FILE_OBJECT", &["FileName", "Buffer"])?.try_into().expect("offset overflow");

        let private_offset = symbols.get_bit_offset("_MMVAD_FLAGS", "PrivateMemory")?;
        let protection_offset = symbols.get_bit_offset("_MMVAD_FLAGS", "Protection")?;
        let vad_type_offset = symbols.get_bit_offset("_MMVAD_FLAGS", "VadType")?;
        let no_change_offset = symbols.get_bit_offset("_MMVAD_FLAGS", "NoChange")?;

        Ok(Self {
            vad_root_offset,
            starting_vpn_offset,
            ending_vpn_offset,
            starting_vpn_high_offset,
            ending_vpn_high_offset,
            flags_offset,
            subsection_offset,
            control_area_offset,
            file_pointer_offset,
            length_offset,
            buffer_offset,
            private_offset,
            protection_offset,
            vad_type_offset,
            no_change_offset,
        })
    }
}

#[derive(Debug)]
pub struct VadFlags<'o> {
    pub value: u32,
    offsets: &'o VadOffsets,
}

impl<'o> VadFlags<'o> {
    pub fn new(value: u32, offsets: &'o VadOffsets) -> Self {
        Self {
            value,
            offsets,
        }
    }

    pub fn private(&self) -> bool {
        ((self.value >> self.offsets.private_offset) & 1) != 0
    }

    pub fn set_private(mut self, private: bool) -> Self {
        self.value = (self.value & !(1 << self.offsets.private_offset)) | ((private as u32) << self.offsets.private_offset);
        self
    }

    pub fn protection(&self) -> u8 {
        ((self.value >> self.offsets.protection_offset) & 0x1f) as u8
    }

    pub fn set_protection(mut self, protection: u8) -> Self {
        self.value = (self.value & !(0x1f << self.offsets.protection_offset)) | ((protection as u32 & 0x1f) << self.offsets.protection_offset);
        self
    }

    pub fn vad_type(&self) -> u8 {
        ((self.value >> self.offsets.vad_type_offset) & 0x7) as u8
    }

    pub fn set_vad_type(mut self, vad_type: u8) -> Self {
        self.value = (self.value & !(0x7 << self.offsets.protection_offset)) | ((vad_type as u32 & 0x7) << self.offsets.protection_offset);
        self
    }

    pub fn no_change(&self) -> bool {
        ((self.value >> self.offsets.no_change_offset) & 1) != 0
    }

    pub fn set_no_change(mut self, no_change: bool) -> Self {
        self.value = (self.value & !(1 << self.offsets.no_change_offset)) | ((no_change as u32) << self.offsets.no_change_offset);
        self
    }
}

#[derive(Debug)]
pub struct Vad<'o> {
    pub addr: VirtAddr,
    offsets: &'o VadOffsets,
}

impl<'o> Vad<'o> {
    pub fn new(vad_addr: VirtAddr, offsets: &'o VadOffsets) -> Self {
        Self {
            addr: vad_addr,
            offsets,
        }
    }

    pub fn get_start<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        let starting_vpn = mmu.get_u32(
            self.addr + self.offsets.starting_vpn_offset as u64
        )? as u64;
        let starting_vpn_high = mmu.get_u8(
            self.addr + self.offsets.starting_vpn_high_offset as u64
        )?;
     
        Ok((starting_vpn << 12) | ((starting_vpn_high as u64) << 44))
    }

    pub fn get_end<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<u64, MemError> {
        let ending_vpn = mmu.get_u32(
            self.addr + self.offsets.ending_vpn_offset as u64
        )? as u64;
        let ending_vpn_high = mmu.get_u8(
            self.addr + self.offsets.ending_vpn_high_offset as u64
        )?;

        Ok(((ending_vpn + 1) << 12) | ((ending_vpn_high as u64) << 44))
    }

    pub fn get_flags<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<VadFlags<'o>, MemError> {
        let flags = mmu.get_u32(
            self.addr + self.offsets.flags_offset as u64
        )?;
        Ok(VadFlags::new(flags, self.offsets))
    }

    pub fn set_flags<R: RamReader + RamWriter>(&self, mmu: &Mmu<R>, flags: VadFlags<'_>) -> Result<(), MemError> {
        mmu.set(
            self.addr + self.offsets.flags_offset as u64,
            flags.value,
        )?;
        Ok(())
    }

    pub fn get_file<R: RamReader>(&self, mmu: &Mmu<R>) -> Result<Option<String>, MemError> {
        let file = mmu.get_u64(
            self.addr + self.offsets.subsection_offset as u64
        ).and_then(|subsection_addr| {
            mmu.get_u64(
                subsection_addr + self.offsets.control_area_offset as u64
            )
        }).and_then(|control_area_addr| {
            mmu.get_u64(
                control_area_addr + self.offsets.file_pointer_offset as u64
            ).map(|file_pointer| file_pointer & !0xf)
        }).and_then(|file_pointer| {
            mmu.get_u16(
                file_pointer + self.offsets.length_offset as u64
            ).map(|length| (file_pointer, length))
        }).and_then(|(file_pointer, length)| {
            mmu.get_u64(
                    file_pointer + self.offsets.buffer_offset as u64
            ).map(|buffer| (length, buffer))
        }).and_then(|(length, buffer)| {
            mmu.get_utf16(
                    buffer, length as u64 / 2
            )
        }).ok();

        Ok(file)
    }

    pub fn get_vads<'r, R: RamReader>(mmu: &'r Mmu<R>, eprocess_addr: VirtAddr, offsets: &'o VadOffsets) -> Result<impl Iterator<Item = Vad<'o>>, MemError> {
        let root_addr = mmu.get_u64(eprocess_addr + offsets.vad_root_offset as u64)?;
        let iter = TreeNodeIterator::new(mmu, root_addr)
            .map(|addr| Vad::new(addr, offsets));

        Ok(iter)
    }
}