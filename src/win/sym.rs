pub mod error;
pub mod lookup;
pub mod loader;

use std::{collections::HashMap, rc::Rc};

use log::{debug, warn};

use crate::{mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::{error::WinError, pe::Pe, sym::{error::SymError, loader::SymbolLoader}}};


#[derive(Debug, Default)]
pub struct EnumType {
    values: HashMap<Rc<String>, u64>,
    names: HashMap<u64, Rc<String>>,
}

impl EnumType {
    fn add(&mut self, name: String, value: u64) {
        let name = Rc::new(name);
        self.values.insert(Rc::clone(&name), value);
        self.names.insert(value, name);
    }
}

#[derive(Debug)]
pub enum StructField {
    Field {
        type_index: u32,
        offset: u32,
    },
    BitField {
        type_index: u32,
        offset: u32,
        bit_length: u8,
        bit_offset: u8,        
    },
}

impl StructField {
    pub fn offset(&self) -> u32 {
        match *self {
            StructField::Field { offset, .. } => {
                offset
            },
            StructField::BitField { offset, .. } => {
                offset
            }
        }
    }
}

#[derive(Debug)]
pub struct StructType {
    pub type_index: u32,
    pub fields: HashMap<String, StructField>,
}

impl StructType {
    pub fn new(type_index: u32, fields: HashMap<String, StructField>) -> Self {
        Self {
            type_index,
            fields,
        }
    }
}

#[derive(Debug)]
pub struct StructMetadata {
    pub type_index: u32,
    pub size: u32,
}

impl StructMetadata {
    pub fn new(type_index: u32, size: u32) -> Self {
        Self {
            type_index,
            size,
        }
    }
}

#[derive(Debug)]
pub struct GlobalSymbol {
    pub segment: u16,
    pub offset: u32,
}

impl GlobalSymbol {
    pub fn new(segment: u16, offset: u32) -> Self {
        Self {
            segment,
            offset,
        }
    }
}

#[derive(Debug, Default)]
pub struct Symbols {
    struct_metadata: HashMap<String, StructMetadata>,
    structs: HashMap<u32, StructType>,
    enum_name_map: HashMap<String, u32>,
    enums: HashMap<u32, EnumType>,
    pub globals: HashMap<String, GlobalSymbol>,
}

impl Symbols {
    pub fn from_pe<R: RamReader>(mmu: &Mmu<R>, pe: &Pe) -> Result<Self, WinError> {
        let code_view = &pe.get_debug_codeview(mmu)?;
        let symbol_path = format!(
            "{}/{}/{}/{}",
            std::env::var("QMEM_DATA_DIR").as_deref().unwrap_or(".data"),
            code_view.pdb_path, code_view.guid, code_view.pdb_path.replace(".pdb", ".conf")
        );

        debug!("loading symbols: {symbol_path}");
        SymbolLoader::load(&symbol_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                warn!("symbol file not found, download using pdb-client: {} {}", code_view.guid, code_view.pdb_path);
            }
            err.into()
        })
    }

    pub fn get_struct_from_type_index(&self, type_index: u32) -> Result<&StructType, SymError> {
        self.structs.get(&type_index)
            .ok_or(SymError::TypeIndexNotFound(type_index))
    }

    pub fn get_struct(&self, name: &str) -> Result<&StructType, SymError> {
        let type_index = self.struct_metadata.get(name)
            .ok_or_else(|| SymError::SymbolNotFound(name.to_string()))?
            .type_index;
        self.get_struct_from_type_index(type_index)
    }

    pub fn get_struct_field(&self, struct_name: &str, field_name: &str) -> Result<&StructField, SymError> {
        let struct_type = self.get_struct(struct_name)?;
        struct_type.fields.get(field_name)
            .ok_or_else(|| SymError::FieldNotFound(struct_name.to_string(), field_name.to_string()))
    }

    pub fn get_offset(&self, struct_name: &str, field_name: &str) -> Result<u32, SymError> {
        let field = self.get_struct_field(struct_name, field_name)?;
        Ok(field.offset())
    }

    pub fn get_bit_offset(&self, struct_name: &str, bitfield_name: &str) -> Result<u8, SymError> {
        let field = self.get_struct_field(struct_name, bitfield_name)?;
        
        if let StructField::BitField { bit_offset, .. } = field {
            Ok(*bit_offset)
        } else {
            Err(SymError::NotBitField(struct_name.to_string(), bitfield_name.to_string()))
        }
    }

    pub fn get_child_offset(&self, struct_name: &str, field_names: &[&str]) -> Result<u32, SymError> {
        self.get_child_field(struct_name, field_names).map(|f| f.1)
    }

    pub fn get_child_field(&self, struct_name: &str, field_names: &[&str]) -> Result<(&StructField, u32), SymError> {
        let type_index = self.struct_metadata.get(struct_name)
            .ok_or_else(|| SymError::SymbolNotFound(struct_name.to_string()))?
            .type_index;
        let mut struct_type = self.get_struct_from_type_index(type_index);

        let mut field: Result<&StructField, SymError> = 
            Err(SymError::FieldNotFound(struct_name.to_string(), "".to_string()));
        let mut offset = 0u32;

        for &field_name in field_names {
            field = struct_type?.fields.get(field_name)
                .ok_or_else(|| SymError::FieldNotFound(struct_name.to_string(), field_names.join(".").to_string()));
            offset = offset.checked_add(
                field.as_ref().map_or(0, |f| f.offset())
            ).expect("offset overflow");

            let Ok(StructField::Field { type_index, .. }) = field else {
                break;
            };

            struct_type = self.get_struct_from_type_index(*type_index);
        }

        field
            .map(|f| (f, offset))
    }

    pub fn get_size(&self, struct_name: &str) -> Result<u32, SymError> {
        let struct_size = self.struct_metadata.get(struct_name)
            .ok_or_else(|| SymError::SymbolNotFound(struct_name.to_string()))?
            .size;
        Ok(struct_size)
    }

    pub fn get_global(&self, global_name: &str) -> Result<&GlobalSymbol, SymError> {
        self.globals
            .get(global_name)
            .ok_or_else(|| SymError::SymbolNotFound(global_name.to_string()))
    }

    pub fn get_global_addr(&self, pe: &Pe, global_name: &str) -> Result<VirtAddr, SymError> {
        let global = self.get_global(global_name)?;
        // kernel base address + segment start address + global symbol offset
        pe.section_headers.get((global.segment - 1) as usize)
            .map(|s| pe.addr + s.VirtualAddress as u64 + global.offset as u64)
            .ok_or(SymError::InvalidSegment(global.segment))
    }
}