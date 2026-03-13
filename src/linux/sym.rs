use std::{collections::HashMap, fs::File};

use crate::{helper::json::{Json, JsonError, JsonObject}, mem::addr::VirtAddr};


#[derive(Debug)]
pub enum SymError {
    StructNotFound(String),
    FieldNotFound(String, String),
    SymbolNotFound(String),
    NotStruct(String),
    Json(JsonError),
    Io(std::io::Error),
}

impl std::error::Error for SymError {}

impl std::fmt::Display for SymError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SymError::StructNotFound(struct_name) => write!(f, "struct not found: {struct_name}"),
            SymError::FieldNotFound(struct_name, field) => write!(f, "field not found: {struct_name}.{field}"),
            SymError::SymbolNotFound(symbol_name) => write!(f, "symbol not found: {symbol_name}"),
            SymError::NotStruct(struct_name) => write!(f, "not a struct: {struct_name}"),
            SymError::Json(err) => write!(f, "{err}"),
            SymError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl From<JsonError> for SymError {
    fn from(err: JsonError) -> Self {
        SymError::Json(err)
    }
}

impl From<std::io::Error> for SymError {
    fn from(err: std::io::Error) -> Self {
        SymError::Io(err)
    }
}

#[derive(Debug)]
pub enum StructField {
    Field {
        offset: u32,
        sub_struct: Option<String>,
    },
    BitField {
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
    pub size: u32,
    pub fields: HashMap<String, StructField>,
}

impl StructType {
    pub fn new(size: u32, fields: HashMap<String, StructField>) -> Self {
        Self {
            size,
            fields,
        }
    }

    fn from_user_type(mut user_type: JsonObject) -> Result<Self, SymError> {
        let size = user_type.get("size")?.u32()?;
        let fields_json = user_type.remove("fields")?.into_object()?;

        let mut fields = HashMap::with_capacity(fields_json.fields.len());
        for (name, field) in fields_json.fields {
            let mut field = field.into_object()?;
            let offset = field.get("offset")?.u32()?;
            let mut field_type = field.remove("type")?.into_object()?;
            let kind = field_type.get("kind")?.str()?;

            let f = match kind {
                "bitfield" => {
                    let bit_offset = field_type.get("bit_position")?.u8()?;
                    let bit_length = field_type.get("bit_length")?.u8()?;
                    StructField::BitField {
                        offset,
                        bit_offset,
                        bit_length,
                    }
                },
                "struct" => {
                    let sub_struct = Some(field_type.remove("name")?.string()?);
                    StructField::Field { offset, sub_struct }
                },
                _ => StructField::Field {
                    offset,
                    sub_struct: None
                },
            };

            fields.insert(name, f);
        }

        Ok(Self::new(size, fields))
    }
}

#[derive(Debug)]
pub struct Symbols {
    structs: HashMap<String, StructType>,
    symbols: HashMap<String, u64>,
}

impl Symbols {
    pub fn from_path(isf_path: &str) -> Result<Self, SymError> {
        let stream = File::open(isf_path)?;
        let mut symbol_table = Json::read(stream)?.into_object()?;

        let structs = Self::parse_structs(&mut symbol_table)?;
        let symbols = Self::parse_symbols(&mut symbol_table)?;
        
        Ok(Self {
            structs,
            symbols,
        })
    }

    fn parse_symbols(symbol_table: &mut JsonObject) -> Result<HashMap<String, u64>, SymError> {
        let symbols_json = symbol_table.remove("symbols")?.into_object()?;
        let kernel_text_addr = symbols_json.get("_text")?.object()?.get("address")?.u64()?;

        let mut symbols = HashMap::with_capacity(symbols_json.fields.len());
        for (name, symbol) in symbols_json.fields {
            let addr = symbol.object()?.get("address")?.u64()?;
            symbols.insert(name, addr - kernel_text_addr);
        }

        Ok(symbols)
    }

    fn parse_structs(symbol_table: &mut JsonObject) -> Result<HashMap<String, StructType>, SymError> {
        let mut structs = HashMap::new();

        let user_types = symbol_table.remove("user_types")?.into_object()?;
        for (name, user_type) in user_types.fields {
            let user_type = user_type.into_object()?;
            let struct_type = StructType::from_user_type(user_type)?;

            structs.insert(name, struct_type);
        }

        Ok(structs)
    }

    pub fn get_struct(&self, struct_name: &str) -> Result<&StructType, SymError> {
        self.structs.get(struct_name)
            .ok_or_else(|| SymError::StructNotFound(struct_name.to_string()))
    }

    pub fn get_offset(&self, struct_name: &str, field_name: &str) -> Result<u32, SymError> {
        let offset = self.get_struct(struct_name)?
            .fields
            .get(field_name)
            .ok_or_else(|| SymError::FieldNotFound(struct_name.to_string(), field_name.to_string()))?
            .offset();
        Ok(offset)
    }

    pub fn get_child_offset(&self, struct_name: &str, field_names: &[&str]) -> Result<u32, SymError> {
        self.get_child_field(struct_name, field_names).map(|f| f.1)
    }

    pub fn get_child_field(&self, struct_name: &str, field_names: &[&str]) -> Result<(&StructField, u32), SymError> {
        let mut struct_type = self.get_struct(struct_name);

        let mut field: Result<&StructField, SymError> = 
            Err(SymError::FieldNotFound(struct_name.to_string(), "".to_string()));
        let mut offset = 0u32;

        for &field_name in field_names {
            field = struct_type?.fields.get(field_name)
                .ok_or_else(|| SymError::FieldNotFound(struct_name.to_string(), field_names.join(".").to_string()));
            offset = offset.checked_add(
                field.as_ref().map_or(0, |f| f.offset())
            ).expect("offset overflow");

            let Ok(StructField::Field { sub_struct, .. }) = field else {
                break;
            };

            struct_type = sub_struct.as_ref()
                .ok_or_else(|| SymError::NotStruct(field_name.to_string()))
                .and_then(|sub_struct| self.get_struct(sub_struct));
        }

        field
            .map(|f| (f, offset))
    }

    pub fn get_symbol_offset(&self, symbol_name: &str) -> Result<u64, SymError> {
        self.symbols.get(symbol_name)
            .ok_or_else(|| SymError::SymbolNotFound(symbol_name.to_string()))
            .copied()
    }

    pub fn get_symbol_addr(&self, kernel_text_addr: VirtAddr, symbol_name: &str) -> Result<VirtAddr, SymError> {
        self.get_symbol_offset(symbol_name)
            .map(|offset| kernel_text_addr + offset)
    }
}