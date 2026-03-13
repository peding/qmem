use std::{collections::HashMap, fs::File, io::Write, path::Path};

use log::debug;
use ms_pdb::{codeview::parser::Parser, syms::SymData, tpi::TypeStream, types::{fields::{Enumerate, Field, Member}, number::Number, Enum, FieldList, Leaf, Struct, TypeData, UdtPropertiesLe, Union}, BStr, Pdb};


#[derive(Debug)]
pub struct EnumValue {
    name: String,
    value: u64,
}

impl EnumValue {
    pub fn parse(e: &Enumerate) -> Result<Self, Box<dyn std::error::Error>> {
        debug!("- {}: {}", e.name, e.value);
        let value = e.value.try_into()
            .or_else(|_|
                TryInto::<i64>::try_into(e.value).map(|v| v as u64)
            )?;

        Ok(Self {
            name: e.name.to_string(),
            value,
        })
    }
}

#[derive(Debug)]
pub enum FieldType {
    Field {
        name: String,
        type_index: u32,
        offset: u32,
    },
    BitField {
        name: String,
        type_index: u32,
        offset: u32,
        bit_length: u8,
        bit_offset: u8,
    },
}

impl FieldType {
    pub fn parse(stream: &TypeStream<Vec<u8>>, m: &Member) -> Result<Self, Box<dyn std::error::Error>> {
        let offset = m.offset.try_into()?;
        let name = m.name.to_string();
        debug!("- T#0x{:x} {name}, offset: {offset:x}", m.ty.0);

        let field_type = if let Ok(record) = stream.record(m.ty) && record.kind == Leaf::LF_BITFIELD {
            let mut p = Parser::new(record.data);

            FieldType::BitField { 
                name,
                type_index: p.type_index()?.0,
                bit_length: p.u8()?,
                bit_offset: p.u8()?, 
                offset,
            }
        } else {
            FieldType::Field {
                name,
                type_index: m.ty.0,
                offset,
            }
        };

        Ok(field_type)
    }

    pub fn get_field_type_index(&self) -> u32 {
        match self {
            FieldType::Field { type_index, .. } => *type_index,
            FieldType::BitField { type_index, .. } => *type_index,
        }
    }
}

#[derive(Debug)]
pub struct StructFieldList {
    pub type_index: u32,
    pub fields: Vec<FieldType>,
}

#[derive(Debug)]
pub struct EnumFieldList {
    pub type_index: u32,
    pub values: Vec<EnumValue>,
}

#[derive(Debug)]
pub enum FieldListType {
    Struct(StructFieldList),
    Enum(EnumFieldList),
}

impl FieldListType {
    pub fn parse(stream: &TypeStream<Vec<u8>>, field_list: &FieldList<'_>, type_index: u32) -> Result<Self, Box<dyn std::error::Error>> {
        let mut fields = Vec::new();
        let mut values = Vec::new();

        for field in field_list.iter() {
            match field {
                Field::Member(m) => {
                    fields.push(FieldType::parse(stream, &m)?);
                },
                Field::Enumerate(e) => {
                    values.push(EnumValue::parse(&e)?);
                },
                _ => (),
            }
        }

        assert!(fields.is_empty() != values.is_empty());
        
        if !fields.is_empty() {
            Ok(Self::Struct(StructFieldList {
                type_index,
                fields,
            }))
        } else {
            Ok(Self::Enum(EnumFieldList {
                type_index,
                values,
            }))
        }
    }
}

#[derive(Debug)]
pub struct StructType {
    pub name: String,
    pub type_index: u32,
    pub field_list_type_index: u32,
    pub size: u32,
}

#[derive(Debug)]
pub struct EnumType {
    pub name: String,
    pub type_index: u32,
    pub field_list_type_index: u32,
}

#[derive(Default, Debug)]
pub struct TypeList {
    pub structs: Vec<StructType>,
    pub enums: Vec<EnumType>,
    pub struct_field_lists: Vec<StructFieldList>,
    pub enum_field_lists: Vec<EnumFieldList>,
    pub forward_refs: HashMap<String, u32>,
}

impl TypeList {
    pub fn parse(pdb: &Pdb) -> Result<Self, Box<dyn std::error::Error>> {
        let stream = pdb.read_type_stream()?;
        let type_index_begin = stream.type_index_begin();
        let mut type_index = type_index_begin.0;

        let mut type_list = Self::default();

        for ty in stream.iter_type_records() {
            debug!("T#0x{type_index:x} [{:04x}] {:?}", ty.kind.0, ty.kind);

            match ty.parse()? {
                TypeData::Struct(t) => {
                    type_list.parse_struct(&t, type_index)?;
                },
                TypeData::Union(t) => {
                    type_list.parse_union(&t, type_index)?;
                },
                TypeData::Enum(t) => {
                    type_list.parse_enum(&t, type_index);
                },
                TypeData::FieldList(t) => {
                    type_list.parse_field_list(&stream, &t, type_index)?;
                },
                _ => (),
            }

            type_index += 1;
        }

        Ok(type_list)
    }

    fn parse_struct_type(&mut self, type_index: u32, name: &BStr, property: &UdtPropertiesLe, length: Number, field_list_type_index: u32) -> Result<(), Box<dyn std::error::Error>> {
        if property.get().fwdref() {
            debug!("- forward ref: {name}");
            self.forward_refs.insert(name.to_string(), type_index);
            assert!(field_list_type_index == 0);
            return Ok(());
        }

        debug!("- T#0x{field_list_type_index:x} {name}, size: {length}");

        self.structs.push(StructType {
            name: name.to_string(),
            type_index,
            field_list_type_index,
            size: length.try_into()?,
        });

        Ok(())    
    }

    fn parse_struct(&mut self, t: &Struct, type_index: u32) -> Result<(), Box<dyn std::error::Error>> {
        let field_list_type_index = t.fixed.field_list.get().0;
        self.parse_struct_type(type_index, t.name, &t.fixed.property, t.length, field_list_type_index)
    }

    fn parse_union(&mut self, t: &Union, type_index: u32) -> Result<(), Box<dyn std::error::Error>> {
        let field_list_type_index = t.fixed.fields.get().0;
        self.parse_struct_type(type_index, t.name, &t.fixed.property, t.length, field_list_type_index)
    }

    fn parse_enum(&mut self, t: &Enum, type_index: u32) {
        let field_list_type_index = t.fixed.fields.get().0;
        if t.fixed.property.get().fwdref() {
            debug!("- forward ref: {}", t.name);
            self.forward_refs.insert(t.name.to_string(), type_index);
            assert!(field_list_type_index == 0);
            return;
        }

        debug!("- T#0x{field_list_type_index:x} {}", t.name);

        self.enums.push(EnumType {
            name: t.name.to_string(),
            type_index,
            field_list_type_index,
        });
    }

    fn parse_field_list(&mut self, stream: &TypeStream<Vec<u8>>, t: &FieldList, type_index: u32) -> Result<(), Box<dyn std::error::Error>> {
        match FieldListType::parse(stream, t, type_index)? {
            FieldListType::Struct(s) => self.struct_field_lists.push(s),
            FieldListType::Enum(e) => self.enum_field_lists.push(e),
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
pub struct GlobalSymbols(HashMap<String, (u16, u32)>);

impl GlobalSymbols {
    pub fn parse(pdb: &Pdb) -> Result<Self, Box<dyn std::error::Error>> {
        let stream = pdb.gss()?;
        let mut globals = Self::default();

        for global in stream.iter_syms() {
            if let SymData::Pub(data) = SymData::parse(global.kind, global.data)? {
                let name = data.name.to_string();
                let offset_segment = data.offset_segment();
                globals.0.insert(name, (offset_segment.segment(), offset_segment.offset()));
            }
        }

        Ok(globals)
    }
}

pub struct PdbParser {
    pub type_list: TypeList,
    pub globals: GlobalSymbols,
}

impl PdbParser {
    pub fn parse(pdb_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let pdb = Pdb::open(Path::new(pdb_path))?;

        let type_list = TypeList::parse(&pdb)?;
        let globals = GlobalSymbols::parse(&pdb)?;

        Ok(Self {
            type_list,
            globals,
        })
    }

    pub fn export(&self, path: &str) -> Result<(), std::io::Error> {
        let mut file = File::create(path)?;

        // used to remap struct/enum type index to field_list type index
        let mut type_index_map = HashMap::new();
        // used to get struct names/size from field_list
        let mut struct_lookup = HashMap::new();
        // used to get enum name from field_list
        let mut enum_lookup = HashMap::new();
        // used to get the real struct/enum type index from forward ref name
        let mut forward_type_index = HashMap::new();

        for struct_type in self.type_list.structs.iter() {
            type_index_map.insert(struct_type.type_index, struct_type.field_list_type_index);
            struct_lookup.entry(struct_type.field_list_type_index)
                .or_insert_with(Vec::new)
                .push(struct_type);
            if !["<unnamed-tag>", "<anonymous-tag>"].contains(&struct_type.name.as_str()) {
                forward_type_index.insert(struct_type.name.as_str(), struct_type.field_list_type_index);
            }
        }

        for enum_type in self.type_list.enums.iter() {
            type_index_map.insert(enum_type.type_index, enum_type.field_list_type_index);
            enum_lookup.entry(enum_type.field_list_type_index)
                .or_insert_with(Vec::new)
                .push(enum_type);
            if !["<unnamed-tag>", "<anonymous-tag>"].contains(&enum_type.name.as_str()) {
                forward_type_index.insert(enum_type.name.as_str(), enum_type.field_list_type_index);
            }
        }

        for (name, type_index) in self.type_list.forward_refs.iter() {
            let Some(field_list_type_index) = forward_type_index.get(name.as_str()) else {
                continue; // unexported type if it fails
            }; 

            type_index_map.insert(*type_index, *field_list_type_index);
        }

        writeln!(file, "# structs")?;
        for field_list in self.type_list.struct_field_lists.iter() {
            let name_sizes = struct_lookup.get(&field_list.type_index)
                .map(|structs|
                    structs.iter()
                        .filter(|struct_type|
                            !["<unnamed-tag>", "<anonymous-tag>"].contains(&struct_type.name.as_str())
                        )
                        .map(|struct_type|
                            format!("{}:{}", struct_type.name, struct_type.size)
                        )
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .unwrap_or_default();
            writeln!(file, "{} {name_sizes}", field_list.type_index)?;

            for field in field_list.fields.iter() {
                let field_type_index = field.get_field_type_index();
                let field_type_index = type_index_map.get(&field_type_index).copied().unwrap_or(field_type_index);

                match field {
                    FieldType::Field { name, offset, .. } => {
                        writeln!(file, "- name: {name}, offset: {offset}, type: {field_type_index}")?;
                    },
                    FieldType::BitField { name, offset, bit_length, bit_offset, .. } => {
                        writeln!(file, "- name: {name}, offset: {offset}, bit_offset: {bit_offset}, bit_length: {bit_length}, type: {field_type_index}")?;
                    },
                }
            }   
        }

        writeln!(file, "# enums")?;
        for field_list in self.type_list.enum_field_lists.iter() {
            let names = enum_lookup.get(&field_list.type_index)
                .map(|enums|
                    enums.iter()
                        .filter(|enum_type|
                            !["<unnamed-tag>", "<anonymous-tag>"].contains(&enum_type.name.as_str())
                        )
                        .map(|enum_type|
                            enum_type.name.to_string()
                        )
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .unwrap_or_default();
            writeln!(file, "{} {names}", field_list.type_index)?;

            for value in field_list.values.iter() {
                writeln!(file, "- name: {}, value: {}", value.name, value.value)?;
            }
        }

        writeln!(file, "# globals")?;
        for (name, (segment, offset)) in self.globals.0.iter() {
            writeln!(file, "{segment} {offset} {name}")?;
        }

        Ok(())
    }
}