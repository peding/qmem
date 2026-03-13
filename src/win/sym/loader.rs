use std::{collections::HashMap, fs::File, io::{BufRead, BufReader, Lines}, iter::Peekable};

use crate::win::sym::{EnumType, GlobalSymbol, StructField, StructMetadata, StructType, Symbols};


pub struct SymbolLoader;

impl SymbolLoader {
    pub fn load(path: &str) -> Result<Symbols, std::io::Error> {
        let file = File::open(path)?;
        let mut lines = BufReader::new(file)
            .lines()
            .peekable();

        let mut symbols = Symbols::default();

        while let Some(line) = lines.next().transpose()? {
            match line.as_str() {
                "# structs" => Self::load_structs(&mut symbols, &mut lines)?,
                "# enums" => Self::load_enums(&mut symbols, &mut lines)?,
                "# globals" => Self::load_globals(&mut symbols, &mut lines)?,
                _ => return Err(std::io::Error::other(format!("unexpected line: {line}"))),
            }
        }

        Ok(symbols)
    }

    fn load_structs(symbols: &mut Symbols, lines: &mut Peekable<Lines<BufReader<File>>>) -> Result<(), std::io::Error> {
        symbols.struct_metadata = HashMap::new();
        symbols.structs = HashMap::new();

        while let Some(struct_line) =
            lines.next_if(|line| {
                line.as_ref().is_ok_and(|s| !s.starts_with('#'))
            })
            .transpose()?
        {
            if struct_line.starts_with('-') {
                return Err(std::io::Error::other("field defined before struct definition"));
            }

            let Some((type_index, name_sizes_str)) = struct_line.split_once(' ') else {
                return Err(std::io::Error::other(format!("invalid struct definition: {struct_line}")));
            };

            let type_index = type_index.parse()
                .map_err(|_| std::io::Error::other(format!("failed to parse type index: {type_index}")))?;

            for (name, size) in name_sizes_str.split(' ').flat_map(|ns| ns.split_once(':')) {
                let size = size.parse()
                    .map_err(|_| std::io::Error::other(format!("failed to parse size: {size}")))?;

                let metadata = StructMetadata::new(type_index, size);
                symbols.struct_metadata.insert(name.to_string(), metadata);
            }

            let mut fields = HashMap::new();
            while let Some(field_line) =
                lines.next_if(|line| {
                    line.as_ref().is_ok_and(|s| s.starts_with('-'))
                })
                .transpose()?
            {
                let kvs = Self::get_key_values(&field_line[1..])?;
                let Some(field_name) = kvs.get("name") else {
                    return Err(std::io::Error::other(format!("missing name key: {field_line}")));
                };

                let Some(offset) = kvs.get("offset") else {
                    return Err(std::io::Error::other(format!("missing offset key: {field_line}")));
                };
                let offset = offset.parse()
                    .map_err(|_| std::io::Error::other(format!("failed to parse offset: {offset}")))?;

                let Some(type_index) = kvs.get("type") else {
                    return Err(std::io::Error::other(format!("missing type key: {field_line}")));
                };
                let type_index = type_index.parse()
                    .map_err(|_| std::io::Error::other(format!("failed to parse type: {type_index}")))?;

                let field = match (kvs.get("bit_offset"), kvs.get("bit_length")) {
                    (None, None) => {
                        StructField::Field {
                            type_index,
                            offset,
                        }
                    },
                    (Some(bit_offset), Some(bit_length)) => {
                        let bit_offset = bit_offset.parse()
                            .map_err(|_| std::io::Error::other(format!("failed to parse bit_offset: {bit_offset}")))?;
                        let bit_length = bit_length.parse()
                            .map_err(|_| std::io::Error::other(format!("failed to parse bit_length: {bit_length}")))?;

                        StructField::BitField {
                            type_index,
                            offset,
                            bit_length,
                            bit_offset,
                        }
                    },
                    (Some(_), None) => {
                        return Err(std::io::Error::other(format!("missing bit_length key: {field_line}")))
                    },|
                    (None, Some(_)) => {
                        return Err(std::io::Error::other(format!("missing bit_offset key: {field_line}")))
                    },
                };

                fields.insert(field_name.to_string(), field);
            }

            symbols.structs.insert(
                type_index,
                StructType::new(type_index, fields)
            );
        }

        Ok(())
    }

    fn load_enums(symbols: &mut Symbols, lines: &mut Peekable<Lines<BufReader<File>>>) -> Result<(), std::io::Error> {
        symbols.enum_name_map.clear();
        symbols.enums.clear();

        while let Some(enum_line) =
            lines.next_if(|line| {
                line.as_ref().is_ok_and(|s| !s.starts_with('#'))
            })
            .transpose()?
        {
            if enum_line.starts_with('-') {
                return Err(std::io::Error::other("field defined before enum definition"));
            }

            let Some((type_index, names)) = enum_line.split_once(' ') else {
                return Err(std::io::Error::other(format!("invalid enum definition: {enum_line}")));
            };

            let type_index = type_index.parse()
                .map_err(|_| std::io::Error::other(format!("failed to parse type index: {type_index}")))?;

            for name in names.split(' ').filter(|s| !s.is_empty()) {
                symbols.enum_name_map.insert(name.to_string(), type_index);
            }

            let mut enum_type = EnumType::default();
            while let Some(value_line) =
                lines.next_if(|line| {
                    line.as_ref().is_ok_and(|s| s.starts_with('-'))
                })
                .transpose()?
            {
                let kvs = Self::get_key_values(&value_line[1..])?;
                let Some(value_name) = kvs.get("name") else {
                    return Err(std::io::Error::other(format!("missing name key: {value_line}")));
                };

                let Some(value) = kvs.get("value") else {
                    return Err(std::io::Error::other(format!("missing value key: {value_line}")));
                };
                let value = value.parse()
                    .map_err(|_| std::io::Error::other(format!("failed to parse value: {value}")))?;

                enum_type.add(value_name.to_string(), value);
            }

            symbols.enums.insert(
                type_index,
                enum_type,
            );
        }

        Ok(())
    }

    fn load_globals(symbols: &mut Symbols, lines: &mut Peekable<Lines<BufReader<File>>>) -> Result<(), std::io::Error> {
        symbols.globals.clear();

        while let Some(global_line) =
            lines.next_if(|line| {
                line.as_ref().is_ok_and(|s| !s.starts_with('#'))
            })
            .transpose()?
        {
            let mut cols = global_line.split(' ');
            let Some(segment) = cols.next() else {
                return Err(std::io::Error::other(format!("invalid global definition: {global_line}")));
            };
            let segment = segment.parse()
                .map_err(|_| std::io::Error::other(format!("failed to parse segment: {segment}")))?;

            let Some(offset) = cols.next() else {
                return Err(std::io::Error::other(format!("invalid global definition: {global_line}")));
            };
            let offset = offset.parse()
                .map_err(|_| std::io::Error::other(format!("failed to parse offset: {offset}")))?;

            let Some(name) = cols.next() else {
                return Err(std::io::Error::other(format!("invalid global definition: {global_line}")));
            };

            let global = GlobalSymbol::new(segment, offset);
            symbols.globals.insert(name.to_string(), global);
        }

        Ok(())
    }

    fn get_key_values(line: &str) -> Result<HashMap<&str, &str>, std::io::Error> {
        let mut map = HashMap::new();
        for col in line.split(',') {
            let Some((key, value)) = col.split_once(':').map(|(k, v)| (k.trim(), v.trim())) else {
                return Err(std::io::Error::other(format!("invalid key value pair: {col}")));
            };
            map.insert(key, value);
        }

        Ok(map)
    }
}