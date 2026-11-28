use std::{cmp::Ordering, env};

use super::addr::PhysAddr;

#[derive(Debug)]
pub struct Region {
    pub start: PhysAddr,
    pub end: PhysAddr,
}

#[derive(Debug)]
pub struct Mapping {
    pub from: Region,
    pub add: u64,
}

impl Mapping {
    pub fn new(start: PhysAddr, end: PhysAddr, to_base: PhysAddr) -> Self {
        assert!(start <= end);
        // must be page aligned
        assert_eq!(start & 0xfff, 0); 
        assert_eq!(end & 0xfff, 0xfff);
        assert_eq!(to_base & 0xfff, 0);

        Self {
            from: Region {
                start,
                end,
            },
            add: to_base.wrapping_sub(start),
        }
    }

    pub fn translate(&self, addr: PhysAddr) -> PhysAddr {
        debug_assert!(self.from.start <= addr && addr <= self.from.end);
        addr.wrapping_add(self.add)
    }
}

#[derive(Debug)]
pub struct MappingList {
    mappings: Vec<Mapping>,
}

impl MappingList {
    pub fn new(mut mappings: Vec<Mapping>) -> Self {
        mappings.sort_by_key(|m| m.from.start);
        Self { mappings }
    }

    pub fn empty() -> Self {
        Self { mappings: Vec::new() }
    }

    pub fn translate(&self, addr: PhysAddr) -> PhysAddr {
        if let Ok(map) = self.get_mapping(addr) {
            map.translate(addr)
        } else {
            addr
        }
    }

    pub fn get_mapping(&self, addr: PhysAddr) -> Result<&Mapping, Option<u64>> {
        match self.mappings.binary_search_by(
            |m| {
                if m.from.end < addr {
                    Ordering::Less
                } else if addr < m.from.start {
                    Ordering::Greater
                } else {
                    Ordering::Equal
                }
            }
        ) {
            Ok(i) => Ok(&self.mappings[i]),
            Err(i) if i < self.mappings.len() => Err(Some(self.mappings[i].from.start - addr)),
            Err(_) => Err(None),
        }
    }

    pub fn get_reverse_list(&self) -> Self {
        let mut mappings = Vec::with_capacity(self.mappings.len());
        for mapping in self.mappings.iter() {
            let mapping = Mapping::new(
                mapping.from.start.wrapping_add(mapping.add),
                mapping.from.end.wrapping_add(mapping.add),
                mapping.from.start
            );
            mappings.push(mapping);
        }
        mappings.sort_by_key(|m| m.from.start);

        MappingList::new(mappings)
    }

    pub fn get_mappings_q35() -> Self {
        MappingList::new(vec![Mapping::new(0x100000000, 0x207fffffff, 0x80000000)])
    }

    pub fn get_mappings_i440fx() -> Self {
        MappingList::new(vec![Mapping::new(0x100000000, 0x207fffffff, 0xc0000000)])
    }
}

impl Default for MappingList {
    fn default() -> Self {
        match env::var("QMEM_MAP").as_deref() {
            Ok("q35") => Self::get_mappings_q35(),
            Ok("i440fx") => Self::get_mappings_i440fx(),
            Err(env::VarError::NotPresent) => Self::get_mappings_i440fx(),
            Ok(_)|Err(env::VarError::NotUnicode(_)) => panic!("unexpected value for env variable QMEM_MAP"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_mapping() {
        let map_list = MappingList::new(
            vec![Mapping::new(0x1000, 0x1fff, 0x3000)] // translate 0x1000-0x1fff to 0x3000-0x3fff
        );

        assert_eq!(map_list.translate(0xfff), 0xfff);
        assert_eq!(map_list.translate(0x1000), 0x3000);
        assert_eq!(map_list.translate(0x1500), 0x3500);
        assert_eq!(map_list.translate(0x1fff), 0x3fff);
        assert_eq!(map_list.translate(0x2000), 0x2000);
        assert_eq!(map_list.translate(0x3000), 0x3000);

        let map_list = MappingList::new(
            vec![Mapping::new(0x3000, 0x3fff, 0x1000)] // translate 0x3000-0x3fff to 0x1000-0x1fff
        );

        assert_eq!(map_list.translate(0x3500), 0x1500);
    }

    #[test]
    #[should_panic]
    fn test_misaligned_mapping_start() {
        MappingList::new(
            vec![Mapping::new(0x1003, 0x1fff, 0x3000)]
        );
    }

    #[test]
    #[should_panic]
    fn test_misaligned_mapping_end() {
        MappingList::new(
            vec![Mapping::new(0x1000, 0x1ffe, 0x3000)]
        );
    }

    #[test]
    #[should_panic]
    fn test_misaligned_mapping_to() {
        MappingList::new(
            vec![Mapping::new(0x1000, 0x1fff, 0x3005)]
        );
    }

    fn create_multi_mapping() -> MappingList {
        MappingList::new(
            vec![
                Mapping::new(0x9000, 0x9fff, 0x39000), // translate 0x9000-0x9fff to 0x39000-0x39fff
                Mapping::new(0x1000, 0x1fff, 0x31000), // translate 0x1000-0x1fff to 0x31000-0x31fff
                Mapping::new(0x7000, 0x7fff, 0x37000), // translate 0x7000-0x7fff to 0x37000-0x37fff
                Mapping::new(0x3000, 0x3fff, 0x33000), // translate 0x3000-0x3fff to 0x33000-0x33fff
                Mapping::new(0x5000, 0x5fff, 0x35000), // translate 0x5000-0x5fff to 0x35000-0x35fff
            ]
        )
    }

    #[test]
    fn test_outside_multiple_mapping() {
        let map_list = create_multi_mapping();

        // outside mappings
        for addr in [0xffff, 0x2fff, 0x4fff, 0x6fff, 0x8fff, 0x10000, 0x31000] {
            assert!(map_list.get_mapping(addr).is_err());
            assert_eq!(map_list.translate(addr), addr);
        }
    }

    #[test]
    fn test_inside_multiple_mapping() {
        let map_list = create_multi_mapping();

        // inside mappings
        for (addr, translated_addr) in [
            (0x1500, 0x31500),
            (0x3500, 0x33500),
            (0x5500, 0x35500),
            (0x7500, 0x37500),
            (0x9500, 0x39500),
        ] {
            assert!(map_list.get_mapping(addr).is_ok());
            assert_eq!(map_list.translate(addr), translated_addr);
        }
    }

    #[test]
    fn test_get_mapping() {
        let map_list = create_multi_mapping();

        assert_eq!(map_list.get_mapping(0xfff).unwrap_err().unwrap(), 1);
        assert_eq!(map_list.get_mapping(0x2000).unwrap_err().unwrap(), 0x1000);
        assert!(map_list.get_mapping(0x10000).unwrap_err().is_none());
    }
}