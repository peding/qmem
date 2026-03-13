pub mod lfh;
pub mod vs;
pub mod segment;
pub mod large;
pub mod tracker;
pub mod session;
pub mod pool;
pub mod subsegment;

use log::debug;

use crate::{mem::{addr::VirtAddr, error::MemError, page::mmu::Mmu, ram::RamReader}, win::{error::WinError, kernel::{heap::segment::SegmentHeap, version::OsVersion}, pe::Pe, sym::Symbols}};


pub struct HeapOffsets {
    pub lfh_key: u64,
    pub heap_key: u64,

    pub ex_pool_state_addr: VirtAddr,
    pub number_of_pools_offset: u16,
    pub pool_node_offset: u16,

    pub heaps_offset: u16,

    pub seg_contexts_offset: u16,
    pub large_alloc_metadata_root_offset: u16,

    pub seg_context_size: u16,
    pub first_descriptor_index_offset: u16,
    pub unit_shift_offset: u16,
    pub segment_list_head_offset: u16,

    pub heap_page_range_descriptor_size: u16,
    pub range_flags_offset: u16,
    pub unit_offset_offset: u16,
    pub unit_size_offset: u16,

    pub lfh_v2: bool,
    pub lfh_block_offsets_offset: u16,
    pub lfh_block_count_offset: u16,
    pub lfh_block_bitmap_offset: u16,
    pub lfh_witheld_block_count_offset: u16,

    pub vs_subsegment_header_size: u16,
    pub vs_subsegment_size_offset: u16,
    pub vs_chunk_header_size: u16,
    pub vs_sizes_offset: u16,
    pub vs_allocated_chunk_bits_offset: u16,

    pub large_alloc_virtual_address_offset: u16,
    pub large_alloc_allocated_pages_offset: u16,

    pub pool_big_page_table_addr: VirtAddr,
    pub pool_big_page_table_size_addr: VirtAddr,
    pub pool_tracker_big_pages_size: u16,
    pub pool_tracker_big_pages_va_offset: u16,
    pub pool_tracker_big_pages_key_offset: u16,

    pub session_offset: u16,
    pub session_id_offset: Option<u16>,
    pub session_pool_track_big_pages_offset: Option<u16>,
    pub session_pool_track_big_pages_size_offset: Option<u16>,
    pub heap_state_offset: Option<u16>,
    pub paged_heap_offset: u16,
}

impl HeapOffsets {
    pub fn from_symbols<R: RamReader>(mmu: &Mmu<R>, ntoskrnl_pe: &Pe, symbols: &Symbols, version: &OsVersion) -> Result<Self, WinError> {
        let rtlp_hp_heap_globals_addr = symbols.get_global_addr(ntoskrnl_pe, "RtlpHpHeapGlobals")?;
        let lfh_key_offset = symbols.get_offset("_RTLP_HP_HEAP_GLOBALS", "LfhKey")?;
        let heap_key_offset = symbols.get_offset("_RTLP_HP_HEAP_GLOBALS", "HeapKey")?;
        let lfh_key = mmu.get_u64(rtlp_hp_heap_globals_addr + lfh_key_offset as u64)?;
        let heap_key = mmu.get_u64(rtlp_hp_heap_globals_addr + heap_key_offset as u64)?;
        debug!("LfhKey:{lfh_key:x} HeapKey:{heap_key:x}");

        let ex_pool_state_addr = symbols.get_global_addr(ntoskrnl_pe, "ExPoolState")?;
        let number_of_pools_offset = symbols.get_offset("_EX_POOL_HEAP_MANAGER_STATE", "NumberOfPools")?.try_into().expect("offset overflow");
        let pool_node_offset = symbols.get_offset("_EX_POOL_HEAP_MANAGER_STATE", "PoolNode")?.try_into().expect("offset overflow");

        let heaps_offset = symbols.get_offset("_EX_HEAP_POOL_NODE", "Heaps")?.try_into().expect("offset overflow");
        
        let seg_contexts_offset = symbols.get_offset("_SEGMENT_HEAP", "SegContexts")?.try_into().expect("offset overflow");
        let large_alloc_metadata_root_offset = symbols.get_child_offset("_SEGMENT_HEAP", &["LargeAllocMetadata", "Root"])?.try_into().expect("offset overflow");

        let seg_context_size = symbols.get_size("_HEAP_SEG_CONTEXT")?.try_into().expect("size overflow");
        let first_descriptor_index_offset = symbols.get_offset("_HEAP_SEG_CONTEXT", "FirstDescriptorIndex")?.try_into().expect("offset overflow");
        let unit_shift_offset = symbols.get_offset("_HEAP_SEG_CONTEXT", "UnitShift")?.try_into().expect("offset overflow");
        let segment_list_head_offset = symbols.get_offset("_HEAP_SEG_CONTEXT", "SegmentListHead")?.try_into().expect("offset overflow");

        let heap_page_range_descriptor_size = symbols.get_size("_HEAP_PAGE_RANGE_DESCRIPTOR")?.try_into().expect("size overflow");
        let range_flags_offset = symbols.get_offset("_HEAP_PAGE_RANGE_DESCRIPTOR", "RangeFlags")?.try_into().expect("offset overflow");
        let unit_offset_offset = symbols.get_offset("_HEAP_PAGE_RANGE_DESCRIPTOR", "UnitOffset")?.try_into().expect("offset overflow");
        let unit_size_offset = symbols.get_offset("_HEAP_PAGE_RANGE_DESCRIPTOR", "UnitSize")?.try_into().expect("offset overflow");
        
        // check if os version >= 24H2 (10.0.26100.0), new version uses slightly different lfh structure
        // 2-bit -> 1-bit lfh bitmap, a bit different encoding for BlockOffsets
        let lfh_v2 = version >= &OsVersion::new(10, 0, 26100, 0);
        let lfh_block_offsets_offset = symbols.get_offset("_HEAP_LFH_SUBSEGMENT", "BlockOffsets")?.try_into().expect("offset overflow");
        let lfh_block_count_offset = symbols.get_offset("_HEAP_LFH_SUBSEGMENT", "BlockCount")?.try_into().expect("offset overflow");
        let lfh_block_bitmap_offset = symbols.get_offset("_HEAP_LFH_SUBSEGMENT", "BlockBitmap")?.try_into().expect("offset overflow");
        let lfh_witheld_block_count_offset = symbols.get_offset("_HEAP_LFH_SUBSEGMENT", "WitheldBlockCount")?.try_into().expect("offset overflow");

        let vs_subsegment_header_size = symbols.get_size("_HEAP_VS_SUBSEGMENT")?.try_into().expect("size overflow");
        let vs_subsegment_size_offset = symbols.get_offset("_HEAP_VS_SUBSEGMENT", "Size")?.try_into().expect("offset overflow");
        let vs_chunk_header_size = symbols.get_size("_HEAP_VS_CHUNK_HEADER")?.try_into().expect("size overflow");
        let vs_sizes_offset = symbols.get_offset("_HEAP_VS_CHUNK_HEADER", "Sizes")?.try_into().expect("offset overflow");
        let vs_allocated_chunk_bits_offset = symbols.get_offset("_HEAP_VS_CHUNK_HEADER", "AllocatedChunkBits")?.try_into().expect("offset overflow");

        let large_alloc_virtual_address_offset = symbols.get_offset("_HEAP_LARGE_ALLOC_DATA", "VirtualAddress")?.try_into().expect("offset overflow");
        let large_alloc_allocated_pages_offset = symbols.get_offset("_HEAP_LARGE_ALLOC_DATA", "AllocatedPages")?.try_into().expect("offset overflow");

        let pool_big_page_table_addr = symbols.get_global_addr(ntoskrnl_pe, "PoolBigPageTable")?;
        let pool_big_page_table_size_addr = symbols.get_global_addr(ntoskrnl_pe, "PoolBigPageTableSize")?;
        let pool_tracker_big_pages_size = symbols.get_size("_POOL_TRACKER_BIG_PAGES")?.try_into().expect("size overflow");
        let pool_tracker_big_pages_va_offset = symbols.get_offset("_POOL_TRACKER_BIG_PAGES", "Va")?.try_into().expect("offset overflow");
        let pool_tracker_big_pages_key_offset = symbols.get_offset("_POOL_TRACKER_BIG_PAGES", "Key")?.try_into().expect("offset overflow");

        let session_offset = symbols.get_offset("_EPROCESS", "Session")?.try_into().expect("offset overflow");
        // _MM_SESSION_SPACE is no longer exposed in 24H2
        // session pool is no longer used since Windows 11 22H2?
        let session_id_offset = symbols.get_offset("_MM_SESSION_SPACE", "SessionId").ok().map(|o| o.try_into().expect("offset overflow"));
        let session_pool_track_big_pages_offset = symbols.get_offset("_MM_SESSION_SPACE", "PoolTrackBigPages").ok().map(|o| o.try_into().expect("offset overflow"));
        let session_pool_track_big_pages_size_offset = symbols.get_offset("_MM_SESSION_SPACE", "PoolTrackBigPagesSize").ok().map(|o| o.try_into().expect("offset overflow"));
        let heap_state_offset = symbols.get_offset("_MM_SESSION_SPACE", "HeapState").ok().map(|o| o.try_into().expect("offset overflow"));
        let paged_heap_offset = symbols.get_offset("_EX_HEAP_SESSION_STATE", "PagedHeap")?.try_into().expect("offset overflow");

        Ok(Self {
            lfh_key,
            heap_key,
            ex_pool_state_addr,
            number_of_pools_offset,
            pool_node_offset,
            heaps_offset,
            seg_contexts_offset,
            large_alloc_metadata_root_offset,
            seg_context_size,
            first_descriptor_index_offset,
            unit_shift_offset,
            segment_list_head_offset,
            heap_page_range_descriptor_size,
            range_flags_offset,
            unit_offset_offset,
            unit_size_offset,
            lfh_v2,
            lfh_block_offsets_offset,
            lfh_block_count_offset,
            lfh_block_bitmap_offset,
            lfh_witheld_block_count_offset,
            vs_subsegment_header_size,
            vs_subsegment_size_offset,
            vs_chunk_header_size,
            vs_sizes_offset,
            vs_allocated_chunk_bits_offset,
            large_alloc_virtual_address_offset,
            large_alloc_allocated_pages_offset,
            pool_big_page_table_addr,
            pool_big_page_table_size_addr,
            pool_tracker_big_pages_size,
            pool_tracker_big_pages_va_offset,
            pool_tracker_big_pages_key_offset,
            session_offset,
            session_id_offset,
            session_pool_track_big_pages_offset,
            session_pool_track_big_pages_size_offset,
            heap_state_offset,
            paged_heap_offset,
        })
    }
}

pub struct HeapManager<'o> {
    pub addr: VirtAddr,
    offsets: &'o HeapOffsets,
}

impl<'o> HeapManager<'o> {
    pub const EX_HEAP_TYPE_NON_PAGED: usize = 0;
    pub const EX_HEAP_TYPE_NON_PAGED_NX: usize = 1;
    pub const EX_HEAP_TYPE_PAGED: usize = 2;
    pub const EX_HEAP_TYPE_MM_ST: usize = 3;
    pub const EX_HEAP_TYPE_MAX: usize = 4;

    pub fn new(offsets: &'o HeapOffsets) -> Self {
        Self {
            addr: offsets.ex_pool_state_addr,
            offsets,
        }
    }

    pub fn get_segment_heap<R: RamReader>(&self, mmu: &Mmu<'_, R>, heap_type: usize) -> Result<SegmentHeap<'o>, MemError> {
        assert!(heap_type < Self::EX_HEAP_TYPE_MAX);

        let pool_node_addr = self.offsets.ex_pool_state_addr + self.offsets.pool_node_offset as u64;
        mmu.get_u64(pool_node_addr + self.offsets.heaps_offset as u64 + heap_type as u64 * 8)
            .map(|addr| SegmentHeap::new(addr, self.offsets))
    }

    pub fn get_segment_heaps<R: RamReader>(&self, mmu: &Mmu<'_, R>) -> impl Iterator<Item = Result<SegmentHeap<'o>, MemError>> {
        (0..Self::EX_HEAP_TYPE_MAX).map(move |i| {
            self.get_segment_heap(mmu, i)
        })
    }
}
