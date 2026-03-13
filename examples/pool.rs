use qmem::{helper::qemu::QemuProcess, mem::{page::mmu::Mmu, ram::RamReader}, win::kernel::{heap::{segment::SegmentHeap, session::SessionSegmentHeapIterator, subsegment::SubSegment, tracker::{PoolTagMap, TrackerBigPages}, HeapManager}, WindowsKernel}};


fn tag_str(tag: Option<u32>) -> String {
    if let Some(tag) = tag {
        let tag_sanitized = tag.to_le_bytes().map(|b| if (0x20..0x7f).contains(&b) { b } else { b'.' });
        format!("Tag:{tag:08x} ({})", String::from_utf8_lossy(&tag_sanitized))
    } else {
        "Tag:<failed to get>".to_string()
    }
}

fn dump_segment_heap<T: RamReader>(mmu: &Mmu<T>, segment_heap: &SegmentHeap, tag_map: &PoolTagMap) -> Result<(), Box<dyn std::error::Error>> {
    println!("- LargeAllocs");
    for large_alloc in segment_heap.get_large_allocs(mmu)? {
        let tag = tag_str(large_alloc.get_pool_tag(mmu, tag_map).ok().flatten());
        println!("  - {:x} VirtAddr:{:x} {tag} Size:{:x}", large_alloc.struct_addr, large_alloc.get_pool_addr(mmu)?, large_alloc.get_pool_size(mmu)?);
    };

    for (j, seg_context) in segment_heap.get_seg_contexts().enumerate() {
        println!("- SegContext[{j}]:{:x}", seg_context.addr);

        let unit_shift = seg_context.get_unit_shift(mmu)?;
        let first_descriptor_index = seg_context.get_first_descriptor_index(mmu)?;
        println!("  - UnitShift:{unit_shift:x} FirstDescriptorIndex:{first_descriptor_index:x}");
        for page_segment in seg_context.get_page_segments(mmu) {
            println!("  - PageSegment:{:x}", page_segment.addr);

            for descriptor in page_segment.get_descriptors(mmu, unit_shift, first_descriptor_index) {
                let Ok(range_flags) = descriptor.get_range_flags(mmu) else {
                    println!("    - Failed to read RangeFlags");
                    continue;
                };
                let Ok(unit_offset) = descriptor.get_unit_offset(mmu) else {
                    println!("    - Failed to read UnitOffset");
                    continue;
                };

                let subsegment_start = descriptor.subsegment_start();
                let subsegment_end = descriptor.subsegment_end();

                println!(
                    "    - [{:02x}] RangeFlags:{range_flags:02x} UnitOffset:{unit_offset:02x} UnitSize:{:02x} SubSegment:{subsegment_start:x}-{subsegment_end:x}",
                    descriptor.desc_index, descriptor.unit_size
                );

                let Ok(subsegment) = descriptor.get_subsegment(mmu) else {
                    println!("    - Failed to read subsegment");
                    continue;
                };

                match subsegment {
                    SubSegment::Vs(vs) => {
                        let Ok(subsegment_size) = vs.get_size(mmu) else {
                            println!("      - Failed to read size");
                            continue;
                        };
                        println!("      - VS: Size:{subsegment_size:x}");

                        for chunk in vs.get_chunks(mmu)? {
                            if !chunk.free() {
                                let Ok(tag) = chunk.get_pool_tag(mmu, tag_map) else {
                                    println!("        - Failed to read chunk: {:x}", chunk.chunk_addr);
                                    continue;
                                };
                                let Ok(chunk_bits) = chunk.get_allocated_chunk_bits(mmu) else {
                                    println!("        - Failed to read AllocatedChunkBits: {:x}", chunk.chunk_addr);
                                    continue;
                                };
                                let tag = tag_str(tag);
                                println!("        - Chunk:{:x} Data:{:x} {tag} Size:{:x} ChunkBits:{chunk_bits:08x}", chunk.chunk_addr, chunk.pool_addr(), chunk.chunk_size());
                            } else {
                                println!("        -  Free:{:x} Size:{:x}", chunk.chunk_addr, chunk.chunk_size());
                            }
                        }
                    },
                    SubSegment::Lfh(lfh) => {
                        let Ok(subsegment_block_count) = lfh.get_block_count(mmu) else {
                            println!("      - Failed to read BlockCount");
                            continue;
                        };
                        let Ok(subsegment_witheld_block_count) = lfh.get_witheld_block_count(mmu) else {
                            println!("      - Failed to read WitheldBlockCount");
                            continue;
                        };
                        let Ok((block_size, first_block_offset)) = lfh.get_block_offsets(mmu) else {
                            println!("      - Failed to read BlockOffsets");
                            continue;
                        };
                        println!("      - LFH: BlockSize:{block_size:x} FirstBlockOffset:{first_block_offset:x} BlockCount:{subsegment_block_count:x} WitheldBlockCount:{subsegment_witheld_block_count:x} EndOffset:{:x}", (subsegment_block_count as u64 + subsegment_witheld_block_count as u64) * block_size as u64 + first_block_offset as u64);
        
                        for block in lfh.get_blocks(mmu)? {
                            if block.cross_page {
                                // skip cross-page block
                                continue;
                            }
                            if !block.free {
                                let Ok(tag) = block.get_pool_tag(mmu) else {
                                    println!("        - Failed to read pool: {:x}", block.pool_header_addr);
                                    continue;
                                };
                                let tag = tag_str(Some(tag));

                                println!("        - Block: {:x} {tag} Size:{:x}", block.pool_header_addr, block.block_size);
                            } else {
                                println!("        -  Free: {:x}", block.pool_header_addr);
                            }
                        }
                    },
                    SubSegment::Segment { start_addr, .. } => {
                        let tag = tag_str(tag_map.get(&start_addr).cloned());
                        println!("        - {tag}");
                    }
                    _ => (),
                }
            }
        }
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 2 {
        eprintln!("usage: {} <vm>", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    let pool_node_addr = kernel.heap_offsets.ex_pool_state_addr + kernel.heap_offsets.pool_node_offset as u64;
    println!("ExPoolState:{:x}", kernel.heap_offsets.ex_pool_state_addr);
    println!("NumberOfPools:{:x}", mmu.get_u32(kernel.heap_offsets.ex_pool_state_addr + kernel.heap_offsets.number_of_pools_offset as u64)?);
    println!("PoolNode:{pool_node_addr:x}");


    // _SEGMENT_HEAP[0]: NonPagedPool
    // _SEGMENT_HEAP[1]: NonPagedPoolNx
    // _SEGMENT_HEAP[2]: PagedPool
    // _SEGMENT_HEAP[3]: PagedPool (Prototype pool)

    // SegContexts[0]: 1MB segments in base units of 1 page
    // SegContexts[1]: 16MB segments in base units of 16 page
    
    let tag_map = TrackerBigPages::get_tag_map(&mmu, &kernel.heap_offsets)?;

    for (i, segment_heap) in HeapManager::new(&kernel.heap_offsets).get_segment_heaps(&mmu).enumerate() {
        let segment_heap = segment_heap?;
        println!("_SEGMENT_HEAP[{i}] {:x}", segment_heap.addr);
        dump_segment_heap(&mmu, &segment_heap, &tag_map)?;
    }

    println!("------- Session pools -------");
    for (mmu, segment_heap, session_space_addr, session_id) in SessionSegmentHeapIterator::new(&kernel, &mmu) {
        println!("Session {session_id} _SEGMENT_HEAP:{:x}", segment_heap.addr);
        let tag_map = TrackerBigPages::get_session_tag_map(&mmu, &kernel.heap_offsets, session_space_addr)?;
        dump_segment_heap(&mmu, &segment_heap, &tag_map)?;
    }

    Ok(())
}