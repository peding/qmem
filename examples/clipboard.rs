use std::{fs::File, io::Write, ops::Deref, os::unix::fs::PermissionsExt};

use qmem::{helper::qemu::QemuProcess, mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::{kernel::{heap::{segment::SegmentHeap, session::SessionSegmentHeapIterator, tracker::{PoolTagMap, TrackerBigPages}, HeapManager}, version::OsVersion, WindowsKernel}, pe::{ExportTrait, Pe}, sym::Symbols}};

const OUTPUT_DIR: &str = "/tmp/mem-clip";

const TYPE_CLIPDATA: u8 = 6;

#[allow(non_snake_case)]
#[repr(C)]
#[derive(Debug)]
pub struct BITMAPINFOHEADER {
    pub biSize: u32,
    pub biWidth: i32,
    pub biHeight: i32,
    pub biPlanes: u16,
    pub biBitCount: u16,
    pub biCompression: u32,
    pub biSizeImage: u32,
    pub biXPelsPerMeter: i32,
    pub biYPelsPerMeter: i32,
    pub biClrUsed: u32,
    pub biClrImportant: u32,
}

fn parse_image(data: &[u8]) -> Option<(Vec<u8>, &'static str)> {
    if data.get(..4) == Some(b"\x89PNG") {
        Some((data.to_vec(), "png"))
    } else if data.len() >= size_of::<BITMAPINFOHEADER>() {
        let ptr = data.as_ptr() as *const BITMAPINFOHEADER;
        let bitmap_header = unsafe { &*ptr };
        if bitmap_header.biSize == 0x28 && bitmap_header.biPlanes == 1 {
            let size = 14 + data.len();
            let mut bitmap = Vec::with_capacity(size);
            bitmap.extend(b"BM");
            bitmap.extend(u32::to_le_bytes(size as u32));
            bitmap.extend([0; 4]);
            bitmap.extend(u32::to_le_bytes(0x36));
            bitmap.extend(data);

            Some((bitmap, "bmp"))
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_clipboard_data(clipboard_data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
if let Some(s) = str::from_utf8(clipboard_data).map(|s| s.split('\0').next()).ok().flatten() {
        println!("utf8: {s}");
    }
    if clipboard_data.len().is_multiple_of(2) {
        let data = (0..clipboard_data.len()).step_by(2)
            .map(|i| (clipboard_data[i + 1] as u16) << 8 | clipboard_data[i] as u16)
            .take_while(|&c| c != 0)
            .collect::<Vec<_>>();
        if let Ok(s) = String::from_utf16(&data) {
            println!("utf16: {s}");
        }
    } 
    if let Some((data, extension)) = parse_image(clipboard_data) {
        let path = format!("{OUTPUT_DIR}/clip.{extension}");
        println!("write: {path}");
        
        std::fs::create_dir_all(OUTPUT_DIR)?;

        let mut file = File::create(path)?;                            
        let mut perm = file.metadata()?.permissions();
        perm.set_mode(perm.mode() | 0o777);
        file.set_permissions(perm)?;
        file.write_all(&data)?;
    }

    Ok(())
}

fn parse_clipboard_handle_entry<T: RamReader>(mmu: &Mmu<T>, handle: u32, handle_entry_addr: VirtAddr, handle_table_entry_addr: VirtAddr) -> Result<(), Box<dyn std::error::Error>> {
    let Ok(handle_type) = mmu.get_u8(handle_entry_addr + 24) else { return Ok(()) };
    if handle_type != TYPE_CLIPDATA {
        return Ok(());
    }

    println!("{} {handle:04x} {}", "-".repeat(40), "-".repeat(40));
    
    println!("aheList[{handle}]: {handle_entry_addr:x}");
    println!("gpKernelHandleTable[{handle}]: {handle_table_entry_addr:x}");

    let Ok(clip_data_addr) = mmu.get_u64(handle_table_entry_addr) else { return Ok(()) };
    let Ok(len) = mmu.get_u32(clip_data_addr + 16) else { return Ok(()) };
    let Ok(data) = mmu.get_bytes(clip_data_addr + 20, len as u64) else { return Ok(()) };
    println!("clipdata {clip_data_addr:x} ({len:x}): {:02x?}", &data[..data.len().min(32)]);

    parse_clipboard_data(&data)
}

fn get_clipboard_data_old<T: RamReader>(kernel: &WindowsKernel, mmu: &Mmu<T>) -> Result<(), Box<dyn std::error::Error>> {
    let win32kbase = kernel.get_modules(mmu)
        .find(|module| module.get_base_name(mmu).ok().as_deref() == Some("win32kbase.sys"))
        .ok_or(std::io::Error::other("failed to find win32kbase"))?;

    let base_addr = win32kbase.get_base_addr(mmu)?;

    let pe = Pe::from_addr(mmu, base_addr).unwrap();
    let exports = match pe.get_exports(mmu) {
        Ok(exports) => exports,
        Err(err) => panic!("failed to load exports for win32kbase.sys: {err:?}"),
    };

    let gp_kernel_handle_table = mmu.get_u64(
        exports.find("gpKernelHandleTable").expect("failed to find gpKernelHandleTable in win32kbase exports").0
    )?;
    let g_shared_info = exports.find("gSharedInfo").expect("failed to find gSharedInfo in win32kbase exports").0;
    let server_info = mmu.get_u64(g_shared_info)?;
    let a_he_list = mmu.get_u64(g_shared_info + 8)?;
    let a_he_list_entry_size = mmu.get_u32(g_shared_info + 16)?;
    let gi_he_last = mmu.get_u32(server_info + 8)?;

    println!("gpKernelHandleTable: {gp_kernel_handle_table:x}");
    println!("gSharedInfo: {:x?}", g_shared_info);
    println!("giheLast: {gi_he_last:x}");
    println!("aheList: {a_he_list:x} (entry size: {a_he_list_entry_size:x})");

    for handle in 0..gi_he_last {
        let handle_entry_addr = a_he_list + (handle * a_he_list_entry_size) as u64;
        let handle_table_entry_addr = gp_kernel_handle_table + handle as u64 * 24;

        parse_clipboard_handle_entry(mmu, handle, handle_entry_addr, handle_table_entry_addr)?;
    }

    Ok(())
}

#[allow(clippy::type_complexity)]
fn get_struct_offsets<T: RamReader>(kernel: &WindowsKernel, mmu: &Mmu<T>) -> Result<(u16, u16, u16, u16, u16), Box<dyn std::error::Error>> {
    // extract offset of structs from win32kfull!xxxHandleHealthyThread and win32kfull!HMValidateHandleNoRip

    let win32kfull = kernel.get_modules(mmu)
        .find(|module| module.get_base_name(mmu).ok().as_deref() == Some("win32kfull.sys"))
        .ok_or(std::io::Error::other("failed to find win32kfull"))?;
    let win32kfull_pe = Pe::from_addr(mmu, win32kfull.get_base_addr(mmu)?)?;
    let win32kfull_symbols = Symbols::from_pe(mmu, &win32kfull_pe)?;

    // estimate size of functions by calculating the distance to the next symbol
    let mut addr_map = Vec::new();
    for name in win32kfull_symbols.globals.keys() {
        let Ok(addr) = win32kfull_symbols.get_global_addr(&win32kfull_pe, name) else { continue };
        addr_map.push((addr, name.deref()));
    }
    addr_map.sort_by_key(|k| k.0);

    fn get_sym_size(addr_map: &Vec<(VirtAddr, &str)>, addr: VirtAddr) -> Option<u64> {
        match addr_map.binary_search_by_key(&addr, |entry| entry.0) {
            Ok(i) if i + 1 < addr_map.len() =>
                Some(addr_map[i + 1].0 - addr_map[i].0),
            Ok(i) =>
                Some(addr_map[i + 1].0 - addr_map[i].0),
            Err(i) if i != 0 && i + 1 < addr_map.len() =>
                Some(addr_map[i].0 - addr_map[i - 1].0),
            Err(_) => None,
        }
    }

    let xxx_handle_healthy_thread_addr = win32kfull_symbols.get_global_addr(&win32kfull_pe, "?xxxHandleHealthyThread@@YAXPEAUtagTHREADINFO@@@Z")?;
    let xxx_handle_healthy_thread_size = get_sym_size(&addr_map, xxx_handle_healthy_thread_addr).ok_or(std::io::Error::other("failed to estimate symbol size of xxxHandleHealthyThread"))?;
    let xxx_handle_healthy_thread_bytes = mmu.get_bytes(xxx_handle_healthy_thread_addr, xxx_handle_healthy_thread_size)?;

    let hm_validate_handle_no_rip_addr = win32kfull_symbols.get_global_addr(&win32kfull_pe, "HMValidateHandleNoRip")?;
    let hm_validate_handle_no_rip_size = get_sym_size(&addr_map, hm_validate_handle_no_rip_addr).ok_or(std::io::Error::other("failed to estimate symbol size of HMValidateHandleNoRip"))?;
    let hm_validate_handle_no_rip_bytes = mmu.get_bytes(hm_validate_handle_no_rip_addr, hm_validate_handle_no_rip_size)?;

    println!("xxxHandleHealthyThread: {xxx_handle_healthy_thread_addr:x} (size {xxx_handle_healthy_thread_size:x})");
    println!("HMValidateHandleNoRip: {hm_validate_handle_no_rip_addr:x} (size {hm_validate_handle_no_rip_size:x})");

    let gp_kernel_handle_table_offset = xxx_handle_healthy_thread_bytes.windows(7)
        .find(|bytes| {
            // mov rcx, [rax + ?]
            bytes[0] == 0x48 && bytes[1] == 0x8b && bytes[2] == 0x88 && bytes[5] == 0x00 && bytes[6] == 0x00
        })
        .map(|bytes| u16::from_le_bytes(bytes[3..5].try_into().expect("never fails")))
        .expect("failed to find gpKernelHandleTable offset");
    println!("gpKernelHandleTable offset: {gp_kernel_handle_table_offset:x}");

    let a_he_list_offset = xxx_handle_healthy_thread_bytes.windows(7)
        .find(|bytes| {
            // add rbx, [rax + ?]
            (bytes[0] == 0x48 && bytes[1] == 0x03 && bytes[2] == 0x98 && bytes[5] == 0x00 && bytes[6] == 0x00) ||
            // mov rbx, [rax + ?]
            (bytes[0] == 0x48 && bytes[1] == 0x8b && bytes[2] == 0x98 && bytes[5] == 0x00 && bytes[6] == 0x00)
        })
        .map(|bytes| u16::from_le_bytes(bytes[3..5].try_into().expect("never fails")))
        .expect("failed to find aHeList offset");
    println!("aHeList offset: {a_he_list_offset:x}");

    let gi_he_last_offset = xxx_handle_healthy_thread_bytes.windows(6)
        .find(|bytes| {
            // cmp esi, [rax + ?]
            bytes[0] == 0x3b && bytes[1] == 0xb0 && bytes[4] == 0x00 && bytes[5] == 0x00
        })
        .map(|bytes| u16::from_le_bytes(bytes[2..4].try_into().expect("never fails")))
        .expect("failed to find giHeLast offset");
    println!("giHeLast offset: {gi_he_last_offset:x}");

    let a_he_list_entry_size_offset = hm_validate_handle_no_rip_bytes.windows(7)
        .find(|bytes| {
            // imul e??, [rax + ?]
            bytes[0] == 0x0f && bytes[1] == 0xaf && bytes[2] & 7 == 0 && bytes[5] == 0x00 && bytes[6] == 0x00
        })
        .map(|bytes| u16::from_le_bytes(bytes[3..5].try_into().expect("never fails")))
        .expect("failed to find aHeList entry size offset");
    println!("aHeList entry size offset: {a_he_list_entry_size_offset:x}");

    // too difficult to extract from code so just assuming based on windows version
    let gp_kernel_handle_table_entry_size = if kernel.version >= OsVersion::new(10, 0, 26200, 0) {
        40 // 25H2
    } else {
        32 // 24H2
    };
    println!("gpKernelHandleTable entry size: {gp_kernel_handle_table_entry_size:x}");

    Ok((gp_kernel_handle_table_offset, gp_kernel_handle_table_entry_size, gi_he_last_offset, a_he_list_offset, a_he_list_entry_size_offset))
}

fn get_clipboard_data_24h2<T: RamReader>(kernel: &WindowsKernel, mmu: &Mmu<T>) -> Result<(), Box<dyn std::error::Error>> {
    let (gp_kernel_handle_table_offset, gp_kernel_handle_table_entry_size, gi_he_last_offset, a_he_list_offset, a_he_list_entry_size_offset)
         = get_struct_offsets(kernel, mmu)?;

    let win32k = kernel.get_modules(mmu)
        .find(|module| module.get_base_name(mmu).ok().as_deref() == Some("win32k.sys"))
        .ok_or(std::io::Error::other("failed to find win32k"))?;

    let base_addr = win32k.get_base_addr(mmu)?;

    let pe = Pe::from_addr(mmu, base_addr).unwrap();
    let symbols = Symbols::from_pe(mmu, &pe)?;
    let g_session_global_slots_addr = mmu.get_u64(
        symbols.get_global_addr(&pe, "?gSessionGlobalSlots@@3PEAPEAU_tagWIN32KSESSIONSTATE@@EA").unwrap()
    )?;
    let g_available_slots = mmu.get_u32(
        symbols.get_global_addr(&pe, "?gAvailableSlots@@3KA").unwrap()
    )?;
    println!("gSessionGlobalSlots: {g_session_global_slots_addr:x}");
    println!("gAvailableSlots: {g_available_slots:x}");

    for i in 0..g_available_slots {
        let session_state_addr = mmu.get_u64(g_session_global_slots_addr + i as u64 * 8)?;
        println!("[{i}]: {session_state_addr:x}");
        if session_state_addr == 0 {
            continue;
        }
        let user_session_state_addr = mmu.get_u64(session_state_addr)?;
        println!("UserSessionState: {user_session_state_addr:x}");
        if user_session_state_addr == 0 {
            continue;
        }

        let gp_kernel_handle_table = mmu.get_u64(user_session_state_addr + gp_kernel_handle_table_offset as u64)?;
        let gi_he_last = mmu.get_u32(user_session_state_addr + gi_he_last_offset as u64)?;
        let a_he_list = mmu.get_u64(user_session_state_addr + a_he_list_offset as u64)?;
        let a_he_list_entry_size = mmu.get_u32(user_session_state_addr + a_he_list_entry_size_offset as u64)?;
        println!("gpKernelHandleTable: {gp_kernel_handle_table:x} (giheLast: {gi_he_last:x}) aheList: {a_he_list:x} (entry size: {a_he_list_entry_size:x})");

        for handle in 0..=gi_he_last {
            let handle_entry_addr = a_he_list + (handle * a_he_list_entry_size) as u64;
            let handle_table_entry_addr = gp_kernel_handle_table + handle as u64 * gp_kernel_handle_table_entry_size as u64;
        
            parse_clipboard_handle_entry(mmu, handle, handle_entry_addr, handle_table_entry_addr)?;
        }
    }

    Ok(())
}

fn get_clipboard_segment_heap<T: RamReader>(mmu: &Mmu<T>, segment_heap: &SegmentHeap, tag_map: &PoolTagMap) -> Result<(), Box<dyn std::error::Error>> {
    const USCB_POOL_TAG: u32 = 0x62637355;

    for pool in segment_heap.get_pools(mmu, tag_map).filter(|pool| !pool.free && pool.pool_tag == Some(USCB_POOL_TAG)) {
        let size = pool.pool_size();
        if size <= 20 {
            continue;
        }
        let Ok(data) = mmu.get_bytes(pool.pool_addr + 20, size - 20) else { continue };

        println!("{}", "-".repeat(80));
        println!("clipdata {:x} ({size:x}): {:02x?}", pool.pool_addr, &data[..data.len().min(32)]);

        if let Err(err) = parse_clipboard_data(&data) {
            println!("failed to parse/export clipboard data: {err}");
        }
    }

    Ok(())
}

fn get_clipboard_data_brute<T: RamReader>(kernel: &WindowsKernel, mmu: &Mmu<T>) -> Result<(), Box<dyn std::error::Error>> {
    // clipboard data is stored in session pool for older Windows version (< Windows 11 23H2?)
    // either the session pool has been thrown or moved to somewhere else, but at least the clipboard data is in non-session pool for newer versions
    let mut skip_normal_pool = false;
    for (mmu, segment_heap, session_space_addr, _session_id) in SessionSegmentHeapIterator::new(kernel, mmu) {
        skip_normal_pool = true;
        let tag_map = TrackerBigPages::get_session_tag_map(&mmu, &kernel.heap_offsets, session_space_addr)?;
        get_clipboard_segment_heap(&mmu, &segment_heap, &tag_map)?;
    }

    if !skip_normal_pool {
        let heap_manager = HeapManager::new(&kernel.heap_offsets);
        let paged_segment_heap = heap_manager.get_segment_heap(mmu, HeapManager::EX_HEAP_TYPE_PAGED)?;
        let tag_map = TrackerBigPages::get_tag_map(mmu, &kernel.heap_offsets)?;

        get_clipboard_segment_heap(mmu, &paged_segment_heap, &tag_map)?;
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <vm>", args[0]);
        eprintln!("       {} <vm> brute  # scan pools for clipboard data", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    if args.get(2).map(|s| s.as_ref()) == Some("brute") {
        get_clipboard_data_brute(&kernel, &mmu)?;
    } else {
        let eprocess = kernel.get_processes(&mmu)
            .find(|eprocess| eprocess.get_image_file_name(&mmu).ok().as_deref() == Some("explorer.exe"))
            .expect("failed to find explorer.exe");
        let dtb = eprocess.get_dtb(&mmu).expect("failed to get dtb");

        let mmu = Mmu::new(&ram, dtb);
        if kernel.version >= OsVersion::new(10, 0, 26100, 0) {
            get_clipboard_data_24h2(&kernel, &mmu)?;
        } else {
            get_clipboard_data_old(&kernel, &mmu)?;
        }
    }

    Ok(())
}