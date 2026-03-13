use qmem::{helper::qemu::QemuProcess, mem::ram::RamReader, win::{kernel::{handle::HandleIterator, WindowsKernel}, str::get_unicode_string}};


fn main() -> Result<(), Box<dyn std::error::Error>>{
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
    
    for (i, handle_table) in kernel.get_handle_tables(&mmu).enumerate() {
        let pid = handle_table.get_pid(&mmu)?;
        let next_handle_needing_pool = handle_table.get_next_handle_needing_pool(&mmu)?;
        let table_code = handle_table.get_table_code(&mmu)?;

        println!(
            "[{i}] addr: {:x}, pid: {:x}, NextHandleNeedingPool: {:x}, TableCode: {:x}",
            handle_table.addr,
            pid,
            next_handle_needing_pool,
            table_code,
        );

        for handle in HandleIterator::from_handle_table(&mmu, &handle_table)? {
            let print_handle = || -> Result<(), Box<dyn std::error::Error>> {
                let handle = handle?;
                let granted_access = handle.get_granted_access(&mmu);
                let type_index = handle.get_type_index(&mmu);
                let type_name = handle.get_type_name(&mmu);

                println!("- [{:04x}] {:x} Object:{:x} GrantedAccess:{:07x?} Pid:{:04x} TypeIndex:{:02x?} ({:?})", handle.value, handle.addr, handle.object_addr(), granted_access, pid, type_index, type_name);

                Ok(())
            };
            if let Err(err) = print_handle() {
                println!("err: {err}");
            }
        }
    }

    for i in 0..256 {
        let Ok(object_type_addr) = mmu.get_u64(kernel.handle_offsets.ob_type_index_table + i as u64 * 8) else { continue };
        let Ok(name) = get_unicode_string(&mmu, object_type_addr + kernel.handle_offsets.type_name_offset as u64) else { continue };

        println!("[{i:02x}] {name}");
    }

    Ok(())
}