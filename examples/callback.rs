use qmem::{helper::qemu::QemuProcess, mem::{addr::VirtAddr, ram::RamReader}, win::kernel::{list::ListEntryIterator, WindowsKernel}};

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: {} <vm>", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;
    
    let addr_lookup = kernel.get_address_lookup_table(&mmu);
    let get_symbol_str = |addr: VirtAddr| -> String {
        addr_lookup.find(addr).map(|s| s.to_string()).unwrap_or_else(|| "<symbol not found>".to_string())
    };

    let ps_process_type_addr = kernel.get_global_addr("PsProcessType")?;
    let ps_process_type = mmu.get_u64(ps_process_type_addr)?;

    println!("&PsProcessType: {ps_process_type_addr:x}");
    println!("PsProcessType: {ps_process_type:x}");

    let next_offset = kernel.symbols.get_offset("_OBJECT_TYPE", "CallbackList")?;
    let callback_start = ps_process_type + next_offset as u64;
    for (i, callback) in ListEntryIterator::new(&mmu, callback_start, 0).enumerate() {
        let pre_operation = mmu.get_u64(callback + 0x28)?;
        let post_operation = mmu.get_u64(callback + 0x30)?;

        if pre_operation != 0 {
            println!("{i}: pre_operation: {pre_operation:x} ({})", get_symbol_str(pre_operation));
        }
        if post_operation != 0 {
            println!("{i}: post_operation: {post_operation:x} ({})", get_symbol_str(post_operation));
        }
    }

    let ps_thread_type_addr = kernel.get_global_addr("PsThreadType")?;
    let ps_thread_type = mmu.get_u64(ps_thread_type_addr)?;
    println!("\n&PsThreadType: {ps_thread_type_addr:x}");
    println!("PsThreadType: {ps_thread_type:x}");

    let next_offset = kernel.symbols.get_offset("_OBJECT_TYPE", "CallbackList")?;
    let callback_start = ps_thread_type + next_offset as u64;
    for (i, callback) in ListEntryIterator::new(&mmu, callback_start, 0).enumerate() {
        let pre_operation = mmu.get_u64(callback + 0x28)?;
        let post_operation = mmu.get_u64(callback + 0x30)?;

        if pre_operation != 0 {
            println!("{i}: pre_operation: {pre_operation:x} ({})", get_symbol_str(pre_operation));
        }
        if post_operation != 0 {
            println!("{i}: post_operation: {post_operation:x} ({})", get_symbol_str(post_operation));
        }
    }

    let psp_create_process_notify_routine_addr = kernel.get_global_addr("PspCreateProcessNotifyRoutine")?;
    println!("\nPspCreateProcessNotifyRoutine: {psp_create_process_notify_routine_addr:x}");
    for i in 0..64 {
        let ex_callback_routine_block_addr = mmu.get_u64(psp_create_process_notify_routine_addr + i * 8)? & !0xf;
        if ex_callback_routine_block_addr == 0 {
            break;
        }

        let notify_routine = mmu.get_u64(ex_callback_routine_block_addr + 8)?;
        println!("{i}: {ex_callback_routine_block_addr:x} {notify_routine:x} ({})", get_symbol_str(notify_routine));
    }

    let psp_create_thread_notify_routine = kernel.get_global_addr("PspCreateThreadNotifyRoutine")?;
    println!("\nPspCreateThreadNotifyRoutine: {psp_create_thread_notify_routine:x}");
    for i in 0..64 {
        let ex_callback_routine_block_addr = mmu.get_u64(psp_create_thread_notify_routine + i * 8)? & !0xf;
        if ex_callback_routine_block_addr == 0 {
            break;
        }

        let rundown = mmu.get_u64(ex_callback_routine_block_addr)?;
        let notify_routine = mmu.get_u64(ex_callback_routine_block_addr + 8)?;
        let context = mmu.get_u64(ex_callback_routine_block_addr + 16)?;
        println!("{i}: {ex_callback_routine_block_addr:x} {notify_routine:x} ({}, RundownProtect:{rundown:x} Context:{context:x})", get_symbol_str(notify_routine));
    }

    Ok(())
}