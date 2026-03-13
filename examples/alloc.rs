use qmem::{helper::qemu::QemuProcess, mem::{self}, win::{inject::{alloc::{PoolMem, POOL_FLAG_NON_PAGED_EXECUTE}, Inject}, kernel::WindowsKernel}};


fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 3 {
        eprintln!("usage: {} <vm> <size>", args[0]);
        std::process::exit(1);
    }

    let Ok((ram, _)) = QemuProcess::find_vm(&args[1], Default::default()) else {
        eprintln!("error: failed to find vm");
        std::process::exit(1);
    };
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    let inject = Inject::hook_create_thread_notify_routine(&mmu, &kernel)?;
    let mem = PoolMem::alloc(&inject, POOL_FLAG_NON_PAGED_EXECUTE, args[2].parse().expect("expected size"), 0x41424344u32)?;
    mem::ram::RamWriter::set_bytes(&mmu, mem.addr(), b"ABCD")?;
    println!("allocated: {:x}", mem.addr());
    mem.leak();

    Ok(())
}