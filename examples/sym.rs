use qmem::{helper::qemu::QemuProcess, win::kernel::WindowsKernel};


fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 3 {
        eprintln!("usage: {} <vm> <kernel-address>", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    let lookup = kernel.get_address_lookup_table(&mmu);
    let addr = u64::from_str_radix(&args[2], 16)?;
    println!("{addr:x}: {:x?}", lookup.find(addr));
    println!("{addr:x}: {:}", lookup.find(addr).map(|s| s.to_string()).unwrap_or_else(|| "<symbol not found>".to_string()));
    println!("{addr:x}: {:} (exact)", lookup.find_exact(addr).map(|s| s.to_string()).unwrap_or_else(|| "<symbol not found>".to_string()));
 
    Ok(())
}