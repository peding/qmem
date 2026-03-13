use qmem::{helper::qemu::QemuProcess, win::kernel::WindowsKernel};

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

    for module in kernel.get_modules(&mmu) {
        let base_addr = module.get_base_addr(&mmu)?;
        let size = module.get_image_size(&mmu)?;
        let path = module.get_full_name(&mmu).unwrap_or_else(|_| "<failed to get path>".to_string());

        println!("{:016x}: {base_addr:x}-{:x}, path: {path}", module.addr, base_addr + size as u64);
    }

    Ok(())
}