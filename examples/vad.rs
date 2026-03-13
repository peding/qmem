use qmem::{helper::qemu::QemuProcess, mem::page::{iter::{PageBlockIterator, PageIteratorRange}, USER_RANGE}, win::kernel::WindowsKernel};

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <vm> <pid>", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    let eprocess = kernel.get_processes(&mmu).find(|eprocess| {
        eprocess.get_pid(&mmu).ok() == args[2].parse().ok()
    }).unwrap_or_else(|| panic!("failed to find {}", args[2]));

    println!("eprocess addr: {:x}", eprocess.addr);

    if let Ok(dtb) = eprocess.get_dtb(&mmu) {
        for block in PageBlockIterator::from_range(mmu.ram, dtb, USER_RANGE.0, USER_RANGE.1) {
            println!("user page: {:x}-{:x} size: {:x}, perm: {:?}", block.start, block.start + block.size, block.size, block.permission);
        }
    }

    let vads = eprocess.get_vads(&mmu, &kernel.vad_offsets)?;
    for vad in vads {
        let vad_start = vad.get_start(&mmu)?;
        let vad_end = vad.get_end(&mmu)?;
        let flags = vad.get_flags(&mmu)?;
        println!(
            "vad: {:x}, range: {:x}-{:x} size: {:x}, private: {}, prot: {:05b}, type: {}: file: {:?} no_change: {}",
            vad.addr, vad_start, vad_end, vad_end - vad_start, flags.private(), flags.protection(), flags.vad_type(), vad.get_file(&mmu), flags.no_change()
        );
    }

    Ok(())
}