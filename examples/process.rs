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

    for eprocess in kernel.get_processes(&mmu) {
        let path = eprocess.get_path(&mmu);
        let dtb = eprocess.get_dtb(&mmu)?;
        let pid = eprocess.get_pid(&mmu)?;
        let alive = eprocess.is_alive(&mmu)?;

        println!("{:016x}: {pid}, dtb: {dtb:x}, path: {path:?} alive: {alive}", eprocess.addr);
        
        /*for ethread in eprocess.get_threads(&mmu, &kernel.ethread_offsets) {
            println!("- {:016x}", ethread.addr);
        }*/
    }

    Ok(())
}