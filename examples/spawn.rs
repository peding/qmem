use qmem::{helper::qemu::QemuProcess, win::{inject::{process::Process, Inject}, kernel::WindowsKernel}};


fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 4 {
        println!("usage: {} <vm> <pid> <cmdline>", args[0]);
        std::process::exit(1);
    }
    let pid = args[2].parse().expect("failed to parse pid arg");

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;
    let inject = Inject::hook_create_thread_notify_routine(&mmu, &kernel)?;

    // attach to System (pid: 4), otherwise it may fail to spawn process
    inject.attach_process_scoped(4, || {
        let process = Process::open(&inject, pid)?;
        process.create_process(&kernel, &args[3])?;

        Ok(())
    })?;

    Ok(())
}