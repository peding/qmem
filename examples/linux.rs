use qmem::{helper::qemu::QemuProcess, linux::kernel::LinuxKernel, mem::{addr::VirtAddr, page::mmu::Mmu, ram::RamReader}, win::kernel::list::ListEntryIterator};


fn print_tasks<R: RamReader>(mmu: &Mmu<R>, kernel: &LinuxKernel, task_addr: VirtAddr) -> Result<(), Box<dyn std::error::Error>> {
    for entry in ListEntryIterator::new(mmu, task_addr + kernel.task_offsets.tasks_offset as u64, kernel.task_offsets.tasks_offset) {
        let pid = mmu.get_u32(entry + kernel.task_offsets.pid_offset as u64);
        let mm_addr = mmu.get_u64(entry + kernel.task_offsets.mm_offset as u64)?;
        let pgd = mmu.get_u64(mm_addr + kernel.task_offsets.pgd_offset as u64).unwrap_or_default();
        let comm = mmu.get_bytes(entry + kernel.task_offsets.comm_offset as u64, 16)?;

        println!("{entry:x}, mm: {mm_addr:16x}, pgd: {pgd:16x} (dtb: {:16x}), pid: {pid:?}, comm: {}", mmu.translate(pgd).map(|a| a.0).unwrap_or_default(), String::from_utf8_lossy(&comm).split('\0').next().unwrap_or_default());
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 3 {
        println!("usage: {} <vm> <isf-path>", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });

    let (kernel, mmu) = LinuxKernel::from_scan(&ram, &args[2])?;

    let task_addr = kernel.task_offsets.init_task_addr;
    print_tasks(&mmu, &kernel, task_addr)?;

    Ok(())
}