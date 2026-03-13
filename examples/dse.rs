use qmem::{helper::qemu::QemuProcess, mem::ram::{RamReader, RamWriter}, win::{kernel::WindowsKernel, pe::Pe, sym::Symbols}};

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();
    if args.len() < 2 {
        println!("usage: {} <vm> [value]", args[0]);
        std::process::exit(1);
    }

    let (ram, _) = QemuProcess::find_vm(&args[1], Default::default()).unwrap_or_else(|err| {
        eprintln!("error: failed to find vm: {err}");
        std::process::exit(1);
    });
    
    let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;

    let mut opt = None;
    for module in kernel.get_modules(&mmu) {
        if let Ok(uni_str) = module.get_base_name(&mmu) && uni_str != "CI.dll" {
            continue;
        }

        let dll_base = module.get_base_addr(&mmu)?;
        let ci = Pe::from_addr(&mmu, dll_base).expect("failed to load ci from memory");

        println!("{:?}", ci.get_exports(&mmu));

        let ci_symbols = Symbols::from_pe(&mmu, &ci)?;
        let ci_options_addr = ci_symbols.get_global_addr(&ci, "g_CiOptions").expect("failed to find g_CiOptions in CI.dll");

        let ci_options = mmu.get_u8(ci_options_addr).unwrap();
        println!("g_CiOptions addr: {ci_options_addr:x}");
        println!("g_CiOptions: {ci_options}");
        opt = Some(ci_options_addr);
    }

    if let Some(opt) = opt {
        let value = args.get(2).map(|s| s.parse().expect("expected int for g_CiOptions arg")).unwrap_or(0);
        println!("set to: {value}");
        mmu.set_u8(opt, value)?;
    }

    Ok(())
}