use std::io::{Read, Write};

use qmem::{helper::qemu::QemuProcess, win::{inject::{dir::KernelDir, file::KernelFile, Inject}, kernel::WindowsKernel}};
use windows_sys::{Wdk::Storage::FileSystem::{FILE_OPEN, FILE_SUPERSEDE}, Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE}};

fn main() -> Result<(), Box<dyn std::error::Error>>{
    env_logger::init();
    
    let args: Vec<_> = std::env::args().collect();

    if args.len() < 3 {
        println!("usage: {} <src> <dest>", args[0]);
        println!("src/dest format: <vm>,guest-path");
        println!("                 host-path");
        std::process::exit(1);
    }

    let src = &args[1];
    let dest = &args[2];

    let data = if let Some((vm, src_path)) = src.split_once(',') {
        let src_path = &format!("\\??\\{src_path}");

        let (ram, _) = QemuProcess::find_vm(vm, Default::default()).unwrap_or_else(|err| {
            eprintln!("error: failed to find vm '{vm}': {err}");
            std::process::exit(1);
        });
        let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;
        let inject = Inject::hook_create_thread_notify_routine(&mmu, &kernel)?;

        let mut file = KernelFile::open(&inject, src_path, FILE_GENERIC_READ, FILE_OPEN)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        data
    } else {
        let mut file = std::fs::File::open(src)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        data
    };
    
    if let Some((vm, dest_path)) = dest.split_once(',') {
        let dest_path = &format!("\\??\\{dest_path}");

        let (ram, _) = QemuProcess::find_vm(vm, Default::default()).unwrap_or_else(|err| {
            eprintln!("error: failed to find vm '{vm}': {err}");
            std::process::exit(1);
        });
        let (kernel, mmu) = WindowsKernel::from_scan(&ram)?;
        let inject = Inject::hook_create_thread_notify_routine(&mmu, &kernel)?;

        let dest_path = if dest_path.ends_with('\\') {
            match src.rsplit_once(['\\', '/']) {
                Some((_, filename)) => &format!("{dest_path}{filename}"),
                None => dest_path,
            }
        } else if let Ok(true) = KernelDir::is_dir(&inject, dest_path) {
            match src.rsplit_once(['\\', '/']) {
                Some((_, filename)) => &format!("{dest_path}\\{filename}"),
                None => dest_path,
            }
        } else {
            dest_path
        };
        println!("dest: {dest_path}");

        let mut file = KernelFile::open(&inject, dest_path, FILE_GENERIC_WRITE, FILE_SUPERSEDE)?;
        file.write_all(&data)?;
    } else {
        let mut file = std::fs::File::create(dest)?;
        file.write_all(&data)?;
    }

    Ok(())
}